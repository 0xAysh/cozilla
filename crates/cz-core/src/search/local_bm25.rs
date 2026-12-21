//! Scope-local BM25 candidate selection for `use_scope_local_idf` (`SRC-06`, `RT-43b`).
//!
//! Large-scope design (`M4a`): the content columns of the matching rows are read ONCE, borrowed,
//! to count tokens; phrase frequencies come from `fts5vocab(..., 'instance')` index rows joined to
//! the scoped views (no per-phrase `highlight()` text copy); only the final `<= 40` winners are
//! materialized as full rows.

use std::collections::BTreeMap;

use rusqlite::types::Value;
use rusqlite::{Connection, params, params_from_iter};

use super::fts_query::FtsMatch;
use super::{
    FTS_CANDIDATE_LIMIT_USIZE, RawCandidate, RetrieveOptions, map_event_row, map_item_row,
};
use crate::error::KernelError;
use crate::sandbox::{SandboxedReadHandle, TrustedSql, VocabTable};

/// Widest indexed-column count of either FTS5 table (`events`: entities, title, body, raw).
const MAX_COLUMNS: usize = 4;

/// BM25 term-saturation and length-normalization constants, identical to FTS5's `bm25()` (`SRC-06`).
const BM25_K1: f64 = 1.2;
const BM25_B: f64 = 0.75;

/// The two FTS5 tables, with the scope-local statistics queries and `SRC-02` column weights.
#[derive(Clone, Copy)]
pub(super) enum FtsTable {
    Items,
    Events,
}

impl FtsTable {
    /// Indexed FTS5 column names in column order, parallel to [`Self::weights`] (`SRC-02`).
    fn columns(self) -> &'static [&'static str] {
        match self {
            Self::Items => &["tags", "title", "body"],
            Self::Events => &["entities", "title", "body", "raw"],
        }
    }

    /// Per-column weights of the indexed columns, in FTS5 column order (`SRC-02`; `id` is unindexed).
    fn weights(self) -> &'static [f64] {
        match self {
            Self::Items => &[4.0, 3.0, 2.0],
            Self::Events => &[5.0, 3.0, 2.0, 0.5],
        }
    }

    /// Index of an FTS5 column name in [`Self::columns`].
    fn column_index(self, name: &str) -> Option<usize> {
        self.columns().iter().position(|c| *c == name)
    }

    const fn vocab(self) -> VocabTable {
        match self {
            Self::Items => VocabTable::Items,
            Self::Events => VocabTable::Events,
        }
    }

    /// Every scoped FTS5 match of the full `MATCH` expression under the lexical path's filters
    /// (`?1` expr, `?2` kind, `?3` Pin exclusion / caller Session, `?4` since, `?5` until), as
    /// `(fts rowid, id, <indexed columns>)`. Unordered and unlimited: `scope_local_candidates` ranks.
    fn matches_sql(self) -> TrustedSql {
        match self {
            Self::Items => TrustedSql(
                "SELECT f.rowid, i.id, i.tags, i.title, i.body
                 FROM items_fts f
                 JOIN scoped_items i ON i.id = f.id
                 WHERE items_fts MATCH ?1
                   AND (?2 IS NULL OR i.kind = ?2)
                   AND (?3 = 0 OR i.pinned = 0)
                   AND (?4 IS NULL OR CASE WHEN i.valid_from IS NULL AND i.valid_to IS NULL
                        THEN i.updated_at >= ?4 ELSE (i.valid_to IS NULL OR i.valid_to >= ?4) END)
                   AND (?5 IS NULL OR CASE WHEN i.valid_from IS NULL AND i.valid_to IS NULL
                        THEN i.updated_at <= ?5 ELSE (i.valid_from IS NULL OR i.valid_from <= ?5) END)",
            ),
            Self::Events => TrustedSql(
                "SELECT f.rowid, e.id, e.entities, e.title, e.body, e.raw
                 FROM events_fts f
                 JOIN scoped_events e ON e.id = f.id
                 WHERE events_fts MATCH ?1
                   AND (?2 IS NULL OR e.kind = ?2)
                   AND (?3 IS NULL OR e.session_id IS NULL OR e.session_id != ?3)
                   AND (?4 IS NULL OR e.event_time >= ?4)
                   AND (?5 IS NULL OR e.event_time <= ?5)",
            ),
        }
    }

    /// One winning row by id, with every column `RawCandidate` needs.
    fn row_sql(self) -> TrustedSql {
        match self {
            Self::Items => TrustedSql(
                "SELECT i.id, i.scope_id, i.scope_depth, i.trust_tier, i.root_id, i.kind,
                        i.pinned, i.tags, i.title, i.body, i.source_ids,
                        COALESCE(i.valid_from, i.updated_at)
                 FROM scoped_items i
                 WHERE i.id = ?1",
            ),
            Self::Events => TrustedSql(
                "SELECT e.id, e.scope_id, e.scope_depth, e.trust_tier, e.root_id, e.kind,
                        e.entities, e.title, e.body, e.event_time
                 FROM scoped_events e
                 WHERE e.id = ?1",
            ),
        }
    }

    /// `(doc, col, COUNT(*))` of one stem's instances in rows visible through the scoped view:
    /// the row count is `df_local` of a single-stem phrase and the counts are its per-column `tf`.
    fn stem_counts_sql(self) -> TrustedSql {
        match self {
            Self::Items => TrustedSql(
                "SELECT v.doc, v.col, COUNT(*)
                 FROM {vocab} v
                 JOIN items r ON r.rowid = v.doc
                 JOIN scoped_items s ON s.id = r.id
                 WHERE v.term = ?1
                 GROUP BY v.doc, v.col
                 ORDER BY v.doc",
            ),
            Self::Events => TrustedSql(
                "SELECT v.doc, v.col, COUNT(*)
                 FROM {vocab} v
                 JOIN events r ON r.rowid = v.doc
                 JOIN scoped_events s ON s.id = r.id
                 WHERE v.term = ?1
                 GROUP BY v.doc, v.col
                 ORDER BY v.doc",
            ),
        }
    }

    /// `(doc, col, offset)` of every instance of one stem in rows visible through the scoped view.
    fn stem_offsets_sql(self) -> TrustedSql {
        match self {
            Self::Items => TrustedSql(
                "SELECT v.doc, v.col, v.\"offset\"
                 FROM {vocab} v
                 JOIN items r ON r.rowid = v.doc
                 JOIN scoped_items s ON s.id = r.id
                 WHERE v.term = ?1",
            ),
            Self::Events => TrustedSql(
                "SELECT v.doc, v.col, v.\"offset\"
                 FROM {vocab} v
                 JOIN events r ON r.rowid = v.doc
                 JOIN scoped_events s ON s.id = r.id
                 WHERE v.term = ?1",
            ),
        }
    }
}

/// A matching row kept while scoring: only what BM25 needs, never its text.
struct Matched {
    /// FTS5 / content-table rowid, the join key of every vocab row.
    doc: i64,
    id: String,
    /// `D`: token count over all indexed columns.
    doc_len: f64,
}

/// Scope-local FTS5 candidate selection (`SRC-06`, `RT-43b`): score EVERY scoped match of
/// `fts_match` (under the lexical path's `kind` and `filter` binds and the `SRC-07` window) with
/// BM25 computed ONLY from rows visible in the active `SandboxedReadHandle`, keeping FTS5's sign
/// convention (`raw_bm25 = -mag`), then keep the top `FTS_CANDIDATE_LIMIT` by
/// `(raw_bm25 ASC, id ASC)`.
///
/// For each MATCH phrase `p`: `idf(p) = ln((N_local - df_local(p) + 0.5)/(df_local(p) + 0.5) + 1)`
/// with `N_local` / `df_local` counted in `scoped_items` / `scoped_events` (the window never
/// narrows them); the weighted frequency `F = sum_col w_col * tf_col` counts phrase instances per
/// column with FTS5 `porter unicode61` semantics, read from `fts5vocab` instance rows;
/// `mag = sum_p idf(p) * F * (k1 + 1) / (F + k1 * (1 - b + b * D / avgdl))` where `D` is the row's
/// token count over all indexed columns and `avgdl` averages `D` over all filtered scoped matches.
/// Rows outside the scope chain never enter any term or the ranking, so sibling-Scope writes
/// change nothing here. Cost: one borrowed pass over the matches plus one index-only query per
/// phrase stem; only the `<= 40` winners are read as full rows.
pub(super) fn scope_local_candidates(
    handle: &SandboxedReadHandle,
    table: FtsTable,
    fts_match: &FtsMatch,
    opts: &RetrieveOptions<'_>,
    filter: Value,
) -> Result<Vec<RawCandidate>, KernelError> {
    let kind = opts.kind.map_or(Value::Null, |k| Value::Text(k.to_owned()));
    let matched = matched_rows(handle, table, fts_match, opts, kind, filter)?;
    if matched.is_empty() {
        return Ok(Vec::new());
    }
    let weights = table.weights();
    let row_index: BTreeMap<i64, usize> = matched
        .iter()
        .enumerate()
        .map(|(i, row)| (row.doc, i))
        .collect();

    // Integer-valued token counts sum exactly, so fetch order never perturbs `avgdl`.
    let total_len: f64 = matched.iter().map(|m| m.doc_len).sum();
    let avgdl = if total_len > 0.0 {
        total_len / matched.len() as f64
    } else {
        1.0
    };
    let n_local = fts_match.total_rows as f64;

    let stems = phrase_stems(&fts_match.phrases)?;
    let mut magnitude = vec![0.0_f64; matched.len()];
    for (phrase, phrase_stems) in fts_match.phrases.iter().zip(&stems) {
        let (df, counts) = match phrase_stems {
            PhraseStems::Utf8(stems) => {
                phrase_counts(handle, table, stems, &row_index, matched.len())?
            }
            PhraseStems::NonUtf8Fallback => {
                highlight_fallback_counts(handle, table, phrase, &row_index, matched.len())?
            }
        };
        if df == 0 {
            continue;
        }
        let df = df as f64;
        let idf = ((n_local - df + 0.5) / (df + 0.5) + 1.0).ln();
        for (i, per_col) in counts.iter().enumerate() {
            let mut f = 0.0_f64;
            for (col, weight) in weights.iter().enumerate() {
                f += weight * per_col[col] as f64;
            }
            if f > 0.0 {
                let norm = 1.0 - BM25_B + BM25_B * matched[i].doc_len / avgdl;
                magnitude[i] += idf * (f * (BM25_K1 + 1.0)) / (f + BM25_K1 * norm);
            }
        }
    }

    let mut ranked: Vec<(f64, &str)> = matched
        .iter()
        .zip(magnitude)
        .map(|(m, mag)| (-mag, m.id.as_str()))
        .collect();
    ranked.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    ranked.truncate(FTS_CANDIDATE_LIMIT_USIZE);

    let mut stmt = handle.prepare_trusted(table.row_sql())?;
    let mut winners = Vec::with_capacity(ranked.len());
    for (raw_bm25, id) in ranked {
        let mut rows = stmt.query(params![id])?;
        // A winner was just read through the same snapshot-consistent scoped view.
        if let Some(r) = rows.next()? {
            let mut raw = match table {
                FtsTable::Items => map_item_row(r, false)?,
                FtsTable::Events => map_event_row(r, false)?,
            };
            raw.raw_bm25 = raw_bm25;
            winners.push(raw);
        }
    }
    Ok(winners)
}

/// Stream every scoped match once, counting tokens over borrowed column text.
fn matched_rows(
    handle: &SandboxedReadHandle,
    table: FtsTable,
    fts_match: &FtsMatch,
    opts: &RetrieveOptions<'_>,
    kind: Value,
    filter: Value,
) -> Result<Vec<Matched>, KernelError> {
    let (since, until) = opts.window_binds();
    let binds = [
        Value::Text(fts_match.expr.clone()),
        kind,
        filter,
        since.map_or(Value::Null, Value::Integer),
        until.map_or(Value::Null, Value::Integer),
    ];
    let column_count = table.columns().len();
    let mut stmt = handle.prepare_trusted(table.matches_sql())?;
    let mut fetched = stmt.query(params_from_iter(binds))?;
    let mut matched = Vec::new();
    while let Some(r) = fetched.next()? {
        let mut tokens = 0_usize;
        for col in 0..column_count {
            // `get_ref(..).as_str_or_null()` borrows SQLite's value: no `String` per column.
            let text = r.get_ref(col + 2)?.as_str_or_null().map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    col + 2,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })?;
            if let Some(text) = text {
                tokens += unicode61_token_count(text);
            }
        }
        matched.push(Matched {
            doc: r.get(0)?,
            id: r.get(1)?,
            doc_len: tokens as f64,
        });
    }
    Ok(matched)
}

/// `(df_local, per-row per-column instance counts)` of one phrase over EVERY scoped row matching
/// it. `counts[i]` is zero-filled for rows that do not hold the phrase.
fn phrase_counts(
    handle: &SandboxedReadHandle,
    table: FtsTable,
    stems: &[String],
    row_index: &BTreeMap<i64, usize>,
    rows: usize,
) -> Result<(i64, Vec<[u64; MAX_COLUMNS]>), KernelError> {
    let mut counts = vec![[0_u64; MAX_COLUMNS]; rows];
    let mut df = 0_i64;
    let mut record = |doc: i64, col: usize, n: u64| {
        if let Some(&i) = row_index.get(&doc) {
            counts[i][col] = n;
        }
    };
    match stems {
        [] => {}
        [stem] => {
            let mut stmt = handle.prepare_vocab(table.vocab(), table.stem_counts_sql())?;
            let mut fetched = stmt.query(params![stem])?;
            let mut last_doc: Option<i64> = None;
            while let Some(r) = fetched.next()? {
                let doc: i64 = r.get(0)?;
                if last_doc != Some(doc) {
                    df += 1;
                    last_doc = Some(doc);
                }
                let col: String = r.get(1)?;
                let n: i64 = r.get(2)?;
                if let Some(c) = table.column_index(&col) {
                    record(doc, c, u64::try_from(n).unwrap_or(0));
                }
            }
        }
        _ => {
            let mut last_doc: Option<i64> = None;
            for (doc, col, n) in phrase_instances(handle, table, stems)? {
                if last_doc != Some(doc) {
                    df += 1;
                    last_doc = Some(doc);
                }
                record(doc, col, n);
            }
        }
    }
    Ok((df, counts))
}

/// Instances of a multi-stem phrase as `(doc, column index, instance count)`, ordered by
/// `(doc, column)`, over rows visible through the scoped view.
///
/// A phrase instance starts where stem `0` sits at offset `o` and stem `k` at `o + k`, in one
/// column. Overlapping instances merge into one span exactly as FTS5 `highlight()` marks them:
/// an instance starting at or before the end of the open span extends it, an adjacent one starts a
/// new span.
fn phrase_instances(
    handle: &SandboxedReadHandle,
    table: FtsTable,
    stems: &[String],
) -> Result<Vec<(i64, usize, u64)>, KernelError> {
    let mut stmt = handle.prepare_vocab(table.vocab(), table.stem_offsets_sql())?;
    let mut per_stem: Vec<Vec<(i64, usize, i64)>> = Vec::with_capacity(stems.len());
    for stem in stems {
        let mut positions = Vec::new();
        let mut fetched = stmt.query(params![stem])?;
        while let Some(r) = fetched.next()? {
            let col: String = r.get(1)?;
            if let Some(c) = table.column_index(&col) {
                positions.push((r.get::<_, i64>(0)?, c, r.get::<_, i64>(2)?));
            }
        }
        positions.sort_unstable();
        per_stem.push(positions);
    }
    Ok(count_phrase_spans(&per_stem))
}

/// Pure core of [`phrase_instances`]: `per_stem[k]` lists `(doc, column, offset)` of stem `k`,
/// sorted ascending.
fn count_phrase_spans(per_stem: &[Vec<(i64, usize, i64)>]) -> Vec<(i64, usize, u64)> {
    let Some((first, rest)) = per_stem.split_first() else {
        return Vec::new();
    };
    let last = i64::try_from(rest.len()).unwrap_or(i64::MAX);
    let mut out: Vec<(i64, usize, u64)> = Vec::new();
    // `(doc, col)` of the open group and the end offset of its open span.
    let mut open: Option<((i64, usize), i64)> = None;
    for &(doc, col, start) in first {
        let is_instance = rest.iter().enumerate().all(|(k, positions)| {
            let want = (doc, col, start + i64::try_from(k + 1).unwrap_or(i64::MAX));
            positions.binary_search(&want).is_ok()
        });
        if !is_instance {
            continue;
        }
        let end = start + last;
        match open {
            Some((key, span_end)) if key == (doc, col) && start <= span_end => {
                open = Some((key, span_end.max(end)));
            }
            Some((key, _)) if key == (doc, col) => {
                if let Some(entry) = out.last_mut() {
                    entry.2 += 1;
                }
                open = Some((key, end));
            }
            _ => {
                out.push((doc, col, 1));
                open = Some(((doc, col), end));
            }
        }
    }
    out
}

/// Stems extracted from one query phrase; `NonUtf8Fallback` is hit only when SQLite's 32 KiB
/// FTS5 term cap slices a multibyte UTF-8 scalar in half (`SRC-06`, `P3`).
#[derive(Debug, PartialEq, Eq)]
enum PhraseStems {
    Utf8(Vec<String>),
    NonUtf8Fallback,
}

/// Narrow fallback for the rare case where SQLite FTS5 clipped a >32 KiB multibyte term mid-scalar
/// so its `fts5vocab` entry is not valid UTF-8.
fn highlight_fallback_counts(
    handle: &SandboxedReadHandle,
    table: FtsTable,
    phrase: &str,
    row_index: &BTreeMap<i64, usize>,
    rows: usize,
) -> Result<(i64, Vec<[u64; MAX_COLUMNS]>), KernelError> {
    const MARK: char = '\u{1}';
    let sql = match table {
        FtsTable::Items => TrustedSql(
            "SELECT f.rowid,
                    i.tags, highlight(items_fts, 1, char(1), ''),
                    i.title, highlight(items_fts, 2, char(1), ''),
                    i.body, highlight(items_fts, 3, char(1), '')
             FROM items_fts f JOIN scoped_items i ON i.id = f.id
             WHERE items_fts MATCH ?1",
        ),
        FtsTable::Events => TrustedSql(
            "SELECT f.rowid,
                    e.entities, highlight(events_fts, 1, char(1), ''),
                    e.title, highlight(events_fts, 2, char(1), ''),
                    e.body, highlight(events_fts, 3, char(1), ''),
                    e.raw, highlight(events_fts, 4, char(1), '')
             FROM events_fts f JOIN scoped_events e ON e.id = f.id
             WHERE events_fts MATCH ?1",
        ),
    };
    let count_marks = |s: &str| s.chars().filter(|&c| c == MARK).count() as u64;
    let col_count = table.columns().len();
    let mut counts = vec![[0_u64; MAX_COLUMNS]; rows];
    let mut df = 0_i64;
    let mut stmt = handle.prepare_trusted(sql)?;
    let mut fetched = stmt.query(params![phrase])?;
    while let Some(r) = fetched.next()? {
        df += 1;
        let doc: i64 = r.get(0)?;
        let Some(&i) = row_index.get(&doc) else {
            continue;
        };
        for (col, slot) in counts[i].iter_mut().enumerate().take(col_count) {
            let orig: Option<String> = r.get(1 + col * 2)?;
            let marked: Option<String> = r.get(2 + col * 2)?;
            let orig_m = orig.as_deref().map_or(0, count_marks);
            let marked_m = marked.as_deref().map_or(0, count_marks);
            *slot = marked_m.saturating_sub(orig_m);
        }
    }
    Ok((df, counts))
}

/// Stems of every phrase, in order, exactly as FTS5 `porter unicode61` indexes and queries them.
///
/// SQLite itself does the tokenizing: each phrase is inserted into a scratch in-memory FTS5 table
/// and its stems are read back from `fts5vocab(..., 'instance')` by offset, so no stemmer or
/// tokenizer is re-implemented in Rust.
fn phrase_stems(phrases: &[String]) -> Result<Vec<PhraseStems>, KernelError> {
    if phrases.is_empty() {
        return Ok(Vec::new());
    }
    let scratch = Connection::open_in_memory()?;
    scratch.execute_batch(
        "CREATE VIRTUAL TABLE _s USING fts5(t, tokenize='porter unicode61');
         CREATE VIRTUAL TABLE _v USING fts5vocab(_s, 'instance');",
    )?;
    {
        let mut insert = scratch.prepare("INSERT INTO _s(rowid, t) VALUES (?1, ?2)")?;
        for (i, phrase) in phrases.iter().enumerate() {
            let rowid = i64::try_from(i).unwrap_or(i64::MAX);
            insert.execute(params![rowid, unquote_fts5_phrase(phrase)])?;
        }
    }
    let mut stems: Vec<PhraseStems> = (0..phrases.len())
        .map(|_| PhraseStems::Utf8(Vec::new()))
        .collect();
    let mut stmt = scratch.prepare("SELECT doc, term FROM _v ORDER BY doc, \"offset\"")?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let doc: i64 = r.get(0)?;
        let Some(slot) = usize::try_from(doc).ok().and_then(|i| stems.get_mut(i)) else {
            continue;
        };
        let raw_bytes = match r.get_ref(1)? {
            rusqlite::types::ValueRef::Text(b) | rusqlite::types::ValueRef::Blob(b) => b,
            _ => continue,
        };
        match std::str::from_utf8(raw_bytes) {
            Ok(text) => {
                if let PhraseStems::Utf8(list) = slot {
                    list.push(text.to_owned());
                }
            }
            Err(_) => {
                *slot = PhraseStems::NonUtf8Fallback;
            }
        }
    }
    Ok(stems)
}

/// Text inside one double-quoted FTS5 phrase (`"` doubled inside), as the tokenizer sees it.
fn unquote_fts5_phrase(phrase: &str) -> String {
    let inner = phrase
        .strip_prefix('"')
        .and_then(|p| p.strip_suffix('"'))
        .unwrap_or(phrase);
    inner.replace("\"\"", "\"")
}

/// Token count under FTS5 `unicode61` defaults: maximal runs of letter/number characters
/// (`porter` stemming never changes the count). Approximation: Rust's Unicode tables stand in for
/// SQLite's Unicode 6.1 categories, and private-use (`Co`) characters count as separators.
fn unicode61_token_count(text: &str) -> usize {
    let mut count = 0;
    let mut in_token = false;
    for c in text.chars() {
        let is_token_char = c.is_alphanumeric();
        if is_token_char && !in_token {
            count += 1;
        }
        in_token = is_token_char;
    }
    count
}

#[cfg(test)]
mod tests;
