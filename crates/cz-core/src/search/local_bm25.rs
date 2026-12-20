//! Scope-local BM25 candidate selection for `use_scope_local_idf` (`SRC-06`, `RT-43b`).

use std::collections::BTreeMap;

use rusqlite::types::Value;
use rusqlite::{params, params_from_iter};

use super::fts_query::FtsMatch;
use super::{
    FTS_CANDIDATE_LIMIT_USIZE, RawCandidate, RetrieveOptions, map_event_row, map_item_row,
};
use crate::error::KernelError;
use crate::sandbox::{SandboxedReadHandle, TrustedSql};

/// BM25 term-saturation and length-normalization constants, identical to FTS5's `bm25()` (`SRC-06`).
const BM25_K1: f64 = 1.2;
const BM25_B: f64 = 0.75;
/// `highlight()` open marker used to count phrase instances per column (the close marker is empty).
const HIGHLIGHT_MARK: char = '\u{1}';

/// The two FTS5 tables, with the scope-local statistics queries and `SRC-02` column weights.
#[derive(Clone, Copy)]
pub(super) enum FtsTable {
    Items,
    Events,
}

impl FtsTable {
    /// Per-column weights of the indexed columns, in FTS5 column order (`SRC-02`; `id` is unindexed).
    fn weights(self) -> &'static [f64] {
        match self {
            Self::Items => &[4.0, 3.0, 2.0],
            Self::Events => &[5.0, 3.0, 2.0, 0.5],
        }
    }

    /// Every scoped FTS5 match of the full `MATCH` expression under the lexical path's filters
    /// (`?1` expr, `?2` kind, `?3` Pin exclusion / caller Session), with every indexed column
    /// (Events add `raw` at index 10). Unordered and unlimited: `scope_local_candidates` ranks.
    fn all_matches_sql(self) -> TrustedSql {
        match self {
            Self::Items => TrustedSql(
                "SELECT i.id, i.scope_id, i.scope_depth, i.trust_tier, i.root_id, i.kind,
                        i.pinned, i.tags, i.title, i.body, i.source_ids, i.updated_at
                 FROM items_fts f
                 JOIN scoped_items i ON i.id = f.id
                 WHERE items_fts MATCH ?1
                   AND (?2 IS NULL OR i.kind = ?2)
                   AND (?3 = 0 OR i.pinned = 0)",
            ),
            Self::Events => TrustedSql(
                "SELECT e.id, e.scope_id, e.scope_depth, e.trust_tier, e.root_id, e.kind,
                        e.entities, e.title, e.body, e.event_time, e.raw
                 FROM events_fts f
                 JOIN scoped_events e ON e.id = f.id
                 WHERE events_fts MATCH ?1
                   AND (?2 IS NULL OR e.kind = ?2)
                   AND (?3 IS NULL OR e.session_id IS NULL OR e.session_id != ?3)",
            ),
        }
    }

    /// Per-column `highlight()` of one phrase over EVERY scoped row matching it: the row count is
    /// `df_local(phrase)` and the marks give each candidate's per-column phrase frequency.
    fn tf_sql(self) -> TrustedSql {
        match self {
            Self::Items => TrustedSql(
                "SELECT i.id,
                        highlight(items_fts, 1, char(1), ''),
                        highlight(items_fts, 2, char(1), ''),
                        highlight(items_fts, 3, char(1), '')
                 FROM items_fts f JOIN scoped_items i ON i.id = f.id
                 WHERE items_fts MATCH ?1",
            ),
            Self::Events => TrustedSql(
                "SELECT e.id,
                        highlight(events_fts, 1, char(1), ''),
                        highlight(events_fts, 2, char(1), ''),
                        highlight(events_fts, 3, char(1), ''),
                        highlight(events_fts, 4, char(1), '')
                 FROM events_fts f JOIN scoped_events e ON e.id = f.id
                 WHERE events_fts MATCH ?1",
            ),
        }
    }
}

/// Scope-local FTS5 candidate selection (`SRC-06`, `RT-43b`): score EVERY scoped match of
/// `fts_match` (under the lexical path's `kind` and `filter` binds) with BM25 computed ONLY from
/// rows visible in the active `SandboxedReadHandle`, keeping FTS5's sign convention
/// (`raw_bm25 = -mag`), then keep the top `FTS_CANDIDATE_LIMIT` by `(raw_bm25 ASC, id ASC)`.
///
/// For each MATCH phrase `p`: `idf(p) = ln((N_local - df_local(p) + 0.5)/(df_local(p) + 0.5) + 1)`
/// with `N_local` / `df_local` counted in `scoped_items` / `scoped_events`; the weighted frequency
/// `F = sum_col w_col * tf_col` counts `highlight()` instances (FTS5 `porter unicode61` semantics);
/// `mag = sum_p idf(p) * F * (k1 + 1) / (F + k1 * (1 - b + b * D / avgdl))` where `D` is the row's
/// token count over all indexed columns and `avgdl` averages `D` over all filtered scoped matches.
/// Rows outside the scope chain never enter any term or the ranking, so sibling-Scope writes
/// change nothing here. Cost: O(scoped matches) rows per table for the fetch and per phrase.
pub(super) fn scope_local_candidates(
    handle: &SandboxedReadHandle,
    table: FtsTable,
    fts_match: &FtsMatch,
    opts: &RetrieveOptions<'_>,
    filter: Value,
) -> Result<Vec<RawCandidate>, KernelError> {
    let kind = opts.kind.map_or(Value::Null, |k| Value::Text(k.to_owned()));
    let mut rows: Vec<RawCandidate> = Vec::new();
    // Indexed column texts per candidate, in FTS5 column order.
    let mut columns: Vec<Vec<String>> = Vec::new();
    {
        let mut stmt = handle.prepare_trusted(table.all_matches_sql())?;
        let binds = [Value::Text(fts_match.expr.clone()), kind, filter];
        let mut fetched = stmt.query(params_from_iter(binds))?;
        while let Some(r) = fetched.next()? {
            let raw = match table {
                FtsTable::Items => map_item_row(r, false)?,
                FtsTable::Events => map_event_row(r, false)?,
            };
            let mut cols = vec![
                raw.entity_field.clone(),
                raw.title.clone(),
                raw.body.clone(),
            ];
            if matches!(table, FtsTable::Events) {
                cols.push(r.get::<_, Option<String>>(10)?.unwrap_or_default());
            }
            columns.push(cols);
            rows.push(raw);
        }
    }
    if rows.is_empty() {
        return Ok(rows);
    }
    let weights = table.weights();
    let row_index: BTreeMap<String, usize> = rows
        .iter()
        .enumerate()
        .map(|(i, row)| (row.id.clone(), i))
        .collect();

    let doc_len: Vec<f64> = columns
        .iter()
        .map(|cols| cols.iter().map(|c| unicode61_token_count(c)).sum::<usize>() as f64)
        .collect();
    // Integer-valued token counts sum exactly, so fetch order never perturbs `avgdl`.
    let total_len: f64 = doc_len.iter().sum();
    let avgdl = if total_len > 0.0 {
        total_len / rows.len() as f64
    } else {
        1.0
    };
    let n_local = fts_match.total_rows as f64;

    let mut magnitude = vec![0.0_f64; rows.len()];
    let mut tf_stmt = handle.prepare_trusted(table.tf_sql())?;
    for phrase in &fts_match.phrases {
        let mut df = 0_i64;
        let mut freq = vec![0.0_f64; rows.len()];
        let mut fetched_rows = tf_stmt.query(params![phrase])?;
        while let Some(r) = fetched_rows.next()? {
            df += 1;
            let id: String = r.get(0)?;
            let Some(&i) = row_index.get(&id) else {
                continue;
            };
            let mut weighted = 0.0_f64;
            for (col, weight) in weights.iter().enumerate() {
                let highlighted: Option<String> = r.get(col + 1)?;
                let marks = highlighted.as_deref().map_or(0, count_marks);
                let instances = marks.saturating_sub(count_marks(&columns[i][col]));
                weighted += weight * instances as f64;
            }
            freq[i] = weighted;
        }
        if df == 0 {
            continue;
        }
        let df = df as f64;
        let idf = ((n_local - df + 0.5) / (df + 0.5) + 1.0).ln();
        for (i, f) in freq.into_iter().enumerate() {
            if f > 0.0 {
                let norm = 1.0 - BM25_B + BM25_B * doc_len[i] / avgdl;
                magnitude[i] += idf * (f * (BM25_K1 + 1.0)) / (f + BM25_K1 * norm);
            }
        }
    }
    for (row, mag) in rows.iter_mut().zip(magnitude) {
        row.raw_bm25 = -mag;
    }
    rows.sort_by(|a, b| {
        a.raw_bm25
            .total_cmp(&b.raw_bm25)
            .then_with(|| a.id.cmp(&b.id))
    });
    rows.truncate(FTS_CANDIDATE_LIMIT_USIZE);
    Ok(rows)
}

fn count_marks(text: &str) -> usize {
    text.chars().filter(|&c| c == HIGHLIGHT_MARK).count()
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
