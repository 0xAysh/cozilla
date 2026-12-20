//! 4-slot weighted FTS5 search, positive-is-better scoring, Origin Root dedup, and lexical MMR (`SRC-01`..`SRC-04`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use rusqlite::types::Value;
use rusqlite::{OptionalExtension, Row, params, params_from_iter};

use crate::error::KernelError;
use crate::sandbox::{MAX_BIND_PARAMS, SandboxedReadHandle, TrustedSql};
use crate::tokenizer::{
    QueryTokens, extract_citation_tokens, extract_query_tokens, fts5_escape_term,
    fts5_phrase_for_compound, haystack_token_set, jaccard_similarity, lexical_word_set,
};
use crate::types::{
    EpochMs, EventId, ExternalCandidate, HitSource, ItemId, ScopeId, ScoringProfile, SearchHit,
    SessionId, TrustTier,
};
use crate::verify_invariant;

const MAX_FTS_QUERY_TERMS: usize = 24;
const FTS_CANDIDATE_LIMIT: i64 = 40;
/// `FTS_CANDIDATE_LIMIT` as a length (`SRC-01`, `SRC-06`).
const FTS_CANDIDATE_LIMIT_USIZE: usize = FTS_CANDIDATE_LIMIT as usize;
const FALLBACK_FTS_THRESHOLD: usize = 5;
const FALLBACK_MAX_CODE_TOKENS: usize = 8;
const FALLBACK_CANDIDATE_LIMIT: i64 = 10;
const FALLBACK_CANDIDATE_CAP: usize = 10;
const MIN_ROWS_FOR_DF_DROP: i64 = 8;
/// Maximum external candidates accepted per request (`SRC-05`).
const MAX_EXTERNAL_CANDIDATES: usize = 64;

/// Reject an out-of-contract external candidate list before any read (`SRC-05`): more than 64
/// entries, `rank == 0`, a non-finite or out-of-range `similarity`, or a duplicate `id`.
///
/// IDs that are not Kernel ids are NOT rejected here: they are dropped during revalidation exactly
/// like nonexistent or invisible ids, so the error surface never depends on what the store holds.
///
/// `Kernel::search` and `Kernel::retrieve_recall_candidates` call this first; verticals that read
/// before delegating (e.g. `cz_coding::CodingHarness::run_gate`) call it before their own reads.
///
/// # Errors
///
/// `KernelError::InvalidInput` for any out-of-contract list.
pub fn validate_external_candidates(candidates: &[ExternalCandidate]) -> Result<(), KernelError> {
    if candidates.len() > MAX_EXTERNAL_CANDIDATES {
        return Err(KernelError::InvalidInput(format!(
            "external_candidates must hold at most {MAX_EXTERNAL_CANDIDATES} entries"
        )));
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for cand in candidates {
        if cand.rank == 0 {
            return Err(KernelError::InvalidInput(
                "external candidate rank must be >= 1".to_owned(),
            ));
        }
        if !cand.similarity.is_finite() || !(0.0..=1.0).contains(&cand.similarity) {
            return Err(KernelError::InvalidInput(
                "external candidate similarity must be finite and in 0.0..=1.0".to_owned(),
            ));
        }
        if !seen.insert(cand.id.as_str()) {
            return Err(KernelError::InvalidInput(
                "external candidate ids must be unique".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Ranking and tie-breaking key shared by live search MMR and Gate/replay MMR.
#[derive(Clone, Copy, Debug)]
pub struct MmrKey<'a> {
    /// Positive-is-better relevance score.
    pub score: f64,
    /// Scope depth (`0` = primary); lower wins ties.
    pub scope_depth: usize,
    /// Record ID; lexicographically lower wins remaining ties.
    pub id: &'a str,
}

impl MmrKey<'_> {
    /// Deterministic ranking comparator: `score DESC`, `scope_depth ASC`, `id ASC`.
    pub(crate) fn cmp_rank(&self, other: &Self) -> Ordering {
        other
            .score
            .total_cmp(&self.score)
            .then_with(|| self.scope_depth.cmp(&other.scope_depth))
            .then_with(|| self.id.cmp(other.id))
    }
}

struct RawCandidate {
    id: String,
    source: HitSource,
    scope_raw: String,
    depth_i: i64,
    trust_raw: String,
    root_id: String,
    kind: String,
    pinned: bool,
    entity_field: String,
    title: String,
    body: String,
    source_ids_raw: Option<String>,
    timestamp_ms: i64,
    raw_bm25: f64,
}

struct ScoreBreakdown {
    bm25_norm: f64,
    entity_boost: f64,
    has_exact_entity_hit: bool,
    scope_bonus: f64,
    kind_bonus: f64,
    trust_mult: f64,
    anchor_mult: f64,
    score: f64,
}

/// Internal scored candidate shared by search and recall retrieval.
#[derive(Clone, Debug)]
pub(crate) struct ScoredCandidate {
    pub hit: SearchHit,
    pub word_set: BTreeSet<String>,
    pub citation_tokens: Vec<String>,
}

/// Options controlling scoped candidate retrieval.
pub(crate) struct RetrieveOptions<'a> {
    pub query: &'a str,
    pub kind: Option<&'a str>,
    pub include_events: bool,
    pub include_items: bool,
    pub compact: bool,
    pub exclude_session_id: Option<&'a SessionId>,
    pub exclude_pinned_items: bool,
    pub scoring: &'a ScoringProfile,
    /// Validated out-of-core semantic candidates (`SRC-05`); empty = lexical-only.
    pub external_candidates: &'a [ExternalCandidate],
}

/// One lexically retrieved row: an FTS5 hit (`fts = true`) or a substring-fallback hit.
struct LexicalRow {
    raw: RawCandidate,
    fts: bool,
}

/// Retrieve, score (`SRC-03`, `SRC-05`), and root-deduplicate (`SRC-04` step 1) candidates.
pub(crate) fn retrieve_scored_candidates(
    handle: &SandboxedReadHandle,
    opts: &RetrieveOptions<'_>,
) -> Result<Vec<ScoredCandidate>, KernelError> {
    let qt = extract_query_tokens(opts.query);
    let has_lexical_query = !(qt.raw_terms.is_empty() && qt.code_tokens.is_empty());
    if !has_lexical_query && opts.external_candidates.is_empty() {
        return Ok(Vec::new());
    }

    let lexical = if has_lexical_query {
        retrieve_lexical(handle, &qt, opts)?
    } else {
        Vec::new()
    };
    let external = revalidate_external_candidates(handle, opts)?;
    let fusion = fuse_semantic(&lexical, external, opts.scoring.min_semantic_similarity);

    let mut raw_candidates: Vec<ScoredCandidate> =
        Vec::with_capacity(lexical.len() + fusion.semantic_only.len());
    for row in lexical {
        let semantic_norm = fusion.semantic_norm_by_id.get(&row.raw.id).copied();
        raw_candidates.push(build_candidate(handle, row.raw, &qt, opts, semantic_norm)?);
    }
    for (raw, semantic_norm) in fusion.semantic_only {
        raw_candidates.push(build_candidate(
            handle,
            raw,
            &qt,
            opts,
            Some(semantic_norm),
        )?);
    }

    // Always-on security invariant (ENG-04): zero tainted hits.
    for cand in &raw_candidates {
        verify_invariant!(
            cand.hit.trust_tier != TrustTier::Tainted,
            "search must never return tainted candidates"
        );
    }

    // SRC-04 step 1: compute independent_roots across distinct root_ids sharing normalized title.
    let mut roots_by_title: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for cand in &raw_candidates {
        let norm_title = cand.hit.title.trim().to_lowercase();
        if !norm_title.is_empty() {
            roots_by_title
                .entry(norm_title)
                .or_default()
                .insert(cand.hit.root_id.clone());
        }
    }
    for cand in &mut raw_candidates {
        let norm_title = cand.hit.title.trim().to_lowercase();
        if let Some(roots) = roots_by_title.get(&norm_title) {
            cand.hit.independent_roots = roots.len().max(1);
        } else {
            cand.hit.independent_roots = 1;
        }
    }

    // SRC-04 step 1: Origin Root deduplication (keep best per root_id).
    let mut best_by_root: BTreeMap<String, ScoredCandidate> = BTreeMap::new();
    for cand in raw_candidates {
        let key = cand.hit.root_id.clone();
        match best_by_root.get(&key) {
            Some(existing) if cmp_root_dedup(existing, &cand) != Ordering::Greater => {}
            _ => {
                best_by_root.insert(key, cand);
            }
        }
    }

    let mut deduped: Vec<ScoredCandidate> = best_by_root.into_values().collect();
    deduped.sort_by(cmp_score_desc);
    Ok(deduped)
}

/// Scoped FTS5 retrieval plus the cold-start substring fallback (`SRC-01`, `SRC-02`).
fn retrieve_lexical(
    handle: &SandboxedReadHandle,
    qt: &QueryTokens,
    opts: &RetrieveOptions<'_>,
) -> Result<Vec<LexicalRow>, KernelError> {
    let mut lexical: Vec<LexicalRow> = Vec::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();

    // 1. Items retrieval (3 slots: tags=4.0, title=3.0, body=2.0).
    // Apply Pin exclusion in SQL BEFORE LIMIT (`GAT-02`).
    if opts.include_items {
        let excl_pins_i = i64::from(opts.exclude_pinned_items);
        let item_match = build_fts5_match_expr(handle, &qt.raw_terms, &qt.code_tokens, true)?;
        let mut fts_item_count = 0usize;
        if let Some(ref fts_match) = item_match
            && opts.scoring.use_scope_local_idf
        {
            let excl_pins = Value::Integer(excl_pins_i);
            for raw in scope_local_candidates(handle, FtsTable::Items, fts_match, opts, excl_pins)?
            {
                if seen_ids.insert(raw.id.clone()) {
                    fts_item_count += 1;
                    lexical.push(LexicalRow { raw, fts: true });
                }
            }
        } else if let Some(ref fts_match) = item_match {
            let mut stmt = handle.prepare_trusted(TrustedSql(
                "SELECT i.id, i.scope_id, i.scope_depth, i.trust_tier, i.root_id, i.kind,
                        i.pinned, i.tags, i.title, i.body, i.source_ids, i.updated_at,
                        bm25(items_fts, 0.0, 4.0, 3.0, 2.0) AS raw_bm25
                 FROM items_fts f
                 JOIN scoped_items i ON i.id = f.id
                 WHERE items_fts MATCH ?1
                   AND (?2 IS NULL OR i.kind = ?2)
                   AND (?4 = 0 OR i.pinned = 0)
                 ORDER BY raw_bm25 ASC, i.id ASC
                 LIMIT ?3",
            ))?;
            let rows = stmt.query_map(
                params![fts_match.expr, opts.kind, FTS_CANDIDATE_LIMIT, excl_pins_i],
                |r| map_item_row(r, true),
            )?;
            for row in rows {
                let raw = row?;
                if seen_ids.insert(raw.id.clone()) {
                    fts_item_count += 1;
                    lexical.push(LexicalRow { raw, fts: true });
                }
            }
        }

        // Cold-start substring fallback for punctuation-heavy code_tokens (SRC-02).
        if fts_item_count < FALLBACK_FTS_THRESHOLD && !qt.code_tokens.is_empty() {
            let mut stmt = handle.prepare_trusted(TrustedSql(
                "SELECT i.id, i.scope_id, i.scope_depth, i.trust_tier, i.root_id, i.kind,
                        i.pinned, i.tags, i.title, i.body, i.source_ids, i.updated_at
                 FROM scoped_items i
                 WHERE instr(lower(i.tags || ' ' || i.title), ?1) > 0
                   AND (?2 IS NULL OR i.kind = ?2)
                   AND (?4 = 0 OR i.pinned = 0)
                 ORDER BY i.scope_depth ASC, i.updated_at DESC, i.id ASC
                 LIMIT ?3",
            ))?;
            let mut fallback_added = 0usize;
            for code_tok in qt.code_tokens.iter().take(FALLBACK_MAX_CODE_TOKENS) {
                if fallback_added >= FALLBACK_CANDIDATE_CAP {
                    break;
                }
                let rows = stmt.query_map(
                    params![code_tok, opts.kind, FALLBACK_CANDIDATE_LIMIT, excl_pins_i],
                    |r| map_item_row(r, false),
                )?;
                for row in rows {
                    if fallback_added >= FALLBACK_CANDIDATE_CAP {
                        break;
                    }
                    let raw = row?;
                    if seen_ids.insert(raw.id.clone()) {
                        lexical.push(LexicalRow { raw, fts: false });
                        fallback_added += 1;
                    }
                }
            }
        }
    }

    // 2. Events retrieval (4 salience slots: entities=5.0, title=3.0, body=2.0, raw=0.5).
    if opts.include_events {
        let ev_match = build_fts5_match_expr(handle, &qt.raw_terms, &qt.code_tokens, false)?;
        let excl_sid = opts.exclude_session_id.map(SessionId::as_str);
        let mut fts_ev_count = 0usize;
        if let Some(ref fts_match) = ev_match
            && opts.scoring.use_scope_local_idf
        {
            let excl = excl_sid.map_or(Value::Null, |sid| Value::Text(sid.to_owned()));
            for raw in scope_local_candidates(handle, FtsTable::Events, fts_match, opts, excl)? {
                if seen_ids.insert(raw.id.clone()) {
                    fts_ev_count += 1;
                    lexical.push(LexicalRow { raw, fts: true });
                }
            }
        } else if let Some(ref fts_match) = ev_match {
            let mut stmt = handle.prepare_trusted(TrustedSql(
                "SELECT e.id, e.scope_id, e.scope_depth, e.trust_tier, e.root_id, e.kind,
                        e.entities, e.title, e.body, e.event_time,
                        bm25(events_fts, 0.0, 5.0, 3.0, 2.0, 0.5) AS raw_bm25
                 FROM events_fts f
                 JOIN scoped_events e ON e.id = f.id
                 WHERE events_fts MATCH ?1
                   AND (?2 IS NULL OR e.kind = ?2)
                   AND (?3 IS NULL OR e.session_id IS NULL OR e.session_id != ?3)
                 ORDER BY raw_bm25 ASC, e.id ASC
                 LIMIT ?4",
            ))?;
            let rows = stmt.query_map(
                params![fts_match.expr, opts.kind, excl_sid, FTS_CANDIDATE_LIMIT],
                |r| map_event_row(r, true),
            )?;
            for row in rows {
                let raw = row?;
                if seen_ids.insert(raw.id.clone()) {
                    fts_ev_count += 1;
                    lexical.push(LexicalRow { raw, fts: true });
                }
            }
        }

        // Cold-start substring fallback for events (SRC-02).
        if fts_ev_count < FALLBACK_FTS_THRESHOLD && !qt.code_tokens.is_empty() {
            let mut stmt = handle.prepare_trusted(TrustedSql(
                "SELECT e.id, e.scope_id, e.scope_depth, e.trust_tier, e.root_id, e.kind,
                        e.entities, e.title, e.body, e.event_time
                 FROM scoped_events e
                 WHERE instr(lower(e.entities || ' ' || e.title), ?1) > 0
                   AND (?2 IS NULL OR e.kind = ?2)
                   AND (?3 IS NULL OR e.session_id IS NULL OR e.session_id != ?3)
                 ORDER BY e.scope_depth ASC, e.event_time DESC, e.id ASC
                 LIMIT ?4",
            ))?;
            let mut fallback_added = 0usize;
            for code_tok in qt.code_tokens.iter().take(FALLBACK_MAX_CODE_TOKENS) {
                if fallback_added >= FALLBACK_CANDIDATE_CAP {
                    break;
                }
                let rows = stmt.query_map(
                    params![code_tok, opts.kind, excl_sid, FALLBACK_CANDIDATE_LIMIT],
                    |r| map_event_row(r, false),
                )?;
                for row in rows {
                    if fallback_added >= FALLBACK_CANDIDATE_CAP {
                        break;
                    }
                    let raw = row?;
                    if seen_ids.insert(raw.id.clone()) {
                        lexical.push(LexicalRow { raw, fts: false });
                        fallback_added += 1;
                    }
                }
            }
        }
    }

    Ok(lexical)
}

/// BM25 term-saturation and length-normalization constants, identical to FTS5's `bm25()` (`SRC-06`).
const BM25_K1: f64 = 1.2;
const BM25_B: f64 = 0.75;
/// `highlight()` open marker used to count phrase instances per column (the close marker is empty).
const HIGHLIGHT_MARK: char = '\u{1}';

/// The two FTS5 tables, with the scope-local statistics queries and `SRC-02` column weights.
#[derive(Clone, Copy)]
enum FtsTable {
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
fn scope_local_candidates(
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

/// SQLite bind slots used for IDs in one revalidation chunk (`?3..?62`; `?1`/`?2` are filters), so
/// every statement stays under the sandbox's `SQLITE_LIMIT_VARIABLE_NUMBER = 64` (`SBX-01`).
const EXTERNAL_ID_CHUNK: usize = 60;

/// Revalidate external `Item` IDs through `scoped_items` with the lexical path's filters (`RT-43`).
const EXTERNAL_ITEMS_SQL: TrustedSql = TrustedSql(
    "SELECT i.id, i.scope_id, i.scope_depth, i.trust_tier, i.root_id, i.kind,
            i.pinned, i.tags, i.title, i.body, i.source_ids, i.updated_at
     FROM scoped_items i
     WHERE i.id IN (?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?33, ?34, ?35, ?36, ?37, ?38, ?39, ?40, ?41, ?42, ?43, ?44, ?45, ?46, ?47, ?48, ?49, ?50, ?51, ?52, ?53, ?54, ?55, ?56, ?57, ?58, ?59, ?60, ?61, ?62)
       AND (?1 IS NULL OR i.kind = ?1)
       AND (?2 = 0 OR i.pinned = 0)",
);

/// Revalidate external `Event` IDs through `scoped_events` with the lexical path's filters (`RT-43`).
const EXTERNAL_EVENTS_SQL: TrustedSql = TrustedSql(
    "SELECT e.id, e.scope_id, e.scope_depth, e.trust_tier, e.root_id, e.kind,
            e.entities, e.title, e.body, e.event_time
     FROM scoped_events e
     WHERE e.id IN (?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?33, ?34, ?35, ?36, ?37, ?38, ?39, ?40, ?41, ?42, ?43, ?44, ?45, ?46, ?47, ?48, ?49, ?50, ?51, ?52, ?53, ?54, ?55, ?56, ?57, ?58, ?59, ?60, ?61, ?62)
       AND (?1 IS NULL OR e.kind = ?1)
       AND (?2 IS NULL OR e.session_id IS NULL OR e.session_id != ?2)",
);

// The hand-written `IN (...)` lists above must be exactly `?3..?(2 + EXTERNAL_ID_CHUNK)`, and the
// filters plus one chunk must fit the sandbox's bind-parameter cap.
const _: () = assert!(2 + EXTERNAL_ID_CHUNK <= MAX_BIND_PARAMS as usize);
const _: () = assert!(in_list_binds_are(
    EXTERNAL_ITEMS_SQL.0,
    3,
    EXTERNAL_ID_CHUNK
));
const _: () = assert!(in_list_binds_are(
    EXTERNAL_EVENTS_SQL.0,
    3,
    EXTERNAL_ID_CHUNK
));

/// `true` iff the first `IN (` list in `sql` is exactly `?first, ?first+1, .., ?first+count-1`.
const fn in_list_binds_are(sql: &str, first: usize, count: usize) -> bool {
    let b = sql.as_bytes();
    let pat = b"IN (";
    let mut pos = 0;
    loop {
        if pos + pat.len() > b.len() {
            return false;
        }
        let mut j = 0;
        while j < pat.len() && b[pos + j] == pat[j] {
            j += 1;
        }
        pos += 1;
        if j == pat.len() {
            pos += pat.len() - 1;
            break;
        }
    }
    let mut n = 0;
    while n < count {
        if n > 0 {
            if pos >= b.len() || b[pos] != b',' {
                return false;
            }
            pos += 1;
            while pos < b.len() && b[pos] == b' ' {
                pos += 1;
            }
        }
        if pos >= b.len() || b[pos] != b'?' {
            return false;
        }
        pos += 1;
        let digits = pos;
        let mut value = 0usize;
        while pos < b.len() && b[pos].is_ascii_digit() {
            value = value * 10 + (b[pos] - b'0') as usize;
            pos += 1;
        }
        if pos == digits || value != first + n {
            return false;
        }
        n += 1;
    }
    pos < b.len() && b[pos] == b')'
}

/// Fetch every external candidate ONLY through the per-request `SandboxedReadHandle`, applying the
/// same `include_*`, `kind`, Pin and caller-session filters as the lexical path (`SRC-05`, `RT-43`).
///
/// Unparseable, nonexistent, out-of-scope, tainted, quarantined, retired, shadowed, tombstoned and
/// purged IDs are simply not returned, so they are dropped without any observable difference.
fn revalidate_external_candidates<'c>(
    handle: &SandboxedReadHandle,
    opts: &RetrieveOptions<'c>,
) -> Result<Vec<(RawCandidate, &'c ExternalCandidate)>, KernelError> {
    if opts.external_candidates.is_empty() {
        return Ok(Vec::new());
    }
    let mut by_id: BTreeMap<&str, &'c ExternalCandidate> = BTreeMap::new();
    let mut event_ids: Vec<&str> = Vec::new();
    let mut item_ids: Vec<&str> = Vec::new();
    for cand in opts.external_candidates {
        let id = cand.id.as_str();
        if opts.include_events && EventId::parse(id).is_ok() {
            event_ids.push(id);
        } else if opts.include_items && ItemId::parse(id).is_ok() {
            item_ids.push(id);
        } else {
            continue;
        }
        by_id.insert(id, cand);
    }

    let mut rows: Vec<RawCandidate> = Vec::new();
    let kind = opts.kind.map_or(Value::Null, |k| Value::Text(k.to_owned()));
    if !item_ids.is_empty() {
        let mut stmt = handle.prepare_trusted(EXTERNAL_ITEMS_SQL)?;
        let excl_pins = Value::Integer(i64::from(opts.exclude_pinned_items));
        for chunk in item_ids.chunks(EXTERNAL_ID_CHUNK) {
            let binds = chunk_binds(kind.clone(), excl_pins.clone(), chunk);
            for row in stmt.query_map(params_from_iter(binds), |r| map_item_row(r, false))? {
                rows.push(row?);
            }
        }
    }
    if !event_ids.is_empty() {
        let mut stmt = handle.prepare_trusted(EXTERNAL_EVENTS_SQL)?;
        let excl_sid = opts
            .exclude_session_id
            .map_or(Value::Null, |sid| Value::Text(sid.as_str().to_owned()));
        for chunk in event_ids.chunks(EXTERNAL_ID_CHUNK) {
            let binds = chunk_binds(kind.clone(), excl_sid.clone(), chunk);
            for row in stmt.query_map(params_from_iter(binds), |r| map_event_row(r, false))? {
                rows.push(row?);
            }
        }
    }

    Ok(rows
        .into_iter()
        .filter_map(|raw| {
            let cand = by_id.get(raw.id.as_str()).copied()?;
            Some((raw, cand))
        })
        .collect())
}

/// `[?1, ?2, ids..., NULL padding]` for one revalidation chunk (`NULL` never matches `IN`).
fn chunk_binds(first: Value, second: Value, ids: &[&str]) -> Vec<Value> {
    let mut binds = Vec::with_capacity(2 + EXTERNAL_ID_CHUNK);
    binds.push(first);
    binds.push(second);
    binds.extend(ids.iter().map(|id| Value::Text((*id).to_owned())));
    binds.resize(2 + EXTERNAL_ID_CHUNK, Value::Null);
    binds
}

/// RRF smoothing constant and fusion weights (`SRC-05`).
const RRF_K: f64 = 60.0;
const W_LEX: f64 = 1.0;
const W_VEC: f64 = 1.0;
/// Largest possible `rrf_raw` (lexical and semantic rank `1`), the `SRC-05` normalizer.
const RRF_MAX: f64 = W_LEX / (RRF_K + 1.0) + W_VEC / (RRF_K + 1.0);
/// Share of `sem_norm` given to normalized RRF; the rest is raw `similarity` (`SRC-05`).
const RRF_SHARE: f64 = 0.65;
const SIMILARITY_SHARE: f64 = 0.35;

/// Output of RRF fusion: `sem_norm` for externally matched lexical rows, and the semantic-only rows.
struct SemanticFusion {
    semantic_norm_by_id: BTreeMap<String, f64>,
    semantic_only: Vec<(RawCandidate, f64)>,
}

/// Reciprocal Rank Fusion of revalidated external candidates with the lexical ranking (`SRC-05`).
///
/// `r_lex` ranks lexical rows by `(FTS5 before fallback, bm25_norm DESC, id ASC)`; `r_vec` ranks the
/// surviving external candidates (after revalidation and the `min_semantic_similarity` drop of
/// semantic-only ones) by `(rank ASC, id ASC)`, so a dropped ID never shifts another's rank.
fn fuse_semantic(
    lexical: &[LexicalRow],
    external: Vec<(RawCandidate, &ExternalCandidate)>,
    min_semantic_similarity: f64,
) -> SemanticFusion {
    let mut fusion = SemanticFusion {
        semantic_norm_by_id: BTreeMap::new(),
        semantic_only: Vec::new(),
    };
    if external.is_empty() {
        return fusion;
    }

    let mut lex_order: Vec<(bool, f64, &str)> = lexical
        .iter()
        .map(|row| (!row.fts, bm25_norm(row.raw.raw_bm25), row.raw.id.as_str()))
        .collect();
    lex_order.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| b.1.total_cmp(&a.1))
            .then_with(|| a.2.cmp(b.2))
    });
    let r_lex: BTreeMap<&str, usize> = lex_order
        .iter()
        .enumerate()
        .map(|(i, (_, _, id))| (*id, i + 1))
        .collect();

    let mut survivors: Vec<(RawCandidate, &ExternalCandidate)> = external
        .into_iter()
        .filter(|(raw, cand)| {
            r_lex.contains_key(raw.id.as_str()) || cand.similarity >= min_semantic_similarity
        })
        .collect();
    survivors.sort_by(|a, b| a.1.rank.cmp(&b.1.rank).then_with(|| a.1.id.cmp(&b.1.id)));

    for (i, (raw, cand)) in survivors.into_iter().enumerate() {
        let r_vec = (i + 1) as f64;
        let lex_rank = r_lex.get(raw.id.as_str()).copied();
        let mut rrf_raw = 0.0;
        if let Some(r) = lex_rank {
            rrf_raw += W_LEX / (RRF_K + r as f64);
        }
        rrf_raw += W_VEC / (RRF_K + r_vec);
        let semantic_norm =
            (rrf_raw / RRF_MAX * RRF_SHARE + SIMILARITY_SHARE * cand.similarity).min(1.0);
        if lex_rank.is_some() {
            fusion.semantic_norm_by_id.insert(raw.id, semantic_norm);
        } else {
            fusion.semantic_only.push((raw, semantic_norm));
        }
    }
    fusion
}

/// `SRC-03` step 1: positive-is-better BM25 normalization of a raw (negative) FTS5 score.
fn bm25_norm(raw_bm25: f64) -> f64 {
    let bm25_mag = (-raw_bm25).max(0.0);
    bm25_mag / (bm25_mag + 4.0)
}

/// Apply greedy lexical MMR diversification over index space (`SRC-04` step 2).
pub fn select_mmr_indices<'a, K, S>(
    count: usize,
    limit: usize,
    lambda: f64,
    key_at: K,
    similarity: S,
) -> Vec<usize>
where
    K: Fn(usize) -> MmrKey<'a>,
    S: Fn(usize, usize) -> f64,
{
    let target = limit.min(count);
    if target == 0 {
        return Vec::new();
    }

    let mut selected_indices: Vec<usize> = Vec::with_capacity(target);
    let mut chosen = vec![false; count];

    // First candidate is argmax by MmrKey::cmp_rank (index 0 when pre-sorted).
    let first = (0..count)
        .min_by(|&a, &b| key_at(a).cmp_rank(&key_at(b)))
        .unwrap_or(0);
    selected_indices.push(first);
    chosen[first] = true;

    while selected_indices.len() < target {
        let mut best_idx: Option<usize> = None;
        let mut best_mmr = f64::NEG_INFINITY;

        for (i, &is_chosen) in chosen.iter().enumerate() {
            if is_chosen {
                continue;
            }
            let key_i = key_at(i);
            let max_sim = selected_indices
                .iter()
                .map(|&s_idx| similarity(i, s_idx))
                .fold(0.0_f64, f64::max);
            let mmr = lambda * key_i.score - (1.0 - lambda) * max_sim;

            let is_better = match best_idx {
                None => true,
                Some(b_idx) => {
                    if (mmr - best_mmr).abs() > 1e-12 {
                        mmr > best_mmr
                    } else {
                        key_i.cmp_rank(&key_at(b_idx)) == Ordering::Less
                    }
                }
            };
            if is_better {
                best_mmr = mmr;
                best_idx = Some(i);
            }
        }

        if let Some(idx) = best_idx {
            chosen[idx] = true;
            selected_indices.push(idx);
        } else {
            break;
        }
    }

    selected_indices
}

/// Apply greedy lexical MMR diversification (`SRC-04` step 2).
pub(crate) fn select_mmr(
    candidates: &[ScoredCandidate],
    limit: usize,
    lambda: f64,
) -> Vec<ScoredCandidate> {
    select_mmr_indices(
        candidates.len(),
        limit,
        lambda,
        |i| MmrKey {
            score: candidates[i].hit.score,
            scope_depth: candidates[i].hit.scope_depth,
            id: &candidates[i].hit.id,
        },
        |i, j| jaccard_similarity(&candidates[i].word_set, &candidates[j].word_set),
    )
    .into_iter()
    .map(|i| candidates[i].clone())
    .collect()
}

/// Safe FTS5 `MATCH` expression plus the scope-local statistics scope-local IDF needs (`SRC-01`).
struct FtsMatch {
    /// `phrases` joined with ` OR `.
    expr: String,
    /// Quoted FTS5 phrases (compound `code_tokens` first, then kept `raw_terms`), `<= 24`.
    phrases: Vec<String>,
    /// Rows visible in the scoped view of this table (`N_local`).
    total_rows: i64,
}

fn build_fts5_match_expr(
    handle: &SandboxedReadHandle,
    raw_terms: &[String],
    code_tokens: &[String],
    is_items: bool,
) -> Result<Option<FtsMatch>, KernelError> {
    // Strictly scope-local corpus size via `scoped_items` / `scoped_events` so sibling scopes
    // never leak document-frequency statistics across isolation boundaries (`SRC-01`).
    let total_rows: i64 = if is_items {
        handle
            .prepare_trusted(TrustedSql("SELECT COUNT(*) FROM scoped_items"))?
            .query_row([], |r| r.get(0))?
    } else {
        handle
            .prepare_trusted(TrustedSql("SELECT COUNT(*) FROM scoped_events"))?
            .query_row([], |r| r.get(0))?
    };

    let mut exprs: Vec<String> = Vec::new();
    let mut seen_canonical: BTreeSet<String> = BTreeSet::new();

    // Compound code_tokens as FTS5 phrases first (SRC-01).
    for tok in code_tokens {
        if let Some(phrase) = fts5_phrase_for_compound(tok) {
            let canon = canonical_fts_meaning(tok);
            if seen_canonical.insert(canon) {
                exprs.push(phrase);
                if exprs.len() >= MAX_FTS_QUERY_TERMS {
                    return Ok(Some(FtsMatch {
                        expr: exprs.join(" OR "),
                        phrases: exprs,
                        total_rows,
                    }));
                }
            }
        }
    }

    // Filter high-DF terms (>50% of visible scoped rows) via SQLite's own Porter-stemmed FTS5
    // joined against `scoped_items` / `scoped_events` (`LIMIT 1 OFFSET total_rows / 2`).
    let mut high_df_stmt = if total_rows >= MIN_ROWS_FOR_DF_DROP {
        Some(handle.prepare_trusted(TrustedSql(if is_items {
            "SELECT 1
             FROM items_fts f
             JOIN scoped_items i ON i.id = f.id
             WHERE items_fts MATCH ?1
             LIMIT 1 OFFSET ?2"
        } else {
            "SELECT 1
             FROM events_fts f
             JOIN scoped_events e ON e.id = f.id
             WHERE events_fts MATCH ?1
             LIMIT 1 OFFSET ?2"
        }))?)
    } else {
        None
    };
    let df_offset = total_rows / 2;

    let mut kept_terms: Vec<String> = Vec::new();
    let mut fallback_terms: Vec<String> = Vec::new();
    let mut df_checks = 0usize;
    let max_df_checks = MAX_FTS_QUERY_TERMS * 2;
    for term in raw_terms {
        if exprs.len() + kept_terms.len() >= MAX_FTS_QUERY_TERMS {
            break;
        }
        let Some(escaped) = fts5_escape_term(term) else {
            continue;
        };
        let canon = canonical_fts_meaning(term);
        if canon.is_empty() || !seen_canonical.insert(canon) {
            continue;
        }
        fallback_terms.push(escaped.clone());

        let too_common = if let Some(ref mut stmt) = high_df_stmt
            && df_checks < max_df_checks
        {
            df_checks += 1;
            stmt.query_row(params![&escaped, df_offset], |_| Ok(()))
                .optional()?
                .is_some()
        } else {
            false
        };

        if !too_common {
            kept_terms.push(escaped);
        }
    }

    let source_terms = if kept_terms.is_empty() && exprs.is_empty() {
        fallback_terms
    } else {
        kept_terms
    };

    for t in source_terms {
        exprs.push(t);
        if exprs.len() >= MAX_FTS_QUERY_TERMS {
            break;
        }
    }

    if exprs.is_empty() {
        Ok(None)
    } else {
        Ok(Some(FtsMatch {
            expr: exprs.join(" OR "),
            phrases: exprs,
            total_rows,
        }))
    }
}

fn map_item_row(r: &Row<'_>, with_bm25: bool) -> rusqlite::Result<RawCandidate> {
    Ok(RawCandidate {
        id: r.get(0)?,
        source: HitSource::Item,
        scope_raw: r.get(1)?,
        depth_i: r.get(2)?,
        trust_raw: r.get(3)?,
        root_id: r.get(4)?,
        kind: r.get(5)?,
        pinned: r.get::<_, i64>(6)? != 0,
        entity_field: r.get(7)?,
        title: r.get(8)?,
        body: r.get(9)?,
        source_ids_raw: Some(r.get(10)?),
        timestamp_ms: r.get(11)?,
        raw_bm25: if with_bm25 { r.get(12)? } else { 0.0 },
    })
}

fn map_event_row(r: &Row<'_>, with_bm25: bool) -> rusqlite::Result<RawCandidate> {
    Ok(RawCandidate {
        id: r.get(0)?,
        source: HitSource::Event,
        scope_raw: r.get(1)?,
        depth_i: r.get(2)?,
        trust_raw: r.get(3)?,
        root_id: r.get(4)?,
        kind: r.get(5)?,
        pinned: false,
        entity_field: r.get(6)?,
        title: r.get(7)?,
        body: r.get(8)?,
        source_ids_raw: None,
        timestamp_ms: r.get(9)?,
        raw_bm25: if with_bm25 { r.get(10)? } else { 0.0 },
    })
}

fn build_candidate(
    handle: &SandboxedReadHandle,
    raw: RawCandidate,
    qt: &QueryTokens,
    opts: &RetrieveOptions<'_>,
    semantic_norm: Option<f64>,
) -> Result<ScoredCandidate, KernelError> {
    let scope_id = ScopeId::parse(raw.scope_raw)?;
    let scope_depth = usize::try_from(raw.depth_i.max(0)).unwrap_or(0);
    let trust_tier = TrustTier::parse_db(&raw.trust_raw)?;

    let source_ids = match raw.source_ids_raw.as_deref() {
        Some(source_ids_raw) => filter_visible_source_ids(
            handle,
            serde_json::from_str(source_ids_raw).unwrap_or_default(),
            opts.exclude_session_id,
            false,
        )?,
        None => Vec::new(),
    };

    let haystack = haystack_token_set(&raw.entity_field, &raw.title);
    let word_set = lexical_word_set(&raw.title, &raw.body);
    let citation_tokens = extract_citation_tokens(&raw.title, &raw.body, &raw.entity_field);

    let breakdown = compute_score(
        raw.raw_bm25,
        semantic_norm,
        &haystack,
        qt,
        scope_depth,
        kind_bonus(opts.scoring, raw.source, &raw.kind),
        trust_tier,
    );

    let display_body = if opts.compact {
        compact_snippet(&raw.body, 280)
    } else {
        raw.body
    };

    Ok(ScoredCandidate {
        hit: SearchHit {
            id: raw.id,
            source: raw.source,
            scope_id,
            scope_depth,
            trust_tier,
            root_id: raw.root_id,
            kind: raw.kind,
            pinned: raw.pinned,
            title: raw.title,
            body: display_body,
            source_ids,
            timestamp_ms: EpochMs(raw.timestamp_ms),
            score: breakdown.score,
            raw_bm25: raw.raw_bm25,
            bm25_norm: breakdown.bm25_norm,
            entity_boost: breakdown.entity_boost,
            scope_bonus: breakdown.scope_bonus,
            kind_bonus: breakdown.kind_bonus,
            trust_mult: breakdown.trust_mult,
            anchor_mult: breakdown.anchor_mult,
            has_exact_entity_hit: breakdown.has_exact_entity_hit,
            independent_roots: 1,
            anchor_status: None,
            stale_badge: None,
        },
        word_set,
        citation_tokens,
    })
}

/// Source and `kind` bonus from the configured `ScoringProfile` (`SRC-03`, `PRV-07`): `base + per-kind`.
fn kind_bonus(profile: &ScoringProfile, source: HitSource, kind: &str) -> f64 {
    match source {
        HitSource::Item => {
            profile.item_base_bonus + profile.item_kind_bonuses.get(kind).copied().unwrap_or(0.0)
        }
        HitSource::Event => {
            profile.event_base_bonus + profile.event_kind_bonuses.get(kind).copied().unwrap_or(0.0)
        }
    }
}

/// Exact positive-is-better `SRC-03` scoring formula; an externally matched candidate uses
/// `max(bm25_norm, sem_norm)` in place of `bm25_norm` (`SRC-05`).
fn compute_score(
    raw_bm25: f64,
    semantic_norm: Option<f64>,
    haystack: &BTreeSet<String>,
    qt: &QueryTokens,
    scope_depth: usize,
    kind_bonus: f64,
    trust_tier: TrustTier,
) -> ScoreBreakdown {
    let lexical_norm = bm25_norm(raw_bm25);
    let bm25_norm = semantic_norm.map_or(lexical_norm, |s| lexical_norm.max(s));

    let has_code_hit = qt
        .code_tokens
        .iter()
        .any(|ct| ct.chars().count() >= 4 && haystack.contains(ct));

    let (entity_boost, has_exact_entity_hit) = if has_code_hit {
        (0.35, true)
    } else if !qt.raw_terms.is_empty() {
        let hits = qt
            .raw_terms
            .iter()
            .filter(|t| haystack.contains(*t))
            .count();
        if hits > 0 {
            (
                0.20 * (hits as f64 / qt.raw_terms.len() as f64),
                hits == qt.raw_terms.len(),
            )
        } else {
            (0.0, false)
        }
    } else {
        (0.0, false)
    };

    let scope_bonus = 0.15 / (1.0 + scope_depth as f64);

    let trust_mult = match trust_tier {
        TrustTier::Trusted => 1.00,
        TrustTier::Provisional => 0.85,
        TrustTier::Tainted => 0.0,
    };

    let anchor_mult = 1.00;
    let score =
        (0.60 * bm25_norm + entity_boost + scope_bonus + kind_bonus) * trust_mult * anchor_mult;

    ScoreBreakdown {
        bm25_norm,
        entity_boost,
        has_exact_entity_hit,
        scope_bonus,
        kind_bonus,
        trust_mult,
        anchor_mult,
        score,
    }
}

fn cmp_root_dedup(a: &ScoredCandidate, b: &ScoredCandidate) -> Ordering {
    b.hit
        .score
        .total_cmp(&a.hit.score)
        .then_with(|| {
            let a_item = matches!(a.hit.source, HitSource::Item);
            let b_item = matches!(b.hit.source, HitSource::Item);
            b_item.cmp(&a_item)
        })
        .then_with(|| a.hit.scope_depth.cmp(&b.hit.scope_depth))
        .then_with(|| b.hit.timestamp_ms.cmp(&a.hit.timestamp_ms))
        .then_with(|| a.hit.id.cmp(&b.hit.id))
}

fn cmp_score_desc(a: &ScoredCandidate, b: &ScoredCandidate) -> Ordering {
    let key_a = MmrKey {
        score: a.hit.score,
        scope_depth: a.hit.scope_depth,
        id: &a.hit.id,
    };
    let key_b = MmrKey {
        score: b.hit.score,
        scope_depth: b.hit.scope_depth,
        id: &b.hit.id,
    };
    key_a.cmp_rank(&key_b)
}

/// Collapse whitespace to single spaces and cut to `<= max_bytes` UTF-8 bytes with a `...` suffix.
pub fn compact_snippet(text: &str, max_bytes: usize) -> String {
    let single_line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if single_line.len() <= max_bytes {
        return single_line;
    }
    let mut end = max_bytes.saturating_sub(3).min(single_line.len());
    while end > 0 && !single_line.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &single_line[..end])
}

/// Filter an Item's stored `source_ids` through the current `SandboxedReadHandle`'s scoped views
/// so tombstoned, tainted, out-of-scope, or (in Gate) same-session Event pointers are never leaked (`STO-09`).
///
/// References that are not Kernel ids (`ev_`/`it_`) are external pointers: retrieval drops them
/// (`keep_external = false`, v3 behavior) while `list_items` keeps them.
pub(crate) fn filter_visible_source_ids(
    handle: &SandboxedReadHandle,
    source_ids: Vec<String>,
    exclude_session_id: Option<&SessionId>,
    keep_external: bool,
) -> Result<Vec<String>, KernelError> {
    if source_ids.is_empty() {
        return Ok(Vec::new());
    }
    let excl_sid = exclude_session_id.map(SessionId::as_str);
    let mut ev_stmt = handle.prepare_trusted(TrustedSql(
        "SELECT 1 FROM scoped_events
         WHERE id = ?1
           AND (?2 IS NULL OR session_id IS NULL OR session_id != ?2)",
    ))?;
    let mut it_stmt =
        handle.prepare_trusted(TrustedSql("SELECT 1 FROM scoped_items WHERE id = ?1"))?;

    let mut visible = Vec::with_capacity(source_ids.len());
    for src in source_ids {
        let keep = if src.starts_with("ev_") {
            ev_stmt
                .query_row(params![&src, excl_sid], |_| Ok(true))
                .optional()?
                .unwrap_or(false)
        } else if src.starts_with("it_") {
            it_stmt
                .query_row(params![&src], |_| Ok(true))
                .optional()?
                .unwrap_or(false)
        } else {
            keep_external
        };
        if keep {
            visible.push(src);
        }
    }
    Ok(visible)
}

/// Normalize a term/compound into its canonical FTS5 alphanumeric token sequence to prevent duplicate MATCH clauses.
fn canonical_fts_meaning(tok: &str) -> String {
    tok.split(|c: char| !c.is_alphanumeric())
        .filter(|p| !p.is_empty())
        .map(str::to_lowercase)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Check whether `term` (or its FTS5 porter stem) appears in >50% of table rows (`SRC-01`).
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_mmr_indices_handles_empty_zero_limit_and_oversized_limit() {
        let keys = [MmrKey {
            score: 0.9,
            scope_depth: 0,
            id: "a",
        }];
        assert!(select_mmr_indices(0, 5, 0.7, |i| keys[i], |_, _| 0.0).is_empty());
        assert!(select_mmr_indices(1, 0, 0.7, |i| keys[i], |_, _| 0.0).is_empty());
        assert_eq!(
            select_mmr_indices(1, 5, 0.7, |i| keys[i], |_, _| 0.0),
            vec![0]
        );
    }

    #[test]
    fn select_mmr_indices_diversifies_and_tiebreaks_within_1e_12() {
        // Candidate 0 is top pick (score 0.9).
        // Candidates 1 and 2 have identical MMR within 1e-12:
        // lambda = 0.5:
        //   cand 1: score = 0.8, sim(1,0) = 0.2 -> mmr = 0.4 - 0.1 = 0.3
        //   cand 2: score = 0.7, sim(2,0) = 0.1 - 1e-13 -> mmr = 0.35 - 0.05 + 5e-14 = 0.3 + 5e-14
        // Difference is 5e-14 <= 1e-12 -> tie-break by MmrKey::cmp_rank (higher score wins: cand 1 > cand 2).
        let keys = [
            MmrKey {
                score: 0.9,
                scope_depth: 0,
                id: "c0",
            },
            MmrKey {
                score: 0.8,
                scope_depth: 1,
                id: "c1",
            },
            MmrKey {
                score: 0.7,
                scope_depth: 0,
                id: "c2",
            },
        ];
        let picked = select_mmr_indices(
            keys.len(),
            3,
            0.5,
            |i| keys[i],
            |i, j| match (i.min(j), i.max(j)) {
                (0, 1) => 0.2,
                (0, 2) => 0.1 - 1e-13,
                _ => 0.0,
            },
        );
        assert_eq!(picked, vec![0, 1, 2]);

        // When MMR difference exceeds 1e-12 (e.g., 1e-9), strictly higher MMR wins over higher raw score.
        let picked_outside_tol = select_mmr_indices(
            keys.len(),
            3,
            0.5,
            |i| keys[i],
            |i, j| match (i.min(j), i.max(j)) {
                (0, 1) => 0.2,
                (0, 2) => 0.1 - 1e-8,
                _ => 0.0,
            },
        );
        assert_eq!(picked_outside_tol, vec![0, 2, 1]);

        // Exact MMR + score tie: scope_depth ASC wins, then id ASC wins.
        let tie_keys = [
            MmrKey {
                score: 0.95,
                scope_depth: 0,
                id: "top",
            },
            MmrKey {
                score: 0.70,
                scope_depth: 2,
                id: "a_deep",
            },
            MmrKey {
                score: 0.70,
                scope_depth: 1,
                id: "z_shallow",
            },
            MmrKey {
                score: 0.70,
                scope_depth: 1,
                id: "b_shallow",
            },
        ];
        let tie_picked = select_mmr_indices(
            tie_keys.len(),
            4,
            0.7,
            |i| tie_keys[i],
            |i, j| if i == j { 1.0 } else { 0.0 },
        );
        // top (0), then shallow+b (3), then shallow+z (2), then deep+a (1).
        assert_eq!(tie_picked, vec![0, 3, 2, 1]);
    }
}
