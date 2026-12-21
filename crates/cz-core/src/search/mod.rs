//! 4-slot weighted FTS5 search, positive-is-better scoring, Origin Root dedup, and lexical MMR (`SRC-01`..`SRC-04`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use rusqlite::types::Value;
use rusqlite::{OptionalExtension, Row, params};

use crate::error::KernelError;
use crate::sandbox::{SandboxedReadHandle, TrustedSql};
use crate::tokenizer::{
    QueryTokens, extract_citation_tokens, extract_query_tokens, haystack_token_set,
    lexical_word_set,
};
use crate::types::{
    EpochMs, ExternalCandidate, HitSource, ScopeId, ScoringProfile, SearchHit, SessionId, TrustTier,
};
use crate::verify_invariant;

mod external;
mod fts_query;
mod fusion;
mod graph;
mod local_bm25;
mod mmr;
mod rerank;

use external::revalidate_external_candidates;
pub use external::validate_external_candidates;
use fts_query::build_fts5_match_expr;
use fusion::{
    apply_lexical_exact_floor, exact_identifier_tokens, fuse_semantic, is_exact_identifier_hit,
};
use local_bm25::{FtsTable, scope_local_candidates};
pub use mmr::{MmrKey, select_mmr_indices};
pub(crate) use mmr::{query_has_aggregation_cue, select_mmr};
pub(crate) use rerank::apply_reranker;
pub use rerank::{RecallReranker, RerankCandidate, RerankScore};

const MAX_FTS_QUERY_TERMS: usize = 24;
const FTS_CANDIDATE_LIMIT: i64 = 40;
/// `FTS_CANDIDATE_LIMIT` as a length (`SRC-01`, `SRC-06`).
const FTS_CANDIDATE_LIMIT_USIZE: usize = FTS_CANDIDATE_LIMIT as usize;
const FALLBACK_FTS_THRESHOLD: usize = 5;
const FALLBACK_MAX_CODE_TOKENS: usize = 8;
const FALLBACK_CANDIDATE_LIMIT: i64 = 10;
const FALLBACK_CANDIDATE_CAP: usize = 10;
const MIN_ROWS_FOR_DF_DROP: i64 = 8;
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
    pub is_semantic_only: bool,
    pub is_exact_identifier: bool,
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
    /// Inclusive lower time bound (`SRC-07`): `Event.event_time`; an Item's `updated_at`, or its
    /// `[valid_from, valid_to)` window when it has one (`M4b`, `CON-06a`).
    pub since: Option<EpochMs>,
    /// Inclusive upper time bound (`SRC-07`), same mapping as `since`.
    pub until: Option<EpochMs>,
    /// Merge 1-hop `scoped_links` neighbors of the top seeds before Origin Root dedup (`SRC-08a`).
    pub expand_links: bool,
    /// Keep semantic-only candidates below exact-identifier FTS5 hits (`SRC-05b`); every caller
    /// sets this unless a `RecallReranker` will rescore the pool.
    pub lexical_exact_floor: bool,
}

impl RetrieveOptions<'_> {
    /// `(since, until)` as SQL binds (`NULL` = unbounded); the window never narrows `N_local` / `df_local`.
    fn window_binds(&self) -> (Option<i64>, Option<i64>) {
        (self.since.map(|t| t.0), self.until.map(|t| t.0))
    }
}

/// One lexically retrieved row: an FTS5 hit (`fts = true`) or a substring-fallback hit.
struct LexicalRow {
    raw: RawCandidate,
    fts: bool,
}

/// Retrieve, score (`SRC-03`, `SRC-05`), optionally expand 1 hop through `scoped_links`
/// (`SRC-08a`), and root-deduplicate (`SRC-04` step 1) candidates, best first.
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

    let identifier_tokens = exact_identifier_tokens(&qt);
    let mut exact_floor: Option<f64> = None;
    let mut raw_candidates: Vec<ScoredCandidate> =
        Vec::with_capacity(lexical.len() + fusion.semantic_only.len());
    for row in lexical {
        let exact = is_exact_identifier_hit(&row, &identifier_tokens);
        let semantic_norm = fusion.semantic_norm_by_id.get(&row.raw.id).copied();
        let mut cand = build_candidate(handle, row.raw, &qt, opts, semantic_norm)?;
        cand.is_exact_identifier = exact;
        if opts.lexical_exact_floor && exact {
            exact_floor = Some(exact_floor.map_or(cand.hit.score, |f: f64| f.min(cand.hit.score)));
        }
        raw_candidates.push(cand);
    }
    let mut semantic_only = Vec::with_capacity(fusion.semantic_only.len());
    for (raw, semantic_norm) in fusion.semantic_only {
        let mut cand = build_candidate(handle, raw, &qt, opts, Some(semantic_norm))?;
        cand.is_semantic_only = true;
        semantic_only.push(cand);
    }
    apply_lexical_exact_floor(exact_floor, &mut semantic_only);
    raw_candidates.extend(semantic_only);

    if opts.expand_links {
        let ranked = dedup_and_rank(raw_candidates.clone())?;
        let neighbors = graph::expand_one_hop(handle, opts, &qt, &ranked, &raw_candidates)?;
        if neighbors.is_empty() {
            return Ok(ranked);
        }
        raw_candidates.extend(neighbors);
    }
    dedup_and_rank(raw_candidates)
}

/// Apply the `SRC-05b` lexical-exact floor over a post-dedup pool whenever a configured
/// [`RecallReranker`] produced no usable scores (`reranked == false`), so semantic-only hits never
/// displace exact `code_token` or numeric/identifier FTS5 hits on reranker fallback.
pub(crate) fn apply_pool_lexical_exact_floor(pool: &mut [ScoredCandidate]) {
    let floor = pool
        .iter()
        .filter(|c| c.is_exact_identifier)
        .map(|c| c.hit.score)
        .min_by(f64::total_cmp);
    let Some(cap) = floor else { return };
    let mut changed = false;
    for cand in pool.iter_mut() {
        if cand.is_semantic_only && cand.hit.score >= cap {
            cand.hit.score = cap.next_down();
            changed = true;
        }
    }
    if changed {
        pool.sort_by(cmp_score_desc);
    }
}

/// `SRC-04` step 1 over the whole pool: `independent_roots`, Origin Root dedup, and score order.
fn dedup_and_rank(
    mut raw_candidates: Vec<ScoredCandidate>,
) -> Result<Vec<ScoredCandidate>, KernelError> {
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
    let (since, until) = opts.window_binds();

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
                        i.pinned, i.tags, i.title, i.body, i.source_ids,
                        COALESCE(i.valid_from, i.updated_at),
                        bm25(items_fts, 0.0, 4.0, 3.0, 2.0) AS raw_bm25
                 FROM items_fts f
                 JOIN scoped_items i ON i.id = f.id
                 WHERE items_fts MATCH ?1
                   AND (?2 IS NULL OR i.kind = ?2)
                   AND (?4 = 0 OR i.pinned = 0)
                   AND (?5 IS NULL OR CASE WHEN i.valid_from IS NULL AND i.valid_to IS NULL
                        THEN i.updated_at >= ?5 ELSE (i.valid_to IS NULL OR i.valid_to >= ?5) END)
                   AND (?6 IS NULL OR CASE WHEN i.valid_from IS NULL AND i.valid_to IS NULL
                        THEN i.updated_at <= ?6 ELSE (i.valid_from IS NULL OR i.valid_from <= ?6) END)
                 ORDER BY raw_bm25 ASC, i.id ASC
                 LIMIT ?3",
            ))?;
            let rows = stmt.query_map(
                params![
                    fts_match.expr,
                    opts.kind,
                    FTS_CANDIDATE_LIMIT,
                    excl_pins_i,
                    since,
                    until
                ],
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
                        i.pinned, i.tags, i.title, i.body, i.source_ids,
                        COALESCE(i.valid_from, i.updated_at)
                 FROM scoped_items i
                 WHERE instr(lower(i.tags || ' ' || i.title), ?1) > 0
                   AND (?2 IS NULL OR i.kind = ?2)
                   AND (?4 = 0 OR i.pinned = 0)
                   AND (?5 IS NULL OR CASE WHEN i.valid_from IS NULL AND i.valid_to IS NULL
                        THEN i.updated_at >= ?5 ELSE (i.valid_to IS NULL OR i.valid_to >= ?5) END)
                   AND (?6 IS NULL OR CASE WHEN i.valid_from IS NULL AND i.valid_to IS NULL
                        THEN i.updated_at <= ?6 ELSE (i.valid_from IS NULL OR i.valid_from <= ?6) END)
                 ORDER BY i.scope_depth ASC, i.updated_at DESC, i.id ASC
                 LIMIT ?3",
            ))?;
            let mut fallback_added = 0usize;
            for code_tok in qt.code_tokens.iter().take(FALLBACK_MAX_CODE_TOKENS) {
                if fallback_added >= FALLBACK_CANDIDATE_CAP {
                    break;
                }
                let rows = stmt.query_map(
                    params![
                        code_tok,
                        opts.kind,
                        FALLBACK_CANDIDATE_LIMIT,
                        excl_pins_i,
                        since,
                        until
                    ],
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
                   AND (?5 IS NULL OR e.event_time >= ?5)
                   AND (?6 IS NULL OR e.event_time <= ?6)
                 ORDER BY raw_bm25 ASC, e.id ASC
                 LIMIT ?4",
            ))?;
            let rows = stmt.query_map(
                params![
                    fts_match.expr,
                    opts.kind,
                    excl_sid,
                    FTS_CANDIDATE_LIMIT,
                    since,
                    until
                ],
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
                   AND (?5 IS NULL OR e.event_time >= ?5)
                   AND (?6 IS NULL OR e.event_time <= ?6)
                 ORDER BY e.scope_depth ASC, e.event_time DESC, e.id ASC
                 LIMIT ?4",
            ))?;
            let mut fallback_added = 0usize;
            for code_tok in qt.code_tokens.iter().take(FALLBACK_MAX_CODE_TOKENS) {
                if fallback_added >= FALLBACK_CANDIDATE_CAP {
                    break;
                }
                let rows = stmt.query_map(
                    params![
                        code_tok,
                        opts.kind,
                        excl_sid,
                        FALLBACK_CANDIDATE_LIMIT,
                        since,
                        until
                    ],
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

/// `SRC-03` step 1: positive-is-better BM25 normalization of a raw (negative) FTS5 score.
fn bm25_norm(raw_bm25: f64) -> f64 {
    let bm25_mag = (-raw_bm25).max(0.0);
    bm25_mag / (bm25_mag + 4.0)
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
        is_semantic_only: false,
        is_exact_identifier: false,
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
