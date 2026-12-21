//! 1-hop scoped `Links` graph expansion (`SRC-08a`, `M4b`): `$0`, pure SQLite, same read handle.
//!
//! The top [`GRAPH_SEEDS`] ranked hits are expanded through `scoped_links` (so Scope chain, Trust
//! Tier, Tombstones, endpoint visibility and CoW shadowing all apply) along direct record-to-record
//! edges in either direction and along shared entity bridges `seed → entity:X ← neighbor`. Up to
//! [`MAX_GRAPH_NEIGHBORS`] distinct, not-yet-retrieved Events/Items are gathered in seed-rank order,
//! then re-read through `scoped_items` / `scoped_events` with every request filter, exactly like
//! external semantic candidates (`RT-43`, `RT-47`).
//!
//! A neighbor's relevance is its best path's `seed.bm25_norm × hop decay × min(1, weight)` (per
//! edge); it enters `SRC-03` in place of `bm25_norm`, and its final score is capped strictly below
//! the weakest exact lexical hit in the pool, so graph propagation never displaces an exact match
//! without a reranker.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::params;

use super::external::fetch_visible_rows;
use super::{RetrieveOptions, ScoredCandidate, build_candidate};
use crate::entity_mentions::ENTITY_PREFIX;
use crate::error::KernelError;
use crate::sandbox::{SandboxedReadHandle, TrustedSql};
use crate::tokenizer::QueryTokens;

/// Ranked hits expanded per search (`CON-13`).
const GRAPH_SEEDS: usize = 8;
/// Distinct graph neighbors gathered per search (`CON-13`).
const MAX_GRAPH_NEIGHBORS: usize = 24;
/// Share of a seed's relevance carried over one direct record-to-record edge.
const DIRECT_HOP_DECAY: f64 = 0.5;
/// Share carried over a two-edge entity bridge.
const BRIDGE_HOP_DECAY: f64 = 0.25;
/// Rows read per seed and hop (the `<= 16` auto-extracted keys plus curated edges).
const MAX_ROWS_PER_HOP: i64 = 32;

/// `?1` seed: record endpoints of the seed's outgoing edges.
const SQL_DIRECT_OUT: TrustedSql = TrustedSql(
    "SELECT dst_id, MAX(weight) FROM scoped_links
     WHERE src_id = ?1 AND substr(dst_id, 1, 3) IN ('it_', 'ev_')
     GROUP BY dst_id
     ORDER BY MAX(weight) DESC, dst_id ASC
     LIMIT ?2",
);

/// `?1` seed: record endpoints of the seed's incoming edges.
const SQL_DIRECT_IN: TrustedSql = TrustedSql(
    "SELECT src_id, MAX(weight) FROM scoped_links
     WHERE dst_id = ?1 AND substr(src_id, 1, 3) IN ('it_', 'ev_')
     GROUP BY src_id
     ORDER BY MAX(weight) DESC, src_id ASC
     LIMIT ?2",
);

/// `?1` seed, `?3` entity prefix: the `entity:*` keys the seed points at.
const SQL_SEED_ENTITIES: TrustedSql = TrustedSql(
    "SELECT dst_id, MAX(weight) FROM scoped_links
     WHERE src_id = ?1 AND substr(dst_id, 1, length(?3)) = ?3
     GROUP BY dst_id
     ORDER BY dst_id ASC
     LIMIT ?2",
);

/// `?1` entity key, `?2` seed: other records pointing at the same key, most recent first.
const SQL_ENTITY_MENTIONERS: TrustedSql = TrustedSql(
    "SELECT src_id, MAX(weight) FROM scoped_links
     WHERE dst_id = ?1 AND src_id != ?2 AND substr(src_id, 1, 3) IN ('it_', 'ev_')
     GROUP BY src_id
     ORDER BY MAX(created_at) DESC, src_id ASC
     LIMIT ?3",
);

fn unit_weight(weight: f64) -> f64 {
    if weight.is_finite() {
        weight.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

/// Distinct unseen neighbors in discovery order with their best propagated relevance.
struct Neighbors<'p> {
    seen: BTreeSet<&'p str>,
    order: Vec<String>,
    relevance: BTreeMap<String, f64>,
    include_events: bool,
    include_items: bool,
}

impl Neighbors<'_> {
    fn full(&self) -> bool {
        self.order.len() >= MAX_GRAPH_NEIGHBORS
    }

    fn offer(&mut self, id: String, relevance: f64) {
        let wanted = (self.include_events && id.starts_with("ev_"))
            || (self.include_items && id.starts_with("it_"));
        if !wanted || self.seen.contains(id.as_str()) {
            return;
        }
        if let Some(best) = self.relevance.get_mut(&id) {
            *best = best.max(relevance);
        } else if !self.full() {
            self.relevance.insert(id.clone(), relevance);
            self.order.push(id);
        }
    }
}

fn read_pairs(
    handle: &SandboxedReadHandle,
    sql: TrustedSql,
    params: impl rusqlite::Params,
) -> Result<Vec<(String, f64)>, KernelError> {
    let mut stmt = handle.prepare_trusted(sql)?;
    let rows = stmt.query_map(params, |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, f64>(1)?))
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

/// Gather, revalidate, and score the 1-hop neighbors of `ranked`'s top seeds that are not already
/// in `pool` (`SRC-08a`). Returns them unranked; the caller merges them before Origin Root dedup.
pub(super) fn expand_one_hop(
    handle: &SandboxedReadHandle,
    opts: &RetrieveOptions<'_>,
    qt: &QueryTokens,
    ranked: &[ScoredCandidate],
    pool: &[ScoredCandidate],
) -> Result<Vec<ScoredCandidate>, KernelError> {
    let mut neighbors = Neighbors {
        seen: pool.iter().map(|c| c.hit.id.as_str()).collect(),
        order: Vec::new(),
        relevance: BTreeMap::new(),
        include_events: opts.include_events,
        include_items: opts.include_items,
    };
    for seed in ranked.iter().take(GRAPH_SEEDS) {
        if neighbors.full() {
            break;
        }
        let seed_id = seed.hit.id.as_str();
        let seed_relevance = seed.hit.bm25_norm;
        for sql in [SQL_DIRECT_OUT, SQL_DIRECT_IN] {
            for (id, weight) in read_pairs(handle, sql, params![seed_id, MAX_ROWS_PER_HOP])? {
                neighbors.offer(id, seed_relevance * DIRECT_HOP_DECAY * unit_weight(weight));
            }
        }
        let entities = read_pairs(
            handle,
            SQL_SEED_ENTITIES,
            params![seed_id, MAX_ROWS_PER_HOP, ENTITY_PREFIX],
        )?;
        for (entity, seed_weight) in entities {
            let bridges = read_pairs(
                handle,
                SQL_ENTITY_MENTIONERS,
                params![entity, seed_id, MAX_ROWS_PER_HOP],
            )?;
            for (id, weight) in bridges {
                let relevance = seed_relevance
                    * BRIDGE_HOP_DECAY
                    * unit_weight(seed_weight)
                    * unit_weight(weight);
                neighbors.offer(id, relevance);
            }
        }
    }
    if neighbors.order.is_empty() {
        return Ok(Vec::new());
    }

    // Strictly below the weakest exact lexical hit already in the pool (`SRC-08a`).
    let ceiling = pool
        .iter()
        .filter(|c| c.hit.has_exact_entity_hit)
        .map(|c| c.hit.score)
        .min_by(f64::total_cmp);
    let rows = fetch_visible_rows(handle, opts, neighbors.order.iter().map(String::as_str))?;
    let mut out = Vec::with_capacity(rows.len());
    for raw in rows {
        let relevance = neighbors.relevance.get(&raw.id).copied().unwrap_or(0.0);
        let mut cand = build_candidate(handle, raw, qt, opts, Some(relevance))?;
        if let Some(cap) = ceiling
            && cand.hit.score >= cap
        {
            cand.hit.score = cap.next_down();
        }
        out.push(cand);
    }
    Ok(out)
}
