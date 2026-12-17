//! Live `Anchor` freshness multipliers and candidate application helpers for Gate, Zone 1,
//! and `CodingHarness::search` (`SRC-03`, `GAT-02`, `ZON-01`, `ZON-02`, `ANC-01`).

use std::cmp::Ordering;
use std::collections::BTreeMap;

use cz_core::{
    AnchorStatus, Clock, Entropy, HitSource, ItemId, Kernel, KernelError, RecallCandidate,
    RequestContext, ScopeChainRequest, SearchHit, WorkspaceFs,
};

use super::verify_freshness;

/// Maximum number of Item candidates verified per Gate, Zone 1, or Search call (`ANC-01`).
pub(crate) const MAX_CANDIDATE_ANCHOR_VERIFY: usize = 12;

/// `SRC-03` item 5 anchor freshness multiplier for `run_gate`.
pub(crate) const fn gate_anchor_mult(status: AnchorStatus) -> f64 {
    match status {
        AnchorStatus::Current => 1.00,
        AnchorStatus::Unknown => 0.90,
        AnchorStatus::Drifted => 0.55,
        AnchorStatus::Missing => 0.00,
    }
}

/// Deterministic ranking comparator matching `cz_core::MmrKey::cmp_rank`:
/// `score DESC`, `scope_depth ASC`, `id ASC`.
pub(crate) fn cmp_hit_rank(a: &SearchHit, b: &SearchHit) -> Ordering {
    b.score
        .total_cmp(&a.score)
        .then_with(|| a.scope_depth.cmp(&b.scope_depth))
        .then_with(|| a.id.cmp(&b.id))
}

/// Verify top `<= 12` `HitSource::Item` Gate candidates (`GAT-02` Phase 2, `ANC-01`), apply
/// `anchor_mult`, drop `Missing`-anchored items, and re-rank by `(score DESC, scope_depth ASC, id ASC)`.
///
/// Events and unanchored items incur zero filesystem calls.
pub(crate) fn apply_gate_anchors<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
    candidates: &mut Vec<RecallCandidate>,
) -> Result<(), KernelError> {
    let top_item_ids: Vec<ItemId> = candidates
        .iter()
        .filter(|c| c.hit.source == HitSource::Item)
        .take(MAX_CANDIDATE_ANCHOR_VERIFY)
        .filter_map(|c| ItemId::parse(c.hit.id.clone()).ok())
        .collect();
    if top_item_ids.is_empty() {
        return Ok(());
    }

    let listed = kernel.list_anchors_for_items(ctx, scope_chain, &top_item_ids)?;
    let freshness = verify_freshness(kernel, ctx, listed)?;
    if freshness.is_empty() {
        return Ok(());
    }

    let mut any_dropped_or_rescaled = false;
    let mut kept = Vec::with_capacity(candidates.len());
    for mut cand in candidates.drain(..) {
        if cand.hit.source == HitSource::Item
            && let Ok(item_id) = ItemId::parse(cand.hit.id.clone())
            && let Some(item_fresh) = freshness.get(&item_id)
        {
            let status = item_fresh.status;
            if status == AnchorStatus::Missing {
                any_dropped_or_rescaled = true;
                continue;
            }
            let mult = gate_anchor_mult(status);
            cand.hit.anchor_status = Some(status);
            cand.hit.anchor_mult = mult;
            if mult != 1.0 {
                cand.hit.score *= mult;
                any_dropped_or_rescaled = true;
            }
        }
        kept.push(cand);
    }

    if any_dropped_or_rescaled {
        kept.sort_by(|a, b| cmp_hit_rank(&a.hit, &b.hit));
    }
    *candidates = kept;
    Ok(())
}

/// Verify live per-worktree anchor freshness for the first `<= 12` pinned Item IDs in render
/// order (`ZON-01`, `ZON-02`, `ANC-01`).
///
/// Returns only anchored pins with their worst-wins `AnchorStatus`. Unanchored pins are absent
/// and incur zero filesystem calls.
pub(crate) fn verify_pin_anchors<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
    pin_ids: &[ItemId],
) -> Result<BTreeMap<ItemId, AnchorStatus>, KernelError> {
    let capped = &pin_ids[..pin_ids.len().min(MAX_CANDIDATE_ANCHOR_VERIFY)];
    if capped.is_empty() {
        return Ok(BTreeMap::new());
    }
    let listed = kernel.list_anchors_for_items(ctx, scope_chain, capped)?;
    let freshness = verify_freshness(kernel, ctx, listed)?;
    Ok(freshness
        .into_iter()
        .map(|(id, item)| (id, item.status))
        .collect())
}
