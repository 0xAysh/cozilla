//! Capped live `Anchor` verification and freshness multipliers for Gate, Zone 1, Search and
//! Resume (`SRC-03`, `GAT-02`, `ZON-01`, `ZON-02`, `ANC-01`, `INV-02`, `ENG-04`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use cz_core::{
    AnchorStatus, Clock, Entropy, HitSource, ItemId, Kernel, KernelError, RecallCandidate,
    RecallReranker, RequestContext, ScopeChainRequest, SearchHit, SearchRequest, SearchResponse,
    SearchSortOrder, WorkspaceFs,
};

use super::{ItemFreshness, verify_freshness};

/// Maximum anchored Items FS-verified per Gate, Zone 1, Search, or Resume call (`ANC-01`).
pub(crate) const MAX_VERIFIED_ANCHORED_ITEMS: usize = 12;

/// `Kernel::list_anchors_for_items` per-call Item ID limit (`CON-06a`).
const LIST_ANCHORS_BATCH: usize = 500;

/// Staleness badge attached to `Missing`-anchored search hits (`SRC-03`, `CON-08`).
const STALE_MISSING_BADGE: &str = "[STALE · MISSING]";

/// How a caller treats `Missing` anchors (`SRC-03` item 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MissingPolicy {
    /// `run_gate`: `Missing = 0.00`, dropped before ranking.
    Drop,
    /// `CodingHarness::search`: `Missing = 0.25` with a stale badge.
    Demote,
}

/// `SRC-03` item 5 `anchor_mult` table.
pub(crate) const fn anchor_mult(status: AnchorStatus, missing: MissingPolicy) -> f64 {
    match (status, missing) {
        (AnchorStatus::Current, _) => 1.00,
        (AnchorStatus::Unknown, _) => 0.90,
        (AnchorStatus::Drifted, _) => 0.55,
        (AnchorStatus::Missing, MissingPolicy::Drop) => 0.00,
        (AnchorStatus::Missing, MissingPolicy::Demote) => 0.25,
    }
}

/// Anchor verdict for one Item of a capped verification pass.
pub(crate) enum AnchorVerdict<'a> {
    /// Unanchored or not visible: render as-is (`0` FS calls).
    Unanchored,
    /// Anchored and live-verified within the budget.
    Verified(&'a ItemFreshness),
    /// Anchored but past the verification budget: callers MUST exclude it (`INV-02`, `ENG-04`).
    Unverified,
}

/// Outcome of [`verify_capped`]: verified anchored Items plus anchored Items left unverified.
#[derive(Debug, Default)]
pub(crate) struct CappedVerification {
    verified: BTreeMap<ItemId, ItemFreshness>,
    unverified: BTreeSet<ItemId>,
}

impl CappedVerification {
    pub(crate) fn verdict(&self, id: &ItemId) -> AnchorVerdict<'_> {
        if let Some(fresh) = self.verified.get(id) {
            AnchorVerdict::Verified(fresh)
        } else if self.unverified.contains(id) {
            AnchorVerdict::Unverified
        } else {
            AnchorVerdict::Unanchored
        }
    }

    /// `true` iff any verified Item resolved `Missing`.
    pub(crate) fn any_missing(&self) -> bool {
        self.verified
            .values()
            .any(|f| f.status == AnchorStatus::Missing)
    }

    /// `true` iff any anchored Item was left unverified by the budget.
    pub(crate) fn any_unverified(&self) -> bool {
        !self.unverified.is_empty()
    }
}

/// Capped live verification over `ordered_ids` in rank / render order (`ANC-01`).
///
/// Lists anchors for every ID from the DB (no FS), then FS-verifies at most
/// [`MAX_VERIFIED_ANCHORED_ITEMS`] anchored Items in order; later anchored Items are reported
/// [`AnchorVerdict::Unverified`]. Unanchored Items incur `0` FS calls and never consume budget.
/// Without a bound workspace root every anchored Item resolves `Unknown` with `0` FS calls, so
/// none is left unverified.
pub(crate) fn verify_capped<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
    ordered_ids: &[ItemId],
) -> Result<CappedVerification, KernelError> {
    verify_capped_reusing(
        kernel,
        ctx,
        scope_chain,
        ordered_ids,
        &CappedVerification::default(),
    )
}

/// [`verify_capped`] reusing `prior` verified verdicts from an earlier pass of the same call (e.g.
/// Zone 1's warm re-verification): they consume budget but incur no new FS calls.
pub(crate) fn verify_capped_reusing<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
    ordered_ids: &[ItemId],
    prior: &CappedVerification,
) -> Result<CappedVerification, KernelError> {
    if ordered_ids.is_empty() {
        return Ok(CappedVerification::default());
    }
    let mut listed = BTreeMap::new();
    for chunk in ordered_ids.chunks(LIST_ANCHORS_BATCH) {
        listed.extend(kernel.list_anchors_for_items(ctx, scope_chain, chunk)?);
    }
    let budget = if ctx.workspace_root().is_some() {
        MAX_VERIFIED_ANCHORED_ITEMS
    } else {
        usize::MAX
    };

    let mut out = CappedVerification::default();
    let mut to_verify = BTreeMap::new();
    let mut used = 0usize;
    for id in ordered_ids {
        let Some(anchors) = listed.remove(id) else {
            continue;
        };
        if anchors.is_empty() {
            continue;
        }
        if used >= budget {
            out.unverified.insert(id.clone());
            continue;
        }
        used += 1;
        if let Some(fresh) = prior.verified.get(id) {
            out.verified.insert(id.clone(), fresh.clone());
        } else {
            to_verify.insert(id.clone(), anchors);
        }
    }
    out.verified
        .extend(verify_freshness(kernel, ctx, scope_chain, to_verify)?);
    Ok(out)
}

/// Deterministic ranking comparator matching `cz_core::MmrKey::cmp_rank`:
/// `score DESC`, `scope_depth ASC`, `id ASC`.
fn cmp_hit_rank(a: &SearchHit, b: &SearchHit) -> Ordering {
    b.score
        .total_cmp(&a.score)
        .then_with(|| a.scope_depth.cmp(&b.scope_depth))
        .then_with(|| a.id.cmp(&b.id))
}

/// A ranked entry carrying a `SearchHit` (Gate candidates and search hits).
trait HasHit {
    fn hit(&self) -> &SearchHit;
    fn hit_mut(&mut self) -> &mut SearchHit;
}

impl HasHit for SearchHit {
    fn hit(&self) -> &SearchHit {
        self
    }
    fn hit_mut(&mut self) -> &mut SearchHit {
        self
    }
}

impl HasHit for RecallCandidate {
    fn hit(&self) -> &SearchHit {
        &self.hit
    }
    fn hit_mut(&mut self) -> &mut SearchHit {
        &mut self.hit
    }
}

/// What [`apply_capped_verification`] changed.
#[derive(Default)]
struct Applied {
    rescored: bool,
    dropped: bool,
}

/// Capped-verify the `HitSource::Item` entries in rank order, apply `anchor_mult`, and drop
/// unverified anchored Items plus any whose multiplier is `0.00`. Preserves input order.
fn apply_capped_verification<T: HasHit, C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
    entries: &mut Vec<T>,
    missing: MissingPolicy,
) -> Result<Applied, KernelError> {
    let item_ids: Vec<ItemId> = entries
        .iter()
        .map(HasHit::hit)
        .filter(|h| h.source == HitSource::Item)
        .filter_map(|h| ItemId::parse(h.id.clone()).ok())
        .collect();
    let capped = verify_capped(kernel, ctx, scope_chain, &item_ids)?;

    let mut applied = Applied::default();
    entries.retain_mut(|entry| {
        let hit = entry.hit_mut();
        if hit.source != HitSource::Item {
            return true;
        }
        let Ok(item_id) = ItemId::parse(hit.id.clone()) else {
            return true;
        };
        let status = match capped.verdict(&item_id) {
            AnchorVerdict::Unanchored => return true,
            AnchorVerdict::Unverified => {
                applied.dropped = true;
                return false;
            }
            AnchorVerdict::Verified(fresh) => fresh.status,
        };
        let mult = anchor_mult(status, missing);
        if mult == 0.0 {
            applied.dropped = true;
            return false;
        }
        hit.anchor_status = Some(status);
        hit.anchor_mult = mult;
        if mult != 1.0 {
            hit.score *= mult;
            applied.rescored = true;
        }
        if status == AnchorStatus::Missing {
            hit.stale_badge = Some(STALE_MISSING_BADGE.to_owned());
        }
        true
    });
    Ok(applied)
}

/// Gate Phase 2 anchor pass (`GAT-02`, `ANC-01`): capped verification in pre-anchor rank order,
/// `Missing` and unverified anchored Items dropped, then re-rank by
/// `(score DESC, scope_depth ASC, id ASC)`. Events and unanchored Items incur `0` FS calls.
pub(crate) fn apply_gate_anchors<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
    candidates: &mut Vec<RecallCandidate>,
) -> Result<(), KernelError> {
    let applied =
        apply_capped_verification(kernel, ctx, scope_chain, candidates, MissingPolicy::Drop)?;
    if applied.rescored || applied.dropped {
        candidates.sort_by(|a, b| cmp_hit_rank(&a.hit, &b.hit));
    }
    Ok(())
}

/// Execute `Kernel::search` (or `Kernel::search_with_reranker` when `reranker` is supplied) and,
/// when `req.verify_anchors` is `true`, apply capped live anchor verification to `HitSource::Item`
/// hits in rank order (`SRC-03` item 5, `SRC-08b`, `CON-06`, `CON-08`), re-sorting only when a
/// score changed so the kernel's MMR order is otherwise preserved.
pub(crate) fn search_with_anchors<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    req: SearchRequest,
    reranker: Option<&dyn RecallReranker>,
) -> Result<SearchResponse, KernelError> {
    let verify = req.verify_anchors;
    let sort_by = req.sort_by;
    let verify_ctx = verify.then(|| (req.ctx.clone(), req.scope_chain.clone()));

    let mut resp = kernel.search_with_reranker(req, reranker)?;
    let Some((ctx, scope_chain)) = verify_ctx else {
        return Ok(resp);
    };
    let applied = apply_capped_verification(
        kernel,
        &ctx,
        &scope_chain,
        &mut resp.hits,
        MissingPolicy::Demote,
    )?;
    if applied.rescored && sort_by == SearchSortOrder::Relevance {
        resp.hits.sort_by(cmp_hit_rank);
    }
    // `Chronological` keeps the Kernel's `(timestamp_ms ASC, id ASC)` order: verification adjusts
    // scores and badges only (`SRC-07`).
    Ok(resp)
}
