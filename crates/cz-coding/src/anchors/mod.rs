//! Live per-worktree `Anchor` freshness orchestration and save-time fingerprinting
//! (`ANC-01`..`ANC-04`, `RT-19`, `OPEN-03`).
//!
//! Built strictly on `cz-core`'s public `Kernel` interface and `kernel.fs()` / `kernel.clock()`.
//! Never mutates `items.status`; persists per-worktree `anchor_cache` deltas only when
//! `ctx.workspace_root()` is bound.

mod scoring;
mod verifiers;

pub(crate) use self::scoring::{
    AnchorVerdict, CappedVerification, MAX_VERIFIED_ANCHORED_ITEMS, apply_gate_anchors,
    search_with_anchors, verify_capped, verify_capped_reusing,
};

use std::collections::{BTreeMap, BTreeSet};

use cz_core::{
    AnchorCacheEntry, AnchorCacheWrite, AnchorId, AnchorInput, AnchorRecord, AnchorStatus, Clock,
    Entropy, EpochMs, ItemId, Kernel, KernelError, OpTracePayload, RecordOpTraceRequest,
    RequestContext, ScopeChainRequest, VerifyTracePayload, WorkspaceFs,
};

use crate::types::{AnchorVerification, ItemVerificationResult, VerifyRequest, VerifyResponse};

use self::verifiers::{
    AnchorOutcome, FsSession, fingerprint_code_span, fingerprint_markdown_section, is_racy_clean,
    verify_one_anchor,
};

const MAX_VERIFY_ITEMS: usize = 50;
const ANCHOR_CACHE_BATCH: usize = 1_000;

/// Aggregated live freshness for one visible anchored Item (`ANC-01`..`ANC-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ItemFreshness {
    /// Worst-wins status across all anchors on this Item (`Missing > Drifted > Unknown > Current`).
    pub status: AnchorStatus,
    /// Per-anchor verification results in persisted order `(created_at ASC, id ASC)`.
    pub anchors: Vec<AnchorVerification>,
}

/// Severity order for worst-wins aggregation (`ANC-04`): `Missing > Drifted > Unknown > Current`.
const fn severity(status: AnchorStatus) -> u8 {
    match status {
        AnchorStatus::Current => 0,
        AnchorStatus::Unknown => 1,
        AnchorStatus::Drifted => 2,
        AnchorStatus::Missing => 3,
    }
}

fn worst_status(a: AnchorStatus, b: AnchorStatus) -> AnchorStatus {
    if severity(b) > severity(a) { b } else { a }
}

fn needs_cache_write(
    prior: Option<&AnchorCacheEntry>,
    outcome: &AnchorOutcome,
    now_ms: EpochMs,
) -> bool {
    if outcome.fast_path_hit {
        return false;
    }
    let Some(prev) = prior else {
        return true;
    };
    if prev.status != outcome.status
        || prev.cached_mtime_ms != outcome.cached_mtime_ms
        || prev.cached_size != outcome.cached_size
        || prev.shifted_ref_json != outcome.shifted_to
    {
        return true;
    }
    // If a Current entry was previously recorded inside the 2 s racy-clean window, update
    // `checked_at` on re-read so subsequent checks once >= 2 s has elapsed can take the fast path.
    if outcome.status == AnchorStatus::Current
        && let Some(mtime) = outcome.cached_mtime_ms
        && !is_racy_clean(prev.checked_at, mtime)
        && now_ms.0 > prev.checked_at.0
    {
        return true;
    }
    false
}

/// Verify live per-worktree freshness for the anchored entries of a
/// `Kernel::list_anchors_for_items` result (`ANC-01`..`ANC-04`).
///
/// Unanchored Items (empty anchor lists) are absent from the returned map and incur zero
/// filesystem calls. Uncapped: ranked callers (Gate, Zone 1, Search, Resume) go through
/// [`verify_capped`]; `CodingHarness::verify_items` enforces its own `1..=50` request cap.
pub(crate) fn verify_freshness<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
    listed: BTreeMap<ItemId, Vec<AnchorRecord>>,
) -> Result<BTreeMap<ItemId, ItemFreshness>, KernelError> {
    verify_freshness_at(kernel, ctx, scope_chain, listed, None, false)
}

/// [`verify_freshness`] with an explicit Bi-Temporal Item filter (`STO-11`, `ANC-04`), so
/// historical (`as_of` / `include_historical`) searches read cached anchor freshness and shifted
/// spans for expired or superseded visible Items instead of repeatedly re-verifying them.
pub(crate) fn verify_freshness_at<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
    listed: BTreeMap<ItemId, Vec<AnchorRecord>>,
    as_of: Option<EpochMs>,
    include_historical: bool,
) -> Result<BTreeMap<ItemId, ItemFreshness>, KernelError> {
    let anchors_by_item: BTreeMap<ItemId, Vec<AnchorRecord>> = listed
        .into_iter()
        .filter(|(_, anchors)| !anchors.is_empty())
        .collect();
    if anchors_by_item.is_empty() {
        return Ok(BTreeMap::new());
    }

    let Some(root) = ctx.workspace_root() else {
        let mut results = BTreeMap::new();
        for (item_id, records) in anchors_by_item {
            let anchors: Vec<AnchorVerification> = records
                .into_iter()
                .map(|a| AnchorVerification {
                    anchor_id: a.id,
                    verifier: a.verifier,
                    status: AnchorStatus::Unknown,
                    shifted_to: None,
                })
                .collect();
            results.insert(
                item_id,
                ItemFreshness {
                    status: AnchorStatus::Unknown,
                    anchors,
                },
            );
        }
        return Ok(results);
    };

    let all_anchor_ids: Vec<AnchorId> = anchors_by_item
        .values()
        .flat_map(|recs| recs.iter().map(|a| a.id.clone()))
        .collect();
    let mut cache_map: BTreeMap<AnchorId, AnchorCacheEntry> = BTreeMap::new();
    for chunk in all_anchor_ids.chunks(ANCHOR_CACHE_BATCH) {
        let partial = kernel.read_anchor_cache_at(
            ctx,
            scope_chain,
            chunk,
            root,
            as_of,
            include_historical,
        )?;
        cache_map.extend(partial);
    }

    let now_ms = kernel.clock().now_ms();
    let mut fs_session = FsSession::new(kernel.fs(), root);
    let mut cache_writes: Vec<AnchorCacheWrite> = Vec::new();
    let mut results: BTreeMap<ItemId, ItemFreshness> = BTreeMap::new();

    for (item_id, records) in anchors_by_item {
        let mut worst = AnchorStatus::Current;
        let mut verified = Vec::with_capacity(records.len());

        for anchor in records {
            let prior = cache_map.get(&anchor.id);
            let outcome = verify_one_anchor(&anchor, prior, &mut fs_session);
            worst = worst_status(worst, outcome.status);

            if needs_cache_write(prior, &outcome, now_ms) {
                cache_writes.push(AnchorCacheWrite {
                    anchor_id: anchor.id.clone(),
                    workspace_root: root.clone(),
                    status: outcome.status,
                    cached_mtime_ms: outcome.cached_mtime_ms,
                    cached_size: outcome.cached_size,
                    shifted_ref_json: outcome.shifted_to.clone(),
                    checked_at: now_ms,
                });
            }

            verified.push(AnchorVerification {
                anchor_id: anchor.id,
                verifier: anchor.verifier,
                status: outcome.status,
                shifted_to: outcome.shifted_to,
            });
        }

        results.insert(
            item_id,
            ItemFreshness {
                status: worst,
                anchors: verified,
            },
        );
    }

    // Cache persistence is best-effort: under writer contention the bounded upsert returns `Busy`
    // and the deltas are simply recomputed on a later pass (`CON-06a`).
    for chunk in cache_writes.chunks(ANCHOR_CACHE_BATCH) {
        match kernel.upsert_anchor_cache(chunk) {
            Ok(()) => {}
            Err(KernelError::Busy(_)) => break,
            Err(err) => return Err(err),
        }
    }

    Ok(results)
}

/// Populate `fingerprint` (and `"rolling"` for `code_span`) on save-time `AnchorInput`s lacking
/// a fingerprint (`CON-06`, `ANC-02`, `ANC-03`).
///
/// Caller-supplied fingerprints are preserved untouched; without a bound `ctx.workspace_root()` or
/// when an input fails guardrails/parsing/reading, the input is returned unchanged.
pub(crate) fn fingerprint_anchors<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    anchors: Vec<AnchorInput>,
) -> Result<Vec<AnchorInput>, KernelError> {
    // Enforce the per-Item limit before performing any workspace reads.
    if anchors.len() > cz_core::MAX_ANCHORS_PER_ITEM {
        return Err(KernelError::InvalidInput(format!(
            "at most {} anchors per Item",
            cz_core::MAX_ANCHORS_PER_ITEM
        )));
    }
    let Some(root) = ctx.workspace_root() else {
        return Ok(anchors);
    };

    let mut fs_session = FsSession::new(kernel.fs(), root);
    let mut out = Vec::with_capacity(anchors.len());

    for mut anchor in anchors {
        if anchor.fingerprint.is_some() {
            out.push(anchor);
            continue;
        }
        match anchor.verifier.as_str() {
            "code_span" => {
                fingerprint_code_span(&mut anchor, &mut fs_session);
            }
            "markdown_section" => {
                fingerprint_markdown_section(&mut anchor, &mut fs_session);
            }
            _ => {}
        }
        out.push(anchor);
    }

    Ok(out)
}

/// Public `CodingHarness::verify_items` implementation (`CON-06`, `CON-08`, `ANC-01`..`ANC-04`).
pub(crate) fn verify_items<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    req: VerifyRequest,
) -> Result<VerifyResponse, KernelError> {
    if req.item_ids.is_empty() || req.item_ids.len() > MAX_VERIFY_ITEMS {
        return Err(KernelError::InvalidInput(format!(
            "verify_items requires 1..={MAX_VERIFY_ITEMS} item ids, got {}",
            req.item_ids.len()
        )));
    }

    let start_us = kernel.clock().monotonic_us();

    let mut seen: BTreeSet<ItemId> = BTreeSet::new();
    let deduped_ids: Vec<ItemId> = req
        .item_ids
        .into_iter()
        .filter(|id| seen.insert(id.clone()))
        .collect();

    let listed = kernel.list_anchors_for_items(&req.ctx, &req.scope_chain, &deduped_ids)?;
    let visible: BTreeSet<ItemId> = listed.keys().cloned().collect();
    let mut freshness = verify_freshness(kernel, &req.ctx, &req.scope_chain, listed)?;

    let mut results = Vec::with_capacity(deduped_ids.len());
    let mut trace_item_ids = Vec::with_capacity(deduped_ids.len());
    let mut trace_statuses = BTreeMap::new();

    for id in deduped_ids {
        if let Some(item_fresh) = freshness.remove(&id) {
            trace_item_ids.push(id.clone());
            trace_statuses.insert(id.clone(), item_fresh.status);
            results.push(ItemVerificationResult {
                item_id: id,
                status: Some(item_fresh.status),
                anchors: item_fresh.anchors,
            });
        } else if visible.contains(&id) {
            trace_item_ids.push(id.clone());
            results.push(ItemVerificationResult {
                item_id: id,
                status: None,
                anchors: Vec::new(),
            });
        }
    }

    let elapsed_ms = kernel.clock().monotonic_us().saturating_sub(start_us) as f64 / 1000.0;
    let trace_id = kernel.record_op_trace(RecordOpTraceRequest {
        ctx: req.ctx,
        scope_chain: req.scope_chain,
        latency_ms: elapsed_ms,
        model_id: None,
        payload: OpTracePayload::Verify(VerifyTracePayload {
            item_ids: trace_item_ids,
            statuses: trace_statuses,
        }),
    })?;

    Ok(VerifyResponse {
        results,
        elapsed_ms,
        trace_id,
    })
}
