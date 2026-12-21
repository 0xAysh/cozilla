//! Write-time `similar_active` revalidation and merge helpers (`TNT-04`, `SRC-08b`, `INV-04`).
//!
//! Centralizes save-time semantic hint revalidation so both `cz-mcp` and `cz-cli` always verify
//! adapter-supplied candidate IDs through `Kernel::retrieve_recall_candidates` (`SandboxedReadHandle`
//! current truth) and reconstruct `SimilarItemHit` fields strictly from Kernel-visible records.

use std::collections::{BTreeMap, BTreeSet};

use cz_core::{
    Clock, Entropy, ExternalCandidate, ItemId, ItemRecord, Kernel, KernelError,
    RecallCandidatesRequest, RequestContext, SaveItemReceipt, ScopeChainRequest, ScopeId,
    SimilarItemHit, WorkspaceFs,
};

/// Upper cap on untrusted candidate IDs revalidated in one save-time lookup (`CON-06`).
const MAX_REVALIDATE_CANDIDATES: usize = 32;

/// Canonical text used for semantic `similar_active` lookup on a saved `Item` (`SRC-08b`).
pub fn similar_item_query_text(item: &ItemRecord) -> String {
    format!("{}\n{}\n{}", item.title, item.body, item.tags)
}

/// Collect the Item IDs excluded from `similar_active` hints (`saved_id`, `supersedes_id`, `corrects_id`).
pub fn similar_item_exclude_ids<'a>(
    saved_id: &'a ItemId,
    supersedes_id: Option<&'a ItemId>,
    corrects_id: Option<&'a ItemId>,
) -> Vec<&'a ItemId> {
    let mut exclude = Vec::with_capacity(3);
    exclude.push(saved_id);
    if let Some(sup) = supersedes_id {
        exclude.push(sup);
    }
    if let Some(cor) = corrects_id {
        exclude.push(cor);
    }
    exclude
}

/// Deduplicate and append up to `semantic_cap` unseen semantic hits after `lexical` (`TNT-04`, `SRC-08b`).
///
/// Keeps all non-blocked lexical hits from `Kernel::save_item` intact (never truncating `TNT-04`'s
/// 5-hit lexical list or letting lexical hits suppress semantic conflict hints), then appends up to
/// `semantic_cap` unseen semantic hints while omitting `saved_id` and every ID in `exclude_ids`.
pub fn merge_similar_active(
    lexical: Vec<SimilarItemHit>,
    semantic: Vec<SimilarItemHit>,
    saved_id: &ItemId,
    exclude_ids: &[&ItemId],
    semantic_cap: usize,
) -> Vec<SimilarItemHit> {
    let mut blocked: BTreeSet<&str> = BTreeSet::new();
    blocked.insert(saved_id.as_str());
    for id in exclude_ids {
        blocked.insert(id.as_str());
    }

    let mut seen: BTreeSet<ItemId> = BTreeSet::new();
    let mut merged = Vec::with_capacity(lexical.len() + semantic_cap.min(semantic.len()));
    for hit in lexical {
        if blocked.contains(hit.item_id.as_str()) {
            continue;
        }
        if seen.insert(hit.item_id.clone()) {
            merged.push(hit);
        }
    }

    let mut semantic_added = 0usize;
    for hit in semantic {
        if semantic_added >= semantic_cap {
            break;
        }
        if blocked.contains(hit.item_id.as_str()) {
            continue;
        }
        if seen.insert(hit.item_id.clone()) {
            merged.push(hit);
            semantic_added += 1;
        }
    }
    merged
}

/// Revalidate untrusted semantic `ItemId` candidates strictly through `Kernel` (`INV-04`) and merge
/// up to `semantic_cap` unseen visible active items into `receipt.similar_active` (`SRC-08b`, `CON-06`).
///
/// Every returned `SimilarItemHit` is reconstructed solely from Kernel-visible `scoped_items` rows
/// (current truth); nonexistent, tombstoned, quarantined, tainted, expired, shadowed, or
/// out-of-scope IDs are silently dropped (zero existence oracle).
#[allow(clippy::too_many_arguments)]
pub fn enrich_similar_active<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope: &ScopeId,
    receipt: &mut SaveItemReceipt,
    supersedes_id: Option<&ItemId>,
    corrects_id: Option<&ItemId>,
    candidate_ids: &[ItemId],
    semantic_cap: usize,
) -> Result<(), KernelError> {
    let exclude_ids = similar_item_exclude_ids(&receipt.item.id, supersedes_id, corrects_id);
    if semantic_cap == 0 || candidate_ids.is_empty() {
        return Ok(());
    }
    let blocked: BTreeSet<&str> = exclude_ids.iter().map(|id| id.as_str()).collect();
    let mut seen_probe: BTreeSet<&str> = BTreeSet::new();
    let mut probe = Vec::new();
    for id in candidate_ids {
        let raw = id.as_str();
        if blocked.contains(raw) || !seen_probe.insert(raw) {
            continue;
        }
        probe.push(ExternalCandidate {
            id: raw.to_owned(),
            rank: (probe.len() + 1) as u32,
            similarity: 1.0,
        });
        if probe.len() >= MAX_REVALIDATE_CANDIDATES {
            break;
        }
    }
    if probe.is_empty() {
        return Ok(());
    }

    let recalled = kernel.retrieve_recall_candidates(RecallCandidatesRequest {
        ctx: ctx.clone(),
        scope_chain: ScopeChainRequest::single(scope.clone()),
        query: String::new(),
        kind: None,
        limit: probe.len(),
        include_events: false,
        include_items: true,
        exclude_pinned_items: false,
        exclude_caller_session_events: false,
        compact: true,
        external_candidates: probe.clone(),
    })?;

    let mut visible_by_id: BTreeMap<String, SimilarItemHit> = BTreeMap::new();
    for cand in recalled.candidates {
        if let Ok(item_id) = ItemId::parse(cand.hit.id.clone()) {
            visible_by_id.insert(
                cand.hit.id,
                SimilarItemHit {
                    item_id,
                    scope_id: cand.hit.scope_id,
                    kind: cand.hit.kind,
                    title: cand.hit.title,
                },
            );
        }
    }

    let revalidated: Vec<SimilarItemHit> = probe
        .into_iter()
        .filter_map(|p| visible_by_id.remove(&p.id))
        .collect();
    receipt.similar_active = merge_similar_active(
        std::mem::take(&mut receipt.similar_active),
        revalidated,
        &receipt.item.id,
        &exclude_ids,
        semantic_cap,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use cz_core::{ItemId, ScopeId, SimilarItemHit};

    use super::merge_similar_active;

    fn hit(id: &str, title: &str) -> SimilarItemHit {
        SimilarItemHit {
            item_id: ItemId::parse(id).unwrap(),
            scope_id: ScopeId::parse("repo:test").unwrap(),
            kind: "fact".to_owned(),
            title: title.to_owned(),
        }
    }

    #[test]
    fn preserves_all_lexical_hits_and_appends_capped_unseen_semantic_hits() {
        let saved = ItemId::parse("it_01ARZ3NDEKTSV4RRFFQ69G5FAV").unwrap();
        let superseded = ItemId::parse("it_01ARZ3NDEKTSV4RRFFQ69G5FAW").unwrap();
        let l1 = hit("it_01ARZ3NDEKTSV4RRFFQ69G5FA1", "L1");
        let l2 = hit("it_01ARZ3NDEKTSV4RRFFQ69G5FA2", "L2");
        let l3 = hit("it_01ARZ3NDEKTSV4RRFFQ69G5FA3", "L3");
        let l4 = hit("it_01ARZ3NDEKTSV4RRFFQ69G5FA4", "L4");
        let a = hit("it_01ARZ3NDEKTSV4RRFFQ69G5FAX", "A");
        let b = hit("it_01ARZ3NDEKTSV4RRFFQ69G5FAY", "B");
        let c = hit("it_01ARZ3NDEKTSV4RRFFQ69G5FAZ", "C");
        let d = hit("it_01ARZ3NDEKTSV4RRFFQ69G5FB0", "D");

        let out = merge_similar_active(
            vec![
                l1.clone(),
                l2.clone(),
                l3.clone(),
                l4.clone(),
                hit(saved.as_str(), "Saved"),
            ],
            vec![
                hit(superseded.as_str(), "Old"),
                l1.clone(),
                a.clone(),
                b.clone(),
                c.clone(),
                d,
            ],
            &saved,
            &[&superseded],
            3,
        );
        // All 4 lexical hits preserved + top 3 unseen semantic hits appended (4th dropped).
        assert_eq!(out, vec![l1, l2, l3, l4, a, b, c]);
    }
}
