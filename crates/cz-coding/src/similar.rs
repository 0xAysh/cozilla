//! Pure merge helper for write-time `similar_active` lexical + semantic hints (`TNT-04`, `SRC-08b`).

use std::collections::BTreeSet;

use cz_core::{ItemId, SimilarItemHit};

/// Deduplicate and merge lexical and semantic `similar_active` save hints (`TNT-04`, `SRC-08b`).
///
/// Keeps lexical hits first (preserving `Kernel::save_item` order), appends unseen semantic hits,
/// omits `saved_id` and any caller-supplied lineage target in `exclude_ids`, and caps the result
/// at `cap` entries.
pub fn merge_similar_active(
    lexical: Vec<SimilarItemHit>,
    semantic: Vec<SimilarItemHit>,
    saved_id: &ItemId,
    exclude_ids: &[&ItemId],
    cap: usize,
) -> Vec<SimilarItemHit> {
    if cap == 0 {
        return Vec::new();
    }
    let mut blocked: BTreeSet<&str> = BTreeSet::new();
    blocked.insert(saved_id.as_str());
    for id in exclude_ids {
        blocked.insert(id.as_str());
    }

    let mut seen: BTreeSet<ItemId> = BTreeSet::new();
    let mut merged = Vec::with_capacity(cap.min(lexical.len() + semantic.len()));
    for hit in lexical.into_iter().chain(semantic) {
        if blocked.contains(hit.item_id.as_str()) {
            continue;
        }
        if seen.insert(hit.item_id.clone()) {
            merged.push(hit);
            if merged.len() >= cap {
                break;
            }
        }
    }
    merged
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
    fn merges_lexical_then_semantic_dedupes_excludes_and_caps() {
        let saved = ItemId::parse("it_01ARZ3NDEKTSV4RRFFQ69G5FAV").unwrap();
        let superseded = ItemId::parse("it_01ARZ3NDEKTSV4RRFFQ69G5FAW").unwrap();
        let a = hit("it_01ARZ3NDEKTSV4RRFFQ69G5FAX", "A");
        let b = hit("it_01ARZ3NDEKTSV4RRFFQ69G5FAY", "B");
        let c = hit("it_01ARZ3NDEKTSV4RRFFQ69G5FAZ", "C");
        let d = hit("it_01ARZ3NDEKTSV4RRFFQ69G5FB0", "D");

        let out = merge_similar_active(
            vec![a.clone(), hit(saved.as_str(), "Saved")],
            vec![
                hit(superseded.as_str(), "Old"),
                a.clone(),
                b.clone(),
                c.clone(),
                d,
            ],
            &saved,
            &[&superseded],
            3,
        );
        assert_eq!(out, vec![a, b, c]);
    }
}
