use cz_core::{
    GateCandidatesPayload, RecallCandidatesResponse, TraceCandidateSummary, lexical_jaccard,
};

pub(super) fn payload_from(resp: &RecallCandidatesResponse) -> GateCandidatesPayload {
    let cands = &resp.candidates;
    let mut pairwise = Vec::new();
    for i in 0..cands.len() {
        for j in (i + 1)..cands.len() {
            pairwise.push(lexical_jaccard(&cands[i].word_set, &cands[j].word_set));
        }
    }
    GateCandidatesPayload {
        candidates: cands
            .iter()
            .map(|c| TraceCandidateSummary {
                id: c.hit.id.clone(),
                source: c.hit.source,
                score: c.hit.score,
                raw_bm25: c.hit.raw_bm25,
                bm25_norm: c.hit.bm25_norm,
                entity_boost: c.hit.entity_boost,
                scope_bonus: c.hit.scope_bonus,
                kind_bonus: c.hit.kind_bonus,
                trust_mult: c.hit.trust_mult,
                anchor_mult: c.hit.anchor_mult,
                scope_depth: c.hit.scope_depth,
                anchor_status: c.hit.anchor_status,
                has_exact_entity_hit: c.hit.has_exact_entity_hit,
                token_cost: 10,
                byte_cost: Some(40),
                root_id: c.hit.root_id.clone(),
                citation_tokens: c.citation_tokens.clone(),
                pinned: c.hit.pinned,
            })
            .collect(),
        pairwise_jaccard: pairwise,
        card_overhead_tokens: 10,
        card_overhead_bytes: Some(40),
        decision_reason: None,
        trigger_candidate_id: None,
        zone1_recompiled: Some(true),
        zone1_critical_invalidation: Some(false),
        erasure_affected: false,
    }
}
