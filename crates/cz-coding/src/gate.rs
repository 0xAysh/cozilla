//! Calibrated `<50 ms` proactive Gate on the `cz-core` interface (`GAT-01`..`GAT-03`, `TRC-01`,
//! `ZON-02`, `RT-36`, `RT-40`).
//!
//! Phase A (`stage_gate`) runs only scoped reads: Zone 1 inspection/compilation, trace-free
//! candidate retrieval, scoring summaries, pairwise Jaccard, and policy evaluation. Phase B is one
//! `Kernel::commit_recall`, which revalidates every candidate and rendered Pin under the writer
//! lock. A `Conflict` discards the snapshot and re-plans from fresh reads; the `<mem-recall>` card
//! is assembled only from the ids the Kernel accepted (render only allowed).

use std::collections::BTreeMap;

use cz_core::{
    AnchorStatus, Clock, CommitRecallReceipt, CommitRecallRequest, Entropy, GateCandidatesPayload,
    GateDecisionReason, HitSource, Kernel, KernelError, MmrKey, RecallCandidate,
    RecallCandidatesRequest, TokenCount, TraceCandidateSummary, TraceId, TrustTier, WorkspaceFs,
    compact_snippet, lexical_jaccard, select_mmr_indices, verify_invariant,
};

use crate::anchors;
use crate::salience::SalienceConfig;
use crate::types::{GatePolicy, GateRequest, GateResponse};
use crate::zones::{MAX_CONFLICT_RETRIES, Zone1Plan, prepare_zone1};

const GATE_HARD_CARD_CAP_TOKENS: u32 = 250;
/// Candidate fetch ceiling (`MAX_RECALL_CANDIDATES` in `cz-core`) so the Gate sees all top `<= 12`
/// `Item` candidates even alongside Events or dropped `Missing`-anchored items (`GAT-02`, `ANC-01`).
const GATE_RETRIEVE_CANDIDATES: usize = 50;
const TRACE_TOP_CANDIDATES: usize = 10;
const WRAPPER_CLOSE: &str = "</mem-recall>";

/// Deterministic output of evaluating a `GatePolicy` over a `GateCandidatesPayload` (`GAT-02`, `TRC-03`).
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct GatePolicyEvaluation {
    pub gate_fired: bool,
    pub decision_reason: GateDecisionReason,
    pub trigger_candidate_id: Option<String>,
    pub emitted_indices: Vec<usize>,
    pub injected_tokens: u32,
}

/// Evaluate exact `GAT-02` firing, lexical MMR selection, and token-budget packing over a candidate payload.
/// Shared by both live `run_gate` and offline `replay_traces` for zero-drift parity.
pub(crate) fn evaluate_gate_policy(
    payload: &GateCandidatesPayload,
    policy: &GatePolicy,
) -> GatePolicyEvaluation {
    if policy.max_hits_in_card == 0 {
        return GatePolicyEvaluation {
            gate_fired: false,
            decision_reason: GateDecisionReason::DisabledByPolicy,
            trigger_candidate_id: None,
            emitted_indices: Vec::new(),
            injected_tokens: 0,
        };
    }

    let eligible: Vec<(usize, &TraceCandidateSummary)> = payload
        .candidates
        .iter()
        .enumerate()
        .filter(|(_, c)| !c.pinned && c.anchor_status != Some(AnchorStatus::Missing))
        .collect();
    let Some(&(top_orig_idx, top)) = eligible.first() else {
        return GatePolicyEvaluation {
            gate_fired: false,
            decision_reason: GateDecisionReason::NoCandidates,
            trigger_candidate_id: None,
            emitted_indices: Vec::new(),
            injected_tokens: 0,
        };
    };

    if !top.score.is_finite()
        || !policy.score_threshold.is_finite()
        || top.score < policy.score_threshold
    {
        return GatePolicyEvaluation {
            gate_fired: false,
            decision_reason: GateDecisionReason::BelowThreshold {
                top_score: top.score,
                threshold: policy.score_threshold,
            },
            trigger_candidate_id: None,
            emitted_indices: Vec::new(),
            injected_tokens: 0,
        };
    }

    let decision_reason = if top.has_exact_entity_hit {
        GateDecisionReason::FiredExactEntity {
            top_score: top.score,
            threshold: policy.score_threshold,
        }
    } else if eligible.len() == 1 {
        GateDecisionReason::FiredUncontested {
            top_score: top.score,
            threshold: policy.score_threshold,
        }
    } else {
        let second_unrelated = eligible
            .iter()
            .skip(1)
            .filter(|&&(orig_idx, _)| payload.pairwise_jaccard_at(top_orig_idx, orig_idx) < 0.30)
            .map(|&(_, c)| c.score)
            .fold(None::<f64>, |acc, s| {
                Some(acc.map_or(s, |prev| prev.max(s)))
            });
        match second_unrelated {
            None => GateDecisionReason::FiredUncontested {
                top_score: top.score,
                threshold: policy.score_threshold,
            },
            Some(s2) => {
                let margin = top.score - s2;
                if margin >= policy.margin_threshold {
                    GateDecisionReason::FiredMarginCleared {
                        top_score: top.score,
                        second_unrelated_score: s2,
                        margin,
                        margin_threshold: policy.margin_threshold,
                    }
                } else {
                    return GatePolicyEvaluation {
                        gate_fired: false,
                        decision_reason: GateDecisionReason::MarginTooSmall {
                            top_score: top.score,
                            second_unrelated_score: s2,
                            margin,
                            margin_threshold: policy.margin_threshold,
                        },
                        trigger_candidate_id: None,
                        emitted_indices: Vec::new(),
                        injected_tokens: 0,
                    };
                }
            }
        }
    };

    let selected_positions = select_mmr_indices(
        eligible.len(),
        policy.max_hits_in_card,
        policy.mmr_lambda,
        |pos| {
            let cand = eligible[pos].1;
            MmrKey {
                score: cand.score,
                scope_depth: cand.scope_depth,
                id: &cand.id,
            }
        },
        |pos_a, pos_b| payload.pairwise_jaccard_at(eligible[pos_a].0, eligible[pos_b].0),
    );

    let cap = policy.max_card_tokens.min(GATE_HARD_CARD_CAP_TOKENS);
    let mut emitted_indices = Vec::new();
    let injected_tokens = if let Some(overhead_bytes) = payload.card_overhead_bytes
        && selected_positions
            .iter()
            .all(|&pos| eligible[pos].1.byte_cost.is_some())
    {
        let mut used_bytes = overhead_bytes;
        for pos in selected_positions {
            let (orig_idx, cand) = eligible[pos];
            let b_cost = cand.byte_cost.unwrap_or(cand.token_cost.saturating_mul(4));
            let next_bytes = used_bytes.saturating_add(b_cost);
            if next_bytes.div_ceil(4) <= cap {
                used_bytes = next_bytes;
                emitted_indices.push(orig_idx);
            }
        }
        if emitted_indices.is_empty() {
            0
        } else {
            used_bytes.div_ceil(4)
        }
    } else {
        let overhead = if payload.card_overhead_tokens > 0 {
            payload.card_overhead_tokens
        } else {
            16
        };
        let mut used = overhead;
        for pos in selected_positions {
            let (orig_idx, cand) = eligible[pos];
            let cost = cand.token_cost.max(1);
            if used.saturating_add(cost) <= cap {
                used = used.saturating_add(cost);
                emitted_indices.push(orig_idx);
            }
        }
        if emitted_indices.is_empty() { 0 } else { used }
    };

    let trigger_candidate_id = Some(top.id.clone());
    if emitted_indices.is_empty() {
        GatePolicyEvaluation {
            gate_fired: false,
            decision_reason: GateDecisionReason::TokenBudgetExceeded {
                max_card_tokens: cap,
            },
            trigger_candidate_id,
            emitted_indices: Vec::new(),
            injected_tokens: 0,
        }
    } else {
        GatePolicyEvaluation {
            gate_fired: true,
            decision_reason,
            trigger_candidate_id,
            emitted_indices,
            injected_tokens,
        }
    }
}

/// Read-consistent output of one Phase A attempt; never rendered if its commit is rejected.
struct StagedGate {
    zone1: Zone1Plan,
    wrapper_open: String,
    /// Formatted Recall Card line per evaluated candidate id.
    lines: BTreeMap<String, String>,
    payload: GateCandidatesPayload,
    gate_fired: bool,
    emitted_ids: Vec<String>,
    /// Provenance pointers printed in the card (`; slice <id>` hints of emitted Items).
    referenced_source_ids: Vec<String>,
    /// Token count `evaluate_gate_policy` predicted for the card.
    predicted_tokens: u32,
}

impl StagedGate {
    fn commit_request(&self, req: &GateRequest, start_us: u64) -> CommitRecallRequest {
        CommitRecallRequest {
            ctx: req.ctx.clone(),
            scope_chain: req.scope_chain.clone(),
            zone1_update: self.zone1.update.clone(),
            rendered_pin_ids: self.zone1.packet.pinned_ids.clone(),
            zone1_hash: self.zone1.packet.zone1_hash.clone(),
            candidates_payload: self.payload.clone(),
            emitted_ids: self.emitted_ids.clone(),
            referenced_source_ids: self.referenced_source_ids.clone(),
            exclude_caller_session_events: true,
            exclude_pinned_items: true,
            gate_fired: self.gate_fired,
            injected_tokens: if self.gate_fired {
                TokenCount(self.predicted_tokens)
            } else {
                TokenCount(0)
            },
            turn_id: req.turn_id.clone(),
            turn_cursor: req.turn_cursor.clone(),
            start_us,
        }
    }

    /// Assemble the Recall Card strictly from `emitted_ids` and build the response.
    fn render(
        self,
        emitted_ids: Vec<String>,
        trace_id: Option<TraceId>,
        turn_id: Option<String>,
    ) -> Result<GateResponse, KernelError> {
        let mut zone2_xml = None;
        let mut injected_tokens = TokenCount(0);
        if !emitted_ids.is_empty() {
            let mut xml = self.wrapper_open.clone();
            for id in &emitted_ids {
                let line = self.lines.get(id);
                verify_invariant!(
                    line.is_some(),
                    "Gate may only render evaluated candidates: {}",
                    id
                );
                if let Some(line) = line {
                    xml.push_str(line);
                    xml.push('\n');
                }
            }
            xml.push_str(WRAPPER_CLOSE);
            injected_tokens = TokenCount::estimate(&xml);
            verify_invariant!(
                injected_tokens.0 <= GATE_HARD_CARD_CAP_TOKENS,
                "Gate recall card exceeded 250-token hard cap: {}",
                injected_tokens.0
            );
            verify_invariant!(
                injected_tokens.0 == self.predicted_tokens,
                "live Gate XML token count must match evaluate_gate_policy"
            );
            zone2_xml = Some(xml);
        }
        let packet = self.zone1.packet;
        Ok(GateResponse {
            zone1: packet.recompiled.then_some(packet),
            zone2_xml,
            gate_fired: !emitted_ids.is_empty(),
            emitted_ids,
            injected_tokens,
            trace_id,
            turn_id,
        })
    }
}

/// Phase A (read-only): Zone 1, top-10 candidates, Trace summaries, pairwise Jaccard, policy.
fn stage_gate<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    policy: &GatePolicy,
    salience: Option<&SalienceConfig>,
    req: &GateRequest,
) -> Result<StagedGate, KernelError> {
    // 1. Zone 1 warm-verify or recompile from scoped reads.
    let zone1 = prepare_zone1(
        kernel,
        &req.ctx,
        &req.scope_chain,
        req.force_cold_refresh,
        policy,
    )?;

    // 2. Combined Gate query from prompt + open_files hints (GAT-02).
    let mut query = req.prompt.clone();
    if !req.open_files.is_empty() {
        query.push(' ');
        query.push_str(&req.open_files.join(" "));
    }

    // Fetch up to 50 candidates so live anchor verification covers the top `<= 12` Item
    // candidates (`ANC-01`), then drop `Missing` items, apply opt-in utility salience
    // (`SRC-08b`), re-rank, and truncate to the top 10
    // shared with `traces.candidates_json` so live Gate and offline `mem replay` always agree.
    let retrieved = kernel.retrieve_recall_candidates(RecallCandidatesRequest {
        ctx: req.ctx.clone(),
        scope_chain: req.scope_chain.clone(),
        query,
        kind: None,
        include_events: true,
        include_items: true,
        compact: true,
        exclude_caller_session_events: true,
        exclude_pinned_items: true,
        limit: GATE_RETRIEVE_CANDIDATES,
        external_candidates: req.external_candidates.clone(),
    })?;
    let mut candidates: Vec<RecallCandidate> = retrieved.candidates;
    anchors::apply_gate_anchors(
        kernel,
        &req.ctx,
        &req.scope_chain,
        &mut candidates,
        salience,
    )?;
    candidates.truncate(TRACE_TOP_CANDIDATES);
    let primary_scope = retrieved
        .resolved_scopes
        .first()
        .map(|(s, _)| s.clone())
        .unwrap_or_else(|| req.scope_chain.primary.clone());

    // 3. Wrapper XML overhead for the Gate card.
    let wrapper_open = format!(
        "<mem-recall op=\"gate\" scope=\"{}\">\n",
        primary_scope.as_str()
    );
    let wrapper_overhead_bytes = wrapper_open.len().saturating_add(WRAPPER_CLOSE.len());
    let card_overhead_tokens =
        u32::try_from(wrapper_overhead_bytes.div_ceil(4)).unwrap_or(u32::MAX);
    let card_overhead_bytes = u32::try_from(wrapper_overhead_bytes).unwrap_or(u32::MAX);

    // 4. Format each line once and build TRC-01 candidate summaries.
    let mut lines = BTreeMap::new();
    let mut summaries = Vec::with_capacity(candidates.len());
    for cand in &candidates {
        let line = format_gate_line(cand);
        let line_bytes_usize = line.len().saturating_add(1);
        let line_bytes = u32::try_from(line_bytes_usize).unwrap_or(u32::MAX);
        let line_tokens = u32::try_from(line_bytes_usize.div_ceil(4)).unwrap_or(u32::MAX);
        lines.insert(cand.hit.id.clone(), line);
        summaries.push(TraceCandidateSummary {
            id: cand.hit.id.clone(),
            source: cand.hit.source,
            score: cand.hit.score,
            raw_bm25: cand.hit.raw_bm25,
            bm25_norm: cand.hit.bm25_norm,
            entity_boost: cand.hit.entity_boost,
            scope_bonus: cand.hit.scope_bonus,
            kind_bonus: cand.hit.kind_bonus,
            trust_mult: cand.hit.trust_mult,
            anchor_mult: cand.hit.anchor_mult,
            scope_depth: cand.hit.scope_depth,
            anchor_status: cand.hit.anchor_status,
            has_exact_entity_hit: cand.hit.has_exact_entity_hit,
            token_cost: line_tokens,
            byte_cost: Some(line_bytes),
            root_id: cand.hit.root_id.clone(),
            citation_tokens: cand.citation_tokens.clone(),
            pinned: cand.hit.pinned,
        });
    }

    // 5. Upper-triangular pairwise lexical Jaccard matrix.
    let mut pairwise_jaccard =
        Vec::with_capacity(GateCandidatesPayload::expected_pair_count(candidates.len()));
    for i in 0..candidates.len() {
        for j in (i + 1)..candidates.len() {
            pairwise_jaccard.push(lexical_jaccard(
                &candidates[i].word_set,
                &candidates[j].word_set,
            ));
        }
    }

    // 6. Evaluate the Gate policy.
    let mut payload = GateCandidatesPayload {
        candidates: summaries,
        pairwise_jaccard,
        card_overhead_tokens,
        card_overhead_bytes: Some(card_overhead_bytes),
        decision_reason: None,
        trigger_candidate_id: None,
        zone1_recompiled: Some(zone1.packet.recompiled),
        zone1_critical_invalidation: Some(zone1.packet.critical_invalidation),
        erasure_affected: false,
    };
    let eval = evaluate_gate_policy(&payload, policy);
    payload.decision_reason = Some(eval.decision_reason);
    payload.trigger_candidate_id = eval.trigger_candidate_id;

    let mut emitted_ids = Vec::with_capacity(eval.emitted_indices.len());
    let mut referenced_source_ids: Vec<String> = Vec::new();
    if eval.gate_fired {
        for &idx in &eval.emitted_indices {
            let cand = &candidates[idx];
            verify_invariant!(
                cand.hit.trust_tier != TrustTier::Tainted,
                "Gate must never emit tainted candidate"
            );
            verify_invariant!(
                cand.hit.anchor_status != Some(AnchorStatus::Missing),
                "Gate must never emit missing-anchored candidate"
            );
            emitted_ids.push(cand.hit.id.clone());
            if cand.hit.source == HitSource::Item
                && let Some(src) = cand.hit.source_ids.first()
                && !referenced_source_ids.contains(src)
            {
                referenced_source_ids.push(src.clone());
            }
        }
    }

    Ok(StagedGate {
        zone1,
        wrapper_open,
        lines,
        payload,
        gate_fired: eval.gate_fired,
        emitted_ids,
        referenced_source_ids,
        predicted_tokens: eval.injected_tokens,
    })
}

/// Execute the Gate: Phase A reads (with opt-in utility salience when `salience` is set,
/// `SRC-08b`), then `commit_recall` with the `CON-06` retry loop.
pub(crate) fn run_gate_with_salience<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    policy: &GatePolicy,
    salience: Option<&SalienceConfig>,
    req: &GateRequest,
) -> Result<GateResponse, KernelError> {
    run_gate_attempts(kernel, policy, salience, req, |_, commit_req| {
        kernel.commit_recall(commit_req)
    })
}

/// [`run_gate_with_salience`] without utility salience (the harness default).
#[cfg(test)]
fn run_gate<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    policy: &GatePolicy,
    req: &GateRequest,
) -> Result<GateResponse, KernelError> {
    run_gate_with_salience(kernel, policy, None, req)
}

/// Test-only seam between Phase A and commit: `hook(attempt, &request)` may mutate the store
/// (racing writer) and/or return an error that replaces the real commit result.
#[cfg(test)]
fn run_gate_with_hooks<C, F, E, Hook>(
    kernel: &Kernel<C, F, E>,
    policy: &GatePolicy,
    req: &GateRequest,
    mut hook: Hook,
) -> Result<GateResponse, KernelError>
where
    C: Clock,
    F: WorkspaceFs,
    E: Entropy,
    Hook: FnMut(usize, &CommitRecallRequest) -> Option<KernelError>,
{
    run_gate_attempts(kernel, policy, None, req, |attempt, commit_req| match hook(
        attempt,
        &commit_req,
    ) {
        Some(err) => Err(err),
        None => kernel.commit_recall(commit_req),
    })
}

/// Retry loop over Phase A + one commit attempt (`commit(attempt, request)`).
///
/// - `Ok(receipt)`: render ONLY `receipt.emitted_ids`.
/// - `Conflict`: drop the snapshot unrendered and re-plan from fresh reads (at most 3 retries),
///   then return `Conflict`.
/// - `Busy`: render the current attempt's unrejected snapshot with no `trace_id` / `turn_id`.
/// - Any other error: propagate without rendering.
fn run_gate_attempts<C, F, E, Commit>(
    kernel: &Kernel<C, F, E>,
    policy: &GatePolicy,
    salience: Option<&SalienceConfig>,
    req: &GateRequest,
    mut commit: Commit,
) -> Result<GateResponse, KernelError>
where
    C: Clock,
    F: WorkspaceFs,
    E: Entropy,
    Commit: FnMut(usize, CommitRecallRequest) -> Result<CommitRecallReceipt, KernelError>,
{
    let start_us = kernel.clock().monotonic_us();
    let mut attempt = 0;
    loop {
        let staged = stage_gate(kernel, policy, salience, req)?;
        match commit(attempt, staged.commit_request(req, start_us)) {
            Ok(receipt) => {
                verify_invariant!(
                    receipt.emitted_ids == staged.emitted_ids,
                    "commit_recall must accept exactly the staged emitted ids"
                );
                return staged.render(receipt.emitted_ids, Some(receipt.trace_id), receipt.turn_id);
            }
            Err(KernelError::Busy(_)) => {
                let emitted = staged.emitted_ids.clone();
                return staged.render(emitted, None, None);
            }
            Err(KernelError::Conflict(_)) if attempt < MAX_CONFLICT_RETRIES => {
                drop(staged);
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

fn format_gate_line(cand: &RecallCandidate) -> String {
    let title = compact_snippet(&cand.hit.title, 90);
    let body = compact_snippet(&cand.hit.body, 140);
    match cand.hit.source {
        HitSource::Item => {
            let status_suffix = match cand.hit.anchor_status {
                None | Some(AnchorStatus::Missing) => "",
                Some(AnchorStatus::Current) => " · CURRENT",
                Some(AnchorStatus::Drifted) => " · DRIFTED — re-check before trusting",
                Some(AnchorStatus::Unknown) => " · UNKNOWN",
            };
            let slice_hint = cand
                .hit
                .source_ids
                .first()
                .map(|s| format!("; slice {s}"))
                .unwrap_or_default();
            if body.is_empty() {
                format!(
                    "[RECALL · {}{}] {}: {}{}",
                    cand.hit.id, status_suffix, cand.hit.kind, title, slice_hint
                )
            } else {
                format!(
                    "[RECALL · {}{}] {}: {} ({}{})",
                    cand.hit.id, status_suffix, cand.hit.kind, title, body, slice_hint
                )
            }
        }
        HitSource::Event => {
            if body.is_empty() {
                format!(
                    "[RECALL · {}] {}: {} (slice {})",
                    cand.hit.id, cand.hit.kind, title, cand.hit.id
                )
            } else {
                format!(
                    "[RECALL · {}] {}: {} — {} (slice {})",
                    cand.hit.id, cand.hit.kind, title, body, cand.hit.id
                )
            }
        }
    }
}

#[cfg(test)]
mod tests;
