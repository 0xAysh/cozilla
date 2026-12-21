#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

fn mk_candidate(
    id: &str,
    score: f64,
    has_exact_entity_hit: bool,
    pinned: bool,
    token_cost: u32,
    byte_cost: Option<u32>,
) -> TraceCandidateSummary {
    TraceCandidateSummary {
        id: id.to_owned(),
        source: HitSource::Item,
        score,
        raw_bm25: -2.0,
        bm25_norm: 0.33,
        entity_boost: if has_exact_entity_hit { 0.35 } else { 0.0 },
        scope_bonus: 0.15,
        kind_bonus: 0.10,
        trust_mult: 1.0,
        anchor_mult: 1.0,
        scope_depth: 0,
        anchor_status: None,
        has_exact_entity_hit,
        token_cost,
        byte_cost,
        root_id: id.to_owned(),
        citation_tokens: Vec::new(),
        pinned,
    }
}

fn mk_payload(
    candidates: Vec<TraceCandidateSummary>,
    pairwise_jaccard: Vec<f64>,
    card_overhead_tokens: u32,
    card_overhead_bytes: Option<u32>,
) -> GateCandidatesPayload {
    GateCandidatesPayload {
        candidates,
        pairwise_jaccard,
        card_overhead_tokens,
        card_overhead_bytes,
        decision_reason: None,
        trigger_candidate_id: None,
        zone1_recompiled: None,
        zone1_critical_invalidation: None,
        erasure_affected: false,
    }
}

#[test]
fn evaluate_gate_policy_covers_all_eight_decision_reasons() {
    let default_policy = GatePolicy::default();

    // 1. DisabledByPolicy
    let disabled_policy = GatePolicy {
        max_hits_in_card: 0,
        ..default_policy.clone()
    };
    let p_one = mk_payload(
        vec![mk_candidate("c0", 0.90, true, false, 20, Some(80))],
        Vec::new(),
        15,
        Some(60),
    );
    let ev = evaluate_gate_policy(&p_one, &disabled_policy);
    assert!(!ev.gate_fired);
    assert_eq!(ev.decision_reason, GateDecisionReason::DisabledByPolicy);
    assert_eq!(ev.trigger_candidate_id, None);
    assert!(ev.emitted_indices.is_empty());
    assert_eq!(ev.injected_tokens, 0);

    // 2. NoCandidates (empty)
    let p_empty = mk_payload(Vec::new(), Vec::new(), 15, Some(60));
    let ev = evaluate_gate_policy(&p_empty, &default_policy);
    assert!(!ev.gate_fired);
    assert_eq!(ev.decision_reason, GateDecisionReason::NoCandidates);
    assert_eq!(ev.trigger_candidate_id, None);

    // 3. BelowThreshold
    let p_low = mk_payload(
        vec![mk_candidate("c0", 0.40, true, false, 20, Some(80))],
        Vec::new(),
        15,
        Some(60),
    );
    let ev = evaluate_gate_policy(&p_low, &default_policy);
    assert!(!ev.gate_fired);
    assert_eq!(
        ev.decision_reason,
        GateDecisionReason::BelowThreshold {
            top_score: 0.40,
            threshold: default_policy.score_threshold,
        }
    );
    assert_eq!(ev.trigger_candidate_id, None);

    // 4. MarginTooSmall (unrelated pair Jaccard 0.10 < 0.30, margin 0.05 < 0.10)
    let p_margin_small = mk_payload(
        vec![
            mk_candidate("c0", 0.65, false, false, 20, Some(80)),
            mk_candidate("c1", 0.60, false, false, 20, Some(80)),
        ],
        vec![0.10],
        15,
        Some(60),
    );
    let ev = evaluate_gate_policy(&p_margin_small, &default_policy);
    assert!(!ev.gate_fired);
    assert!(matches!(
        ev.decision_reason,
        GateDecisionReason::MarginTooSmall {
            top_score,
            second_unrelated_score,
            margin,
            margin_threshold,
        } if (top_score - 0.65).abs() < 1e-12
            && (second_unrelated_score - 0.60).abs() < 1e-12
            && (margin - 0.05).abs() < 1e-12
            && (margin_threshold - default_policy.margin_threshold).abs() < 1e-12
    ));
    assert_eq!(ev.trigger_candidate_id, None);

    // 5. TokenBudgetExceeded (firing rule passes, cap too small -> preserves trigger_candidate_id)
    let tiny_cap = GatePolicy {
        max_card_tokens: 20,
        ..default_policy.clone()
    };
    let ev = evaluate_gate_policy(&p_one, &tiny_cap);
    assert!(!ev.gate_fired);
    assert_eq!(
        ev.decision_reason,
        GateDecisionReason::TokenBudgetExceeded {
            max_card_tokens: 20,
        }
    );
    assert_eq!(ev.trigger_candidate_id.as_deref(), Some("c0"));
    assert!(ev.emitted_indices.is_empty());
    assert_eq!(ev.injected_tokens, 0);

    // 6. FiredExactEntity (fires even with close unrelated candidate)
    let p_exact = mk_payload(
        vec![
            mk_candidate("c0", 0.65, true, false, 20, Some(80)),
            mk_candidate("c1", 0.64, false, false, 20, Some(80)),
        ],
        vec![0.05],
        15,
        Some(60),
    );
    let ev = evaluate_gate_policy(&p_exact, &default_policy);
    assert!(ev.gate_fired);
    assert_eq!(
        ev.decision_reason,
        GateDecisionReason::FiredExactEntity {
            top_score: 0.65,
            threshold: default_policy.score_threshold,
        }
    );
    assert_eq!(ev.trigger_candidate_id.as_deref(), Some("c0"));
    assert_eq!(ev.emitted_indices, vec![0, 1]);
    assert_eq!(ev.injected_tokens, (60u32 + 80 + 80).div_ceil(4));

    // 7a. FiredUncontested (single eligible candidate)
    let p_single = mk_payload(
        vec![mk_candidate("c0", 0.70, false, false, 20, Some(80))],
        Vec::new(),
        15,
        Some(60),
    );
    let ev = evaluate_gate_policy(&p_single, &default_policy);
    assert!(ev.gate_fired);
    assert_eq!(
        ev.decision_reason,
        GateDecisionReason::FiredUncontested {
            top_score: 0.70,
            threshold: default_policy.score_threshold,
        }
    );
    assert_eq!(ev.emitted_indices, vec![0]);

    // 7b. FiredUncontested (all other candidates have Jaccard >= 0.30, so no unrelated competitor)
    let p_related = mk_payload(
        vec![
            mk_candidate("c0", 0.70, false, false, 20, Some(80)),
            mk_candidate("c1", 0.69, false, false, 20, Some(80)),
        ],
        vec![0.45],
        15,
        Some(60),
    );
    let ev = evaluate_gate_policy(&p_related, &default_policy);
    assert!(ev.gate_fired);
    assert_eq!(
        ev.decision_reason,
        GateDecisionReason::FiredUncontested {
            top_score: 0.70,
            threshold: default_policy.score_threshold,
        }
    );

    // 8. FiredMarginCleared (unrelated pair Jaccard 0.10 < 0.30, margin 0.20 >= 0.10)
    let p_margin_ok = mk_payload(
        vec![
            mk_candidate("c0", 0.80, false, false, 20, Some(80)),
            mk_candidate("c1", 0.60, false, false, 20, Some(80)),
        ],
        vec![0.10],
        15,
        Some(60),
    );
    let ev = evaluate_gate_policy(&p_margin_ok, &default_policy);
    assert!(ev.gate_fired);
    assert!(matches!(
        ev.decision_reason,
        GateDecisionReason::FiredMarginCleared {
            top_score,
            second_unrelated_score,
            margin,
            margin_threshold,
        } if (top_score - 0.80).abs() < 1e-12
            && (second_unrelated_score - 0.60).abs() < 1e-12
            && (margin - 0.20).abs() < 1e-12
            && (margin_threshold - default_policy.margin_threshold).abs() < 1e-12
    ));
    assert_eq!(ev.emitted_indices, vec![0, 1]);
}

#[test]
fn evaluate_gate_policy_legacy_token_packing_and_pinned_filtering() {
    let policy = GatePolicy::default();

    // Legacy payload without byte_cost or card_overhead_bytes; card_overhead_tokens == 0 falls back to 16,
    // and candidate token_cost == 0 falls back to 1.
    let legacy_zero_overhead = mk_payload(
        vec![
            mk_candidate("c0", 0.80, true, false, 0, None),
            mk_candidate("c1", 0.70, false, false, 25, None),
        ],
        vec![0.10],
        0,
        None,
    );
    let ev = evaluate_gate_policy(&legacy_zero_overhead, &policy);
    assert!(ev.gate_fired);
    assert_eq!(ev.emitted_indices, vec![0, 1]);
    assert_eq!(ev.injected_tokens, 16 + 1 + 25);

    // Legacy payload with explicit card_overhead_tokens > 0.
    let legacy_explicit = mk_payload(
        vec![mk_candidate("c0", 0.80, true, false, 30, None)],
        Vec::new(),
        12,
        None,
    );
    let ev = evaluate_gate_policy(&legacy_explicit, &policy);
    assert!(ev.gate_fired);
    assert_eq!(ev.injected_tokens, 12 + 30);

    // Pinned top candidate is skipped; second candidate becomes trigger and emitted_indices preserves original index 1.
    let pinned_first = mk_payload(
        vec![
            mk_candidate("pin_top", 0.99, true, true, 20, Some(80)),
            mk_candidate("unpinned_1", 0.80, false, false, 20, Some(80)),
            mk_candidate("unpinned_2", 0.55, false, false, 20, Some(80)),
        ],
        vec![0.90, 0.90, 0.10],
        15,
        Some(60),
    );
    let ev = evaluate_gate_policy(&pinned_first, &policy);
    assert!(ev.gate_fired);
    assert_eq!(ev.trigger_candidate_id.as_deref(), Some("unpinned_1"));
    assert_eq!(ev.emitted_indices, vec![1, 2]);
    assert!(matches!(
        ev.decision_reason,
        GateDecisionReason::FiredMarginCleared { .. }
    ));

    // All candidates pinned -> NoCandidates.
    let all_pinned = mk_payload(
        vec![mk_candidate("pin_only", 0.99, true, true, 20, Some(80))],
        Vec::new(),
        15,
        Some(60),
    );
    let ev = evaluate_gate_policy(&all_pinned, &policy);
    assert!(!ev.gate_fired);
    assert_eq!(ev.decision_reason, GateDecisionReason::NoCandidates);

    // Missing-anchored top candidate is ineligible (defense-in-depth): skipped so next valid wins.
    let mut missing_top = mk_candidate("missing_top", 0.99, true, false, 20, Some(80));
    missing_top.anchor_status = Some(AnchorStatus::Missing);
    missing_top.anchor_mult = 0.0;
    let missing_first = mk_payload(
        vec![
            missing_top,
            mk_candidate("valid_1", 0.80, false, false, 20, Some(80)),
        ],
        vec![0.10],
        15,
        Some(60),
    );
    let ev = evaluate_gate_policy(&missing_first, &policy);
    assert!(ev.gate_fired);
    assert_eq!(ev.trigger_candidate_id.as_deref(), Some("valid_1"));
    assert_eq!(ev.emitted_indices, vec![1]);
}

// ------------------------------------------------------------------------------------------
// RT-36 / RT-40: prepare -> commit races through the real Kernel.
// ------------------------------------------------------------------------------------------

use cz_core::{
    AuthorId, ChannelName, EnsureScopeRequest, ForgetMode, HumanApproval, ItemId, RequestContext,
    SaveItemRequest, ScopeChainRequest, ScopeId, SearchRequest, SessionId, TombstoneTarget,
    TraceOpKind, TraceRecord,
};
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use serde_json::json;
use tempfile::TempDir;

use crate::policy::coding_kernel_config;

type SimKernel = Kernel<SimClock, SimWorkspaceFs, SimEntropy>;

const SCOPE: &str = "ws:race";
const PROMPT: &str = "How should fooTokenGuard handle src/guard.rs?";

fn open_kernel() -> (TempDir, SimKernel) {
    let dir = TempDir::new().unwrap();
    let kernel = Kernel::open(
        coding_kernel_config(dir.path().join("store.db")),
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::new(0x00C0_D1E6),
    )
    .unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: ScopeId::parse(SCOPE).unwrap(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    (dir, kernel)
}

fn ctx(session: &str) -> RequestContext {
    RequestContext::new(
        Some(SessionId::parse(session).unwrap()),
        AuthorId::parse("alice:human").unwrap(),
        ChannelName::parse("cli").unwrap(),
        ScopeChainRequest::single(ScopeId::parse(SCOPE).unwrap()),
        None,
    )
}

fn approval() -> HumanApproval {
    HumanApproval::from_explicit_human(AuthorId::parse("alice:human").unwrap(), "race").unwrap()
}

fn save(
    kernel: &SimKernel,
    kind: &str,
    title: &str,
    body: &str,
    tags: &str,
    pinned: bool,
    supersedes: Option<ItemId>,
) -> ItemId {
    kernel.clock().advance_ms(2);
    kernel
        .save_item(SaveItemRequest {
            ctx: ctx("sess_seed"),
            scope: ScopeId::parse(SCOPE).unwrap(),
            kind: kind.to_owned(),
            title: title.to_owned(),
            body: body.to_owned(),
            tags: tags.to_owned(),
            pinned,
            supersedes_id: supersedes,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors: Vec::new(),
            meta: json!({}),
            approval: Some(approval()),
            valid_from: None,
            valid_to: None,
        })
        .unwrap()
        .item
        .id
}

/// `it_top` wins the Gate; `it_second` is a weaker eligible hit.
fn seed_candidates(kernel: &SimKernel) -> (ItemId, ItemId) {
    let top = save(
        kernel,
        "anti_pattern",
        "Never bypass fooTokenGuard in src/guard.rs",
        "fooTokenGuard must validate every token before src/guard.rs forwards it.",
        "fooTokenGuard src/guard.rs",
        false,
        None,
    );
    let second = save(
        kernel,
        "fact",
        "fooTokenGuard rotation cadence",
        "Keys behind fooTokenGuard rotate weekly.",
        "fooTokenGuard",
        false,
        None,
    );
    (top, second)
}

fn gate_req(session: &str, turn_id: &str) -> GateRequest {
    GateRequest {
        ctx: ctx(session),
        scope_chain: ScopeChainRequest::single(ScopeId::parse(SCOPE).unwrap()),
        prompt: PROMPT.to_owned(),
        open_files: Vec::new(),
        active_resources: Vec::new(),
        force_cold_refresh: false,
        turn_id: Some(turn_id.to_owned()),
        turn_cursor: None,
        external_candidates: Vec::new(),
    }
}

fn gate_traces(kernel: &SimKernel) -> Vec<TraceRecord> {
    kernel
        .list_traces_filtered(1000, None, Some(TraceOpKind::Gate))
        .unwrap()
}

fn candidate_ids(req: &CommitRecallRequest) -> Vec<&str> {
    req.candidates_payload
        .candidates
        .iter()
        .map(|c| c.id.as_str())
        .collect()
}

#[derive(Clone, Copy, Debug)]
enum Race {
    Hide,
    Purge,
    Quarantine,
    Supersede,
}

fn race(kernel: &SimKernel, kind: Race, target: &ItemId) {
    match kind {
        Race::Hide | Race::Purge => {
            let mode = if matches!(kind, Race::Hide) {
                ForgetMode::Hide
            } else {
                ForgetMode::Purge
            };
            kernel
                .forget(
                    TombstoneTarget::Item(target.clone()),
                    mode,
                    "race",
                    approval(),
                )
                .unwrap();
        }
        Race::Quarantine => {
            kernel.quarantine_item(target, "race").unwrap();
        }
        Race::Supersede => {
            save(
                kernel,
                "fact",
                "Replacement guidance for the token guard",
                "Use the new gateway checks.",
                "",
                false,
                Some(target.clone()),
            );
        }
    }
}

#[test]
fn rt36_concurrent_visibility_change_racing_gate_commit_rebuilds_and_renders_only_allowed() {
    for kind in [Race::Hide, Race::Purge, Race::Quarantine, Race::Supersede] {
        let (_dir, kernel) = open_kernel();
        let (top, _second) = seed_candidates(&kernel);
        let policy = GatePolicy::default();
        let mut attempts = Vec::new();
        let resp = run_gate_with_hooks(
            &kernel,
            &policy,
            &gate_req("sess_race", "turn_race"),
            |attempt, req| {
                attempts.push(attempt);
                if attempt == 0 {
                    assert!(
                        req.emitted_ids.contains(&top.as_str().to_owned()),
                        "{kind:?}: attempt 0 must stage it_top for emission"
                    );
                    race(&kernel, kind, &top);
                } else {
                    assert!(
                        !candidate_ids(req).contains(&top.as_str()),
                        "{kind:?}: the re-plan must come from fresh reads"
                    );
                }
                None
            },
        )
        .unwrap();

        assert_eq!(
            attempts,
            vec![0, 1],
            "{kind:?}: one conflict then a clean commit"
        );
        assert!(resp.trace_id.is_some(), "{kind:?}");
        assert_eq!(resp.turn_id.as_deref(), Some("turn_race"));
        assert!(
            !resp.emitted_ids.contains(&top.as_str().to_owned()),
            "{kind:?}"
        );
        assert!(
            !resp
                .zone2_xml
                .as_deref()
                .unwrap_or_default()
                .contains(top.as_str()),
            "{kind:?}"
        );
        let traces = gate_traces(&kernel);
        assert_eq!(traces.len(), 1, "{kind:?}: no orphaned attempt-0 trace");
        let trace = &traces[0];
        assert_eq!(Some(&trace.trace_id), resp.trace_id.as_ref());
        assert_eq!(trace.emitted_ids, resp.emitted_ids);
        assert!(!trace.emitted_ids.contains(&top.as_str().to_owned()));
        let payload = trace.gate_payload().unwrap();
        assert!(payload.candidates.iter().all(|c| c.id != top.as_str()));
        assert!(
            !payload.erasure_affected,
            "{kind:?}: no post-hoc compaction"
        );
    }
}

#[test]
fn rt36_concurrent_pin_invalidation_racing_gate_commit_recompiles_zone1() {
    let (_dir, kernel) = open_kernel();
    let pin_a = save(
        &kernel,
        "rule",
        "Pinned rule alpha",
        "Alpha body.",
        "alpha",
        true,
        None,
    );
    let pin_b = save(
        &kernel,
        "rule",
        "Pinned rule beta",
        "Beta body.",
        "beta",
        true,
        None,
    );
    seed_candidates(&kernel);
    let policy = GatePolicy::default();

    // Warm Zone 1 with both pins.
    let warm = run_gate(&kernel, &policy, &gate_req("sess_pin", "turn_warm")).unwrap();
    let warm_zone1 = warm.zone1.unwrap();
    assert_eq!(warm_zone1.pinned_ids.len(), 2);

    let mut attempts = Vec::new();
    let resp = run_gate_with_hooks(
        &kernel,
        &policy,
        &gate_req("sess_pin", "turn_race"),
        |attempt, req| {
            attempts.push(attempt);
            if attempt == 0 {
                assert!(req.zone1_update.is_none(), "attempt 0 is a warm turn");
                assert!(req.rendered_pin_ids.contains(&pin_a));
                kernel
                    .forget(
                        TombstoneTarget::Item(pin_a.clone()),
                        ForgetMode::Hide,
                        "race",
                        approval(),
                    )
                    .unwrap();
            } else {
                let update = req.zone1_update.as_ref().unwrap();
                assert_eq!(update.pinned_ids, vec![pin_b.clone()]);
            }
            None
        },
    )
    .unwrap();

    assert_eq!(attempts, vec![0, 1]);
    let zone1 = resp.zone1.unwrap();
    assert!(zone1.recompiled && zone1.critical_invalidation);
    assert_eq!(zone1.pinned_ids, vec![pin_b.clone()]);
    assert!(!zone1.toc_markdown.contains(pin_a.as_str()));
    assert!(zone1.toc_markdown.contains(pin_b.as_str()));
    let status = kernel
        .inspect_zone1_state(
            &ctx("sess_pin"),
            &ScopeChainRequest::single(ScopeId::parse(SCOPE).unwrap()),
        )
        .unwrap();
    let persisted = status.warm.unwrap();
    assert_eq!(persisted.pinned_ids, vec![pin_b]);
    assert_eq!(persisted.zone1_hash, zone1.zone1_hash);
    assert_eq!(gate_traces(&kernel).len(), 2);
}

#[test]
fn rt40_render_only_allowed_never_renders_rejected_snapshot() {
    let policy = GatePolicy::default();

    // (a) Persistent conflict: every attempt rejected -> Err(Conflict), nothing rendered or stored.
    {
        let (_dir, kernel) = open_kernel();
        let (top, _) = seed_candidates(&kernel);
        let mut attempts = Vec::new();
        let err = run_gate_with_hooks(
            &kernel,
            &policy,
            &gate_req("sess_a", "turn_a"),
            |attempt, _| {
                attempts.push(attempt);
                if attempt == 0 {
                    race(&kernel, Race::Hide, &top);
                }
                Some(KernelError::Conflict("injected".to_owned()))
            },
        )
        .unwrap_err();
        assert!(matches!(err, KernelError::Conflict(_)), "{err:?}");
        assert_eq!(attempts, vec![0, 1, 2, 3], "at most 3 retries");
        assert!(gate_traces(&kernel).is_empty());
        assert!(
            kernel
                .get_turn(&SessionId::parse("sess_a").unwrap(), Some("turn_a"))
                .unwrap()
                .is_none()
        );
    }

    // (b) Real conflict on attempt 0, Busy on attempt 1 -> v3 fallback render of the FRESH
    // snapshot (no trace, no turn), never the rejected one.
    {
        let (_dir, kernel) = open_kernel();
        let (top, _) = seed_candidates(&kernel);
        let mut attempts = Vec::new();
        let resp = run_gate_with_hooks(
            &kernel,
            &policy,
            &gate_req("sess_b", "turn_b"),
            |attempt, req| {
                attempts.push(attempt);
                if attempt == 0 {
                    race(&kernel, Race::Hide, &top);
                    None
                } else {
                    assert!(!candidate_ids(req).contains(&top.as_str()));
                    Some(KernelError::Busy("injected".to_owned()))
                }
            },
        )
        .unwrap();
        assert_eq!(attempts, vec![0, 1]);
        assert_eq!(resp.trace_id, None);
        assert_eq!(resp.turn_id, None);
        assert!(!resp.emitted_ids.contains(&top.as_str().to_owned()));
        assert!(
            !resp
                .zone2_xml
                .as_deref()
                .unwrap_or_default()
                .contains(top.as_str())
        );
        assert!(gate_traces(&kernel).is_empty());
    }

    // (c) Any other commit error propagates with nothing rendered.
    {
        let (_dir, kernel) = open_kernel();
        seed_candidates(&kernel);
        let err = run_gate_with_hooks(&kernel, &policy, &gate_req("sess_c", "turn_c"), |_, _| {
            Some(KernelError::Storage("injected_ledger_failure".to_owned()))
        })
        .unwrap_err();
        assert!(matches!(err, KernelError::Storage(_)), "{err:?}");
        assert!(gate_traces(&kernel).is_empty());
    }
}

#[test]
fn busy_without_race_renders_the_same_card_as_a_committed_turn() {
    let policy = GatePolicy::default();
    let (_dir_a, kernel_a) = open_kernel();
    seed_candidates(&kernel_a);
    let committed = run_gate(&kernel_a, &policy, &gate_req("sess_x", "turn_x")).unwrap();

    let (_dir_b, kernel_b) = open_kernel();
    seed_candidates(&kernel_b);
    let busy = run_gate_with_hooks(&kernel_b, &policy, &gate_req("sess_x", "turn_x"), |_, _| {
        Some(KernelError::Busy("injected".to_owned()))
    })
    .unwrap();

    assert!(committed.gate_fired);
    assert_eq!(busy.zone2_xml, committed.zone2_xml);
    assert_eq!(busy.emitted_ids, committed.emitted_ids);
    assert_eq!(busy.injected_tokens, committed.injected_tokens);
    assert_eq!(busy.zone1, committed.zone1);
    assert_eq!((busy.trace_id, busy.turn_id), (None, None));
}

// ------------------------------------------------------------------------------------------
// RT-36: a concurrent MCP read Trace between prepare and commit is not a conflict.
// ------------------------------------------------------------------------------------------

/// MCP-path read for `session`: appends a Search Trace to the Session's turn ledger.
fn mcp_search(kernel: &SimKernel, session: &str) {
    kernel
        .search(SearchRequest {
            ctx: ctx(session),
            scope_chain: ScopeChainRequest::single(ScopeId::parse(SCOPE).unwrap()),
            query: "fooTokenGuard".to_owned(),
            kind: None,
            limit: 5,
            include_events: true,
            include_items: true,
            verify_anchors: false,
            since: None,
            until: None,
            sort_by: cz_core::SearchSortOrder::Relevance,
            mmr_mode: cz_core::MmrMode::Auto,
            compact: true,
            external_candidates: Vec::new(),
            as_of: None,
            include_historical: false,
            expand_links: true,
        })
        .unwrap();
}

fn search_trace_ids(kernel: &SimKernel) -> Vec<TraceId> {
    kernel
        .list_traces_filtered(1000, None, Some(TraceOpKind::Search))
        .unwrap()
        .into_iter()
        .map(|t| t.trace_id)
        .collect()
}

fn turn_traces(kernel: &SimKernel, session: &str, turn_id: &str) -> Vec<TraceId> {
    kernel
        .get_turn(&SessionId::parse(session).unwrap(), Some(turn_id))
        .unwrap()
        .expect("turn must exist")
        .trace_ids
}

/// Run the Gate with a same-Session MCP search on attempt 0; assert no replan and a clean commit.
fn gate_with_racing_search(
    kernel: &SimKernel,
    session: &str,
    turn_id: Option<&str>,
) -> GateResponse {
    let mut req = gate_req(session, "unused");
    req.turn_id = turn_id.map(str::to_owned);
    let mut attempts = Vec::new();
    let resp = run_gate_with_hooks(kernel, &GatePolicy::default(), &req, |attempt, staged| {
        attempts.push(attempt);
        if attempt == 0 {
            assert!(!staged.emitted_ids.is_empty(), "the Gate must stage a card");
            mcp_search(kernel, session);
        }
        None
    })
    .unwrap();
    assert_eq!(
        attempts,
        vec![0],
        "an MCP Trace is not a visibility change: no Conflict, no replan"
    );
    assert!(resp.gate_fired);
    assert!(resp.trace_id.is_some());
    resp
}

#[test]
fn rt36_concurrent_mcp_trace_between_prepare_and_commit_causes_no_spurious_conflict() {
    // (a) Explicit turn_id, no prior turn: the search starts its own `turn_<search>` row and the
    // Gate's `start_session_turn` then adds a distinct `(session, turn_race)` row.
    {
        let (_dir, kernel) = open_kernel();
        seed_candidates(&kernel);
        let resp = gate_with_racing_search(&kernel, "sess_mcp", Some("turn_race"));
        let gate_trace = resp.trace_id.unwrap();
        assert_eq!(resp.turn_id.as_deref(), Some("turn_race"));

        let searches = search_trace_ids(&kernel);
        assert_eq!(searches.len(), 1);
        let search_turn = format!("turn_{}", searches[0].as_str());
        assert_eq!(
            turn_traces(&kernel, "sess_mcp", &search_turn),
            searches,
            "the MCP read opened its own unfinalized turn"
        );
        assert_eq!(
            turn_traces(&kernel, "sess_mcp", "turn_race"),
            vec![gate_trace],
            "the Gate turn holds only the Gate trace"
        );
        // The Gate turn is the Session's newest unfinalized turn.
        let newest = kernel
            .get_turn(&SessionId::parse("sess_mcp").unwrap(), None)
            .unwrap()
            .unwrap();
        assert_eq!(newest.turn_id, "turn_race");
        assert!(!newest.finalized);
        assert_eq!(gate_traces(&kernel).len(), 1);
    }

    // (b) No explicit turn_id: the Kernel names the turn `turn_<gate trace id>`.
    {
        let (_dir, kernel) = open_kernel();
        seed_candidates(&kernel);
        let resp = gate_with_racing_search(&kernel, "sess_mcp", None);
        let gate_trace = resp.trace_id.unwrap();
        assert_eq!(
            resp.turn_id.as_deref(),
            Some(format!("turn_{}", gate_trace.as_str()).as_str())
        );
        assert_eq!(
            turn_traces(&kernel, "sess_mcp", resp.turn_id.as_deref().unwrap()),
            vec![gate_trace]
        );
        assert_eq!(search_trace_ids(&kernel).len(), 1);
    }

    // (c) An earlier unfinalized turn exists: the racing read appends to it (deduped, in order);
    // the new Gate turn is a separate row.
    {
        let (_dir, kernel) = open_kernel();
        seed_candidates(&kernel);
        let prev = run_gate(
            &kernel,
            &GatePolicy::default(),
            &gate_req("sess_mcp", "turn_prev"),
        )
        .unwrap();
        let prev_trace = prev.trace_id.unwrap();
        let resp = gate_with_racing_search(&kernel, "sess_mcp", Some("turn_race"));
        let searches = search_trace_ids(&kernel);
        assert_eq!(searches.len(), 1);
        assert_eq!(
            turn_traces(&kernel, "sess_mcp", "turn_prev"),
            vec![prev_trace, searches[0].clone()]
        );
        assert_eq!(
            turn_traces(&kernel, "sess_mcp", "turn_race"),
            vec![resp.trace_id.unwrap()]
        );
    }

    // (d) Re-running the SAME (session, turn_id): v3 `start_session_turn` replaces the row's
    // trace list, so the racing read's append is overwritten by the retried Gate's trace.
    {
        let (_dir, kernel) = open_kernel();
        seed_candidates(&kernel);
        run_gate(
            &kernel,
            &GatePolicy::default(),
            &gate_req("sess_mcp", "turn_race"),
        )
        .unwrap();
        let resp = gate_with_racing_search(&kernel, "sess_mcp", Some("turn_race"));
        assert_eq!(
            turn_traces(&kernel, "sess_mcp", "turn_race"),
            vec![resp.trace_id.unwrap()]
        );
        assert_eq!(search_trace_ids(&kernel).len(), 1, "the Trace row survives");
        assert_eq!(gate_traces(&kernel).len(), 2);
    }
}
