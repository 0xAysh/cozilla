#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use cz_coding::{
    CodingHarness, GatePolicy, GateRequest, ReplayRequest, Zone1Request, coding_kernel_config,
};
use cz_core::{
    AuthorId, ChannelName, EnsureScopeRequest, ForgetMode, GateCandidatesPayload,
    GateDecisionReason, Kernel, RequestContext, SaveItemRequest, ScopeChainRequest, ScopeId,
    TombstoneTarget, TraceFeedback,
};
use cz_testkit::kernel_fixtures::{SimKernel, approval, chain, ctx, temp_sim_kernel};
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use serde_json::json;
use tempfile::TempDir;

fn open_test_kernel() -> (TempDir, SimKernel) {
    temp_sim_kernel(coding_kernel_config)
}

fn ctx_for(scope: &str, sid: &str) -> RequestContext {
    ctx(Some(sid), chain(scope, &[]))
}

#[test]
fn rt_29_warm_zone1_pull_verified_pin_invalidation_on_forget_and_purge() {
    let (_dir, kernel) = open_test_kernel();
    let scope = ScopeId::parse("repo:rt29").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();

    let ctx = ctx_for("repo:rt29", "sess_rt29");

    let pin_a = kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: scope.clone(),
            kind: "rule".to_owned(),
            title: "PIN_ALPHA_INVARIANT".to_owned(),
            body: "Alpha rule stays".to_owned(),
            tags: "alpha".to_owned(),
            pinned: true,
            supersedes_id: None,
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
        .unwrap();
    let pin_b = kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: scope.clone(),
            kind: "rule".to_owned(),
            title: "PIN_BETA_TO_FORGET".to_owned(),
            body: "Beta rule will be forgotten".to_owned(),
            tags: "beta".to_owned(),
            pinned: true,
            supersedes_id: None,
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
        .unwrap();

    // First Gate compiles Zone 1 with both pins.
    let g1 = CodingHarness::with_default_policy(&kernel)
        .unwrap()
        .run_gate(GateRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            prompt: "hello".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
            turn_id: None,
            turn_cursor: None,
            external_candidates: Vec::new(),
        })
        .unwrap();
    let z1 = g1.zone1.expect("first turn must compile Zone 1");
    assert!(z1.toc_markdown.contains("PIN_ALPHA_INVARIANT"));
    assert!(z1.toc_markdown.contains("PIN_BETA_TO_FORGET"));

    // Second turn stays warm (recompiled == false, zone1 == None).
    let g2 = CodingHarness::with_default_policy(&kernel)
        .unwrap()
        .run_gate(GateRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            prompt: "still warm".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
            turn_id: None,
            turn_cursor: None,
            external_candidates: Vec::new(),
        })
        .unwrap();
    assert!(g2.zone1.is_none());

    // Operator forgets pin_b while Zone 1 is warm!
    kernel
        .forget(
            TombstoneTarget::Item(pin_b.item.id),
            ForgetMode::Hide,
            "obsolete pin",
            approval(),
        )
        .unwrap();

    // Next turn MUST detect missing pin via zone1_pinned_ids_json and immediately recompile!
    let g3 = CodingHarness::with_default_policy(&kernel)
        .unwrap()
        .run_gate(GateRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            prompt: "turn after forget".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
            turn_id: None,
            turn_cursor: None,
            external_candidates: Vec::new(),
        })
        .unwrap();
    let z1_recompiled = g3
        .zone1
        .expect("RT-29: forgetting a rendered pin MUST force immediate Zone 1 recompile");
    assert!(z1_recompiled.recompiled);
    assert!(z1_recompiled.critical_invalidation);
    assert!(z1_recompiled.toc_markdown.contains("PIN_ALPHA_INVARIANT"));
    assert!(!z1_recompiled.toc_markdown.contains("PIN_BETA_TO_FORGET"));

    // Also verify quarantine_item triggers immediate warm Zone 1 invalidation for pin_a.
    kernel
        .quarantine_item(&pin_a.item.id, "wrong invariant")
        .unwrap();
    let z1_q = CodingHarness::with_default_policy(&kernel)
        .unwrap()
        .compile_zone1(Zone1Request {
            ctx,
            scope_chain: ScopeChainRequest::single(scope),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(z1_q.recompiled);
    assert!(z1_q.critical_invalidation);
    assert!(!z1_q.toc_markdown.contains("PIN_ALPHA_INVARIANT"));
}

#[test]
fn rt_30_replay_fails_when_tighter_token_cap_drops_cited_id() {
    let (_dir, kernel) = open_test_kernel();
    let scope = ScopeId::parse("repo:rt30").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();

    let ctx = ctx_for("repo:rt30", "sess_rt30");

    // Save two distinct items matching `authRefreshGuard`.
    let item1 = kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: scope.clone(),
            kind: "anti_pattern".to_owned(),
            title: "authRefreshGuard lock ordering in src/auth/lock.ts".to_owned(),
            body: "Acquire session mutex before rotating authRefreshGuard tokens to avoid deadlock in worker threads.".to_owned(),
            tags: "authRefreshGuard src/auth/lock.ts".to_owned(),
            pinned: false,
            supersedes_id: None,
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
        .unwrap();

    let item2 = kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: scope.clone(),
            kind: "fact".to_owned(),
            title: "authRefreshGuard metrics endpoint in src/telemetry/metrics.ts".to_owned(),
            body: "Prometheus counter refresh_guard_retries_total exports retry counts per tenant cluster.".to_owned(),
            tags: "authRefreshGuard src/telemetry/metrics.ts".to_owned(),
            pinned: false,
            supersedes_id: None,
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
        .unwrap();

    let gate = CodingHarness::with_default_policy(&kernel)
        .unwrap()
        .run_gate(GateRequest {
            ctx,
            scope_chain: ScopeChainRequest::single(scope),
            prompt: "Update authRefreshGuard handling".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
            turn_id: None,
            turn_cursor: None,
            external_candidates: Vec::new(),
        })
        .unwrap();
    assert!(gate.gate_fired);
    assert_eq!(
        gate.emitted_ids.len(),
        2,
        "expected both items emitted in baseline card: {:?}",
        gate.emitted_ids
    );
    assert_eq!(gate.emitted_ids[0], item1.item.id.as_str());
    assert_eq!(gate.emitted_ids[1], item2.item.id.as_str());

    // Assistant cites ONLY the second item (item2) in its response!
    let gate_tid = gate.trace_id.as_ref().expect("gate trace_id");
    let outcome = kernel
        .record_turn_outcome(
            gate_tid,
            &format!(
                "I updated the Prometheus counter documented in {} (src/telemetry/metrics.ts).",
                item2.item.id
            ),
        )
        .unwrap();
    assert!(outcome.cited);
    assert_eq!(outcome.cited_ids, vec![item2.item.id.as_str().to_owned()]);

    // Baseline policy replay MUST pass non-regression.
    let base_replay = CodingHarness::with_default_policy(&kernel)
        .unwrap()
        .replay_traces(ReplayRequest::new(50, GatePolicy::default()))
        .unwrap();
    assert!(base_replay.passed_non_regression);
    assert_eq!(base_replay.helped_lost, 0);
    assert_eq!(base_replay.helped_retained, 1);

    // RT-30: Tighter max_card_tokens that STILL fires (keeps item1) but DROPS cited item2 MUST FAIL!
    let tight_policy = GatePolicy {
        max_card_tokens: 85,
        ..GatePolicy::default()
    };
    let tight_replay = CodingHarness::with_default_policy(&kernel)
        .unwrap()
        .replay_traces(ReplayRequest::new(50, tight_policy))
        .unwrap();
    assert_eq!(tight_replay.candidate_fired, 1, "Gate still fired on item1");
    assert!(
        tight_replay.helped_lost >= 1,
        "RT-30: dropping cited item2 must count as helped_lost"
    );
    assert!(tight_replay.dropped_cited_trace_ids.contains(gate_tid));
    assert!(
        !tight_replay.passed_non_regression,
        "RT-30: replay MUST fail non-regression when cited ID is dropped"
    );

    // Verify feedback recording works too.
    kernel
        .record_feedback(gate_tid, TraceFeedback::Helped)
        .unwrap();
    let traced = kernel.get_trace(gate_tid).unwrap();
    assert_eq!(traced.feedback, Some(TraceFeedback::Helped));
    assert_eq!(traced.cited, Some(true));
}

#[test]
fn gate_replay_parity_pin_exclusion_and_scoped_source_ids() {
    let (_dir, kernel) = open_test_kernel();
    let scope = ScopeId::parse("repo:codex").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    let ctx = ctx_for("repo:codex", "sess_codex");

    // Seed an event, attach it as source_id to an item, then forget the event (`STO-09`).
    let ev_rec = kernel
        .ingest(vec![cz_core::IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: cz_core::EpochMs(1_765_000_000_000),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: None,
            entities: String::new(),
            title: "Secret source event".to_owned(),
            body: "Will be forgotten".to_owned(),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap();
    let forgotten_ev = ev_rec[0].event_id.clone().unwrap();

    // Create 15 matching items (> 10 candidates) to prove exact Gate <-> Replay parity (`TRC-03`).
    for i in 0..15 {
        kernel
            .save_item(SaveItemRequest {
                ctx: ctx.clone(),
                scope: scope.clone(),
                kind: if i == 0 { "anti_pattern" } else { "fact" }.to_owned(),
                title: format!("paritySymbolGuard case_{i:02}"),
                body: format!("Distinct behavior details for case_{i:02} in module_{i:02}"),
                tags: "paritySymbolGuard".to_owned(),
                pinned: false,
                supersedes_id: None,
                corrects_id: None,
                source_ids: if i == 0 {
                    vec![forgotten_ev.as_str().to_owned()]
                } else {
                    Vec::new()
                },
                relies_on: Vec::new(),
                root_id: None,
                anchors: Vec::new(),
                meta: json!({}),
                approval: Some(approval()),
                valid_from: None,
                valid_to: None,
            })
            .unwrap();
    }

    // Forget the referenced source event!
    kernel
        .forget(
            TombstoneTarget::Event(forgotten_ev.clone()),
            ForgetMode::Hide,
            "erase source pointer",
            approval(),
        )
        .unwrap();

    // Also add 45 matching PINNED items so SQL-level Pin exclusion is exercised (`GAT-02`).
    for i in 0..45 {
        kernel
            .save_item(SaveItemRequest {
                ctx: ctx.clone(),
                scope: scope.clone(),
                kind: "rule".to_owned(),
                title: format!("Pinned paritySymbolGuard invariant {i:02}"),
                body: "Pinned rule already in Zone 1".to_owned(),
                tags: "paritySymbolGuard".to_owned(),
                pinned: true,
                supersedes_id: None,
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
            .unwrap();
    }

    let g = CodingHarness::with_default_policy(&kernel)
        .unwrap()
        .run_gate(GateRequest {
            ctx,
            scope_chain: ScopeChainRequest::single(scope),
            prompt: "inspect paritySymbolGuard".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
            turn_id: None,
            turn_cursor: None,
            external_candidates: Vec::new(),
        })
        .unwrap();
    assert!(
        g.gate_fired,
        "45 matching pins must not crowd out eligible recall"
    );
    let xml = g.zone2_xml.as_deref().unwrap();
    assert!(
        !xml.contains(forgotten_ev.as_str()),
        "tombstoned source_id must not be rendered in Gate XML"
    );

    // Exact same-policy replay over > 10 candidates MUST have 0 drift!
    let replay = CodingHarness::with_default_policy(&kernel)
        .unwrap()
        .replay_traces(ReplayRequest::new(50, GatePolicy::default()))
        .unwrap();
    assert!(replay.passed_non_regression);
    assert_eq!(replay.unevaluable_traces, 0);
    assert_eq!(replay.token_delta_total, 0);
    assert!(replay.newly_fired_ids.is_empty());
    assert!(replay.newly_silenced_ids.is_empty());
}

#[test]
fn live_vs_replay_parity_for_token_budget_exceeded_and_margin_too_small() {
    // 1. MarginTooSmall parity.
    let dir_margin = TempDir::new().unwrap();
    let margin_policy = GatePolicy {
        score_threshold: 0.25,
        margin_threshold: 0.20,
        ..GatePolicy::default()
    };
    let cfg_margin = coding_kernel_config(dir_margin.path().join("store.db"));
    let kernel_margin = Kernel::open(
        cfg_margin,
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::default(),
    )
    .unwrap();
    let scope_m = ScopeId::parse("repo:margin").unwrap();
    kernel_margin
        .ensure_scope(EnsureScopeRequest {
            id: scope_m.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    let ctx_m = ctx_for("repo:margin", "sess_margin");

    for (title, body, tags) in [
        (
            "Alpha telemetry pipeline overview",
            "Distributed shardbalancer queue metrics collector for region west",
            "alpha",
        ),
        (
            "Beta billing ledger summary",
            "Quarterly shardbalancer invoice settlement verifier for region east",
            "beta",
        ),
    ] {
        kernel_margin
            .save_item(SaveItemRequest {
                ctx: ctx_m.clone(),
                scope: scope_m.clone(),
                kind: "fact".to_owned(),
                title: title.to_owned(),
                body: body.to_owned(),
                tags: tags.to_owned(),
                pinned: false,
                supersedes_id: None,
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
            .unwrap();
    }

    let harness = CodingHarness::new(&kernel_margin, margin_policy.clone()).unwrap();
    let g_margin = harness
        .run_gate(GateRequest {
            ctx: ctx_m,
            scope_chain: ScopeChainRequest::single(scope_m),
            prompt: "shardbalancer".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
            turn_id: None,
            turn_cursor: None,
            external_candidates: Vec::new(),
        })
        .unwrap();
    assert!(!g_margin.gate_fired);
    assert_eq!(g_margin.injected_tokens.0, 0);

    let tr_margin = kernel_margin
        .get_trace(g_margin.trace_id.as_ref().unwrap())
        .unwrap();
    let payload_margin: GateCandidatesPayload =
        serde_json::from_value(tr_margin.candidates_json.unwrap()).unwrap();
    assert!(matches!(
        payload_margin.decision_reason,
        Some(GateDecisionReason::MarginTooSmall { .. })
    ));
    assert_eq!(payload_margin.trigger_candidate_id, None);

    let replay_margin = harness
        .replay_traces(ReplayRequest::new(50, margin_policy))
        .unwrap();
    assert_eq!(replay_margin.unevaluable_traces, 0);
    assert_eq!(replay_margin.token_delta_total, 0);
    assert!(replay_margin.newly_fired_ids.is_empty());
    assert!(replay_margin.newly_silenced_ids.is_empty());
    assert!(replay_margin.passed_non_regression);

    // 2. TokenBudgetExceeded parity.
    let dir_budget = TempDir::new().unwrap();
    let tight_cap_policy = GatePolicy {
        max_card_tokens: 10,
        ..GatePolicy::default()
    };
    let cfg_budget = coding_kernel_config(dir_budget.path().join("store.db"));
    let kernel_budget = Kernel::open(
        cfg_budget,
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::default(),
    )
    .unwrap();
    let scope_b = ScopeId::parse("repo:budget").unwrap();
    kernel_budget
        .ensure_scope(EnsureScopeRequest {
            id: scope_b.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    let ctx_b = ctx_for("repo:budget", "sess_budget");
    let saved_b = kernel_budget
        .save_item(SaveItemRequest {
            ctx: ctx_b.clone(),
            scope: scope_b.clone(),
            kind: "anti_pattern".to_owned(),
            title: "Never bypass budgetOverflowGuard in worker loop".to_owned(),
            body: "Bypassing budgetOverflowGuard causes unbounded memory allocation in background tasks."
                .to_owned(),
            tags: "budgetOverflowGuard".to_owned(),
            pinned: false,
            supersedes_id: None,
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
        .unwrap();

    let harness = CodingHarness::new(&kernel_budget, tight_cap_policy.clone()).unwrap();
    let g_budget = harness
        .run_gate(GateRequest {
            ctx: ctx_b,
            scope_chain: ScopeChainRequest::single(scope_b),
            prompt: "inspect budgetOverflowGuard".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
            turn_id: None,
            turn_cursor: None,
            external_candidates: Vec::new(),
        })
        .unwrap();
    assert!(!g_budget.gate_fired);
    assert_eq!(g_budget.injected_tokens.0, 0);

    let tr_budget = kernel_budget
        .get_trace(g_budget.trace_id.as_ref().unwrap())
        .unwrap();
    let payload_budget: GateCandidatesPayload =
        serde_json::from_value(tr_budget.candidates_json.unwrap()).unwrap();
    assert_eq!(
        payload_budget.decision_reason,
        Some(GateDecisionReason::TokenBudgetExceeded {
            max_card_tokens: 10
        })
    );
    assert_eq!(
        payload_budget.trigger_candidate_id.as_deref(),
        Some(saved_b.item.id.as_str())
    );

    let replay_budget = harness
        .replay_traces(ReplayRequest::new(50, tight_cap_policy))
        .unwrap();
    assert_eq!(replay_budget.unevaluable_traces, 0);
    assert_eq!(replay_budget.token_delta_total, 0);
    assert!(replay_budget.newly_fired_ids.is_empty());
    assert!(replay_budget.newly_silenced_ids.is_empty());
    assert!(replay_budget.passed_non_regression);
}

#[test]
fn legacy_pre_byte_cost_stored_trace_replays_cleanly() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("store.db");
    let kernel = Kernel::open(
        coding_kernel_config(db_path.clone()),
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::default(),
    )
    .unwrap();
    let scope = ScopeId::parse("repo:legacy").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    let ctx = ctx_for("repo:legacy", "sess_legacy");

    kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: scope.clone(),
            kind: "rule".to_owned(),
            title: "Use legacyReplaySymbol with exponential backoff".to_owned(),
            body: "Retries on legacyReplaySymbol must cap at 3 attempts.".to_owned(),
            tags: "legacyReplaySymbol".to_owned(),
            pinned: false,
            supersedes_id: None,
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
        .unwrap();

    let gate = CodingHarness::with_default_policy(&kernel)
        .unwrap()
        .run_gate(GateRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            prompt: "update legacyReplaySymbol".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
            turn_id: None,
            turn_cursor: None,
            external_candidates: Vec::new(),
        })
        .unwrap();
    assert!(gate.gate_fired);

    // Decode the pre-byte-cost wire format and commit it as the newest Trace.
    let mut trace = kernel.get_trace(gate.trace_id.as_ref().unwrap()).unwrap();
    let val = trace.candidates_json.as_mut().unwrap();
    let obj = val.as_object_mut().unwrap();
    obj.remove("card_overhead_bytes");
    for cand in obj.get_mut("candidates").unwrap().as_array_mut().unwrap() {
        cand.as_object_mut().unwrap().remove("byte_cost");
    }
    let legacy = trace.gate_payload().unwrap();
    assert_eq!(legacy.card_overhead_bytes, None);
    assert!(legacy.candidates.iter().all(|c| c.byte_cost.is_none()));
    kernel.clock().advance_ms(1);
    kernel
        .commit_recall(cz_core::CommitRecallRequest {
            ctx,
            scope_chain: ScopeChainRequest::single(scope),
            zone1_update: None,
            rendered_pin_ids: Vec::new(),
            zone1_hash: gate.zone1.unwrap().zone1_hash,
            candidates_payload: legacy,
            emitted_ids: gate.emitted_ids,
            referenced_source_ids: Vec::new(),
            exclude_caller_session_events: true,
            exclude_pinned_items: true,
            gate_fired: gate.gate_fired,
            injected_tokens: gate.injected_tokens,
            turn_id: None,
            turn_cursor: None,
            start_us: 0,
        })
        .unwrap();

    let replay = CodingHarness::with_default_policy(&kernel)
        .unwrap()
        .replay_traces(ReplayRequest::new(1, GatePolicy::default()))
        .unwrap();
    assert_eq!(replay.unevaluable_traces, 0);
    assert_eq!(replay.total_traces, 1);
    assert_eq!(replay.baseline_fired, 1);
    assert_eq!(replay.candidate_fired, 1);
    assert!(replay.newly_fired_ids.is_empty());
    assert!(replay.newly_silenced_ids.is_empty());
}

#[test]
fn replay_rejects_nan_infinite_and_out_of_range_policy_knobs() {
    let (_dir, kernel) = open_test_kernel();

    // NaN threshold must be rejected (never pass everything!).
    for bad_policy in [
        GatePolicy {
            score_threshold: f64::NAN,
            ..GatePolicy::default()
        },
        GatePolicy {
            score_threshold: f64::INFINITY,
            ..GatePolicy::default()
        },
        GatePolicy {
            score_threshold: -0.1,
            ..GatePolicy::default()
        },
        GatePolicy {
            margin_threshold: f64::NAN,
            ..GatePolicy::default()
        },
        GatePolicy {
            margin_threshold: -0.05,
            ..GatePolicy::default()
        },
        GatePolicy {
            mmr_lambda: f64::NAN,
            ..GatePolicy::default()
        },
        GatePolicy {
            mmr_lambda: 1.5,
            ..GatePolicy::default()
        },
        GatePolicy {
            mmr_lambda: -0.2,
            ..GatePolicy::default()
        },
    ] {
        let err = CodingHarness::with_default_policy(&kernel)
            .unwrap()
            .replay_traces(ReplayRequest::new(50, bad_policy.clone()))
            .unwrap_err();
        assert!(
            matches!(err, cz_core::KernelError::InvalidInput(_)),
            "expected InvalidInput for policy {bad_policy:?}, got {err:?}"
        );
    }

    // Live policy is validated at harness construction.
    let open_err = CodingHarness::new(
        &kernel,
        GatePolicy {
            score_threshold: f64::NAN,
            ..GatePolicy::default()
        },
    )
    .err()
    .expect("CodingHarness must reject NaN gate threshold");
    assert!(matches!(open_err, cz_core::KernelError::InvalidInput(_)));
}

#[test]
fn hiding_origin_keeps_visible_descendant_citation_tokens_and_replay_eligibility() {
    let (_dir, kernel) = open_test_kernel();
    let scope = ScopeId::parse("repo:origin-hide").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    let ctx = ctx_for("repo:origin-hide", "sess_origin_hide");

    // 1. Ingest origin Event A.
    let ev = kernel
        .ingest(vec![cz_core::IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: cz_core::EpochMs(1_765_000_000_000),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: None,
            entities: String::new(),
            title: "Origin event".to_owned(),
            body: "Initial observation".to_owned(),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap();
    let origin_ev_id = ev[0].event_id.clone().unwrap();

    // 2. Save descendant Item B whose `root_id` points to origin Event A.
    let item_b = kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: scope.clone(),
            kind: "decision".to_owned(),
            title: "Use descendantCitationToken in src/descendant.rs".to_owned(),
            body: "Always call descendantCitationToken when syncing state.".to_owned(),
            tags: "descendantCitationToken src/descendant.rs".to_owned(),
            pinned: false,
            supersedes_id: None,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: Some(origin_ev_id.as_str().to_owned()),
            anchors: Vec::new(),
            meta: json!({}),
            approval: Some(approval()),
            valid_from: None,
            valid_to: None,
        })
        .unwrap();

    // 3. Hide origin Event A (Item B remains active and visible!).
    kernel
        .forget(
            TombstoneTarget::Event(origin_ev_id),
            ForgetMode::Hide,
            "hide raw origin",
            approval(),
        )
        .unwrap();

    // 4. Search & Gate emit Item B, keep its citation_tokens intact, cite on symbol mention,
    //    and do NOT mark the Gate trace `erasure_affected = true`.
    let search = kernel
        .search(cz_core::SearchRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            query: "descendantCitationToken".to_owned(),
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
    assert_eq!(search.hits.len(), 1);
    assert_eq!(search.hits[0].id, item_b.item.id.as_str());
    let search_outcome = kernel
        .record_turn_outcome(
            &search.trace_id,
            "Called descendantCitationToken in src/descendant.rs.",
        )
        .unwrap();
    assert!(
        search_outcome.cited,
        "hiding origin must not drop citation tokens for visible descendant in search trace"
    );
    assert_eq!(
        search_outcome.cited_ids,
        vec![item_b.item.id.as_str().to_owned()]
    );

    let gate = CodingHarness::with_default_policy(&kernel)
        .unwrap()
        .run_gate(GateRequest {
            ctx,
            scope_chain: ScopeChainRequest::single(scope),
            prompt: "How should we invoke descendantCitationToken?".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
            turn_id: None,
            turn_cursor: None,
            external_candidates: Vec::new(),
        })
        .unwrap();
    assert!(gate.gate_fired);
    let gate_tid = gate.trace_id.as_ref().expect("gate trace_id");
    let gate_trace = kernel.get_trace(gate_tid).unwrap();
    let payload = gate_trace.gate_payload().expect("gate payload");
    assert!(
        !payload.erasure_affected,
        "hiding an origin must not mark a new Gate trace containing a visible descendant as erasure_affected"
    );
    let gate_outcome = kernel
        .record_turn_outcome(gate_tid, "Updated descendantCitationToken handler.")
        .unwrap();
    assert!(gate_outcome.cited);
    assert_eq!(
        gate_outcome.cited_ids,
        vec![item_b.item.id.as_str().to_owned()]
    );

    let rep = CodingHarness::with_default_policy(&kernel)
        .unwrap()
        .replay_traces(ReplayRequest::new(50, GatePolicy::default()))
        .unwrap();
    assert_eq!(rep.erasure_excluded_traces, 0);
    assert!(rep.passed_non_regression);
}
