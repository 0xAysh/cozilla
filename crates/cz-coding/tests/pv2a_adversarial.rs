#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::disallowed_methods
)]

//! PV2-A public-interface adversarial tests for `cz-coding` (`RT-39`, `RT-40`).
//!
//! Deterministic prepare -> commit races (forget / quarantine / supersede of a candidate, forget
//! of a rendered Pin, persistent conflict, Busy fallback) need a seam between Phase A and the
//! commit and live as unit tests in `src/gate.rs`. This file covers what the public interface can
//! reach: `RT-39` turn-ledger parity against captured v3 `Kernel::run_gate` results, and a
//! threaded writer racing the Gate.

mod support;

use std::sync::atomic::{AtomicBool, Ordering};

use cz_coding::{CodingHarness, GateRequest, coding_kernel_config};
use cz_core::{
    FinalizeTurnRequest, ForgetMode, ItemId, Kernel, KernelError, OsClock, OsEntropy,
    OsWorkspaceFs, SaveItemRequest, ScopeId, SearchRequest, SessionId, TombstoneTarget,
    TraceOpKind,
};
use cz_testkit::kernel_fixtures::{
    START_MS, SimKernel, approval, chain, ctx, ensure_scope_ticking, item_request, save_item_after,
};
use serde_json::{Value, json};
use support::{IdNormalizer, Turn, open, run_gate};
use tempfile::TempDir;

const SEED: u64 = 0x5256_3339;

fn save_item(kernel: &SimKernel, scope: &str, kind: &str, title: &str, body: &str, tags: &str) {
    let request = SaveItemRequest {
        kind: kind.to_owned(),
        body: body.to_owned(),
        tags: tags.to_owned(),
        ..item_request(&ctx(Some("sess_seed"), chain(scope, &[])), scope, title)
    };
    save_item_after(kernel, 2, request);
}

fn mcp_search(kernel: &SimKernel, session: &str, scope: &str, query: &str) {
    kernel.clock().advance_ms(2);
    kernel
        .search(SearchRequest {
            ctx: ctx(Some(session), chain(scope, &[])),
            scope_chain: chain(scope, &[]),
            query: query.to_owned(),
            kind: None,
            limit: 4,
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

fn turn(session: &str, scope: &str, turn_id: &str, prompt: &str, cursor: Option<Value>) -> Turn {
    Turn {
        session: Some(session.to_owned()),
        binding: chain(scope, &[]),
        chain: chain(scope, &[]),
        prompt: prompt.to_owned(),
        open_files: Vec::new(),
        force_cold_refresh: false,
        turn_id: Some(turn_id.to_owned()),
        turn_cursor: cursor,
    }
}

/// Ledger + trace-table observation after one step.
fn observe(
    kernel: &SimKernel,
    label: &str,
    response: Option<Value>,
    turns: &[(&str, &str)],
) -> Value {
    let ledger: Vec<Value> = turns
        .iter()
        .map(|(sid, tid)| {
            serde_json::to_value(
                kernel
                    .get_turn(&SessionId::parse(*sid).unwrap(), Some(tid))
                    .unwrap(),
            )
            .unwrap()
        })
        .collect();
    let gate_traces = kernel
        .list_traces_filtered(1000, None, Some(TraceOpKind::Gate))
        .unwrap()
        .len();
    let all_traces = kernel.list_traces(1000, None).unwrap().len();
    json!({
        "step": label,
        "gate_response": response,
        "ledger": ledger,
        "gate_trace_count": gate_traces,
        "trace_count": all_traces,
    })
}

/// RT-39 restart/retry scenario; returns the normalized observation log.
fn rt39_restart_retry() -> Vec<Value> {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("store.db");
    let scope = "repo:restart";
    let keys = [("sess_r", "turn_restart_1")];
    let mut log = Vec::new();

    let kernel = open(&db, START_MS, SEED);
    ensure_scope_ticking(&kernel, scope, None);
    save_item(
        &kernel,
        scope,
        "anti_pattern",
        "Never skip restartGuard in src/restart.rs",
        "restartGuard must replay the journal before accepting writes.",
        "restartGuard src/restart.rs",
    );
    kernel.clock().advance_ms(30_000);
    let t = turn(
        "sess_r",
        scope,
        "turn_restart_1",
        "Where does restartGuard run in src/restart.rs?",
        Some(json!({ "offset": 10 })),
    );
    let first = run_gate(&kernel, &t);
    log.push(observe(&kernel, "first gate", Some(first), &keys));
    mcp_search(&kernel, "sess_r", scope, "restartGuard");
    log.push(observe(&kernel, "mid-turn mcp search", None, &keys));
    drop(kernel);

    // Kernel restart, harness retries the same (session, turn).
    let kernel = open(&db, START_MS + 60_000, SEED + 1);
    let retry = run_gate(&kernel, &t);
    log.push(observe(&kernel, "retry after restart", Some(retry), &keys));
    kernel.clock().advance_ms(2);
    let fin = kernel
        .finalize_turn(FinalizeTurnRequest {
            session_id: SessionId::parse("sess_r").unwrap(),
            turn_id: Some("turn_restart_1".to_owned()),
            assistant_text: "restartGuard replays the journal in src/restart.rs.".to_owned(),
            observed_model: None,
        })
        .unwrap();
    let mut after_fin = observe(&kernel, "finalize", None, &keys);
    after_fin["finalize_receipt"] = serde_json::to_value(&fin).unwrap();
    log.push(after_fin);
    drop(kernel);

    // Restart again and retry the finalized turn.
    let kernel = open(&db, START_MS + 120_000, SEED + 2);
    let late = run_gate(&kernel, &t);
    log.push(observe(
        &kernel,
        "retry after finalize + restart",
        Some(late),
        &keys,
    ));

    let mut norm = IdNormalizer::default();
    log.iter().map(|v| norm.normalize(v)).collect()
}

/// RT-39 cross-session scenario: the same `turn_id` in two Sessions.
fn rt39_cross_session() -> Vec<Value> {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("store.db");
    let scope = "repo:shared";
    let keys = [("sess_a", "shared_turn_1"), ("sess_b", "shared_turn_1")];
    let mut log = Vec::new();

    let kernel = open(&db, START_MS, SEED);
    ensure_scope_ticking(&kernel, scope, None);
    save_item(
        &kernel,
        scope,
        "warning",
        "Bound sharedRetryBudget in src/retry.rs",
        "An unbounded sharedRetryBudget amplifies outages.",
        "sharedRetryBudget src/retry.rs",
    );
    kernel.clock().advance_ms(30_000);
    let prompt = "tune sharedRetryBudget";
    let a = run_gate(
        &kernel,
        &turn(
            "sess_a",
            scope,
            "shared_turn_1",
            prompt,
            Some(json!({ "offset": 1 })),
        ),
    );
    log.push(observe(&kernel, "gate sess_a", Some(a), &keys));
    kernel.clock().advance_ms(2);
    let b = run_gate(
        &kernel,
        &turn(
            "sess_b",
            scope,
            "shared_turn_1",
            prompt,
            Some(json!({ "offset": 2 })),
        ),
    );
    log.push(observe(&kernel, "gate sess_b", Some(b), &keys));
    mcp_search(&kernel, "sess_a", scope, "sharedRetryBudget");
    log.push(observe(&kernel, "mcp search sess_a", None, &keys));
    kernel.clock().advance_ms(2);
    let fin = kernel
        .finalize_turn(FinalizeTurnRequest {
            session_id: SessionId::parse("sess_a").unwrap(),
            turn_id: Some("shared_turn_1".to_owned()),
            assistant_text: "sharedRetryBudget is now bounded in src/retry.rs.".to_owned(),
            observed_model: None,
        })
        .unwrap();
    let mut after_fin = observe(&kernel, "finalize sess_a", None, &keys);
    after_fin["finalize_receipt"] = serde_json::to_value(&fin).unwrap();
    log.push(after_fin);

    let mut norm = IdNormalizer::default();
    log.iter().map(|v| norm.normalize(v)).collect()
}

fn ledger_trace_count(step: &Value, idx: usize) -> usize {
    step["ledger"][idx]["trace_ids"].as_array().unwrap().len()
}

#[test]
fn rt39_retry_after_restart_same_turn_id_matches_v3_core_path() {
    let core: Vec<Value> =
        serde_json::from_str(include_str!("fixtures/rt39_restart_retry.json")).unwrap();
    let coding = rt39_restart_retry();
    assert_eq!(
        coding,
        core,
        "cz-coding turn ledger diverged from v3:\ncore={}\ncoding={}",
        serde_json::to_string_pretty(&core).unwrap(),
        serde_json::to_string_pretty(&coding).unwrap()
    );

    // v3 semantics (RT-39), pinned explicitly: a retry writes a NEW gate trace and REPLACES the
    // ledger row (trace ids, cursor) with `finalized = false`, even after finalize.
    assert_eq!(ledger_trace_count(&core[1], 0), 2, "gate + mid-turn search");
    assert_eq!(core[2]["gate_trace_count"], 2);
    assert_eq!(
        ledger_trace_count(&core[2], 0),
        1,
        "retry replaces the trace list"
    );
    assert_eq!(core[2]["ledger"][0]["finalized"], false);
    assert_eq!(core[3]["ledger"][0]["finalized"], true);
    assert_eq!(core[4]["gate_trace_count"], 3);
    assert_eq!(
        core[4]["ledger"][0]["finalized"], false,
        "v3 reopens the turn"
    );
    assert_eq!(core[4]["ledger"][0]["cursor"], json!({ "offset": 10 }));
}

#[test]
fn rt39_cross_session_identical_turn_id_matches_v3_and_is_isolated() {
    let core: Vec<Value> =
        serde_json::from_str(include_str!("fixtures/rt39_cross_session.json")).unwrap();
    let coding = rt39_cross_session();
    assert_eq!(
        coding,
        core,
        "cz-coding cross-session ledger diverged from v3:\ncore={}\ncoding={}",
        serde_json::to_string_pretty(&core).unwrap(),
        serde_json::to_string_pretty(&coding).unwrap()
    );

    // Before finalize: same turn id, distinct Sessions, mid-turn search attributed to sess_a only.
    let before = &core[2];
    let (a, b) = (&before["ledger"][0], &before["ledger"][1]);
    assert_ne!(a["trace_ids"][0], b["trace_ids"][0], "distinct gate traces");
    assert_eq!(a["cursor"], json!({ "offset": 1 }));
    assert_eq!(b["cursor"], json!({ "offset": 2 }));
    assert_eq!(
        ledger_trace_count(before, 0),
        2,
        "gate + search attributed to sess_a"
    );
    assert_eq!(ledger_trace_count(before, 1), 1, "sess_b untouched");

    // Finalize (sessions.rs `finalize_turn_in_tx`) clears trace_ids while retaining cursor on
    // sess_a's row only (so delayed Stops can still be scope-checked); sess_b's identically
    // named turn keeps its own state.
    let last = core.last().unwrap();
    let (a, b) = (&last["ledger"][0], &last["ledger"][1]);
    assert_eq!(a["finalized"], true);
    assert_eq!(a["cursor"], json!({ "offset": 1 }));
    assert_eq!(ledger_trace_count(last, 0), 0);
    assert_eq!(b["finalized"], false);
    assert_eq!(b["cursor"], json!({ "offset": 2 }));
    assert_eq!(
        ledger_trace_count(last, 1),
        1,
        "sess_b untouched by sess_a finalize"
    );
    assert_eq!(
        last["finalize_receipt"]["evaluated_trace_ids"]
            .as_array()
            .unwrap()
            .len(),
        2,
        "finalize evaluated sess_a's gate + search traces"
    );
}

/// RT-40 under real thread interleaving: a writer hides and quarantines Gate candidates while
/// the Gate runs. Every outcome is either a committed card whose rendered ids equal the stored
/// trace, or `Conflict`; no attempt ever leaves an extra trace behind.
#[test]
fn rt40_threaded_writer_racing_gate_never_renders_unpersisted_ids() {
    let dir = TempDir::new().unwrap();
    let kernel = Kernel::open(
        coding_kernel_config(dir.path().join("store.db")),
        OsClock::new(),
        OsWorkspaceFs,
        OsEntropy,
    )
    .unwrap();
    let scope = ScopeId::parse("ws:stress").unwrap();
    kernel
        .ensure_scope(cz_core::EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    let binding = chain("ws:stress", &[]);
    let ids: Vec<ItemId> = (0..16)
        .map(|i| {
            kernel
                .save_item(SaveItemRequest {
                    ctx: ctx(Some("sess_seed"), binding.clone()),
                    scope: scope.clone(),
                    kind: if i % 2 == 0 { "anti_pattern" } else { "fact" }.to_owned(),
                    title: format!("stressGuard rule {i:02} for src/stress_{i:02}.rs"),
                    body: format!("stressGuard variant {i:02} must hold under load."),
                    tags: format!("stressGuard src/stress_{i:02}.rs"),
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
                .unwrap()
                .item
                .id
        })
        .collect();

    let harness = CodingHarness::with_default_policy(&kernel).unwrap();
    let done = AtomicBool::new(false);
    let outcomes = std::thread::scope(|s| {
        s.spawn(|| {
            for (n, id) in ids.iter().enumerate() {
                if n % 3 == 0 {
                    kernel.quarantine_item(id, "stress").unwrap();
                } else {
                    kernel
                        .forget(
                            TombstoneTarget::Item(id.clone()),
                            ForgetMode::Hide,
                            "stress",
                            approval(),
                        )
                        .unwrap();
                }
                std::thread::yield_now();
            }
            done.store(true, Ordering::SeqCst);
        });
        let mut outcomes = Vec::new();
        let mut n = 0usize;
        while !done.load(Ordering::SeqCst) || n < 24 {
            outcomes.push(harness.run_gate(GateRequest {
                ctx: ctx(Some("sess_stress"), binding.clone()),
                scope_chain: binding.clone(),
                prompt: "check stressGuard in src/stress_03.rs".to_owned(),
                open_files: Vec::new(),
                active_resources: Vec::new(),
                force_cold_refresh: false,
                turn_id: Some(format!("stress_{n}")),
                turn_cursor: None,
                external_candidates: Vec::new(),
            }));
            n += 1;
        }
        outcomes
    });

    let mut committed = 0usize;
    for outcome in &outcomes {
        match outcome {
            Ok(resp) => {
                let tid = resp.trace_id.as_ref().expect("no writer contention here");
                committed += 1;
                let trace = kernel.get_trace(tid).unwrap();
                assert_eq!(trace.emitted_ids, resp.emitted_ids);
                assert_eq!(trace.gate_fired, resp.gate_fired);
                assert_eq!(trace.injected_tokens, resp.injected_tokens.0);
                let xml = resp.zone2_xml.clone().unwrap_or_default();
                let payload = trace.gate_payload().unwrap();
                for cand in &payload.candidates {
                    assert_eq!(
                        xml.contains(&cand.id),
                        resp.emitted_ids.contains(&cand.id),
                        "rendered ids must equal the committed emitted ids"
                    );
                }
            }
            Err(KernelError::Conflict(_)) => {}
            Err(other) => panic!("unexpected gate error under contention: {other:?}"),
        }
    }
    let gate_traces = kernel
        .list_traces_filtered(1000, None, Some(TraceOpKind::Gate))
        .unwrap();
    assert_eq!(
        gate_traces.len(),
        committed,
        "one trace per committed turn, none orphaned"
    );
}
