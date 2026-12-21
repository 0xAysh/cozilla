//! Live per-worktree Anchor integration tests for Gate, Zone 1, and Search
//! (`SRC-03`, `GAT-02`, `GAT-03`, `ZON-01`, `ZON-02`, `ANC-01`..`ANC-04`, `TRC-03`, `CON-06`, `CON-08`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use cz_coding::{
    CodingHarness, GatePolicy, GateRequest, ReplayRequest, Zone1Request, coding_kernel_config,
};
use cz_core::{
    AnchorInput, AnchorStatus, AuthorId, ChannelName, EpochMs, IngestRequest, ItemId, Kernel,
    RequestContext, SaveItemRequest, ScopeId, SearchRequest, SessionId, TraceFeedback,
    WorkspaceRoot,
};
use cz_testkit::kernel_fixtures::{
    START_MS, SimKernel, chain, ctx_with_root, ensure_scope_ticking, item_request, open_sim_kernel,
    save_item_after,
};
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use serde_json::json;
use tempfile::TempDir;

fn open(db: &Path, seed: u64) -> SimKernel {
    let mut cfg = coding_kernel_config(db);
    cfg.default_model_id = "claude-opus-5-5".to_owned();
    open_sim_kernel(cfg, START_MS, seed)
}

#[allow(clippy::too_many_arguments)]
fn save_item(
    kernel: &SimKernel,
    ctx: &RequestContext,
    scope: &str,
    kind: &str,
    title: &str,
    body: &str,
    tags: &str,
    pinned: bool,
    anchors: Vec<AnchorInput>,
) -> ItemId {
    let request = SaveItemRequest {
        kind: kind.to_owned(),
        body: body.to_owned(),
        tags: tags.to_owned(),
        pinned,
        anchors,
        ..item_request(ctx, scope, title)
    };
    save_item_after(kernel, 5, request)
}

fn file_exists_anchor(path: &str) -> AnchorInput {
    AnchorInput {
        verifier: "file_exists".to_owned(),
        ref_json: json!({ "path": path }),
        fingerprint: None,
    }
}

fn code_span_anchor(path: &str, start_line: u64, end_line: u64) -> AnchorInput {
    AnchorInput {
        verifier: "code_span".to_owned(),
        ref_json: json!({
            "path": path,
            "start_line": start_line,
            "end_line": end_line,
        }),
        fingerprint: None,
    }
}

fn run_gate(
    harness: &CodingHarness<'_, SimClock, SimWorkspaceFs, SimEntropy>,
    ctx: RequestContext,
    scope: &str,
    prompt: &str,
) -> cz_coding::GateResponse {
    harness
        .run_gate(GateRequest {
            ctx,
            scope_chain: chain(scope, &[]),
            prompt: prompt.to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
            turn_id: None,
            turn_cursor: None,
            external_candidates: Vec::new(),
        })
        .unwrap()
}

// ============================================================================
// Gate live anchor integration (GAT-02, GAT-03, ANC-01, ENG-04, TRC-03)
// ============================================================================

#[test]
fn gate_missing_anchored_item_is_dropped_and_gate_stays_silent() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), 101);
    ensure_scope_ticking(&kernel, "ws:gate", None);

    let root = WorkspaceRoot::parse("/work/repo-gate").unwrap();
    let sc = chain("ws:gate", &[]);
    let ctx = ctx_with_root(Some("sess_gate_1"), sc.clone(), Some(&root));
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();

    kernel.fs().write_file(
        &root,
        "src/auth/verify.ts",
        b"export fn verify() {}\n",
        START_MS,
    );

    let item_id = save_item(
        &kernel,
        &ctx,
        "ws:gate",
        "anti_pattern",
        "Never skip verifyJwtAnchor in src/auth/verify.ts",
        "Always check signature before trusting claims.",
        "verifyJwtAnchor src/auth/verify.ts",
        false,
        vec![file_exists_anchor("src/auth/verify.ts")],
    );

    // While the anchored file exists, Gate fires with the GAT-03 CURRENT label.
    let resp_current = run_gate(
        &harness,
        ctx.clone(),
        "ws:gate",
        "Update verifyJwtAnchor in src/auth/verify.ts",
    );
    assert!(resp_current.gate_fired);
    assert_eq!(resp_current.emitted_ids, vec![item_id.as_str().to_owned()]);
    let xml = resp_current.zone2_xml.as_deref().unwrap();
    assert!(
        xml.contains(&format!("[RECALL · {} · CURRENT]", item_id.as_str())),
        "expected GAT-03 CURRENT label, got:\n{xml}"
    );
    let trace_cur = kernel
        .get_trace(resp_current.trace_id.as_ref().unwrap())
        .unwrap();
    let payload_cur = trace_cur.gate_payload().unwrap();
    assert_eq!(payload_cur.candidates.len(), 1);
    assert_eq!(payload_cur.candidates[0].anchor_mult, 1.0);
    assert_eq!(
        payload_cur.candidates[0].anchor_status,
        Some(AnchorStatus::Current)
    );

    // Delete the anchored file: Missing item is DROPPED (0.00) and Gate stays silent.
    kernel.fs().remove_file(&root, "src/auth/verify.ts");
    kernel.clock().advance_ms(3_000);

    let resp_missing = run_gate(
        &harness,
        ctx,
        "ws:gate",
        "Update verifyJwtAnchor in src/auth/verify.ts",
    );
    assert!(!resp_missing.gate_fired);
    assert!(resp_missing.zone2_xml.is_none());
    assert!(resp_missing.emitted_ids.is_empty());
    assert_eq!(resp_missing.injected_tokens.0, 0);

    let trace_miss = kernel
        .get_trace(resp_missing.trace_id.as_ref().unwrap())
        .unwrap();
    let payload_miss = trace_miss.gate_payload().unwrap();
    assert!(
        payload_miss
            .candidates
            .iter()
            .all(|c| c.id != item_id.as_str()),
        "Missing candidate must be dropped from Gate payload"
    );
}

#[test]
fn gate_missing_top_item_drops_and_fires_next_valid_item() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), 102);
    ensure_scope_ticking(&kernel, "ws:gate2", None);

    let root = WorkspaceRoot::parse("/work/repo-gate2").unwrap();
    let sc = chain("ws:gate2", &[]);
    let ctx = ctx_with_root(Some("sess_gate_2"), sc, Some(&root));
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();

    // Only the second file exists; the top anti_pattern's file is absent.
    kernel.fs().write_file(
        &root,
        "src/auth/session.ts",
        b"export const ok = true;\n",
        START_MS,
    );

    let missing_top = save_item(
        &kernel,
        &ctx,
        "ws:gate2",
        "anti_pattern",
        "Obsolete rule for jwtGuardToken in src/auth/old.ts",
        "Old handler removed during refactor.",
        "jwtGuardToken src/auth/old.ts",
        false,
        vec![file_exists_anchor("src/auth/old.ts")],
    );
    let valid_next = save_item(
        &kernel,
        &ctx,
        "ws:gate2",
        "fact",
        "Current rule for jwtGuardToken in src/auth/session.ts",
        "Session guard validates audience claim.",
        "jwtGuardToken src/auth/session.ts",
        false,
        vec![file_exists_anchor("src/auth/session.ts")],
    );

    let resp = run_gate(&harness, ctx, "ws:gate2", "Check jwtGuardToken validation");
    assert!(resp.gate_fired);
    assert_eq!(resp.emitted_ids, vec![valid_next.as_str().to_owned()]);
    assert!(!resp.emitted_ids.contains(&missing_top.as_str().to_owned()));
    let xml = resp.zone2_xml.as_deref().unwrap();
    assert!(!xml.contains(missing_top.as_str()));
    assert!(xml.contains(&format!("[RECALL · {} · CURRENT]", valid_next.as_str())));
}

#[test]
fn gate_drifted_and_unknown_items_apply_multipliers_and_labels() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), 103);
    ensure_scope_ticking(&kernel, "ws:drift", None);

    let root = WorkspaceRoot::parse("/work/repo-drift").unwrap();
    let sc = chain("ws:drift", &[]);
    let ctx = ctx_with_root(Some("sess_drift"), sc.clone(), Some(&root));
    // Lower threshold slightly so even a 0.55-multiplied single item fires for label verification.
    let policy = GatePolicy {
        score_threshold: 0.30,
        ..GatePolicy::default()
    };
    let harness = CodingHarness::new(&kernel, policy).unwrap();

    kernel.fs().write_file(
        &root,
        "src/auth/middleware.ts",
        b"export function checkAuth() {\n  return verifySession();\n}\n",
        START_MS,
    );

    let anchors = harness
        .fingerprint_anchors(&ctx, vec![code_span_anchor("src/auth/middleware.ts", 1, 3)])
        .unwrap();
    assert!(anchors[0].fingerprint.is_some());

    let item_id = save_item(
        &kernel,
        &ctx,
        "ws:drift",
        "fact",
        "Auth middleware checkAuthGuard in src/auth/middleware.ts",
        "checkAuthGuard validates token expiry.",
        "checkAuthGuard src/auth/middleware.ts",
        false,
        anchors,
    );

    // 1. Baseline Current score.
    let resp_cur = run_gate(
        &harness,
        ctx.clone(),
        "ws:drift",
        "How does checkAuthGuard work in src/auth/middleware.ts?",
    );
    assert!(resp_cur.gate_fired);
    let tr_cur = kernel
        .get_trace(resp_cur.trace_id.as_ref().unwrap())
        .unwrap();
    let cur_score = tr_cur.gate_payload().unwrap().candidates[0].score;

    // 2. Without workspace_root -> Unknown (0.90), 0 FS calls, UNKNOWN label.
    let stats_before = kernel.fs().stat_calls();
    let reads_before = kernel.fs().read_calls();
    let ctx_no_root = ctx_with_root(Some("sess_drift_noroot"), sc.clone(), None);
    let resp_unk = run_gate(
        &harness,
        ctx_no_root,
        "ws:drift",
        "How does checkAuthGuard work in src/auth/middleware.ts?",
    );
    assert_eq!(kernel.fs().stat_calls(), stats_before);
    assert_eq!(kernel.fs().read_calls(), reads_before);
    assert!(resp_unk.gate_fired);
    let xml_unk = resp_unk.zone2_xml.as_deref().unwrap();
    assert!(
        xml_unk.contains(&format!("[RECALL · {} · UNKNOWN]", item_id.as_str())),
        "expected UNKNOWN label, got:\n{xml_unk}"
    );
    let tr_unk = kernel
        .get_trace(resp_unk.trace_id.as_ref().unwrap())
        .unwrap();
    let unk_cand = &tr_unk.gate_payload().unwrap().candidates[0];
    assert_eq!(unk_cand.anchor_mult, 0.90);
    assert_eq!(unk_cand.anchor_status, Some(AnchorStatus::Unknown));
    assert!((unk_cand.score - cur_score * 0.90).abs() < 1e-12);

    // 3. Mutate the file -> Drifted (0.55), DRIFTED label per GAT-03.
    kernel.clock().advance_ms(3_000);
    kernel.fs().write_file(
        &root,
        "src/auth/middleware.ts",
        b"export function completelyRewritten() {\n  return false;\n}\n",
        START_MS + 3_000,
    );
    let resp_drift = run_gate(
        &harness,
        ctx,
        "ws:drift",
        "How does checkAuthGuard work in src/auth/middleware.ts?",
    );
    assert!(resp_drift.gate_fired);
    let xml_drift = resp_drift.zone2_xml.as_deref().unwrap();
    assert!(
        xml_drift.contains(&format!(
            "[RECALL · {} · DRIFTED — re-check before trusting]",
            item_id.as_str()
        )),
        "expected GAT-03 DRIFTED label, got:\n{xml_drift}"
    );
    let tr_drift = kernel
        .get_trace(resp_drift.trace_id.as_ref().unwrap())
        .unwrap();
    let drift_cand = &tr_drift.gate_payload().unwrap().candidates[0];
    assert_eq!(drift_cand.anchor_mult, 0.55);
    assert_eq!(drift_cand.anchor_status, Some(AnchorStatus::Drifted));
    assert!((drift_cand.score - cur_score * 0.55).abs() < 1e-12);
}

#[test]
fn gate_verifies_only_top_12_item_candidates_and_skips_13th_and_events() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), 104);
    ensure_scope_ticking(&kernel, "ws:cap12", None);

    let root = WorkspaceRoot::parse("/work/repo-cap12").unwrap();
    let sc = chain("ws:cap12", &[]);
    let ctx = ctx_with_root(Some("sess_cap12"), sc, Some(&root));
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();

    // Seed 13 anchored items all matching `anchorCapToken`, each pointing to a distinct file,
    // plus 15 unrelated background items so `anchorCapToken` stays below the 50% DF drop bar (`SRC-01`).
    for i in 1..=13 {
        let rel = format!("src/mod_{i:02}.rs");
        kernel
            .fs()
            .write_file(&root, &rel, format!("// file {i}\n").as_bytes(), START_MS);
        save_item(
            &kernel,
            &ctx,
            "ws:cap12",
            "fact",
            &format!("anchorCapToken rule {i:02}"),
            &format!("Details for anchorCapToken module {i:02}"),
            "anchorCapToken",
            false,
            vec![file_exists_anchor(&rel)],
        );
    }
    for i in 1..=15 {
        save_item(
            &kernel,
            &ctx,
            "ws:cap12",
            "fact",
            &format!("Unrelated background item {i:02}"),
            &format!("Background corpus entry {i:02} for scope-local DF."),
            "background",
            false,
            Vec::new(),
        );
    }

    // Also seed an Event from another session matching `anchorCapToken`; Events have no anchors.
    kernel
        .ingest(vec![IngestRequest {
            scope: ScopeId::parse("ws:cap12").unwrap(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: EpochMs(START_MS + 100),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: Some(SessionId::parse("sess_other").unwrap()),
            bound_session_id: Some(SessionId::parse("sess_other").unwrap()),
            external_ref: None,
            entities: "anchorCapToken".to_owned(),
            title: "anchorCapToken event".to_owned(),
            body: "Event body for anchorCapToken".to_owned(),
            raw: String::new(),
            kind: "note".to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap();

    let stats_before = kernel.fs().stat_calls();
    let reads_before = kernel.fs().read_calls();

    let resp = run_gate(&harness, ctx, "ws:cap12", "Check anchorCapToken rules");
    let stats_delta = kernel.fs().stat_calls() - stats_before;
    let reads_delta = kernel.fs().read_calls() - reads_before;

    assert_eq!(
        stats_delta, 12,
        "only top <= 12 item candidates may incur stat calls (13th candidate must incur 0)"
    );
    assert_eq!(reads_delta, 0, "file_exists verifier must perform 0 reads");

    // Stored trace payload remains capped at <= 10 candidates (TRC-01).
    let tr = kernel.get_trace(resp.trace_id.as_ref().unwrap()).unwrap();
    let payload = tr.gate_payload().unwrap();
    assert_eq!(payload.candidates.len(), 10);
}

#[test]
fn gate_unanchored_store_incurs_zero_fs_calls_and_keeps_exact_label() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), 105);
    ensure_scope_ticking(&kernel, "ws:unanchored", None);

    let root = WorkspaceRoot::parse("/work/repo-unanchored").unwrap();
    let sc = chain("ws:unanchored", &[]);
    let ctx = ctx_with_root(Some("sess_unanch"), sc, Some(&root));
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();

    let item_id = save_item(
        &kernel,
        &ctx,
        "ws:unanchored",
        "anti_pattern",
        "Never retry plainTokenSync more than twice",
        "Avoid retry loops in plainTokenSync.",
        "plainTokenSync",
        false,
        Vec::new(),
    );

    let stats_before = kernel.fs().stat_calls();
    let reads_before = kernel.fs().read_calls();

    let resp = run_gate(&harness, ctx, "ws:unanchored", "Fix plainTokenSync retries");
    assert_eq!(kernel.fs().stat_calls(), stats_before);
    assert_eq!(kernel.fs().read_calls(), reads_before);
    assert!(resp.gate_fired);

    let xml = resp.zone2_xml.as_deref().unwrap();
    assert!(
        xml.contains(&format!("[RECALL · {}] anti_pattern:", item_id.as_str())),
        "unanchored item label must remain byte-identical, got:\n{xml}"
    );
    let tr = kernel.get_trace(resp.trace_id.as_ref().unwrap()).unwrap();
    let cand = &tr.gate_payload().unwrap().candidates[0];
    assert_eq!(cand.anchor_mult, 1.0);
    assert_eq!(cand.anchor_status, None);
}

#[test]
fn gate_replay_reproduces_anchored_traces_offline_without_fs_access() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), 106);
    ensure_scope_ticking(&kernel, "ws:replay", None);

    let root = WorkspaceRoot::parse("/work/repo-replay").unwrap();
    let sc = chain("ws:replay", &[]);
    let ctx = ctx_with_root(Some("sess_replay"), sc, Some(&root));
    let policy = GatePolicy {
        score_threshold: 0.30,
        ..GatePolicy::default()
    };
    let harness = CodingHarness::new(&kernel, policy.clone()).unwrap();

    kernel
        .fs()
        .write_file(&root, "src/live.rs", b"pub fn live() {}\n", START_MS);
    kernel
        .fs()
        .write_file(&root, "src/drift.rs", b"pub fn orig() {}\n", START_MS);

    let live_id = save_item(
        &kernel,
        &ctx,
        "ws:replay",
        "anti_pattern",
        "Always check liveAnchorGuard in src/live.rs",
        "liveAnchorGuard prevents stale replay.",
        "liveAnchorGuard src/live.rs",
        false,
        vec![file_exists_anchor("src/live.rs")],
    );

    let drift_anchors = harness
        .fingerprint_anchors(&ctx, vec![code_span_anchor("src/drift.rs", 1, 1)])
        .unwrap();
    let drift_id = save_item(
        &kernel,
        &ctx,
        "ws:replay",
        "fact",
        "Watch driftAnchorGuard in src/drift.rs",
        "driftAnchorGuard shifted away.",
        "driftAnchorGuard src/drift.rs",
        false,
        drift_anchors,
    );
    save_item(
        &kernel,
        &ctx,
        "ws:replay",
        "anti_pattern",
        "Missing missAnchorGuard in src/gone.rs",
        "Should be dropped before trace.",
        "missAnchorGuard src/gone.rs",
        false,
        vec![file_exists_anchor("src/gone.rs")],
    );

    // Drift src/drift.rs before running Gate.
    kernel.clock().advance_ms(3_000);
    kernel.fs().write_file(
        &root,
        "src/drift.rs",
        b"pub fn mutated() {}\n",
        START_MS + 3_000,
    );

    // Turn 1: Current item fires and is cited.
    let r1 = run_gate(&harness, ctx.clone(), "ws:replay", "Check liveAnchorGuard");
    assert!(r1.gate_fired);
    let t1 = r1.trace_id.unwrap();
    let out1 = kernel
        .record_turn_outcome(&t1, &format!("Followed {}", live_id.as_str()))
        .unwrap();
    assert!(out1.cited);
    kernel.record_feedback(&t1, TraceFeedback::Helped).unwrap();

    // Turn 2: Drifted item fires with 0.55 mult and DRIFTED label, and is cited.
    let r2 = run_gate(&harness, ctx.clone(), "ws:replay", "Check driftAnchorGuard");
    assert!(r2.gate_fired);
    let t2 = r2.trace_id.unwrap();
    let out2 = kernel
        .record_turn_outcome(&t2, &format!("Re-checked {}", drift_id.as_str()))
        .unwrap();
    assert!(out2.cited);

    // Turn 3: Missing item is dropped -> silent.
    let r3 = run_gate(&harness, ctx, "ws:replay", "Inspect missAnchorGuard");
    assert!(!r3.gate_fired);

    // Remove all files from SimWorkspaceFs so replay proves zero FS dependency.
    kernel.fs().remove_file(&root, "src/live.rs");
    kernel.fs().remove_file(&root, "src/drift.rs");
    let stats_before = kernel.fs().stat_calls();
    let reads_before = kernel.fs().read_calls();

    let report = harness
        .replay_traces(ReplayRequest::new(50, policy))
        .unwrap();
    assert_eq!(kernel.fs().stat_calls(), stats_before);
    assert_eq!(kernel.fs().read_calls(), reads_before);
    assert!(report.passed_non_regression, "replay report: {report:?}");
    assert_eq!(report.total_traces, 3);
    assert_eq!(report.baseline_fired, 2);
    assert_eq!(report.candidate_fired, 2);
    assert_eq!(report.helped_lost, 0);
    assert_eq!(report.token_delta_total, 0);
    assert!(report.newly_fired_ids.is_empty());
    assert!(report.newly_silenced_ids.is_empty());
}

// ============================================================================
// Zone 1 live anchor integration (ZON-01, ZON-02, ANC-01)
// ============================================================================

fn compile_zone1(
    harness: &CodingHarness<'_, SimClock, SimWorkspaceFs, SimEntropy>,
    ctx: RequestContext,
    scope: &str,
    force_cold_refresh: bool,
) -> cz_coding::Zone1Packet {
    harness
        .compile_zone1(Zone1Request {
            ctx,
            scope_chain: chain(scope, &[]),
            force_cold_refresh,
        })
        .unwrap()
}

#[test]
fn zone1_deleted_anchored_pin_forces_warm_recompile_and_next_turn_is_stable() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), 201);
    ensure_scope_ticking(&kernel, "ws:z1", None);

    let root = WorkspaceRoot::parse("/work/repo-z1").unwrap();
    let sc = chain("ws:z1", &[]);
    let ctx = ctx_with_root(Some("sess_z1"), sc, Some(&root));
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();

    kernel.fs().write_file(
        &root,
        "src/pin_a.rs",
        b"pub const PIN_A: u32 = 1;\n",
        START_MS,
    );

    let pin_a = save_item(
        &kernel,
        &ctx,
        "ws:z1",
        "rule",
        "Anchored pin alpha",
        "Must keep PIN_A invariant.",
        "alpha",
        true,
        vec![file_exists_anchor("src/pin_a.rs")],
    );
    let pin_b = save_item(
        &kernel,
        &ctx,
        "ws:z1",
        "rule",
        "Unanchored pin beta",
        "Always validate inputs.",
        "beta",
        true,
        Vec::new(),
    );

    // Turn 1 (cold): both pins compiled into Hard Invariants.
    let z1 = compile_zone1(&harness, ctx.clone(), "ws:z1", false);
    assert!(z1.recompiled);
    assert!(!z1.critical_invalidation);
    assert!(z1.pinned_ids.contains(&pin_a));
    assert!(z1.pinned_ids.contains(&pin_b));
    assert!(!z1.toc_markdown.contains("[INVALIDATED PIN]"));
    let hash_1 = z1.zone1_hash.clone();

    // Turn 2 (warm, file still exists): stays warm with identical hash.
    kernel.clock().advance_ms(3_000);
    let z2 = compile_zone1(&harness, ctx.clone(), "ws:z1", false);
    assert!(!z2.recompiled);
    assert!(!z2.critical_invalidation);
    assert_eq!(z2.zone1_hash, hash_1);

    // Delete anchored file -> Turn 3 forces warm recompile with critical_invalidation + [INVALIDATED PIN].
    kernel.fs().remove_file(&root, "src/pin_a.rs");
    kernel.clock().advance_ms(3_000);
    let z3 = compile_zone1(&harness, ctx.clone(), "ws:z1", false);
    assert!(
        z3.recompiled,
        "deleted anchored pin must force warm recompile"
    );
    assert!(z3.critical_invalidation);
    assert_ne!(z3.zone1_hash, hash_1);
    assert_eq!(z3.pinned_ids, vec![pin_b.clone()]);
    assert!(z3.token_count.0 <= 800);
    assert!(
        !z3.toc_markdown.contains("Anchored pin alpha"),
        "missing pin must be excluded from Hard Invariants:\n{}",
        z3.toc_markdown
    );
    assert!(z3.toc_markdown.contains("Unanchored pin beta"));
    let invalidated_lines: Vec<&str> = z3
        .toc_markdown
        .lines()
        .filter(|l| l.starts_with("[INVALIDATED PIN]"))
        .collect();
    assert_eq!(
        invalidated_lines,
        vec![format!(
            "[INVALIDATED PIN] {} — anchored evidence missing; re-verify before relying on it",
            pin_a.as_str()
        )]
    );
    let hash_3 = z3.zone1_hash.clone();

    // Turn 4 (warm, file still deleted): pin_a is no longer in rendered pins -> stable again with 0 FS calls!
    kernel.clock().advance_ms(3_000);
    let stats_before = kernel.fs().stat_calls();
    let reads_before = kernel.fs().read_calls();
    let z4 = compile_zone1(&harness, ctx, "ws:z1", false);
    assert!(!z4.recompiled, "next turn must remain warm and stable");
    assert!(!z4.critical_invalidation);
    assert_eq!(z4.zone1_hash, hash_3);
    assert_eq!(kernel.fs().stat_calls(), stats_before);
    assert_eq!(kernel.fs().read_calls(), reads_before);

    // Also verify run_gate records zone1_recompiled + zone1_critical_invalidation on warm pin deletion.
    kernel.fs().write_file(
        &root,
        "src/pin_a.rs",
        b"pub const PIN_A: u32 = 1;\n",
        START_MS + 20_000,
    );
    let gate_ctx = ctx_with_root(Some("sess_z1_gate"), chain("ws:z1", &[]), Some(&root));
    let g1 = run_gate(
        &harness,
        gate_ctx.clone(),
        "ws:z1",
        "routine unrelated prompt",
    );
    let g1_z1 = g1.zone1.as_ref().expect("turn 1 compiles Zone 1");
    assert!(g1_z1.pinned_ids.contains(&pin_a));

    kernel.fs().remove_file(&root, "src/pin_a.rs");
    kernel.clock().advance_ms(3_000);
    let g2 = run_gate(
        &harness,
        gate_ctx.clone(),
        "ws:z1",
        "routine unrelated prompt",
    );
    let g2_z1 = g2
        .zone1
        .as_ref()
        .expect("deleted pin must recompile Zone 1 in Gate");
    assert!(g2_z1.recompiled && g2_z1.critical_invalidation);
    assert_ne!(g2_z1.zone1_hash, g1_z1.zone1_hash);
    assert_eq!(g2_z1.pinned_ids, vec![pin_b]);
    let g2_trace = kernel.get_trace(g2.trace_id.as_ref().unwrap()).unwrap();
    let g2_payload = g2_trace.gate_payload().unwrap();
    assert_eq!(g2_payload.zone1_recompiled, Some(true));
    assert_eq!(g2_payload.zone1_critical_invalidation, Some(true));

    kernel.clock().advance_ms(3_000);
    let g3 = run_gate(&harness, gate_ctx, "ws:z1", "routine unrelated prompt");
    assert!(g3.zone1.is_none(), "next Gate turn must keep Zone 1 warm");
}

#[test]
fn zone1_cold_compile_excludes_multiple_missing_pins_with_single_invalidated_line() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), 202);
    ensure_scope_ticking(&kernel, "ws:z1multi", None);

    let root = WorkspaceRoot::parse("/work/repo-z1multi").unwrap();
    let sc = chain("ws:z1multi", &[]);
    let ctx = ctx_with_root(Some("sess_z1multi"), sc, Some(&root));
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();

    // Two pins with missing files + one valid unanchored pin.
    let miss_older = save_item(
        &kernel,
        &ctx,
        "ws:z1multi",
        "rule",
        "Missing older pin",
        "Old body",
        "old",
        true,
        vec![file_exists_anchor("src/gone_1.rs")],
    );
    let miss_newer = save_item(
        &kernel,
        &ctx,
        "ws:z1multi",
        "rule",
        "Missing newer pin",
        "New body",
        "new",
        true,
        vec![file_exists_anchor("src/gone_2.rs")],
    );
    let valid_pin = save_item(
        &kernel,
        &ctx,
        "ws:z1multi",
        "rule",
        "Valid unanchored pin",
        "Still active",
        "ok",
        true,
        Vec::new(),
    );

    let z1 = compile_zone1(&harness, ctx, "ws:z1multi", false);
    assert!(z1.recompiled);
    assert!(z1.critical_invalidation);
    assert_eq!(z1.pinned_ids, vec![valid_pin]);
    assert!(z1.token_count.0 <= 800);
    assert!(!z1.toc_markdown.contains("Missing older pin"));
    assert!(!z1.toc_markdown.contains("Missing newer pin"));
    assert!(z1.toc_markdown.contains("Valid unanchored pin"));

    // Render order is updated_at DESC: miss_newer comes before miss_older.
    let invalidated_lines: Vec<&str> = z1
        .toc_markdown
        .lines()
        .filter(|l| l.starts_with("[INVALIDATED PIN]"))
        .collect();
    assert_eq!(
        invalidated_lines,
        vec![format!(
            "[INVALIDATED PIN] {}, {} — anchored evidence missing; re-verify before relying on it",
            miss_newer.as_str(),
            miss_older.as_str()
        )]
    );
}

#[test]
fn zone1_unanchored_pins_incur_zero_fs_calls_and_drifted_pin_stays_warm() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), 203);
    ensure_scope_ticking(&kernel, "ws:z1unanch", None);
    ensure_scope_ticking(&kernel, "ws:z1drift", None);

    let root = WorkspaceRoot::parse("/work/repo-z1u").unwrap();
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();

    // (a) Unanchored pins: 0 FS calls on both cold compile and warm reuse.
    let sc_u = chain("ws:z1unanch", &[]);
    let ctx_u = ctx_with_root(Some("sess_z1u"), sc_u, Some(&root));
    save_item(
        &kernel,
        &ctx_u,
        "ws:z1unanch",
        "rule",
        "Unanchored invariant",
        "No files attached.",
        "plain",
        true,
        Vec::new(),
    );
    let stats_before = kernel.fs().stat_calls();
    let reads_before = kernel.fs().read_calls();
    let p1 = compile_zone1(&harness, ctx_u.clone(), "ws:z1unanch", false);
    assert!(p1.recompiled);
    let p2 = compile_zone1(&harness, ctx_u, "ws:z1unanch", false);
    assert!(!p2.recompiled);
    assert_eq!(kernel.fs().stat_calls(), stats_before);
    assert_eq!(kernel.fs().read_calls(), reads_before);

    // (b) Drifted code_span pin does NOT trigger critical_invalidation or warm recompile.
    let sc_d = chain("ws:z1drift", &[]);
    let ctx_d = ctx_with_root(Some("sess_z1d"), sc_d, Some(&root));
    kernel
        .fs()
        .write_file(&root, "src/drifted_pin.rs", b"fn v1() {}\n", START_MS);
    let anchors = harness
        .fingerprint_anchors(&ctx_d, vec![code_span_anchor("src/drifted_pin.rs", 1, 1)])
        .unwrap();
    let pin_id = save_item(
        &kernel,
        &ctx_d,
        "ws:z1drift",
        "rule",
        "Drifted pin stays included",
        "Only Missing triggers critical invalidation.",
        "drift",
        true,
        anchors,
    );
    let d1 = compile_zone1(&harness, ctx_d.clone(), "ws:z1drift", false);
    assert!(d1.recompiled);
    assert_eq!(d1.pinned_ids, vec![pin_id.clone()]);

    kernel.clock().advance_ms(3_000);
    kernel.fs().write_file(
        &root,
        "src/drifted_pin.rs",
        b"fn v2_changed() {}\n",
        START_MS + 3_000,
    );
    let d2 = compile_zone1(&harness, ctx_d.clone(), "ws:z1drift", false);
    assert!(!d2.recompiled, "Drifted pin must not bust warm KV cache");
    assert!(!d2.critical_invalidation);

    let d3 = compile_zone1(&harness, ctx_d, "ws:z1drift", true);
    assert!(d3.recompiled);
    assert!(!d3.critical_invalidation);
    assert_eq!(d3.pinned_ids, vec![pin_id]);
    assert!(!d3.toc_markdown.contains("[INVALIDATED PIN]"));
}

#[test]
fn zone1_caps_pin_anchor_verification_at_12_in_render_order() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), 204);
    ensure_scope_ticking(&kernel, "ws:z1cap12", None);

    let root = WorkspaceRoot::parse("/work/repo-z1cap12").unwrap();
    let sc = chain("ws:z1cap12", &[]);
    let ctx = ctx_with_root(Some("sess_z1cap12"), sc, Some(&root));
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();

    for i in 1..=14 {
        let rel = format!("src/pin_{i:02}.rs");
        kernel
            .fs()
            .write_file(&root, &rel, format!("// pin {i}\n").as_bytes(), START_MS);
        save_item(
            &kernel,
            &ctx,
            "ws:z1cap12",
            "rule",
            &format!("Pin {i:02}"),
            "Short.",
            "cap",
            true,
            vec![file_exists_anchor(&rel)],
        );
    }

    let stats_before = kernel.fs().stat_calls();
    let reads_before = kernel.fs().read_calls();
    let z1 = compile_zone1(&harness, ctx, "ws:z1cap12", false);
    assert!(z1.recompiled);
    assert_eq!(
        kernel.fs().stat_calls() - stats_before,
        12,
        "Zone 1 must cap anchor verification at 12 pins in render order"
    );
    assert_eq!(kernel.fs().read_calls() - reads_before, 0);
}

// ============================================================================
// CodingHarness::search live anchor integration (SRC-03 item 5, CON-06, CON-08)
// ============================================================================

#[test]
fn search_applies_anchor_multipliers_sets_badge_and_resorts() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), 301);
    ensure_scope_ticking(&kernel, "ws:search", None);

    let root = WorkspaceRoot::parse("/work/repo-search").unwrap();
    let sc = chain("ws:search", &[]);
    let ctx = ctx_with_root(Some("sess_search"), sc.clone(), Some(&root));
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();

    kernel
        .fs()
        .write_file(&root, "src/current.rs", b"pub fn cur() {}\n", START_MS);
    kernel
        .fs()
        .write_file(&root, "src/drifted.rs", b"pub fn orig() {}\n", START_MS);

    let missing_id = save_item(
        &kernel,
        &ctx,
        "ws:search",
        "anti_pattern",
        "searchAnchorKey rule alpha",
        "Notes about alpha.",
        "searchAnchorKey",
        false,
        vec![file_exists_anchor("src/gone.rs")],
    );
    let drifted_anchors = harness
        .fingerprint_anchors(&ctx, vec![code_span_anchor("src/drifted.rs", 1, 1)])
        .unwrap();
    let drifted_id = save_item(
        &kernel,
        &ctx,
        "ws:search",
        "fact",
        "searchAnchorKey rule beta",
        "Notes about beta.",
        "searchAnchorKey",
        false,
        drifted_anchors,
    );
    let current_id = save_item(
        &kernel,
        &ctx,
        "ws:search",
        "fact",
        "searchAnchorKey rule gamma",
        "Notes about gamma.",
        "searchAnchorKey",
        false,
        vec![file_exists_anchor("src/current.rs")],
    );
    let unanchored_id = save_item(
        &kernel,
        &ctx,
        "ws:search",
        "fact",
        "searchAnchorKey rule delta",
        "Notes about delta.",
        "searchAnchorKey",
        false,
        Vec::new(),
    );

    // Drift src/drifted.rs.
    kernel.clock().advance_ms(3_000);
    kernel.fs().write_file(
        &root,
        "src/drifted.rs",
        b"pub fn mutated() {}\n",
        START_MS + 3_000,
    );

    // 1. verify_anchors = false -> 0 FS calls, unpenalized scores, missing_id ranks first.
    let stats_before = kernel.fs().stat_calls();
    let reads_before = kernel.fs().read_calls();
    let raw = harness
        .search(SearchRequest {
            ctx: ctx.clone(),
            scope_chain: sc.clone(),
            query: "searchAnchorKey".to_owned(),
            kind: None,
            limit: 10,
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
    assert_eq!(kernel.fs().stat_calls(), stats_before);
    assert_eq!(kernel.fs().read_calls(), reads_before);
    assert_eq!(raw.hits.len(), 4);
    assert_eq!(raw.hits[0].id, missing_id.as_str());
    let base_score =
        |id: &ItemId| -> f64 { raw.hits.iter().find(|h| h.id == id.as_str()).unwrap().score };
    for h in &raw.hits {
        assert_eq!(h.anchor_mult, 1.0);
        assert_eq!(h.anchor_status, None);
        assert_eq!(h.stale_badge, None);
    }

    // 2. verify_anchors = true -> Missing * 0.25 + [STALE · MISSING], Drifted * 0.55, Current * 1.00, re-sorted.
    let verified = harness
        .search(SearchRequest {
            ctx,
            scope_chain: sc.clone(),
            query: "searchAnchorKey".to_owned(),
            kind: None,
            limit: 10,
            include_events: true,
            include_items: true,
            verify_anchors: true,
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
    assert_eq!(verified.hits.len(), 4);
    let hit_of = |id: &ItemId| verified.hits.iter().find(|h| h.id == id.as_str()).unwrap();

    let h_cur = hit_of(&current_id);
    assert_eq!(h_cur.anchor_status, Some(AnchorStatus::Current));
    assert_eq!(h_cur.anchor_mult, 1.0);
    assert_eq!(h_cur.stale_badge, None);
    assert!((h_cur.score - base_score(&current_id)).abs() < 1e-12);

    let h_unanch = hit_of(&unanchored_id);
    assert_eq!(h_unanch.anchor_status, None);
    assert_eq!(h_unanch.anchor_mult, 1.0);
    assert_eq!(h_unanch.stale_badge, None);

    let h_drift = hit_of(&drifted_id);
    assert_eq!(h_drift.anchor_status, Some(AnchorStatus::Drifted));
    assert_eq!(h_drift.anchor_mult, 0.55);
    assert_eq!(h_drift.stale_badge, None);
    assert!((h_drift.score - base_score(&drifted_id) * 0.55).abs() < 1e-12);

    let h_miss = hit_of(&missing_id);
    assert_eq!(h_miss.anchor_status, Some(AnchorStatus::Missing));
    assert_eq!(h_miss.anchor_mult, 0.25);
    assert_eq!(h_miss.stale_badge.as_deref(), Some("[STALE · MISSING]"));
    assert_eq!(h_miss.title, "searchAnchorKey rule alpha");
    assert!((h_miss.score - base_score(&missing_id) * 0.25).abs() < 1e-12);

    // Re-sorted in score descending order; Missing hit dropped to last place.
    for pair in verified.hits.windows(2) {
        assert!(pair[0].score >= pair[1].score);
    }
    assert_eq!(verified.hits.last().unwrap().id, missing_id.as_str());

    // 3. Without workspace_root -> anchored items get Unknown * 0.90 with 0 FS calls.
    let stats_u = kernel.fs().stat_calls();
    let reads_u = kernel.fs().read_calls();
    let ctx_no_root = ctx_with_root(Some("sess_search_noroot"), sc.clone(), None);
    let unknown_resp = harness
        .search(SearchRequest {
            ctx: ctx_no_root,
            scope_chain: sc,
            query: "searchAnchorKey".to_owned(),
            kind: None,
            limit: 10,
            include_events: true,
            include_items: true,
            verify_anchors: true,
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
    assert_eq!(kernel.fs().stat_calls(), stats_u);
    assert_eq!(kernel.fs().read_calls(), reads_u);
    let u_miss = unknown_resp
        .hits
        .iter()
        .find(|h| h.id == missing_id.as_str())
        .unwrap();
    assert_eq!(u_miss.anchor_status, Some(AnchorStatus::Unknown));
    assert_eq!(u_miss.anchor_mult, 0.90);
    assert_eq!(u_miss.stale_badge, None);
    assert!((u_miss.score - base_score(&missing_id) * 0.90).abs() < 1e-12);
}

#[test]
fn search_verifies_top_12_anchored_hits_and_excludes_the_rest() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), 302);
    ensure_scope_ticking(&kernel, "ws:searchcap", None);

    let root = WorkspaceRoot::parse("/work/repo-searchcap").unwrap();
    let sc = chain("ws:searchcap", &[]);
    let ctx = ctx_with_root(Some("sess_searchcap"), sc.clone(), Some(&root));
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();

    for i in 1..=14 {
        let rel = format!("src/s_{i:02}.rs");
        kernel
            .fs()
            .write_file(&root, &rel, format!("// s {i}\n").as_bytes(), START_MS);
        save_item(
            &kernel,
            &ctx,
            "ws:searchcap",
            "fact",
            &format!("searchCapToken item {i:02}"),
            &format!("Distinct body alpha_{i:02} beta_{i:02}"),
            "searchCapToken",
            false,
            vec![file_exists_anchor(&rel)],
        );
    }
    for i in 1..=16 {
        save_item(
            &kernel,
            &ctx,
            "ws:searchcap",
            "fact",
            &format!("Unrelated background doc {i:02}"),
            &format!("Filler text {i:02}"),
            "filler",
            false,
            Vec::new(),
        );
    }

    let stats_before = kernel.fs().stat_calls();
    let reads_before = kernel.fs().read_calls();
    let resp = harness
        .search(SearchRequest {
            ctx,
            scope_chain: sc,
            query: "searchCapToken".to_owned(),
            kind: None,
            limit: 20,
            include_events: false,
            include_items: true,
            verify_anchors: true,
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
    // The 13th and 14th anchored hits exceed the verification budget and are excluded rather
    // than returned unverified (`INV-02`, `ENG-04`).
    assert_eq!(resp.hits.len(), 12);
    assert_eq!(
        kernel.fs().stat_calls() - stats_before,
        12,
        "CodingHarness::search must verify at most 12 anchored Item hits"
    );
    assert_eq!(kernel.fs().read_calls() - reads_before, 0);
    let verified_count = resp
        .hits
        .iter()
        .filter(|h| h.anchor_status == Some(AnchorStatus::Current))
        .count();
    assert_eq!(verified_count, 12);
}

// ============================================================================
// Bounded, best-effort anchor cache persistence (CON-06a Busy fallback)
// ============================================================================

#[test]
#[allow(clippy::disallowed_methods)] // wall-clock bound: 25 ms commit cap vs 5,000 ms default
fn gate_cache_write_under_writer_contention_falls_back_to_busy_snapshot() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("store.db");
    let kernel = open(&db_path, 401);
    assert_eq!(kernel.config().busy_timeout_ms, 5_000);
    ensure_scope_ticking(&kernel, "ws:busycache", None);

    let root = WorkspaceRoot::parse("/work/repo-busycache").unwrap();
    let ctx = ctx_with_root(
        Some("sess_busycache"),
        chain("ws:busycache", &[]),
        Some(&root),
    );
    kernel
        .fs()
        .write_file(&root, "src/lock.rs", b"fn lock() {}\n", START_MS);
    let item_id = save_item(
        &kernel,
        &ctx,
        "ws:busycache",
        "anti_pattern",
        "Never hold busyCacheToken across awaits",
        "Release the guard before yielding.",
        "busyCacheToken",
        false,
        vec![file_exists_anchor("src/lock.rs")],
    );

    // A second Kernel pauses inside its write transaction, holding the SQLite writer lock.
    let (locked, ready) = std::sync::mpsc::channel();
    let (release, resume) = std::sync::mpsc::channel();
    struct PausedEntropy {
        locked: std::sync::mpsc::Sender<()>,
        resume: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }
    impl cz_core::Entropy for PausedEntropy {
        fn fill(&self, buf: &mut [u8]) {
            self.locked.send(()).unwrap();
            self.resume
                .lock()
                .unwrap()
                .recv_timeout(std::time::Duration::from_secs(10))
                .unwrap();
            SimEntropy::new(7).fill(buf);
        }
    }
    let competing = std::thread::spawn(move || {
        let writer = Kernel::open(
            coding_kernel_config(db_path),
            SimClock::new(START_MS),
            SimWorkspaceFs::new(),
            PausedEntropy {
                locked,
                resume: std::sync::Mutex::new(resume),
            },
        )
        .unwrap();
        writer
            .ingest(vec![IngestRequest {
                scope: ScopeId::parse("ws:busycache").unwrap(),
                parent_scope: None,
                auto_create_scope: false,
                channel: ChannelName::parse("cli").unwrap(),
                event_time: EpochMs(START_MS),
                author: AuthorId::parse("other").unwrap(),
                session_id: None,
                bound_session_id: None,
                external_ref: None,
                entities: String::new(),
                title: "Concurrent write".to_owned(),
                body: String::new(),
                raw: String::new(),
                kind: "turn".to_owned(),
                root_id: None,
                meta: json!({}),
            }])
            .unwrap();
    });
    ready
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();

    let harness = CodingHarness::with_default_policy(&kernel).unwrap();
    let started = std::time::Instant::now();
    let resp = harness
        .run_gate(GateRequest {
            ctx: ctx.clone(),
            scope_chain: chain("ws:busycache", &[]),
            prompt: "How do we handle busyCacheToken?".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
            turn_id: None,
            turn_cursor: None,
            external_candidates: Vec::new(),
        })
        .expect("cache persistence under contention must not fail the Gate");
    let elapsed = started.elapsed();
    release.send(()).unwrap();
    competing.join().unwrap();

    assert!(
        elapsed < std::time::Duration::from_millis(1_000),
        "anchor cache write must use the bounded commit busy_timeout, waited {elapsed:?}"
    );
    assert!(
        resp.trace_id.is_none(),
        "Busy fallback renders without a trace"
    );
    assert_eq!(resp.emitted_ids, vec![item_id.as_str().to_owned()]);
}

// ============================================================================
// Capped verification never lets unchecked anchored Items through (INV-02, ENG-04, ANC-01)
// ============================================================================

#[test]
fn zone1_excludes_older_missing_pin_ranked_after_12_unanchored_pins() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), 501);
    ensure_scope_ticking(&kernel, "ws:z1late", None);

    let root = WorkspaceRoot::parse("/work/repo-z1late").unwrap();
    let ctx = ctx_with_root(Some("sess_z1late"), chain("ws:z1late", &[]), Some(&root));
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();

    // Oldest pin is anchored to a file absent from this worktree; 12 newer pins render first.
    let missing_pin = save_item(
        &kernel,
        &ctx,
        "ws:z1late",
        "rule",
        "Late anchored pin",
        "Short.",
        "late",
        true,
        vec![file_exists_anchor("src/gone.rs")],
    );
    for i in 1..=12 {
        save_item(
            &kernel,
            &ctx,
            "ws:z1late",
            "rule",
            &format!("Unanchored pin {i:02}"),
            "Short.",
            "late",
            true,
            Vec::new(),
        );
    }

    let z1 = compile_zone1(&harness, ctx, "ws:z1late", false);
    assert!(z1.recompiled);
    assert!(
        !z1.pinned_ids.contains(&missing_pin),
        "a Missing pin past render position 12 must not be rendered"
    );
    assert_eq!(z1.pinned_ids.len(), 12);
    assert!(z1.critical_invalidation);
    assert!(z1.toc_markdown.contains("[INVALIDATED PIN]"));
    assert_eq!(kernel.fs().stat_calls(), 1);
}

#[test]
fn gate_never_emits_13th_anchored_item_left_unverified_by_the_cap() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), 502);
    ensure_scope_ticking(&kernel, "ws:gatelate", None);

    let root = WorkspaceRoot::parse("/work/repo-gatelate").unwrap();
    let ctx = ctx_with_root(
        Some("sess_gatelate"),
        chain("ws:gatelate", &[]),
        Some(&root),
    );
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();

    // 13 anchored items whose files are all absent: 12 are verified Missing and dropped; the
    // 13th exceeds the verification budget and must be excluded rather than emitted unchecked.
    let mut anchored = Vec::new();
    for i in 1..=13 {
        anchored.push(save_item(
            &kernel,
            &ctx,
            "ws:gatelate",
            "fact",
            &format!("gateLateToken rule {i:02}"),
            &format!("Details for gateLateToken module {i:02}"),
            "gateLateToken",
            false,
            vec![file_exists_anchor(&format!("src/gone_{i:02}.rs"))],
        ));
    }
    for i in 1..=15 {
        save_item(
            &kernel,
            &ctx,
            "ws:gatelate",
            "fact",
            &format!("Unrelated background item {i:02}"),
            &format!("Background corpus entry {i:02} for scope-local DF."),
            "background",
            false,
            Vec::new(),
        );
    }

    let resp = run_gate(&harness, ctx, "ws:gatelate", "Check gateLateToken rules");
    assert_eq!(kernel.fs().stat_calls(), 12);
    assert!(
        resp.emitted_ids
            .iter()
            .all(|id| !anchored.iter().any(|a| a.as_str() == id)),
        "no unverified or Missing anchored item may be emitted: {:?}",
        resp.emitted_ids
    );
    assert!(!resp.gate_fired);
    let payload = kernel
        .get_trace(resp.trace_id.as_ref().unwrap())
        .unwrap()
        .gate_payload()
        .unwrap();
    assert!(
        payload
            .candidates
            .iter()
            .all(|c| !anchored.iter().any(|a| a.as_str() == c.id))
    );
}

#[test]
fn search_with_all_current_anchors_preserves_kernel_mmr_order() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), 503);
    ensure_scope_ticking(&kernel, "ws:mmr", None);

    let root = WorkspaceRoot::parse("/work/repo-mmr").unwrap();
    let sc = chain("ws:mmr", &[]);
    let ctx = ctx_with_root(Some("sess_mmr"), sc.clone(), Some(&root));
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();
    kernel
        .fs()
        .write_file(&root, "src/mmr.rs", b"fn mmr() {}\n", START_MS);

    // Two near-duplicates outscore a distinct item, so MMR diversification places the distinct
    // item between them and the kernel order is not a plain score sort.
    let docs = [
        (
            "mmrOrderToken retry budget rule",
            "mmrOrderToken retry budget mmrOrderToken limit",
        ),
        (
            "mmrOrderToken retry budget rules",
            "mmrOrderToken retry budget mmrOrderToken limit",
        ),
        (
            "mmrOrderToken unrelated cache eviction",
            "cache eviction policy for mmrOrderToken",
        ),
    ];
    for (title, body) in docs {
        save_item(
            &kernel,
            &ctx,
            "ws:mmr",
            "fact",
            title,
            body,
            "mmrOrderToken",
            false,
            vec![file_exists_anchor("src/mmr.rs")],
        );
    }
    for i in 1..=6 {
        save_item(
            &kernel,
            &ctx,
            "ws:mmr",
            "fact",
            &format!("Background filler {i:02}"),
            &format!("Filler text {i:02}"),
            "filler",
            false,
            Vec::new(),
        );
    }

    let search = |verify_anchors: bool| {
        harness
            .search(SearchRequest {
                ctx: ctx.clone(),
                scope_chain: sc.clone(),
                query: "mmrOrderToken retry budget".to_owned(),
                kind: None,
                limit: 10,
                include_events: false,
                include_items: true,
                verify_anchors,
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
            .unwrap()
    };
    let plain = search(false);
    let ids =
        |resp: &cz_core::SearchResponse| resp.hits.iter().map(|h| h.id.clone()).collect::<Vec<_>>();
    let mut score_sorted = plain.hits.clone();
    score_sorted.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
    assert_eq!(plain.hits.len(), 3);
    assert_ne!(
        ids(&plain),
        score_sorted
            .iter()
            .map(|h| h.id.clone())
            .collect::<Vec<_>>(),
        "fixture must produce an MMR order that differs from a plain score sort"
    );

    let verified = search(true);
    assert!(
        verified
            .hits
            .iter()
            .all(|h| h.anchor_status == Some(AnchorStatus::Current))
    );
    assert_eq!(
        ids(&verified),
        ids(&plain),
        "unchanged scores must keep MMR order"
    );
}
