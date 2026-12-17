//! Live per-worktree Anchor integration tests for Gate, Zone 1, and Search
//! (`SRC-03`, `GAT-02`, `GAT-03`, `ZON-01`, `ZON-02`, `ANC-01`..`ANC-04`, `TRC-03`, `CON-06`, `CON-08`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use cz_coding::{CodingHarness, GatePolicy, GateRequest, ReplayRequest, coding_kernel_config};
use cz_core::{
    AnchorInput, AnchorStatus, AuthorId, ChannelName, EnsureScopeRequest, EpochMs, HumanApproval,
    IngestRequest, ItemId, Kernel, RequestContext, SaveItemRequest, ScopeChainRequest, ScopeId,
    SessionId, TraceFeedback, WorkspaceRoot,
};
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use serde_json::json;
use tempfile::TempDir;

type SimKernel = Kernel<SimClock, SimWorkspaceFs, SimEntropy>;

const START_MS: i64 = 1_765_000_000_000;

fn open(db: &Path, seed: u64) -> SimKernel {
    let mut cfg = coding_kernel_config(db);
    cfg.default_model_id = "claude-opus-5-5".to_owned();
    Kernel::open(
        cfg,
        SimClock::new(START_MS),
        SimWorkspaceFs::new(),
        SimEntropy::new(seed),
    )
    .unwrap()
}

fn ensure_scope(kernel: &SimKernel, id: &str) {
    kernel.clock().advance_ms(2);
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: ScopeId::parse(id).unwrap(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
}

fn chain(primary: &str) -> ScopeChainRequest {
    ScopeChainRequest::single(ScopeId::parse(primary).unwrap())
}

fn ctx_with_root(
    session: Option<&str>,
    binding: ScopeChainRequest,
    root: Option<&WorkspaceRoot>,
) -> RequestContext {
    RequestContext::new(
        session.map(|s| SessionId::parse(s).unwrap()),
        AuthorId::parse("alice:human").unwrap(),
        ChannelName::parse("cli").unwrap(),
        binding,
        root.cloned(),
    )
}

fn approval() -> HumanApproval {
    HumanApproval::from_explicit_human(AuthorId::parse("alice:human").unwrap(), "m2-slice-c")
        .unwrap()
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
    kernel.clock().advance_ms(5);
    kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: ScopeId::parse(scope).unwrap(),
            kind: kind.to_owned(),
            title: title.to_owned(),
            body: body.to_owned(),
            tags: tags.to_owned(),
            pinned,
            supersedes_id: None,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors,
            meta: json!({}),
            approval: Some(approval()),
        })
        .unwrap()
        .item
        .id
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
            scope_chain: chain(scope),
            prompt: prompt.to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
            turn_id: None,
            turn_cursor: None,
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
    ensure_scope(&kernel, "ws:gate");

    let root = WorkspaceRoot::parse("/work/repo-gate").unwrap();
    let sc = chain("ws:gate");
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
    ensure_scope(&kernel, "ws:gate2");

    let root = WorkspaceRoot::parse("/work/repo-gate2").unwrap();
    let sc = chain("ws:gate2");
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
    ensure_scope(&kernel, "ws:drift");

    let root = WorkspaceRoot::parse("/work/repo-drift").unwrap();
    let sc = chain("ws:drift");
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
    ensure_scope(&kernel, "ws:cap12");

    let root = WorkspaceRoot::parse("/work/repo-cap12").unwrap();
    let sc = chain("ws:cap12");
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
    ensure_scope(&kernel, "ws:unanchored");

    let root = WorkspaceRoot::parse("/work/repo-unanchored").unwrap();
    let sc = chain("ws:unanchored");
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
    ensure_scope(&kernel, "ws:replay");

    let root = WorkspaceRoot::parse("/work/repo-replay").unwrap();
    let sc = chain("ws:replay");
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
