#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

//! `CodingHarness::run_gate` passes `external_candidates` straight to
//! `Kernel::retrieve_recall_candidates` (`SRC-05`, `GAT-02`), so a paraphrase hint can fire the
//! Gate while an unauthorized hint never reaches the card or the Trace (`RT-43`).

use cz_coding::{CodingHarness, GateRequest, coding_kernel_config};
use cz_core::{
    AuthorId, ChannelName, Clock, ExternalCandidate, IngestRequest, ItemId, KernelError,
    RequestContext, SaveItemRequest, ScopeId, TraceRecord,
};
use cz_testkit::kernel_fixtures::{
    SimKernel, chain, ctx, ensure_scope, item_request, save_item_after, temp_sim_kernel,
};
use tempfile::TempDir;

/// Shares no term with any seeded Item.
const PROMPT: &str = "why did postgres exhaust its connections overnight";

struct Seeded {
    _dir: TempDir,
    kernel: SimKernel,
    ctx: RequestContext,
    paraphrase: ItemId,
    sibling: ItemId,
}

fn seed() -> Seeded {
    let (dir, kernel) = temp_sim_kernel(coding_kernel_config);
    ensure_scope(&kernel, "repo:active", None);
    ensure_scope(&kernel, "repo:other", None);
    let ctx = ctx(Some("sess_gate"), chain("repo:active", &[]));
    let paraphrase = save_item_after(
        &kernel,
        2,
        SaveItemRequest {
            kind: "anti_pattern".to_owned(),
            ..item_request(&ctx, "repo:active", "Never add three JWT refresh retries")
        },
    );
    let other_ctx = ctx_other();
    let sibling = save_item_after(
        &kernel,
        2,
        SaveItemRequest {
            kind: "anti_pattern".to_owned(),
            ..item_request(&other_ctx, "repo:other", "Sibling secret runbook")
        },
    );
    Seeded {
        _dir: dir,
        kernel,
        ctx,
        paraphrase,
        sibling,
    }
}

fn ctx_other() -> RequestContext {
    ctx(Some("sess_other"), chain("repo:other", &[]))
}

fn gate(s: &Seeded, turn: &str, external_candidates: Vec<ExternalCandidate>) -> TraceRecord {
    let resp = CodingHarness::with_default_policy(&s.kernel)
        .unwrap()
        .run_gate(GateRequest {
            ctx: s.ctx.clone(),
            scope_chain: chain("repo:active", &[]),
            prompt: PROMPT.to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
            turn_id: Some(turn.to_owned()),
            turn_cursor: None,
            external_candidates,
        })
        .unwrap();
    let trace = s.kernel.get_trace(resp.trace_id.as_ref().unwrap()).unwrap();
    assert_eq!(trace.emitted_ids, resp.emitted_ids);
    assert_eq!(trace.gate_fired, resp.gate_fired);
    trace
}

fn ext(id: &str, rank: u32, similarity: f64) -> ExternalCandidate {
    ExternalCandidate {
        id: id.to_owned(),
        rank,
        similarity,
    }
}

fn trace_candidate_ids(trace: &TraceRecord) -> Vec<String> {
    trace
        .gate_payload()
        .unwrap()
        .candidates
        .into_iter()
        .map(|c| c.id)
        .collect()
}

#[test]
fn paraphrase_external_candidate_fires_the_gate_without_lexical_overlap() {
    let s = seed();

    // Lexical-only: silence, no candidates.
    let silent = gate(&s, "t1", Vec::new());
    assert!(!silent.gate_fired);
    assert!(trace_candidate_ids(&silent).is_empty());

    // Semantic-only anti_pattern at r_vec = 1, similarity 0.95 (coding profile):
    // sem_norm = 0.325 + 0.35 * 0.95 = 0.6575; score = 0.60 * 0.6575 + 0.15 + 0.10 + 0.08 = 0.7245
    // >= score_threshold 0.52 with a single candidate, so the Gate fires (GAT-02).
    let fired = gate(&s, "t2", vec![ext(s.paraphrase.as_str(), 1, 0.95)]);
    assert!(fired.gate_fired);
    assert_eq!(fired.emitted_ids, vec![s.paraphrase.as_str().to_owned()]);
    let payload = fired.gate_payload().unwrap();
    assert_eq!(payload.candidates.len(), 1);
    assert!((payload.candidates[0].score - 0.7245).abs() < 1e-12);
    assert!((payload.candidates[0].bm25_norm - 0.6575).abs() < 1e-12);

    // Below min_semantic_similarity the semantic-only hint is dropped: silence again.
    let dropped = gate(&s, "t3", vec![ext(s.paraphrase.as_str(), 1, 0.50)]);
    assert!(!dropped.gate_fired);
    assert!(trace_candidate_ids(&dropped).is_empty());
}

#[test]
fn unauthorized_external_candidate_never_reaches_the_card_or_the_trace() {
    let s = seed();
    let leaked = gate(
        &s,
        "t1",
        vec![
            ext(s.sibling.as_str(), 1, 0.99),
            ext(s.paraphrase.as_str(), 2, 0.95),
        ],
    );
    let clean = gate(&s, "t2", vec![ext(s.paraphrase.as_str(), 2, 0.95)]);
    for trace in [&leaked, &clean] {
        assert!(trace.emitted_ids.iter().all(|id| id != s.sibling.as_str()));
        assert!(
            trace_candidate_ids(trace)
                .iter()
                .all(|id| id != s.sibling.as_str())
        );
        let raw = serde_json::to_string(&trace.candidates_json).unwrap();
        assert!(!raw.contains(s.sibling.as_str()), "{raw}");
    }
    assert_eq!(leaked.emitted_ids, clean.emitted_ids);
    // Same candidates and decision (only the first turn's Zone 1 recompile flag differs).
    let (leaked_payload, clean_payload) = (
        leaked.gate_payload().unwrap(),
        clean.gate_payload().unwrap(),
    );
    assert_eq!(leaked_payload.candidates, clean_payload.candidates);
    assert_eq!(
        leaked_payload.decision_reason,
        clean_payload.decision_reason
    );
    assert_eq!(
        leaked_payload.trigger_candidate_id,
        clean_payload.trigger_candidate_id
    );

    // Positive control: the sibling Item fires a Gate bound to its own Scope.
    let resp = CodingHarness::with_default_policy(&s.kernel)
        .unwrap()
        .run_gate(GateRequest {
            ctx: ctx_other(),
            scope_chain: chain("repo:other", &[]),
            prompt: PROMPT.to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
            turn_id: Some("t3".to_owned()),
            turn_cursor: None,
            external_candidates: vec![ext(s.sibling.as_str(), 1, 0.99)],
        })
        .unwrap();
    assert_eq!(resp.emitted_ids, vec![s.sibling.as_str().to_owned()]);
}

#[test]
fn rt43b_gate_decision_is_unchanged_by_a_sibling_flood_with_scope_local_idf() {
    let (_dir, kernel) = temp_sim_kernel(|path| {
        let mut config = coding_kernel_config(path);
        config.scoring_profile.use_scope_local_idf = true;
        config
    });
    ensure_scope(&kernel, "repo:active", None);
    ensure_scope(&kernel, "repo:other", None);
    let active = ctx(Some("sess_gate"), chain("repo:active", &[]));
    for (kind, title, body) in [
        (
            "anti_pattern",
            "Never add three pgbouncer retries",
            "Three refresh retries exhausted pgbouncer.",
        ),
        (
            "fact",
            "Pool sizing",
            "Size pgbouncer for transaction mode.",
        ),
        ("fact", "Logging", "Keep info logging."),
    ] {
        save_item_after(
            &kernel,
            2,
            SaveItemRequest {
                kind: kind.to_owned(),
                body: body.to_owned(),
                ..item_request(&active, "repo:active", title)
            },
        );
    }
    let run = |turn: &str| {
        let resp = CodingHarness::with_default_policy(&kernel)
            .unwrap()
            .run_gate(GateRequest {
                ctx: active.clone(),
                scope_chain: chain("repo:active", &[]),
                prompt: "pgbouncer retries keep failing".to_owned(),
                open_files: Vec::new(),
                active_resources: Vec::new(),
                force_cold_refresh: false,
                turn_id: Some(turn.to_owned()),
                turn_cursor: None,
                external_candidates: Vec::new(),
            })
            .unwrap();
        let trace = kernel.get_trace(resp.trace_id.as_ref().unwrap()).unwrap();
        let payload = trace.gate_payload().unwrap();
        (
            resp.gate_fired,
            resp.emitted_ids,
            payload.candidates,
            payload.decision_reason,
        )
    };
    let before = run("t1");
    assert!(!before.2.is_empty());
    let other = ctx(Some("sess_other"), chain("repo:other", &[]));
    for i in 0..300 {
        save_item_after(
            &kernel,
            1,
            SaveItemRequest {
                body: "pgbouncer retries in another repo".to_owned(),
                ..item_request(&other, "repo:other", &format!("Other pgbouncer item {i}"))
            },
        );
    }
    for i in 0..700 {
        kernel.clock().advance_ms(1);
        kernel
            .ingest(vec![IngestRequest {
                scope: ScopeId::parse("repo:other").unwrap(),
                parent_scope: None,
                auto_create_scope: false,
                channel: ChannelName::parse("cli").unwrap(),
                event_time: kernel.clock().now_ms(),
                author: AuthorId::parse("alice:human").unwrap(),
                session_id: None,
                bound_session_id: None,
                external_ref: None,
                entities: String::new(),
                title: format!("Other pgbouncer retries {i}"),
                body: "pgbouncer retries elsewhere".to_owned(),
                raw: String::new(),
                kind: "turn".to_owned(),
                root_id: None,
                meta: serde_json::json!({}),
            }])
            .unwrap();
    }
    assert_eq!(before, run("t2"));
}

#[test]
fn out_of_contract_external_candidates_fail_before_any_read_or_narrowing_check() {
    let s = seed();
    let too_many: Vec<ExternalCandidate> = (0..65_u32)
        .map(|i| ext(&format!("it_{i:026}"), i + 1, 0.9))
        .collect();
    let gate_req = |scope_chain, external_candidates| GateRequest {
        ctx: s.ctx.clone(),
        scope_chain,
        prompt: PROMPT.to_owned(),
        open_files: Vec::new(),
        active_resources: Vec::new(),
        force_cold_refresh: false,
        turn_id: Some("t_invalid".to_owned()),
        turn_cursor: None,
        external_candidates,
    };
    let harness = CodingHarness::with_default_policy(&s.kernel).unwrap();
    let traces_before = s.kernel.list_traces(1_000, None).unwrap().len();

    // Sensitivity: the over-broad chain alone is a privilege violation.
    let broad = || chain("repo:active", &["repo:other"]);
    assert!(matches!(
        harness.run_gate(gate_req(broad(), Vec::new())),
        Err(KernelError::PrivilegeViolation(_))
    ));

    // Validation runs first (specs/01 `SRC-05`): 65 candidates are ERR_INVALID_INPUT even with an
    // over-broad chain, and so are rank 0 / out-of-range similarity / duplicate ids.
    let invalid_lists = [
        too_many,
        vec![ext(s.paraphrase.as_str(), 0, 0.9)],
        vec![ext(s.paraphrase.as_str(), 1, 1.5)],
        vec![
            ext(s.paraphrase.as_str(), 1, 0.9),
            ext(s.paraphrase.as_str(), 2, 0.8),
        ],
    ];
    for list in invalid_lists {
        let err = harness.run_gate(gate_req(broad(), list)).unwrap_err();
        assert!(matches!(err, KernelError::InvalidInput(_)), "{err:?}");
    }

    // Nothing was read into or written for this Session: no Trace, no Zone 1 state.
    assert_eq!(
        s.kernel.list_traces(1_000, None).unwrap().len(),
        traces_before
    );
    let zone1 = s
        .kernel
        .inspect_zone1_state(&s.ctx, &chain("repo:active", &[]))
        .unwrap();
    assert!(zone1.warm.is_none());
    assert!(zone1.observed_zone1_compiled_at.is_none());
}
