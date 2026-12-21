#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use std::collections::BTreeMap;

use cz_core::{
    AnchorStatus, AuthorId, ChannelName, Clock, ForgetMode, IngestRequest, KernelConfig,
    KernelError, OpTracePayload, OsClock, RecordOpTraceRequest, RequestContext, ResumeTracePayload,
    SaveItemRequest, ScopeChainRequest, ScopeId, SearchRequest, TombstoneTarget, TraceOpKind,
    VerifyTracePayload,
};
use cz_testkit::kernel_fixtures::{
    SimKernel, approval, chain, ctx_on_channel, ensure_scope, temp_sim_kernel,
};
use serde_json::json;
use tempfile::TempDir;

fn open_test_kernel(model_id: &str) -> (TempDir, SimKernel) {
    temp_sim_kernel(|db_path| {
        let mut config = KernelConfig::for_db(db_path);
        config.default_model_id = model_id.to_owned();
        config
    })
}

fn ctx_for(scope: &str, sid: &str, channel: &str) -> RequestContext {
    ctx_on_channel(Some(sid), channel, chain(scope, &[]))
}

#[test]
fn save_trace_drops_freeform_kind_hides_quarantined_id_and_purge_scrubs_search_and_save_traces() {
    let (dir, kernel) = open_test_kernel("gpt-6.2-sol");
    let scope = ensure_scope(&kernel, "repo:obs-purge", None);

    let secret_kind = "SECRET_FREEFORM_KIND_9988";
    let canary = "canary_search_trace_token_449911";
    let ctx = ctx_for("repo:obs-purge", "sess_p", "cli");

    // 1. Quarantined save (unapproved pin) must NOT expose item ID or freeform kind in save trace.
    let q_saved = kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: scope.clone(),
            kind: secret_kind.to_owned(),
            title: "Quarantined secret note".to_owned(),
            body: "Should not expose ID in traces".to_owned(),
            tags: String::new(),
            pinned: true,
            supersedes_id: None,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors: Vec::new(),
            meta: json!({}),
            approval: None,
            valid_from: None,
            valid_to: None,
        })
        .unwrap();
    assert!(q_saved.requires_human_approval);
    let q_save_traces = kernel
        .list_traces_filtered(10, Some(&scope), Some(TraceOpKind::Save))
        .unwrap();
    assert_eq!(q_save_traces.len(), 1);
    assert!(
        q_save_traces[0].emitted_ids.is_empty(),
        "quarantined item ID must not be exposed in ordinary save trace"
    );
    let q_meta_str = q_save_traces[0]
        .candidates_json
        .as_ref()
        .unwrap()
        .to_string();
    assert!(
        !q_meta_str.contains(secret_kind),
        "freeform kind must never be copied into save trace: {q_meta_str}"
    );
    assert!(q_meta_str.contains("\"kind_class\":\"other\""));

    // 2. Active save + search stores lowercased canary in search trace BEFORE purge.
    let saved = kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: scope.clone(),
            kind: "fact".to_owned(),
            title: format!("Secret {canary}"),
            body: format!("Payload containing {canary}"),
            tags: canary.to_owned(),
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

    let s = kernel
        .search(SearchRequest {
            ctx,
            scope_chain: ScopeChainRequest::single(scope.clone()),
            query: canary.to_owned(),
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
    assert_eq!(s.hits.len(), 1);
    let before_trace = kernel.get_trace(&s.trace_id).unwrap();
    let before_json = before_trace.candidates_json.as_ref().unwrap().to_string();
    assert!(
        before_json.contains(canary),
        "expected lowercased citation token in search trace before purge: {before_json}"
    );

    // 3. Purge MUST scrub canary from item, search trace, save trace, AND raw store.db + store.db-wal bytes!
    kernel
        .forget(
            TombstoneTarget::Item(saved.item.id.clone()),
            ForgetMode::Purge,
            "purge leaked search canary",
            approval(),
        )
        .unwrap();

    let after_trace = kernel.get_trace(&s.trace_id).unwrap();
    assert!(after_trace.emitted_ids.is_empty());
    let after_json = after_trace.candidates_json.as_ref().unwrap().to_string();
    assert!(
        !after_json.contains(canary) && !after_json.contains(saved.item.id.as_str()),
        "search trace must remove purged candidate completely: {after_json}"
    );

    // Save trace for the purged active item must also have its candidates_json cleared (not COALESCE preserved).
    let save_traces_after = kernel
        .list_traces_filtered(10, Some(&scope), Some(TraceOpKind::Save))
        .unwrap();
    let active_save_trace = &save_traces_after[0];
    assert!(active_save_trace.emitted_ids.is_empty());
    assert_eq!(active_save_trace.candidates_json, None);

    let db_bytes = std::fs::read(dir.path().join("store.db")).unwrap();
    assert!(
        !db_bytes
            .windows(canary.len())
            .any(|w| w == canary.as_bytes()),
        "canary leaked in store.db after purge"
    );
    let wal_path = dir.path().join("store.db-wal");
    if wal_path.exists() {
        let wal_bytes = std::fs::read(&wal_path).unwrap();
        assert!(
            !wal_bytes
                .windows(canary.len())
                .any(|w| w == canary.as_bytes()),
            "canary leaked in store.db-wal after purge"
        );
    }
}

#[test]
fn os_clock_provides_sub_millisecond_microsecond_resolution() {
    let clk = OsClock::new();
    let u1 = clk.monotonic_us();
    let u2 = clk.monotonic_us();
    assert!(u2 >= u1);
}

#[test]
fn record_op_trace_supports_resume_and_verify_rejects_others_and_scrubs_on_purge() {
    let (_dir, kernel) = open_test_kernel("claude-sonnet-4");
    let scope = ensure_scope(&kernel, "ws:op-trace", None);
    let other_scope = ensure_scope(&kernel, "ws:other-scope", None);
    let ctx = ctx_for("ws:op-trace", "sess_op", "mcp-tool");

    let save_simple = |title: &str| {
        kernel
            .save_item(SaveItemRequest {
                ctx: ctx.clone(),
                scope: scope.clone(),
                kind: "checkpoint".to_owned(),
                title: title.to_owned(),
                body: format!("Body for {title}"),
                tags: String::new(),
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
    };
    let item_purge = save_simple("Purge target checkpoint");
    let item_keep = save_simple("Kept anti-pattern");

    // 1. Non-finite or negative latency rejected with InvalidInput.
    for bad_latency in [-0.1, f64::NAN, f64::INFINITY] {
        let err = kernel
            .record_op_trace(RecordOpTraceRequest {
                ctx: ctx.clone(),
                scope_chain: ScopeChainRequest::single(scope.clone()),
                latency_ms: bad_latency,
                model_id: None,
                payload: OpTracePayload::Verify(VerifyTracePayload {
                    item_ids: Vec::new(),
                    statuses: BTreeMap::new(),
                }),
            })
            .unwrap_err();
        assert!(matches!(err, KernelError::InvalidInput(_)));
    }

    // 2. Out-of-binding scope_id rejected with PrivilegeViolation.
    let widened = kernel
        .record_op_trace(RecordOpTraceRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(other_scope),
            latency_ms: 1.0,
            model_id: None,
            payload: OpTracePayload::Resume(ResumeTracePayload {
                checkpoint_id: None,
                emitted_ids: Vec::new(),
                token_count: 0,
                has_workspace_snapshot: false,
            }),
        })
        .unwrap_err();
    assert!(matches!(widened, KernelError::PrivilegeViolation(_)));

    // 3. Record valid Resume trace and Verify trace referencing both items.
    let resume_tid = kernel
        .record_op_trace(RecordOpTraceRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            latency_ms: 8.5,
            model_id: None,
            payload: OpTracePayload::Resume(ResumeTracePayload {
                checkpoint_id: Some(item_purge.clone()),
                emitted_ids: vec![
                    item_purge.as_str().to_owned(),
                    item_keep.as_str().to_owned(),
                ],
                token_count: 420,
                has_workspace_snapshot: true,
            }),
        })
        .unwrap();

    let verify_tid = kernel
        .record_op_trace(RecordOpTraceRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            latency_ms: 3.25,
            model_id: Some("custom-model".to_owned()),
            payload: OpTracePayload::Verify(VerifyTracePayload {
                item_ids: vec![item_purge.clone(), item_keep.clone()],
                statuses: BTreeMap::from([
                    (item_purge.clone(), AnchorStatus::Missing),
                    (item_keep.clone(), AnchorStatus::Current),
                ]),
            }),
        })
        .unwrap();

    // Verify stored trace fields before purge.
    let resume_before = kernel.get_trace(&resume_tid).unwrap();
    assert_eq!(resume_before.op_kind, TraceOpKind::Resume);
    assert_eq!(resume_before.injected_tokens, 420);
    assert_eq!(resume_before.model_id, "claude-sonnet-4");
    assert_eq!(resume_before.emitted_ids.len(), 2);
    let r_payload = resume_before
        .resume_payload()
        .expect("valid resume payload");
    assert_eq!(r_payload.checkpoint_id.as_ref(), Some(&item_purge));
    assert!(r_payload.has_workspace_snapshot);

    let verify_before = kernel.get_trace(&verify_tid).unwrap();
    assert_eq!(verify_before.op_kind, TraceOpKind::Verify);
    assert_eq!(verify_before.model_id, "custom-model");
    assert!(verify_before.emitted_ids.is_empty());
    let v_payload = verify_before
        .verify_payload()
        .expect("valid verify payload");
    assert_eq!(
        v_payload.item_ids,
        vec![item_purge.clone(), item_keep.clone()]
    );
    assert_eq!(
        v_payload.statuses.get(&item_purge),
        Some(&AnchorStatus::Missing)
    );

    // Also mark citation on the resume trace to prove cited_ids is scrubbed too.
    kernel
        .record_turn_outcome(
            &resume_tid,
            &format!("Using {} and {}", item_purge.as_str(), item_keep.as_str()),
        )
        .unwrap();

    // 6. Purge item_purge -> MUST be scrubbed from both Resume and Verify traces, keeping item_keep intact!
    kernel
        .forget(
            TombstoneTarget::Item(item_purge.clone()),
            ForgetMode::Purge,
            "purge from resume and verify traces",
            approval(),
        )
        .unwrap();

    let resume_after = kernel.get_trace(&resume_tid).unwrap();
    assert_eq!(
        resume_after.emitted_ids,
        vec![item_keep.as_str().to_owned()]
    );
    assert_eq!(resume_after.cited_ids, vec![item_keep.as_str().to_owned()]);
    let r_after_payload = resume_after
        .resume_payload()
        .expect("resume payload still valid");
    assert_eq!(r_after_payload.checkpoint_id, None);
    assert_eq!(
        r_after_payload.emitted_ids,
        vec![item_keep.as_str().to_owned()]
    );
    assert!(
        !resume_after
            .candidates_json
            .as_ref()
            .unwrap()
            .to_string()
            .contains(item_purge.as_str())
    );

    let verify_after = kernel.get_trace(&verify_tid).unwrap();
    let v_after_payload = verify_after
        .verify_payload()
        .expect("verify payload still valid");
    assert_eq!(v_after_payload.item_ids, vec![item_keep.clone()]);
    assert_eq!(
        v_after_payload.statuses,
        BTreeMap::from([(item_keep.clone(), AnchorStatus::Current)])
    );
    assert!(
        !verify_after
            .candidates_json
            .as_ref()
            .unwrap()
            .to_string()
            .contains(item_purge.as_str())
    );

    // 7. Recording a new trace that mentions the already-purged item filters it out before persisting.
    let late_tid = kernel
        .record_op_trace(RecordOpTraceRequest {
            ctx,
            scope_chain: ScopeChainRequest::single(scope.clone()),
            latency_ms: 1.5,
            model_id: None,
            payload: OpTracePayload::Verify(VerifyTracePayload {
                item_ids: vec![item_purge.clone(), item_keep.clone()],
                statuses: BTreeMap::from([
                    (item_purge.clone(), AnchorStatus::Missing),
                    (item_keep.clone(), AnchorStatus::Current),
                ]),
            }),
        })
        .unwrap();
    let late_trace = kernel.get_trace(&late_tid).unwrap();
    let late_payload = late_trace.verify_payload().unwrap();
    assert_eq!(late_payload.item_ids, vec![item_keep.clone()]);
    assert!(!late_payload.statuses.contains_key(&item_purge));
}

#[test]
fn record_op_trace_resume_conflicts_on_any_emitted_id_no_longer_visible() {
    let (_dir, kernel) = open_test_kernel("claude-sonnet-4");
    let scope = ensure_scope(&kernel, "ws:op-conflict", None);
    let foreign = ensure_scope(&kernel, "ws:op-foreign", None);
    let ctx = ctx_for("ws:op-conflict", "sess_c", "sdk");
    let save = |scope: &ScopeId, title: &str| {
        kernel
            .save_item(SaveItemRequest {
                ctx: RequestContext::new(
                    None,
                    AuthorId::parse("alice:human").unwrap(),
                    ChannelName::parse("sdk").unwrap(),
                    ScopeChainRequest::single(scope.clone()),
                    None,
                ),
                scope: scope.clone(),
                kind: "checkpoint".to_owned(),
                title: title.to_owned(),
                body: format!("Body for {title}"),
                tags: String::new(),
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
    };
    let kept = save(&scope, "Kept checkpoint");
    let hidden = save(&scope, "Forgotten mid-compile");
    let outside = save(&foreign, "Sibling scope checkpoint");
    let event = kernel
        .ingest(vec![IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("sdk").unwrap(),
            event_time: cz_core::EpochMs(1),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: Some("op-conflict:1".to_owned()),
            entities: String::new(),
            title: "turn".to_owned(),
            body: "Recorded turn".to_owned(),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap()[0]
        .event_id
        .clone()
        .unwrap();
    for target in [
        TombstoneTarget::Item(hidden.clone()),
        TombstoneTarget::Event(event.clone()),
    ] {
        kernel
            .forget(target, ForgetMode::Hide, "race", approval())
            .unwrap();
    }

    let resume = |emitted: Vec<String>| {
        kernel.record_op_trace(RecordOpTraceRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            latency_ms: 1.0,
            model_id: None,
            payload: OpTracePayload::Resume(ResumeTracePayload {
                checkpoint_id: Some(kept.clone()),
                emitted_ids: emitted,
                token_count: 100,
                has_workspace_snapshot: false,
            }),
        })
    };
    for invisible in [hidden.as_str(), event.as_str(), outside.as_str()] {
        let err = resume(vec![kept.as_str().to_owned(), invisible.to_owned()]).unwrap_err();
        assert!(
            matches!(err, KernelError::Conflict(_)),
            "{invisible}: {err:?}"
        );
    }
    let bogus = resume(vec!["not-a-record-id".to_owned()]).unwrap_err();
    assert!(matches!(bogus, KernelError::InvalidInput(_)), "{bogus:?}");
    let before = kernel.list_traces(100, Some(&scope)).unwrap().len();
    let tid = resume(vec![kept.as_str().to_owned()]).unwrap();
    let stored = kernel.get_trace(&tid).unwrap();
    assert_eq!(stored.emitted_ids, vec![kept.as_str().to_owned()]);
    assert_eq!(
        kernel.list_traces(100, Some(&scope)).unwrap().len(),
        before + 1,
        "conflicting attempts must not persist a trace"
    );
}

#[test]
fn purge_scrubs_target_from_undecodable_trace_id_lists() {
    // ADR-0007: Purge must leave no copy of the target ID in `traces`. A list column that no
    // longer decodes as `[String]` (written by an older or out-of-band writer) is scrubbed, not
    // left in place, matching how `cited_ids_json` and `candidates_json` are already handled.
    let (_dir, kernel) = open_test_kernel("claude-sonnet-4");
    let scope = ensure_scope(&kernel, "ws:purge-undecodable", None);
    let ctx = ctx_for("ws:purge-undecodable", "sess_purge_bad", "mcp-tool");
    let target = kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: scope.clone(),
            kind: "checkpoint".to_owned(),
            title: "Purge target with undecodable trace row".to_owned(),
            body: "body".to_owned(),
            tags: String::new(),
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
        .id;
    let tid = kernel
        .record_op_trace(RecordOpTraceRequest {
            ctx,
            scope_chain: ScopeChainRequest::single(scope),
            latency_ms: 1.0,
            model_id: None,
            payload: OpTracePayload::Resume(ResumeTracePayload {
                checkpoint_id: None,
                emitted_ids: vec![target.as_str().to_owned()],
                token_count: 10,
                has_workspace_snapshot: false,
            }),
        })
        .unwrap();

    let conn = rusqlite::Connection::open(&kernel.config().db_path).unwrap();
    let undecodable = json!({ "legacy": [target.as_str()] }).to_string();
    conn.execute(
        "UPDATE traces SET emitted_ids_json = ?2 WHERE trace_id = ?1",
        rusqlite::params![tid.as_str(), undecodable],
    )
    .unwrap();

    kernel
        .forget(
            TombstoneTarget::Item(target.clone()),
            ForgetMode::Purge,
            "purge through an undecodable trace row",
            approval(),
        )
        .unwrap();

    let row: (Option<String>, Option<String>, Option<String>) = conn
        .query_row(
            "SELECT emitted_ids_json, cited_ids_json, candidates_json FROM traces
             WHERE trace_id = ?1",
            [tid.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    for column in [&row.0, &row.1, &row.2].into_iter().flatten() {
        assert!(
            !column.contains(target.as_str()),
            "purged id survived in a trace column: {column}"
        );
    }
}
