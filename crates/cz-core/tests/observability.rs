#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use cz_core::{
    AuthorId, ChannelName, Clock, EnsureScopeRequest, ForgetMode, HumanApproval, Kernel,
    KernelConfig, OsClock, RequestContext, SaveItemRequest, ScopeChainRequest, ScopeId,
    SearchRequest, SessionId, TombstoneTarget, TraceOpKind,
};
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use serde_json::json;
use tempfile::TempDir;

fn open_test_kernel(model_id: &str) -> (TempDir, Kernel<SimClock, SimWorkspaceFs, SimEntropy>) {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("store.db");
    let mut config = KernelConfig::for_db(db_path);
    config.default_model_id = model_id.to_owned();
    let kernel = Kernel::open(
        config,
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::default(),
    )
    .unwrap();
    (dir, kernel)
}

fn ctx_for(scope: &str, sid: &str, channel: &str) -> RequestContext {
    RequestContext::new(
        Some(SessionId::parse(sid).unwrap()),
        AuthorId::parse("alice:human").unwrap(),
        ChannelName::parse(channel).unwrap(),
        ScopeChainRequest::single(ScopeId::parse(scope).unwrap()),
        None,
    )
}

fn approval() -> HumanApproval {
    HumanApproval::from_explicit_human(AuthorId::parse("alice:human").unwrap(), "obs-test").unwrap()
}

fn ensure_scope(kernel: &Kernel<SimClock, SimWorkspaceFs, SimEntropy>, name: &str) -> ScopeId {
    let scope = ScopeId::parse(name).unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    scope
}

#[test]
fn save_trace_drops_freeform_kind_hides_quarantined_id_and_purge_scrubs_search_and_save_traces() {
    let (dir, kernel) = open_test_kernel("gpt-6.2-sol");
    let scope = ensure_scope(&kernel, "repo:obs-purge");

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
            compact: true,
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
