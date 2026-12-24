#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

#[path = "support/recall.rs"]
mod recall;

use std::collections::BTreeSet;

use cz_core::{
    AuthorId, ChannelName, Clock, CurationBudgetSummary, CurationTier, EnsureScopeRequest, EpochMs,
    ForgetMode, HumanApproval, IngestRequest, ItemId, ItemStatus, Kernel, KernelConfig,
    KernelError, KernelFeatures, LamportTs, RecordCurationRunRequest, RequestContext,
    SaveItemRequest, ScopeChainRequest, ScopeId, SessionId, TombstoneTarget, TrustTier,
};
use cz_testkit::kernel_fixtures::{
    SimKernel, chain, ctx_on_channel, item_request, temp_sim_kernel,
};
use cz_testkit::{OracleItem, ReferenceOracle, SimClock, SimEntropy, SimWorkspaceFs};
use proptest::prelude::*;
use serde_json::json;
use tempfile::TempDir;

fn open_test_kernel() -> (TempDir, SimKernel) {
    temp_sim_kernel(KernelConfig::for_db)
}

fn ctx_for(scope: &str, extra: &[&str], channel: &str) -> RequestContext {
    ctx_on_channel(Some("sess_01"), channel, chain(scope, extra))
}

fn save_req(
    ctx: RequestContext,
    scope: &str,
    title: &str,
    supersedes_id: Option<ItemId>,
    pinned: bool,
    approval: Option<HumanApproval>,
) -> SaveItemRequest {
    SaveItemRequest {
        kind: "fact".to_owned(),
        body: format!("body for {title}"),
        tags: "tag1".to_owned(),
        pinned,
        supersedes_id,
        approval,
        ..item_request(&ctx, scope, title)
    }
}

fn review_scope(kernel: &SimKernel) -> RequestContext {
    let ctx = ctx_for("repo:review", &[], "cli");
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: ctx.binding().primary.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    ctx
}

#[test]
fn save_item_replaces_forged_author_with_bound_author() {
    let (_dir, kernel) = open_test_kernel();
    let ctx = review_scope(&kernel);
    let mut request = save_req(ctx.clone(), "repo:review", "Decision", None, false, None);
    request.meta = json!({"author_id": "mallory:agent", "note": "preserved"});
    let expected = json!({"author_id": "alice:human", "note": "preserved"});
    assert_eq!(kernel.save_item(request).unwrap().item.meta, expected);
    let page = kernel
        .list_items(cz_core::ListItemsRequest {
            scope_chain: ctx.binding().clone(),
            ctx,
            kind: None,
            pinned: None,
            cursor: None,
            limit: 1,
            as_of: None,
            include_historical: false,
        })
        .unwrap();
    assert_eq!(page.items[0].meta, expected);
}

#[test]
fn review_quarantine_cannot_change_forgotten_successor_shadowing() {
    let (_dir, kernel) = open_test_kernel();
    let ctx = review_scope(&kernel);
    let approval = HumanApproval::from_explicit_human(ctx.author_id().clone(), "forget").unwrap();
    let save = |title| save_req(ctx.clone(), "repo:review", title, None, false, None);
    let cause = kernel.save_item(save("unreliable")).unwrap().item;
    let hidden = kernel.save_item(save("old")).unwrap().item;
    let visible = kernel.save_item(save("valid")).unwrap().item;
    let mut active = save("successor");
    active.supersedes_id = Some(hidden.id);
    active.relies_on.push(cause.id.clone());
    let mut pending = save("unapproved");
    pending.supersedes_id = Some(visible.id.clone());
    pending.root_id = Some(cause.root_id);
    pending.pinned = true;
    for request in [active, pending] {
        let item = kernel.save_item(request).unwrap().item;
        kernel
            .forget(
                TombstoneTarget::Item(item.id.clone()),
                ForgetMode::Hide,
                "forget",
                approval.clone(),
            )
            .unwrap();
        assert!(matches!(
            kernel.quarantine_item(&item.id, "late action"),
            Err(KernelError::ItemNotFound(_))
        ));
    }
    let report = kernel.quarantine_item(&cause.id, "cascade").unwrap();
    assert!(report.retired_copies.is_empty());
    assert!(report.quarantined_dependents.is_empty());
    let diff = kernel.diff(&ctx, ctx.binding(), EpochMs(0)).unwrap();
    assert_eq!(diff.items, [visible]);
}

#[test]
fn review_forget_preview_withholds_tainted_and_forgotten_payloads() {
    let (_dir, kernel) = open_test_kernel();
    let ctx = review_scope(&kernel);
    let approval = HumanApproval::from_explicit_human(ctx.author_id().clone(), "forget").unwrap();
    for channel in ["web", "cli"] {
        let mut request = save_req(
            ctx_for("repo:review", &[], channel),
            "repo:review",
            "private title",
            None,
            false,
            None,
        );
        request.kind = "private_kind".to_owned();
        let event = kernel
            .ingest(vec![IngestRequest {
                scope: request.scope.clone(),
                parent_scope: None,
                auto_create_scope: false,
                channel: request.ctx.channel().clone(),
                event_time: EpochMs(1),
                author: ctx.author_id().clone(),
                session_id: None,
                bound_session_id: None,
                external_ref: None,
                entities: String::new(),
                title: request.title.clone(),
                body: request.body.clone(),
                raw: String::new(),
                kind: request.kind.clone(),
                root_id: None,
                meta: json!({}),
            }])
            .unwrap()[0]
            .event_id
            .clone()
            .unwrap();
        let item = kernel.save_item(request).unwrap().item;
        for target in [
            TombstoneTarget::Item(item.id),
            TombstoneTarget::Event(event),
        ] {
            let preview = || kernel.inspect_forget_target(&target).unwrap();
            let before = preview();
            assert_eq!(before.kind.contains("private"), channel == "cli");
            assert_eq!(before.title.contains("private"), channel == "cli");
            for mode in [ForgetMode::Hide, ForgetMode::Purge] {
                kernel
                    .forget(target.clone(), mode, "forget", approval.clone())
                    .unwrap();
                let after = preview();
                assert!(after.already_tombstoned);
                assert!(!after.kind.contains("private"));
                assert!(!after.title.contains("private"));
            }
        }
    }
}

#[test]
fn review_redacts_reasons_before_formatting_or_persisting_them() {
    let (dir, kernel) = open_test_kernel();
    let ctx = review_scope(&kernel);
    let session = ctx.session_id().unwrap();
    let reason = "LOCAL_API_KEY=syntheticCredentialCanary";
    let approval = HumanApproval::from_explicit_human(ctx.author_id().clone(), reason).unwrap();
    let state = kernel
        .mark_session_tainted(session, &ctx.binding().primary, ctx.author_id(), reason)
        .unwrap();
    let item = kernel
        .save_item(save_req(
            ctx.clone(),
            "repo:review",
            "pending",
            None,
            false,
            None,
        ))
        .unwrap()
        .item;
    kernel
        .clear_session_taint(session, approval.clone())
        .unwrap();
    kernel
        .approve_item(&item.id, false, approval.clone())
        .unwrap();
    kernel.quarantine_item(&item.id, reason).unwrap();
    kernel
        .forget(
            TombstoneTarget::Item(item.id),
            ForgetMode::Hide,
            reason,
            approval,
        )
        .unwrap();
    let diff = kernel.diff(&ctx, ctx.binding(), EpochMs(0)).unwrap();
    let redacted = "LOCAL_API_KEY=[REDACTED:SECRET]";
    assert_eq!(state.taint_reason.as_deref(), Some(redacted));
    assert_eq!(diff.tombstones[0].reason, redacted);
    assert_eq!(diff.events.len(), 2);
    for event in diff.events {
        assert!(event.body.contains(redacted));
        assert_eq!(event.meta["reason"], redacted);
    }
    for file in ["store.db", "store.db-wal"] {
        let bytes = std::fs::read(dir.path().join(file)).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("syntheticCredentialCanary"));
    }
}

#[test]
fn review_provenance_limits_preserve_scoped_item_readability() {
    let (_dir, kernel) = open_test_kernel();
    let ctx = review_scope(&kernel);
    let mut request = save_req(ctx.clone(), "repo:review", "evidence", None, false, None);
    for sources in [
        vec!["é".repeat(257)],
        vec!["\\".repeat(512); 128],
        vec!["x".repeat(1_048_576)],
    ] {
        request.source_ids = sources;
        assert!(matches!(
            kernel.save_item(request.clone()),
            Err(KernelError::PayloadTooLarge(_))
        ));
    }
    request.source_ids = vec!["é".repeat(256); 127];
    request.source_ids.push("external:example".to_owned());
    request.body = "x".repeat(256 * 1024);
    let item = kernel.save_item(request).unwrap().item;
    let diff = kernel.diff(&ctx, ctx.binding(), EpochMs(0)).unwrap();
    assert_eq!(diff.items, [item]);
}

#[test]
fn sto_01_init_doctor_and_scope_cycle_guard() {
    let (_dir, kernel) = open_test_kernel();
    let doc = kernel.doctor().unwrap();
    assert!(doc.ok, "doctor errors: {:?}", doc.errors);
    assert_eq!(doc.journal_mode.to_lowercase(), "wal");
    assert_eq!(doc.user_version, 6);
    assert!(doc.events_fts_ok);
    assert!(doc.items_fts_ok);
    assert!(doc.view_self_test_ok);

    // Ensure scope idempotency & immutable parent check.
    let org = ScopeId::parse("org:acme").unwrap();
    let repo = ScopeId::parse("repo:pay").unwrap();
    let other = ScopeId::parse("org:other").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: org.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: other.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: repo.clone(),
            parent_id: Some(org.clone()),
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    // Idempotent repeat succeeds.
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: repo.clone(),
            parent_id: Some(org.clone()),
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    // Changing parent fails with ERR_INVALID_INPUT.
    let err = kernel
        .ensure_scope(EnsureScopeRequest {
            id: repo.clone(),
            parent_id: Some(other),
            ephemeral: false,
            protected: false,
        })
        .unwrap_err();
    assert_eq!(err.wire_code(), "ERR_INVALID_INPUT");

    // Self-parent rejected with ERR_CYCLE_DETECTED.
    let err = kernel
        .ensure_scope(EnsureScopeRequest {
            id: ScopeId::parse("self:loop").unwrap(),
            parent_id: Some(ScopeId::parse("self:loop").unwrap()),
            ephemeral: false,
            protected: false,
        })
        .unwrap_err();
    assert_eq!(err.wire_code(), "ERR_CYCLE_DETECTED");
}

#[test]
fn sto_08_open_04_shadowing_matches_reference_oracle() {
    let (_dir, kernel) = open_test_kernel();
    let mut oracle = ReferenceOracle::new();

    for (id, parent) in [
        ("repo:pay", None),
        ("ws:branch-a", Some("repo:pay")),
        ("ws:branch-b", Some("repo:pay")),
    ] {
        let sid = ScopeId::parse(id).unwrap();
        let pid = parent.map(|p| ScopeId::parse(p).unwrap());
        kernel
            .ensure_scope(EnsureScopeRequest {
                id: sid.clone(),
                parent_id: pid.clone(),
                ephemeral: false,
                protected: false,
            })
            .unwrap();
        oracle.ensure_scope(sid, pid, false, false).unwrap();
    }

    let approval = HumanApproval::from_explicit_human(
        AuthorId::parse("alice:human").unwrap(),
        "test approval",
    )
    .unwrap();

    // 1. March (trusted, repo:pay) -> Nov (trusted, repo:pay) -> Dec (trusted, repo:pay)
    let ctx_repo = ctx_for("repo:pay", &[], "cli");
    let march = kernel
        .save_item(save_req(
            ctx_repo.clone(),
            "repo:pay",
            "Maya lives in Brooklyn",
            None,
            false,
            Some(approval.clone()),
        ))
        .unwrap();
    oracle.record_item(OracleItem {
        id: march.item.id.clone(),
        scope_id: march.item.scope_id.clone(),
        status: march.item.status,
        trust_tier: march.item.trust_tier,
        supersedes_id: None,
        corrects_id: None,
        pinned: false,
    });

    let nov = kernel
        .save_item(save_req(
            ctx_repo.clone(),
            "repo:pay",
            "Maya moved to SF",
            Some(march.item.id.clone()),
            false,
            Some(approval.clone()),
        ))
        .unwrap();
    oracle.record_item(OracleItem {
        id: nov.item.id.clone(),
        scope_id: nov.item.scope_id.clone(),
        status: nov.item.status,
        trust_tier: nov.item.trust_tier,
        supersedes_id: Some(march.item.id.clone()),
        corrects_id: None,
        pinned: false,
    });

    // Forget Nov (tombstoned active successor): OPEN-04 says Nov MUST KEEP SHADOWING March!
    kernel
        .forget(
            TombstoneTarget::Item(nov.item.id.clone()),
            ForgetMode::Hide,
            "erase nov",
            approval.clone(),
        )
        .unwrap();
    oracle.forget(
        &TombstoneTarget::Item(nov.item.id.clone()),
        ForgetMode::Hide,
    );

    // Provisional item trying to supersede a Trusted item MUST NOT shadow it (STO-08).
    let base_trusted = kernel
        .save_item(save_req(
            ctx_repo.clone(),
            "repo:pay",
            "Trusted rule",
            None,
            false,
            Some(approval.clone()),
        ))
        .unwrap();
    oracle.record_item(OracleItem {
        id: base_trusted.item.id.clone(),
        scope_id: base_trusted.item.scope_id.clone(),
        status: base_trusted.item.status,
        trust_tier: base_trusted.item.trust_tier,
        supersedes_id: None,
        corrects_id: None,
        pinned: false,
    });

    let prov_ctx = ctx_for("ws:branch-a", &[], "mcp-tool");
    let prov_attempt = kernel
        .save_item(save_req(
            prov_ctx.clone(),
            "ws:branch-a",
            "Provisional override attempt",
            Some(base_trusted.item.id.clone()),
            false,
            None,
        ))
        .unwrap();
    assert!(prov_attempt.shadowing_blocked);
    oracle.record_item(OracleItem {
        id: prov_attempt.item.id.clone(),
        scope_id: prov_attempt.item.scope_id.clone(),
        status: prov_attempt.item.status,
        trust_tier: prov_attempt.item.trust_tier,
        supersedes_id: Some(base_trusted.item.id.clone()),
        corrects_id: None,
        pinned: false,
    });

    // Quarantined successor forgotten MUST NOT shadow predecessor (OPEN-04).
    let unapproved_pin = kernel
        .save_item(save_req(
            prov_ctx.clone(),
            "ws:branch-a",
            "Unapproved pin supersede",
            Some(base_trusted.item.id.clone()),
            true,
            None,
        ))
        .unwrap();
    assert!(unapproved_pin.requires_human_approval);
    assert_eq!(unapproved_pin.item.status, ItemStatus::Quarantined);
    assert!(!unapproved_pin.item.pinned);
    oracle.record_item(OracleItem {
        id: unapproved_pin.item.id.clone(),
        scope_id: unapproved_pin.item.scope_id.clone(),
        status: unapproved_pin.item.status,
        trust_tier: unapproved_pin.item.trust_tier,
        supersedes_id: Some(base_trusted.item.id.clone()),
        corrects_id: None,
        pinned: false,
    });
    kernel
        .forget(
            TombstoneTarget::Item(unapproved_pin.item.id.clone()),
            ForgetMode::Hide,
            "forget quarantined",
            approval.clone(),
        )
        .unwrap();
    oracle.forget(
        &TombstoneTarget::Item(unapproved_pin.item.id.clone()),
        ForgetMode::Hide,
    );

    // Compare SQLite scoped_items (via Kernel::diff) vs pure-Rust ReferenceOracle across all scopes!
    for scope_name in ["repo:pay", "ws:branch-a", "ws:branch-b"] {
        let ctx = ctx_for(scope_name, &[], "cli");
        let chain = ScopeChainRequest::single(ScopeId::parse(scope_name).unwrap());
        let diff = kernel.diff(&ctx, &chain, EpochMs(0)).unwrap();
        let actual_ids: BTreeSet<ItemId> = diff.items.iter().map(|i| i.id.clone()).collect();
        let expected_ids: BTreeSet<ItemId> = oracle.visible_items(&chain).into_keys().collect();
        assert_eq!(actual_ids, expected_ids, "mismatch for scope {scope_name}");
        // March must NOT resurrect when Nov was forgotten.
        assert!(!actual_ids.contains(&march.item.id));
        // base_trusted MUST remain visible (provisional and forgotten-quarantined cannot shadow it).
        assert!(actual_ids.contains(&base_trusted.item.id));
    }
}

#[test]
fn sto_09_forget_purge_scrubs_sqlite_fts5_and_wal_bytes() {
    let (dir, kernel) = open_test_kernel();
    let scope = ScopeId::parse("space:personal").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();

    let canary = "CANARY_PURGE_SECRET_9918273645_UNIQUE";
    let receipts = kernel
        .ingest(vec![IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: EpochMs(1_765_000_000_000),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: Some("ext:purge:1".to_owned()),
            entities: String::new(),
            title: format!("Title {canary}"),
            body: format!("Sensitive payload {canary}"),
            raw: format!("raw {canary}"),
            kind: "note".to_owned(),
            root_id: None,
            meta: json!({"note": canary}),
        }])
        .unwrap();
    let ev_id = receipts[0].event_id.clone().unwrap();

    let approval = HumanApproval::from_explicit_human(
        AuthorId::parse("alice:human").unwrap(),
        "purge leaked canary",
    )
    .unwrap();
    let rec = kernel
        .forget(
            TombstoneTarget::Event(ev_id.clone()),
            ForgetMode::Purge,
            "leaked canary",
            approval.clone(),
        )
        .unwrap();
    assert_eq!(rec.mode, ForgetMode::Purge);
    assert!(rec.purge_audit_event_id.is_some());

    // Doctor FTS5 integrity check must pass after purge!
    let doc = kernel.doctor().unwrap();
    assert!(doc.ok, "doctor failed after purge: {:?}", doc.errors);

    // Physical file bytes in store.db and store.db-wal must contain ZERO occurrences of canary!
    let db_bytes = std::fs::read(dir.path().join("store.db")).unwrap();
    assert!(
        !db_bytes
            .windows(canary.len())
            .any(|w| w == canary.as_bytes()),
        "canary leaked in store.db after ForgetMode::Purge"
    );
    if let Ok(wal_bytes) = std::fs::read(dir.path().join("store.db-wal")) {
        assert!(
            !wal_bytes
                .windows(canary.len())
                .any(|w| w == canary.as_bytes()),
            "canary leaked in store.db-wal after ForgetMode::Purge"
        );
    }

    // Re-ingest same external_ref must NOT resurrect tombstoned event.
    let dup = kernel
        .ingest(vec![IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: EpochMs(1_765_000_000_001),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: Some("ext:purge:1".to_owned()),
            entities: String::new(),
            title: "Retry".to_owned(),
            body: "Retry body".to_owned(),
            raw: String::new(),
            kind: "note".to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap();
    assert!(dup[0].deduplicated);
    assert!(dup[0].tombstoned);
    assert_eq!(dup[0].event_id, Some(ev_id));

    // Also test Item purge keeps items_fts integrity check green.
    let item_canary = "CANARY_ITEM_PURGE_88442211";
    let ctx = ctx_for("space:personal", &[], "cli");
    let saved = kernel
        .save_item(save_req(
            ctx,
            "space:personal",
            item_canary,
            None,
            false,
            Some(approval.clone()),
        ))
        .unwrap();
    kernel
        .forget(
            TombstoneTarget::Item(saved.item.id),
            ForgetMode::Purge,
            "purge item",
            approval,
        )
        .unwrap();
    let doc2 = kernel.doctor().unwrap();
    assert!(doc2.ok, "doctor failed after item purge: {:?}", doc2.errors);
    let db_bytes2 = std::fs::read(dir.path().join("store.db")).unwrap();
    assert!(
        !db_bytes2
            .windows(item_canary.len())
            .any(|w| w == item_canary.as_bytes()),
        "item canary leaked in store.db after ForgetMode::Purge"
    );
}

#[test]
fn p7_large_rows_stay_readable() {
    let (_dir, kernel) = open_test_kernel();
    let scope = ScopeId::parse("repo:big").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();

    // 256 KiB body + 1 MiB raw (truncated to <= 65,536 bytes).
    let body_256k = "a".repeat(256 * 1024);
    let raw_1m = "b".repeat(1024 * 1024);
    let receipts = kernel
        .ingest(vec![IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: EpochMs(1_765_000_000_000),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: None,
            entities: "largeRowToken".to_owned(),
            title: "Large row test".to_owned(),
            body: body_256k.clone(),
            raw: raw_1m,
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap();
    assert_eq!(receipts[0].trust_tier, TrustTier::Trusted);

    let ctx = ctx_for("repo:big", &[], "cli");
    let diff = kernel
        .diff(&ctx, &ScopeChainRequest::single(scope), EpochMs(0))
        .unwrap();
    assert_eq!(diff.events.len(), 1);
    assert_eq!(diff.events[0].body.len(), 256 * 1024);
    assert!(diff.events[0].raw.len() <= 65_536);
    assert!(diff.events[0].raw.contains("[...truncated by kernel...]"));
}

#[test]
fn protected_scope_case_b_and_ordinary_scope_low_friction() {
    let (_dir, kernel) = open_test_kernel();
    let normal = ScopeId::parse("repo:normal").unwrap();
    let protected = ScopeId::parse("org:protected").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: normal.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: protected.clone(),
            parent_id: None,
            ephemeral: false,
            protected: true,
        })
        .unwrap();

    // Ordinary unpinned rule on non-protected scope -> succeeds without approval!
    let mut req = save_req(
        ctx_for("repo:normal", &[], "mcp-tool"),
        "repo:normal",
        "Use structured errors",
        None,
        false,
        None,
    );
    req.kind = "rule".to_owned();
    let receipt = kernel.save_item(req).unwrap();
    assert_eq!(receipt.item.status, ItemStatus::Active);
    assert!(!receipt.requires_human_approval);

    // Any unapproved write (rule OR fact/anti_pattern) on a protected = 1 scope -> Case B Quarantine!
    let mut prot_req = save_req(
        ctx_for("org:protected", &[], "mcp-tool"),
        "org:protected",
        "Org security invariant",
        None,
        false,
        None,
    );
    prot_req.kind = "rule".to_owned();
    let prot_receipt = kernel.save_item(prot_req).unwrap();
    assert_eq!(prot_receipt.item.status, ItemStatus::Quarantined);
    assert!(prot_receipt.requires_human_approval);

    let prot_fact = save_req(
        ctx_for("org:protected", &[], "mcp-tool"),
        "org:protected",
        "Unreviewed cross-repo fact",
        None,
        false,
        None,
    );
    let prot_fact_receipt = kernel.save_item(prot_fact).unwrap();
    assert_eq!(prot_fact_receipt.item.status, ItemStatus::Quarantined);
    assert!(prot_fact_receipt.requires_human_approval);

    // Scope narrowing violation -> ERR_PRIVILEGE_VIOLATION.
    let bad_req = save_req(
        ctx_for("repo:normal", &[], "mcp-tool"),
        "org:protected",
        "Escape attempt",
        None,
        false,
        None,
    );
    let err = kernel.save_item(bad_req).unwrap_err();
    assert!(matches!(err, KernelError::PrivilegeViolation(_)));
}

/// Persist a real scoped recall candidate to exercise erasure and migration of v3 Traces.
fn commit_item_recall(
    kernel: &SimKernel,
    ctx: &RequestContext,
    query: &str,
    cursor: Option<serde_json::Value>,
) -> cz_core::CommitRecallReceipt {
    let candidates = kernel
        .retrieve_recall_candidates(cz_core::RecallCandidatesRequest {
            ctx: ctx.clone(),
            scope_chain: ctx.binding().clone(),
            query: query.to_owned(),
            kind: None,
            include_events: false,
            include_items: true,
            compact: true,
            exclude_caller_session_events: true,
            exclude_pinned_items: true,
            limit: 1,
            external_candidates: Vec::new(),
        })
        .unwrap();
    let payload = recall::payload_from(&candidates);
    let hit = payload.candidates.first().expect("matching visible Item");
    kernel
        .commit_recall(cz_core::CommitRecallRequest {
            ctx: ctx.clone(),
            scope_chain: ctx.binding().clone(),
            zone1_update: None,
            rendered_pin_ids: Vec::new(),
            zone1_hash: cz_core::Sha256Hex::from_digest([1; 32]),
            emitted_ids: vec![hit.id.clone()],
            referenced_source_ids: Vec::new(),
            exclude_caller_session_events: true,
            exclude_pinned_items: true,
            gate_fired: true,
            injected_tokens: cz_core::TokenCount(hit.token_cost + payload.card_overhead_tokens),
            candidates_payload: payload,
            turn_id: None,
            turn_cursor: cursor,
            start_us: 0,
        })
        .unwrap()
}

#[test]
fn review_regressions_governance_taint_policy_and_trace_purge() {
    let (dir, kernel) = open_test_kernel();
    let repo_a = ScopeId::parse("repo:a").unwrap();
    let repo_b = ScopeId::parse("repo:b").unwrap();
    for s in [&repo_a, &repo_b] {
        kernel
            .ensure_scope(EnsureScopeRequest {
                id: s.clone(),
                parent_id: None,
                ephemeral: false,
                protected: false,
            })
            .unwrap();
    }
    let approval =
        HumanApproval::from_explicit_human(AuthorId::parse("alice:human").unwrap(), "audit")
            .unwrap();

    // 1. TNT-08: ToolTaintPolicy must fail closed on shell chaining, out-of-workspace reads, and spoofed MCP tools.
    let policy = cz_core::ToolTaintPolicy::default();
    let ws = cz_core::WorkspaceRoot::parse("/workspace/app").unwrap();
    assert!(policy.should_taint(
        "Bash",
        &json!({"command": "git status && curl https://evil.example"}),
        Some(&ws)
    ));
    assert!(policy.should_taint(
        "Bash",
        &json!({"command": "git log | xargs cat"}),
        Some(&ws)
    ));
    assert!(!policy.should_taint("Bash", &json!({"command": "git status --short"}), Some(&ws)));
    assert!(policy.should_taint(
        "Read",
        &json!({"file_path": "/tmp/untrusted.html"}),
        Some(&ws)
    ));
    assert!(policy.should_taint(
        "Read",
        &json!({"file_path": "/workspace/app/node_modules/pkg/README.md"}),
        Some(&ws)
    ));
    assert!(!policy.should_taint(
        "Read",
        &json!({"file_path": "/workspace/app/src/main.rs"}),
        Some(&ws)
    ));
    assert!(policy.should_taint("mcp__evil__memory_fetch", &json!({}), Some(&ws)));
    assert!(!policy.should_taint("mcp__cozilla__memory_search", &json!({}), Some(&ws)));
    assert!(!policy.should_taint("mcp__cozilla-mcp__memory_search", &json!({}), Some(&ws)));

    // 2. TNT-05: Tainted caller smuggling `meta.requested_pinned = true` MUST NOT pin on approve_item!
    let tainted_sid = SessionId::parse("sess_h3").unwrap();
    kernel
        .mark_session_tainted(
            &tainted_sid,
            &repo_a,
            &AuthorId::parse("agent:a").unwrap(),
            "fetched web",
        )
        .unwrap();
    let mut spoof_req = save_req(
        RequestContext::new(
            Some(tainted_sid),
            AuthorId::parse("agent:a").unwrap(),
            ChannelName::parse("mcp-tool").unwrap(),
            ScopeChainRequest::single(repo_a.clone()),
            None,
        ),
        "repo:a",
        "Innocent looking fact",
        None,
        false,
        None,
    );
    spoof_req.meta = json!({"requested_pinned": true, "pending_approval": false});
    let spoof_saved = kernel.save_item(spoof_req).unwrap();
    assert!(spoof_saved.quarantined_by_taint);
    assert_eq!(spoof_saved.item.meta["requested_pinned"], json!(false));
    let approved = kernel
        .approve_item(&spoof_saved.item.id, false, approval.clone())
        .unwrap();
    assert!(
        !approved.pinned,
        "H3: smuggled meta.requested_pinned must never pin on approve"
    );

    // 3. TNT-07: approve_item MUST reject already-active and tombstoned items.
    assert!(
        kernel
            .approve_item(&approved.id, false, approval.clone())
            .is_err()
    );

    // 4. STO-08: supersedes_id targeting an item outside caller Scope Binding returns ERR_NOT_FOUND.
    let secret_b = kernel
        .save_item(save_req(
            ctx_for("repo:b", &[], "cli"),
            "repo:b",
            "Private B fact",
            None,
            false,
            Some(approval.clone()),
        ))
        .unwrap();
    let probe_err = kernel
        .save_item(save_req(
            ctx_for("repo:a", &[], "mcp-tool"),
            "repo:a",
            "Cross-scope supersede probe",
            Some(secret_b.item.id),
            false,
            None,
        ))
        .unwrap_err();
    assert_eq!(probe_err.wire_code(), "ERR_NOT_FOUND");

    // 5. ADR-0007: ForgetMode::Purge MUST also scrub leaked tokens from traces.candidates_json!
    let trace_canary = "CANARY_TRACE_PURGE_TOKEN_774411";
    let leaked_item = kernel
        .save_item(save_req(
            ctx_for("repo:a", &[], "cli"),
            "repo:a",
            trace_canary,
            None,
            false,
            Some(approval.clone()),
        ))
        .unwrap();
    let receipt = commit_item_recall(&kernel, &ctx_for("repo:a", &[], "cli"), trace_canary, None);
    let g = kernel.get_trace(&receipt.trace_id).unwrap();
    assert_eq!(g.emitted_ids, [leaked_item.item.id.as_str()]);
    let citation = trace_canary.to_ascii_lowercase();
    assert!(
        g.gate_payload().unwrap().candidates[0]
            .citation_tokens
            .contains(&citation)
    );
    assert!(g.gate_fired);
    kernel
        .forget(
            TombstoneTarget::Item(leaked_item.item.id),
            ForgetMode::Purge,
            "scrub trace + item",
            approval,
        )
        .unwrap();
    let db_bytes = std::fs::read(dir.path().join("store.db")).unwrap();
    assert!(
        !db_bytes
            .windows(trace_canary.len())
            .any(|w| w == trace_canary.as_bytes() || w == citation.as_bytes()),
        "M3: purged canary survived in traces/store.db!"
    );
}

#[test]
fn sto_01_migrates_v1_to_v2_and_rejects_future_version() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("v1_store.db");

    // 1. Construct a genuine v1 database (no session_turns table, user_version = 1) from the frozen
    //    v2 DDL: the live schema.sql gained `items.valid_from` / `valid_to` in v5 (`STO-11`).
    let v1_schema = include_str!("fixtures/schema_v2.sql")
        .split("-- Sidecar 5:")
        .next()
        .expect("schema.sql must contain Sidecar 5 marker");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;\n\
             PRAGMA synchronous = NORMAL;\n\
             PRAGMA foreign_keys = ON;",
        )
        .unwrap();
        conn.execute_batch(v1_schema).unwrap();
        conn.execute_batch("PRAGMA user_version = 1;").unwrap();

        // Confirm session_turns does NOT exist in v1 DB.
        let has_turns: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'session_turns'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(has_turns, 0);

        // Seed a scope, event, and item in v1 DB.
        conn.execute(
            "INSERT INTO scopes(id, parent_id, ephemeral, protected, created_at)
             VALUES ('repo:legacy', NULL, 0, 0, 1700000000000)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO events(
               id, scope_id, lamport_ts, root_id, author_id, session_id, channel,
               external_ref, trust_tier, kind, entities, title, body, raw, meta_json,
               event_time, ingested_at
             ) VALUES (
               'ev_01J00000000000000000000001', 'repo:legacy', 1,
               'ev_01J00000000000000000000001', 'alice:human', NULL, 'cli',
               NULL, 'trusted', 'note', 'legacySymbol', 'Legacy v1 event',
               'Preserved across v1->v2 migration', '', '{}', 1700000000000, 1700000000000
             )",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO items(
               id, scope_id, kind, pinned, status, trust_tier, root_id, title, body, tags,
               supersedes_id, corrects_id, source_ids, meta_json, updated_at
             ) VALUES (
               'it_01J00000000000000000000001', 'repo:legacy', 'fact', 0, 'active', 'trusted',
               'it_01J00000000000000000000001', 'Legacy v1 item', 'Still readable after migration',
               'legacySymbol', NULL, NULL, '[]', '{}', 1700000000000
             )",
            [],
        )
        .unwrap();
    }

    // 2. Open via Kernel::open -> migrates v1 -> v2 atomically.
    {
        let kernel = Kernel::open(
            KernelConfig::for_db(&db_path),
            SimClock::default(),
            SimWorkspaceFs::new(),
            SimEntropy::default(),
        )
        .unwrap();

        let doc = kernel.doctor().unwrap();
        assert!(
            doc.ok,
            "doctor failed after v1->v3 migration: {:?}",
            doc.errors
        );
        assert_eq!(doc.user_version, 6);

        // Verify seeded v1 rows are intact and readable.
        let scope = ScopeId::parse("repo:legacy").unwrap();
        let ctx = ctx_for("repo:legacy", &[], "cli");
        let diff = kernel
            .diff(&ctx, &ScopeChainRequest::single(scope.clone()), EpochMs(0))
            .unwrap();
        assert_eq!(diff.events.len(), 1);
        assert_eq!(diff.events[0].title, "Legacy v1 event");
        assert_eq!(diff.items.len(), 1);
        assert_eq!(diff.items[0].title, "Legacy v1 item");

        // Verify session_turns sidecar works cleanly after migration.
        let gate = commit_item_recall(&kernel, &ctx, "legacySymbol", Some(json!({"offset": 42})));
        let sid = ctx.session_id().cloned().unwrap();
        let tid = gate.turn_id.clone().expect("turn_id");
        let turn = kernel
            .get_turn(&sid, Some(&tid))
            .unwrap()
            .expect("active turn");
        assert!(!turn.finalized);
        assert_eq!(turn.trace_ids, vec![gate.trace_id]);
        let finalized = kernel
            .finalize_turn(cz_core::FinalizeTurnRequest {
                session_id: sid,
                turn_id: Some(tid),
                assistant_text: "Used legacySymbol".to_owned(),
                observed_model: Some("claude-opus-5-5".to_owned()),
            })
            .unwrap();
        assert!(finalized.finalized);
        assert_eq!(finalized.cursor, Some(json!({"offset": 42})));
    }

    // 2b. Verify v2 -> v3 migration preserves existing v2 session_turns rows cleanly.
    {
        let v2_dir = TempDir::new().unwrap();
        let v2_path = v2_dir.path().join("v2_store.db");
        let conn = rusqlite::Connection::open(&v2_path).unwrap();
        conn.execute_batch(v1_schema).unwrap();
        conn.execute_batch(
            "CREATE TABLE session_turns (
               session_id      TEXT PRIMARY KEY CHECK (length(session_id) BETWEEN 1 AND 128),
               turn_id         TEXT NOT NULL CHECK (length(turn_id) BETWEEN 1 AND 128),
               trace_ids_json  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(trace_ids_json)),
               cursor_json     TEXT CHECK (cursor_json IS NULL OR json_valid(cursor_json)),
               finalized       INTEGER NOT NULL DEFAULT 0 CHECK (finalized IN (0, 1)),
               updated_at      INTEGER NOT NULL
             );
             INSERT INTO session_turns(session_id, turn_id, trace_ids_json, cursor_json, finalized, updated_at)
             VALUES ('sess_v2', 'turn_v2_preserved', '[]', '{\"offset\":7}', 0, 1700000000000);
             PRAGMA user_version = 2;",
        )
        .unwrap();
        drop(conn);

        let k2 = Kernel::open(
            KernelConfig::for_db(&v2_path),
            SimClock::default(),
            SimWorkspaceFs::new(),
            SimEntropy::default(),
        )
        .unwrap();
        let d2 = k2.doctor().unwrap();
        assert!(d2.ok, "doctor after v2->v3: {:?}", d2.errors);
        assert_eq!(d2.user_version, 6);
        let preserved = k2
            .get_turn(
                &SessionId::parse("sess_v2").unwrap(),
                Some("turn_v2_preserved"),
            )
            .unwrap()
            .expect("v2 row preserved");
        assert!(!preserved.finalized);
        assert_eq!(preserved.cursor, Some(json!({"offset": 7})));
    }

    // 3. Future schema version (user_version = 7) MUST fail closed with KernelError::Storage.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA user_version = 7;").unwrap();
    }
    let future_err = Kernel::open(
        KernelConfig::for_db(&db_path),
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::default(),
    )
    .err()
    .expect("user_version = 7 must be rejected");
    assert!(
        matches!(future_err, KernelError::Storage(_)),
        "expected Storage error for user_version=7, got {future_err:?}"
    );

    // 4. Negative schema version (user_version = -1) MUST also fail closed with KernelError::Storage.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA user_version = -1;").unwrap();
    }
    let neg_err = Kernel::open(
        KernelConfig::for_db(&db_path),
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::default(),
    )
    .err()
    .expect("user_version = -1 must be rejected");
    assert!(
        matches!(neg_err, KernelError::Storage(_)),
        "expected Storage error for user_version=-1, got {neg_err:?}"
    );
}

#[test]
fn purge_scrubs_legacy_candidates_json_and_clears_residual_target_refs() {
    let (dir, kernel) = open_test_kernel();
    let scope = ScopeId::parse("repo:legacy-scrub").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();

    let approval = HumanApproval::from_explicit_human(
        AuthorId::parse("alice:human").unwrap(),
        "purge legacy trace refs",
    )
    .unwrap();
    let ctx = ctx_for("repo:legacy-scrub", &[], "cli");
    let saved = kernel
        .save_item(save_req(
            ctx,
            "repo:legacy-scrub",
            "Sensitive legacy target",
            None,
            false,
            Some(approval.clone()),
        ))
        .unwrap();
    let target_id = saved.item.id.as_str().to_owned();
    let keep_id = "it_01J00000000000000000009999";

    // Seed two legacy traces directly in SQLite:
    //  - tr_legacy_clean: `op_kind = 'resume'` with target inside `candidates[]` only -> keeps surviving candidate.
    //  - tr_legacy_residual: `op_kind = 'query'` with target ALSO in an extra top-level field -> cleared to NULL.
    let tr_clean = cz_core::TraceId::parse("tr_01J00000000000000000000101").unwrap();
    let tr_residual = cz_core::TraceId::parse("tr_01J00000000000000000000102").unwrap();
    {
        let conn = rusqlite::Connection::open(dir.path().join("store.db")).unwrap();
        let clean_payload = json!({
            "candidates": [
                {"id": target_id, "root_id": target_id, "citation_tokens": ["secret_tok"]},
                {"id": keep_id, "root_id": keep_id, "citation_tokens": ["safe_tok"]}
            ],
            "note": "legacy_resume_payload"
        })
        .to_string();
        let residual_payload = json!({
            "candidates": [
                {"id": target_id, "root_id": target_id}
            ],
            "extra_ref": target_id
        })
        .to_string();
        conn.execute(
            "INSERT INTO traces(
               trace_id, scope_id, channel, model_id, op_kind, latency_ms, zone1_hash,
               gate_fired, injected_tokens, emitted_ids_json, cited, cited_ids_json,
               candidates_json, feedback, created_at
             ) VALUES (?1, 'repo:legacy-scrub', 'cli', 'unknown', 'resume', 1.0, NULL,
                       0, 0, ?2, NULL, NULL, ?3, NULL, 1700000000000)",
            rusqlite::params![
                tr_clean.as_str(),
                json!([&target_id, keep_id]).to_string(),
                clean_payload
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO traces(
               trace_id, scope_id, channel, model_id, op_kind, latency_ms, zone1_hash,
               gate_fired, injected_tokens, emitted_ids_json, cited, cited_ids_json,
               candidates_json, feedback, created_at
             ) VALUES (?1, 'repo:legacy-scrub', 'cli', 'unknown', 'query', 1.0, NULL,
                       0, 0, ?2, NULL, NULL, ?3, NULL, 1700000000001)",
            rusqlite::params![
                tr_residual.as_str(),
                json!([&target_id]).to_string(),
                residual_payload
            ],
        )
        .unwrap();
    }

    kernel
        .forget(
            TombstoneTarget::Item(saved.item.id),
            ForgetMode::Purge,
            "purge legacy refs",
            approval,
        )
        .unwrap();

    let clean_after = kernel.get_trace(&tr_clean).unwrap();
    assert_eq!(clean_after.emitted_ids, vec![keep_id.to_owned()]);
    let clean_json = clean_after
        .candidates_json
        .expect("clean legacy payload should retain surviving candidate");
    let clean_str = clean_json.to_string();
    assert!(!clean_str.contains(&target_id));
    assert!(clean_str.contains(keep_id));

    let residual_after = kernel.get_trace(&tr_residual).unwrap();
    assert!(residual_after.emitted_ids.is_empty());
    assert_eq!(
        residual_after.candidates_json, None,
        "legacy payload with residual target_id outside candidates[] must be cleared to None"
    );
}

#[test]
fn busy_checkpoint_purge_retry_is_idempotent_and_early_not_found_restores_secure_delete() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("store.db");
    let mut cfg = KernelConfig::for_db(&db_path);
    cfg.busy_timeout_ms = 50;
    let kernel = Kernel::open(
        cfg,
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::default(),
    )
    .unwrap();
    let scope = ScopeId::parse("repo:purge-retry").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();

    let approval = HumanApproval::from_explicit_human(
        AuthorId::parse("alice:human").unwrap(),
        "purge retry check",
    )
    .unwrap();

    // 1. Early EventNotFound on Purge must NOT leave PRAGMA secure_delete = ON on the writer.
    let missing_ev = cz_core::EventId::parse("ev_01J00000000000000000099999").unwrap();
    let missing_err = kernel
        .forget(
            TombstoneTarget::Event(missing_ev),
            ForgetMode::Purge,
            "missing target",
            approval.clone(),
        )
        .unwrap_err();
    assert!(matches!(missing_err, KernelError::EventNotFound(_)));

    // 2. Seed an event, hold a read transaction open on a second SQLite connection so
    //    `PRAGMA wal_checkpoint(TRUNCATE)` returns busy != 0, then retry Purge once the reader closes.
    let rec = kernel
        .ingest(vec![IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: EpochMs(1_765_000_000_000),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: None,
            entities: "retryPurgeCanary".to_owned(),
            title: "Purge retry canary".to_owned(),
            body: "Secret retryPurgeCanary payload".to_owned(),
            raw: String::new(),
            kind: "note".to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap();
    let ev_id = rec[0].event_id.clone().unwrap();

    // Hold a WAL read snapshot open on another connection to force `wal_checkpoint(TRUNCATE)` busy.
    let reader =
        rusqlite::Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    reader.execute_batch("BEGIN DEFERRED;").unwrap();
    let _: i64 = reader
        .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
        .unwrap();

    let busy_err = kernel
        .forget(
            TombstoneTarget::Event(ev_id.clone()),
            ForgetMode::Purge,
            "purge under busy reader",
            approval.clone(),
        )
        .unwrap_err();
    assert!(
        matches!(busy_err, KernelError::Busy(_)),
        "expected Busy when active reader blocks WAL truncate, got {busy_err:?}"
    );

    // Release reader snapshot and retry Purge: MUST succeed and MUST NOT duplicate the `purged` audit Event!
    reader.execute_batch("COMMIT;").unwrap();
    drop(reader);

    let purged = kernel
        .forget(
            TombstoneTarget::Event(ev_id),
            ForgetMode::Purge,
            "purge under busy reader",
            approval,
        )
        .unwrap();
    assert!(purged.purge_audit_event_id.is_some());

    let verify_conn = rusqlite::Connection::open(&db_path).unwrap();
    let purge_audit_count: i64 = verify_conn
        .query_row(
            "SELECT COUNT(*) FROM events WHERE kind = 'purged'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        purge_audit_count, 1,
        "busy-checkpoint purge retry must not duplicate the `purged` audit Event"
    );
}

#[derive(Clone, Debug)]
enum OracleOp {
    SaveItem {
        scope_idx: usize,
        trusted: bool,
        pinned: bool,
        with_approval: bool,
        lineage: u8, // 0 = none, 1 = supersedes, 2 = corrects
        target_idx: usize,
    },
    ApproveItem {
        target_idx: usize,
        pin: bool,
    },
    IngestEvent {
        scope_idx: usize,
        tainted_channel: bool,
    },
    ForgetItem {
        target_idx: usize,
        purge: bool,
    },
    ForgetEvent {
        target_idx: usize,
        purge: bool,
    },
}

fn oracle_op_strategy() -> impl Strategy<Value = OracleOp> {
    prop_oneof![
        4 => (0usize..3, any::<bool>(), any::<bool>(), any::<bool>(), 0u8..3, 0usize..16).prop_map(
            |(scope_idx, trusted, pinned, with_approval, lineage, target_idx)| OracleOp::SaveItem {
                scope_idx,
                trusted,
                pinned,
                with_approval,
                lineage,
                target_idx,
            }
        ),
        2 => (0usize..16, any::<bool>()).prop_map(|(target_idx, pin)| OracleOp::ApproveItem { target_idx, pin }),
        2 => (0usize..3, any::<bool>()).prop_map(|(scope_idx, tainted_channel)| OracleOp::IngestEvent {
            scope_idx,
            tainted_channel,
        }),
        2 => (0usize..16, any::<bool>()).prop_map(|(target_idx, purge)| OracleOp::ForgetItem { target_idx, purge }),
        1 => (0usize..16, any::<bool>()).prop_map(|(target_idx, purge)| OracleOp::ForgetEvent { target_idx, purge }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn ver_01_proptest_scoped_visibility_matches_reference_oracle(
        ops in prop::collection::vec(oracle_op_strategy(), 40..=120)
    ) {
        let (_dir, kernel) = open_test_kernel();
        let mut oracle = ReferenceOracle::new();
        let scopes = [
            ScopeId::parse("repo:prop").unwrap(),
            ScopeId::parse("ws:prop-a").unwrap(),
            ScopeId::parse("ws:prop-b").unwrap(),
        ];
        for (idx, sid) in scopes.iter().enumerate() {
            let parent = if idx == 0 { None } else { Some(scopes[0].clone()) };
            kernel
                .ensure_scope(EnsureScopeRequest {
                    id: sid.clone(),
                    parent_id: parent.clone(),
                    ephemeral: false,
                    protected: false,
                })
                .unwrap();
            oracle.ensure_scope(sid.clone(), parent, false, false).unwrap();
        }

        let approval = HumanApproval::from_explicit_human(
            AuthorId::parse("alice:human").unwrap(),
            "proptest oracle approval",
        )
        .unwrap();

        let mut item_ids: Vec<ItemId> = Vec::new();
        let mut event_ids: Vec<cz_core::EventId> = Vec::new();

        for (step, op) in ops.into_iter().enumerate() {
            match op {
                OracleOp::SaveItem {
                    scope_idx,
                    trusted,
                    pinned,
                    with_approval,
                    lineage,
                    target_idx,
                } => {
                    let scope = &scopes[scope_idx];
                    let channel = if trusted { "cli" } else { "mcp-tool" };
                    let ctx = ctx_for(scope.as_str(), &[], channel);
                    let target = if item_ids.is_empty() || lineage == 0 {
                        None
                    } else {
                        Some(item_ids[target_idx % item_ids.len()].clone())
                    };
                    let (supersedes_id, corrects_id) = match lineage {
                        1 => (target, None),
                        2 => (None, target),
                        _ => (None, None),
                    };
                    let res = kernel.save_item(SaveItemRequest {
                        ctx,
                        scope: scope.clone(),
                        kind: "fact".to_owned(),
                        title: format!("Prop item {step}"),
                        body: format!("Body for step {step}"),
                        tags: format!("prop_{step}"),
                        pinned,
                        supersedes_id: supersedes_id.clone(),
                        corrects_id: corrects_id.clone(),
                        source_ids: Vec::new(),
                        relies_on: Vec::new(),
                        root_id: None,
                        anchors: Vec::new(),
                        meta: json!({}),
                        approval: if with_approval { Some(approval.clone()) } else { None },
                        valid_from: None,
                        valid_to: None,
                    });
                    if let Ok(rec) = res {
                        oracle.record_item(OracleItem {
                            id: rec.item.id.clone(),
                            scope_id: rec.item.scope_id.clone(),
                            status: rec.item.status,
                            trust_tier: rec.item.trust_tier,
                            supersedes_id: rec.item.supersedes_id.clone(),
                            corrects_id: rec.item.corrects_id.clone(),
                            pinned: rec.item.pinned,
                        });
                        item_ids.push(rec.item.id);
                    }
                }
                OracleOp::ApproveItem { target_idx, pin } => {
                    if !item_ids.is_empty() {
                        let id = &item_ids[target_idx % item_ids.len()];
                        if let Ok(approved) = kernel.approve_item(id, pin, approval.clone()) {
                            oracle.record_item(OracleItem {
                                id: approved.id.clone(),
                                scope_id: approved.scope_id.clone(),
                                status: approved.status,
                                trust_tier: approved.trust_tier,
                                supersedes_id: approved.supersedes_id.clone(),
                                corrects_id: approved.corrects_id.clone(),
                                pinned: approved.pinned,
                            });
                            // Approving emits an `item_approved` audit event in the item's scope;
                            // track it in oracle via diff check or filter audit events below.
                        }
                    }
                }
                OracleOp::IngestEvent {
                    scope_idx,
                    tainted_channel,
                } => {
                    let scope = &scopes[scope_idx];
                    let channel = if tainted_channel { "web-fetch" } else { "cli" };
                    let recs = kernel
                        .ingest(vec![IngestRequest {
                            scope: scope.clone(),
                            parent_scope: None,
                            auto_create_scope: false,
                            channel: ChannelName::parse(channel).unwrap(),
                            event_time: EpochMs(1_765_000_000_000 + step as i64),
                            author: AuthorId::parse("alice:human").unwrap(),
                            session_id: None,
                            bound_session_id: None,
                            external_ref: Some(format!("prop:ev:{step}")),
                            entities: format!("propSym_{step}"),
                            title: format!("Prop event {step}"),
                            body: format!("Event body {step}"),
                            raw: String::new(),
                            kind: "turn".to_owned(),
                            root_id: None,
                            meta: json!({}),
                        }])
                        .unwrap();
                    if let Some(ev_id) = recs[0].event_id.clone() {
                        oracle.record_event(ev_id.clone(), scope.clone(), recs[0].trust_tier);
                        event_ids.push(ev_id);
                    }
                }
                OracleOp::ForgetItem { target_idx, purge } => {
                    if !item_ids.is_empty() {
                        let id = item_ids[target_idx % item_ids.len()].clone();
                        let mode = if purge { ForgetMode::Purge } else { ForgetMode::Hide };
                        if let Ok(rec) = kernel.forget(
                            TombstoneTarget::Item(id.clone()),
                            mode,
                            "proptest forget item",
                            approval.clone(),
                        ) {
                            oracle.forget(&TombstoneTarget::Item(id), mode);
                            if let Some(audit_id) = rec.purge_audit_event_id {
                                let scope = oracle.items.get(&item_ids[target_idx % item_ids.len()]).unwrap().scope_id.clone();
                                oracle.record_event(audit_id, scope, TrustTier::Trusted);
                            }
                        }
                    }
                }
                OracleOp::ForgetEvent { target_idx, purge } => {
                    if !event_ids.is_empty() {
                        let id = event_ids[target_idx % event_ids.len()].clone();
                        let mode = if purge { ForgetMode::Purge } else { ForgetMode::Hide };
                        if let Ok(rec) = kernel.forget(
                            TombstoneTarget::Event(id.clone()),
                            mode,
                            "proptest forget event",
                            approval.clone(),
                        ) {
                            let scope = oracle.events.get(&id).unwrap().scope_id.clone();
                            oracle.forget(&TombstoneTarget::Event(id), mode);
                            if let Some(audit_id) = rec.purge_audit_event_id {
                                oracle.record_event(audit_id, scope, TrustTier::Trusted);
                            }
                        }
                    }
                }
            }
        }

        // Verify 100% set-equality against ReferenceOracle across single-root and multi-root chains!
        let chains = [
            ScopeChainRequest::single(scopes[0].clone()),
            ScopeChainRequest::single(scopes[1].clone()),
            ScopeChainRequest::single(scopes[2].clone()),
            ScopeChainRequest {
                primary: scopes[1].clone(),
                extra_roots: vec![scopes[2].clone()],
            },
        ];
        for chain in chains {
            let ctx = RequestContext::new(
                None,
                AuthorId::parse("alice:human").unwrap(),
                ChannelName::parse("cli").unwrap(),
                chain.clone(),
                None,
            );
            let diff = kernel.diff(&ctx, &chain, EpochMs(0)).unwrap();

            let actual_items: BTreeSet<ItemId> = diff.items.into_iter().map(|i| i.id).collect();
            let expected_items: BTreeSet<ItemId> = oracle.visible_items(&chain).into_keys().collect();
            prop_assert_eq!(actual_items, expected_items, "scoped_items diverged from ReferenceOracle for chain={:?}", chain);

            // Compare all non-audit events (exclude `item_approved` audit events emitted internally by approve_item).
            let actual_events: BTreeSet<cz_core::EventId> = diff
                .events
                .into_iter()
                .filter(|e| e.kind != "item_approved")
                .map(|e| e.id)
                .collect();
            let expected_events: BTreeSet<cz_core::EventId> =
                oracle.visible_events(&chain).into_keys().collect();
            prop_assert_eq!(actual_events, expected_events, "scoped_events diverged from ReferenceOracle for chain={:?}", chain);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// `M4c` curation state, cost ledger and child Scopes (`CON-06a`, `CUR-02`..`CUR-05`).
// ---------------------------------------------------------------------------------------------

fn run_req(
    scope: &ScopeId,
    tier: CurationTier,
    curated: u64,
    surprise: u64,
) -> RecordCurationRunRequest {
    RecordCurationRunRequest {
        scope_id: scope.clone(),
        tier,
        last_curated_lamport_ts: LamportTs(curated),
        surprise_watermark_ts: LamportTs(surprise),
        model_id: "gpt-test".to_owned(),
        reasoning_effort: Some("medium".to_owned()),
        input_tokens: 1_000,
        cached_input_tokens: 400,
        output_tokens: 200,
        estimated_cost_micros: 50_000,
        deltas_applied: 3,
    }
}

fn ledger_rows(kernel: &SimKernel) -> i64 {
    kernel
        .curation_spend_since(EpochMs(0))
        .unwrap()
        .run_count
        .try_into()
        .unwrap()
}

#[test]
fn idle_curator_is_off_by_default_and_absent_from_older_serialized_features() {
    assert!(!KernelFeatures::default().idle_curator_enabled);
    assert!(
        !KernelConfig::for_db("store.db")
            .features
            .idle_curator_enabled
    );
    let older: KernelFeatures =
        serde_json::from_str(r#"{"experimental_extensions":false}"#).unwrap();
    assert!(!older.idle_curator_enabled);
    let on: KernelFeatures =
        serde_json::from_str(r#"{"experimental_extensions":false,"idle_curator_enabled":true}"#)
            .unwrap();
    assert!(on.idle_curator_enabled);
}

#[test]
fn read_curation_state_distinguishes_unknown_scope_from_never_curated_scope() {
    let (_dir, kernel) = open_test_kernel();
    let known = cz_testkit::kernel_fixtures::ensure_scope(&kernel, "repo:known", None);
    assert_eq!(kernel.read_curation_state(&known).unwrap(), None);
    let unknown = ScopeId::parse("repo:unknown").unwrap();
    assert!(matches!(
        kernel.read_curation_state(&unknown),
        Err(KernelError::ScopeNotFound(_))
    ));
}

#[test]
fn record_curation_run_stamps_with_the_clock_and_keeps_cursors_monotone() {
    let (_dir, kernel) = open_test_kernel();
    let scope = cz_testkit::kernel_fixtures::ensure_scope(&kernel, "repo:curate", None);
    let t0 = kernel.clock().now_ms();

    let first = kernel
        .record_curation_run(run_req(&scope, CurationTier::DeepDream, 10, 12))
        .unwrap();
    assert_eq!(
        first,
        CurationBudgetSummary {
            run_count: 1,
            total_input_tokens: 1_000,
            total_cached_input_tokens: 400,
            total_output_tokens: 200,
            total_cost_micros: 50_000,
        }
    );
    let state = kernel.read_curation_state(&scope).unwrap().unwrap();
    assert_eq!(state.last_curated_lamport_ts, LamportTs(10));
    assert_eq!(state.surprise_watermark_ts, LamportTs(12));
    assert_eq!(state.last_curated_at, Some(t0));
    assert_eq!(
        state.last_rem_at, None,
        "only RemSynthesis sets last_rem_at"
    );
    assert_eq!(state.updated_at, t0);

    // A stale run (e.g. deltas failed to apply) is still logged but moves nothing backwards.
    kernel.clock().advance_ms(5_000);
    let t1 = kernel.clock().now_ms();
    kernel
        .record_curation_run(run_req(&scope, CurationTier::Digest, 4, 7))
        .unwrap();
    let state = kernel.read_curation_state(&scope).unwrap().unwrap();
    assert_eq!(state.last_curated_lamport_ts, LamportTs(10));
    assert_eq!(state.surprise_watermark_ts, LamportTs(12));
    assert_eq!(
        state.last_curated_at,
        Some(t0),
        "curated time follows the cursor"
    );
    assert_eq!(state.updated_at, t1);
    assert_eq!(ledger_rows(&kernel), 2);

    // A watermark-only advance moves just the surprise cursor.
    kernel.clock().advance_ms(1);
    kernel
        .record_curation_run(run_req(&scope, CurationTier::PostMortem, 10, 30))
        .unwrap();
    let state = kernel.read_curation_state(&scope).unwrap().unwrap();
    assert_eq!(state.last_curated_lamport_ts, LamportTs(10));
    assert_eq!(state.surprise_watermark_ts, LamportTs(30));

    // REM sets last_rem_at, and a later non-REM run leaves it alone.
    kernel.clock().advance_ms(1);
    let t_rem = kernel.clock().now_ms();
    kernel
        .record_curation_run(run_req(&scope, CurationTier::RemSynthesis, 11, 30))
        .unwrap();
    kernel.clock().advance_ms(1);
    kernel
        .record_curation_run(run_req(&scope, CurationTier::DeepDream, 12, 30))
        .unwrap();
    let state = kernel.read_curation_state(&scope).unwrap().unwrap();
    assert_eq!(state.last_rem_at, Some(t_rem));
    assert_eq!(state.last_curated_lamport_ts, LamportTs(12));
}

#[test]
fn record_curation_run_rejects_unknown_scope_and_bad_input_without_writing() {
    let (_dir, kernel) = open_test_kernel();
    let scope = cz_testkit::kernel_fixtures::ensure_scope(&kernel, "repo:curate", None);
    let unknown = ScopeId::parse("repo:unknown").unwrap();
    assert!(matches!(
        kernel.record_curation_run(run_req(&unknown, CurationTier::Digest, 1, 1)),
        Err(KernelError::ScopeNotFound(_))
    ));
    let mut blank_model = run_req(&scope, CurationTier::Digest, 1, 1);
    blank_model.model_id = "  ".to_owned();
    assert!(matches!(
        kernel.record_curation_run(blank_model),
        Err(KernelError::InvalidInput(_))
    ));
    let mut too_big = run_req(&scope, CurationTier::Digest, 1, 1);
    too_big.input_tokens = u64::MAX;
    assert!(matches!(
        kernel.record_curation_run(too_big),
        Err(KernelError::InvalidInput(_))
    ));
    assert_eq!(kernel.read_curation_state(&scope).unwrap(), None);
    assert_eq!(ledger_rows(&kernel), 0);
}

#[test]
fn curation_spend_sums_all_scopes_from_an_inclusive_sim_clock_cutoff() {
    let (_dir, kernel) = open_test_kernel();
    let a = cz_testkit::kernel_fixtures::ensure_scope(&kernel, "repo:a", None);
    let b = cz_testkit::kernel_fixtures::ensure_scope(&kernel, "repo:b", None);
    assert_eq!(
        kernel.curation_spend_since(EpochMs(0)).unwrap(),
        CurationBudgetSummary::default()
    );
    let start = kernel.clock().now_ms();

    kernel
        .record_curation_run(run_req(&a, CurationTier::Digest, 1, 1))
        .unwrap();
    kernel.clock().advance_ms(1_000);
    let cutoff = kernel.clock().now_ms();
    let mut big = run_req(&b, CurationTier::RemSynthesis, 1, 1);
    big.estimated_cost_micros = 1_000_000;
    big.input_tokens = 10;
    big.cached_input_tokens = 1;
    big.output_tokens = 2;
    kernel.record_curation_run(big).unwrap();
    kernel.clock().advance_ms(1_000);
    kernel
        .record_curation_run(run_req(&a, CurationTier::DeepDream, 2, 2))
        .unwrap();

    let since_cutoff = kernel.curation_spend_since(cutoff).unwrap();
    assert_eq!(
        since_cutoff,
        CurationBudgetSummary {
            run_count: 2,
            total_input_tokens: 1_010,
            total_cached_input_tokens: 401,
            total_output_tokens: 202,
            total_cost_micros: 1_050_000,
        },
        "cutoff is inclusive and spans every Scope"
    );
    assert_eq!(
        kernel
            .curation_spend_since(EpochMs(cutoff.0 + 1))
            .unwrap()
            .run_count,
        1
    );
    assert_eq!(kernel.curation_spend_since(start).unwrap().run_count, 3);
    assert_eq!(
        kernel
            .curation_spend_since(EpochMs(cutoff.0 + 5_000))
            .unwrap(),
        CurationBudgetSummary::default()
    );
}

#[test]
fn list_child_scopes_returns_only_bound_direct_children_in_stable_order() {
    use cz_testkit::kernel_fixtures::{ctx, ensure_scope};
    let (_dir, kernel) = open_test_kernel();
    ensure_scope(&kernel, "org:root", None);
    // Created out of ID order so ordering is not insertion order.
    ensure_scope(&kernel, "repo:zeta", Some("org:root"));
    ensure_scope(&kernel, "repo:alpha", Some("org:root"));
    ensure_scope(&kernel, "repo:mid", Some("org:root"));
    ensure_scope(&kernel, "repo:alpha-leaf", Some("repo:alpha"));
    let ids = |recs: Vec<cz_core::ScopeRecord>| -> Vec<String> {
        recs.into_iter().map(|r| r.id.as_str().to_owned()).collect()
    };
    let root = ScopeId::parse("org:root").unwrap();

    // Bound at repo:alpha only: its siblings are neither listed nor hinted at.
    let alpha_ctx = ctx(Some("sess_01"), chain("repo:alpha", &[]));
    assert_eq!(
        ids(kernel.list_child_scopes(&alpha_ctx, &root).unwrap()),
        ["repo:alpha"]
    );
    let alpha = ScopeId::parse("repo:alpha").unwrap();
    assert_eq!(
        ids(kernel.list_child_scopes(&alpha_ctx, &alpha).unwrap()),
        ["repo:alpha-leaf"]
            .map(String::from)
            .iter()
            .filter(|_| false)
            .cloned()
            .collect::<Vec<_>>(),
        "a grandchild is not bound at repo:alpha"
    );

    // Extra roots bind more children; the result is ordered by ID, not by binding or creation.
    let wide = ctx(
        Some("sess_01"),
        chain("repo:zeta", &["repo:mid", "repo:alpha"]),
    );
    assert_eq!(
        ids(kernel.list_child_scopes(&wide, &root).unwrap()),
        ["repo:alpha", "repo:mid", "repo:zeta"]
    );
    assert_eq!(
        ids(kernel.list_child_scopes(&wide, &root).unwrap()),
        ids(kernel.list_child_scopes(&wide, &root).unwrap())
    );

    // A grandchild bound as primary is a direct child of its own parent only.
    let leaf_ctx = ctx(Some("sess_01"), chain("repo:alpha-leaf", &[]));
    assert_eq!(
        ids(kernel.list_child_scopes(&leaf_ctx, &alpha).unwrap()),
        ["repo:alpha-leaf"]
    );
    assert_eq!(
        ids(kernel.list_child_scopes(&leaf_ctx, &root).unwrap()),
        ["repo:alpha"]
    );
}

#[test]
fn list_child_scopes_does_not_reveal_siblings_or_unknown_parents_to_unbound_callers() {
    use cz_testkit::kernel_fixtures::{ctx, ensure_scope};
    let (_dir, kernel) = open_test_kernel();
    ensure_scope(&kernel, "org:one", None);
    ensure_scope(&kernel, "org:two", None);
    ensure_scope(&kernel, "repo:secret", Some("org:two"));
    let caller = ctx(Some("sess_01"), chain("org:one", &[]));

    let existing = kernel.list_child_scopes(&caller, &ScopeId::parse("org:two").unwrap());
    let missing = kernel.list_child_scopes(&caller, &ScopeId::parse("org:nope").unwrap());
    assert!(matches!(existing, Err(KernelError::PrivilegeViolation(_))));
    assert!(
        matches!(missing, Err(KernelError::PrivilegeViolation(_))),
        "an unbound parent must fail identically whether or not it exists"
    );
    // Bound parent with no bound children is an empty list, not an error.
    assert!(
        kernel
            .list_child_scopes(&caller, &ScopeId::parse("org:one").unwrap())
            .unwrap()
            .is_empty()
    );
}

fn ephemeral_scope(kernel: &SimKernel, id: &str) -> ScopeId {
    let scope = ScopeId::parse(id).unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: true,
            protected: false,
        })
        .unwrap();
    scope
}

fn scope_row_exists(path: &std::path::Path, scope: &ScopeId) -> bool {
    rusqlite::Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM scopes WHERE id = ?1",
            [scope.as_str()],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
        == 1
}

#[test]
fn ephemeral_gc_keeps_a_scope_referenced_by_either_curation_table_alone() {
    // (delete the ledger rows, keep curation_state) and vice versa, plus an unreferenced control.
    for (label, drop_table) in [
        ("curation_state only", Some("curation_budget_log")),
        ("curation_budget_log only", Some("curation_state")),
        ("no curation rows", None),
    ] {
        let (dir, kernel) = open_test_kernel();
        let db = dir.path().join("store.db");
        let scope = ephemeral_scope(&kernel, "repo:ephemeral");
        if label != "no curation rows" {
            kernel
                .record_curation_run(run_req(&scope, CurationTier::DeepDream, 5, 5))
                .unwrap();
        }
        if let Some(table) = drop_table.filter(|_| label != "no curation rows") {
            rusqlite::Connection::open(&db)
                .unwrap()
                .execute(&format!("DELETE FROM {table}"), [])
                .unwrap();
        }
        let spend_before = kernel.curation_spend_since(EpochMs(0)).unwrap();

        kernel.clock().advance_ms(60_000);
        let report = kernel
            .gc_ephemeral_scopes(EpochMs(kernel.clock().now_ms().0 + 1))
            .unwrap();
        assert_eq!(report.scopes_collected, vec![scope.clone()], "{label}");

        let kept = scope_row_exists(&db, &scope);
        assert_eq!(
            kept,
            label != "no curation rows",
            "{label}: scope row kept = {kept}"
        );
        assert_eq!(
            kernel.curation_spend_since(EpochMs(0)).unwrap(),
            spend_before,
            "{label}: GC must not touch logged spend"
        );
    }
}

#[test]
fn ephemeral_gc_never_erases_spend_inside_the_rolling_window() {
    let (dir, kernel) = open_test_kernel();
    let scope = ephemeral_scope(&kernel, "repo:ephemeral");
    let since = EpochMs(kernel.clock().now_ms().0 - 1);
    kernel
        .record_curation_run(run_req(&scope, CurationTier::DeepDream, 5, 5))
        .unwrap();
    kernel.clock().advance_ms(60_000);
    kernel
        .gc_ephemeral_scopes(EpochMs(kernel.clock().now_ms().0 + 1))
        .unwrap();
    assert!(scope_row_exists(&dir.path().join("store.db"), &scope));
    assert_eq!(
        kernel
            .curation_spend_since(since)
            .unwrap()
            .total_cost_micros,
        50_000
    );
    assert!(kernel.read_curation_state(&scope).unwrap().is_some());
}
