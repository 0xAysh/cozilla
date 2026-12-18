//! Storage, visibility, cache, and RT-37 tests for per-worktree `Anchors` (`CON-06`, `ANC-01`, `TNT-03`, `RT-37`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use std::collections::BTreeMap;

use cz_core::{
    AnchorCacheWrite, AnchorId, AnchorInput, AnchorStatus, AuthorId, ChannelName,
    EnsureScopeRequest, EpochMs, ForgetMode, HumanApproval, ItemId, Kernel, KernelConfig,
    KernelError, ListItemsRequest, RequestContext, SaveItemRequest, ScopeChainRequest, ScopeId,
    SessionId, Sha256Hex, TombstoneTarget, TraceOpKind, WorkspaceRoot,
};
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use rusqlite::Connection;
use serde_json::json;
use tempfile::TempDir;

type SimKernel = Kernel<SimClock, SimWorkspaceFs, SimEntropy>;

fn open_test_kernel() -> (TempDir, SimKernel) {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("store.db");
    let kernel = Kernel::open(
        KernelConfig::for_db(db_path),
        SimClock::new(1_765_000_000_000),
        SimWorkspaceFs::new(),
        SimEntropy::new(42),
    )
    .unwrap();
    (dir, kernel)
}

fn ensure_scope(kernel: &SimKernel, id: &str, parent: Option<&str>) -> ScopeId {
    let scope = ScopeId::parse(id).unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: parent.map(|p| ScopeId::parse(p).unwrap()),
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    scope
}

fn ctx_for(binding: ScopeChainRequest, session: Option<&str>, channel: &str) -> RequestContext {
    RequestContext::new(
        session.map(|s| SessionId::parse(s).unwrap()),
        AuthorId::parse("alice:human").unwrap(),
        ChannelName::parse(channel).unwrap(),
        binding,
        None,
    )
}

fn approval() -> HumanApproval {
    HumanApproval::from_explicit_human(AuthorId::parse("alice:human").unwrap(), "rt37-test")
        .unwrap()
}

fn fp(byte: u8) -> Sha256Hex {
    Sha256Hex::from_digest([byte; 32])
}

fn save_with_anchors(
    kernel: &SimKernel,
    ctx: RequestContext,
    scope: &ScopeId,
    title: &str,
    pinned: bool,
    anchors: Vec<AnchorInput>,
    appr: Option<HumanApproval>,
) -> Result<cz_core::SaveItemReceipt, KernelError> {
    kernel.save_item(SaveItemRequest {
        ctx,
        scope: scope.clone(),
        kind: "decision".to_owned(),
        title: title.to_owned(),
        body: format!("Body for {title}"),
        tags: "auth".to_owned(),
        pinned,
        supersedes_id: None,
        corrects_id: None,
        source_ids: Vec::new(),
        relies_on: Vec::new(),
        root_id: None,
        anchors,
        meta: json!({}),
        approval: appr,
    })
}

fn count_all_items(kernel: &SimKernel, ctx: &RequestContext, scope: &ScopeId) -> usize {
    kernel
        .list_items(ListItemsRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            kind: None,
            pinned: None,
            cursor: None,
            limit: 500,
        })
        .unwrap()
        .items
        .len()
}

#[test]
fn rt37_multi_anchor_same_file_saved_atomically_and_ordered() {
    let (_dir, kernel) = open_test_kernel();
    let ws = ensure_scope(&kernel, "ws:rt37-multi", None);
    let chain = ScopeChainRequest::single(ws.clone());
    let ctx = ctx_for(chain.clone(), Some("sess_1"), "cli");

    let anchors = vec![
        AnchorInput {
            verifier: "code_span".to_owned(),
            ref_json: json!({"path": "src/auth/session.ts", "start_line": 10, "end_line": 25}),
            fingerprint: Some(fp(0x11)),
        },
        AnchorInput {
            verifier: "code_span".to_owned(),
            ref_json: json!({"path": "src/auth/session.ts", "start_line": 60, "end_line": 85}),
            fingerprint: Some(fp(0x22)),
        },
        AnchorInput {
            verifier: "markdown_section".to_owned(),
            ref_json: json!({"path": "src/auth/session.ts", "heading": "## Refresh Mutex"}),
            fingerprint: Some(fp(0x33)),
        },
        AnchorInput {
            verifier: "markdown_section".to_owned(),
            ref_json: json!({"path": "src/auth/session.ts", "heading": "## Retry Limit"}),
            fingerprint: Some(fp(0x44)),
        },
    ];

    let saved = save_with_anchors(
        &kernel,
        ctx.clone(),
        &ws,
        "Session mutex and retry rules",
        false,
        anchors,
        Some(approval()),
    )
    .unwrap();

    let by_item = kernel
        .list_anchors_for_items(&ctx, &chain, std::slice::from_ref(&saved.item.id))
        .unwrap();
    let listed = by_item
        .get(&saved.item.id)
        .expect("item should have 4 anchors");
    assert_eq!(listed.len(), 4);

    // Every AnchorId is publicly parseable and distinct.
    let mut ids = std::collections::BTreeSet::new();
    for rec in listed {
        let reparsed = AnchorId::parse(rec.id.as_str()).unwrap();
        assert_eq!(reparsed, rec.id);
        assert!(rec.id.as_str().starts_with("an_"));
        assert!(ids.insert(rec.id.clone()));
        assert_eq!(rec.item_id, saved.item.id);
    }

    // Ordered by (created_at ASC, id ASC).
    for pair in listed.windows(2) {
        assert!(
            (pair[0].created_at, &pair[0].id) < (pair[1].created_at, &pair[1].id),
            "anchors must be ordered by (created_at, id)"
        );
    }

    // All four distinct refs on the same file survived intact.
    let refs: Vec<&serde_json::Value> = listed.iter().map(|a| &a.ref_json).collect();
    assert!(
        refs.contains(&&json!({"path": "src/auth/session.ts", "start_line": 10, "end_line": 25}))
    );
    assert!(
        refs.contains(&&json!({"path": "src/auth/session.ts", "start_line": 60, "end_line": 85}))
    );
    assert!(refs.contains(&&json!({"path": "src/auth/session.ts", "heading": "## Refresh Mutex"})));
    assert!(refs.contains(&&json!({"path": "src/auth/session.ts", "heading": "## Retry Limit"})));
}

#[test]
fn save_item_anchor_validation_failures_write_nothing() {
    let (_dir, kernel) = open_test_kernel();
    let ws = ensure_scope(&kernel, "ws:rt37-val", None);
    let chain = ScopeChainRequest::single(ws.clone());
    let ctx = ctx_for(chain.clone(), Some("sess_val"), "cli");

    let valid_anchor = AnchorInput {
        verifier: "file_exists".to_owned(),
        ref_json: json!({"path": "src/a.ts"}),
        fingerprint: None,
    };

    // 1. > 16 anchors rejected.
    let seventeen = vec![valid_anchor.clone(); 17];
    let err = save_with_anchors(
        &kernel,
        ctx.clone(),
        &ws,
        "Too many",
        false,
        seventeen,
        Some(approval()),
    )
    .unwrap_err();
    assert!(
        matches!(err, KernelError::InvalidInput(_)),
        "expected InvalidInput, got {err:?}"
    );

    // 2. Bad verifier on 2nd anchor: empty, uppercase, hyphen, > 64 chars.
    for bad_verifier in [
        String::new(),
        "Code_Span".to_owned(),
        "code-span".to_owned(),
        "a".repeat(65),
        "bad verifier".to_owned(),
    ] {
        let err = save_with_anchors(
            &kernel,
            ctx.clone(),
            &ws,
            "Bad verifier",
            false,
            vec![
                valid_anchor.clone(),
                AnchorInput {
                    verifier: bad_verifier.clone(),
                    ref_json: json!({"path": "src/b.ts"}),
                    fingerprint: None,
                },
            ],
            Some(approval()),
        )
        .unwrap_err();
        assert!(
            matches!(err, KernelError::InvalidInput(_)),
            "verifier '{bad_verifier}' should fail with InvalidInput, got {err:?}"
        );
    }

    // 3. Non-object ref_json on 2nd anchor rejected.
    for bad_ref in [
        json!(["src/a.ts"]),
        json!("src/a.ts"),
        json!(null),
        json!(42),
    ] {
        let err = save_with_anchors(
            &kernel,
            ctx.clone(),
            &ws,
            "Non-object ref",
            false,
            vec![
                valid_anchor.clone(),
                AnchorInput {
                    verifier: "file_exists".to_owned(),
                    ref_json: bad_ref.clone(),
                    fingerprint: None,
                },
            ],
            Some(approval()),
        )
        .unwrap_err();
        assert!(
            matches!(err, KernelError::InvalidInput(_)),
            "ref_json {bad_ref} should fail with InvalidInput, got {err:?}"
        );
    }

    // 4. Serialized ref_json > 4 KiB rejected.
    let oversized_ref = json!({"path": "src/big.ts", "pad": "x".repeat(4096)});
    assert!(serde_json::to_string(&oversized_ref).unwrap().len() > 4096);
    let err = save_with_anchors(
        &kernel,
        ctx.clone(),
        &ws,
        "Oversized ref",
        false,
        vec![
            valid_anchor.clone(),
            AnchorInput {
                verifier: "file_exists".to_owned(),
                ref_json: oversized_ref,
                fingerprint: None,
            },
        ],
        Some(approval()),
    )
    .unwrap_err();
    assert!(
        matches!(err, KernelError::InvalidInput(_)),
        "expected InvalidInput, got {err:?}"
    );

    // Confirm NOTHING was written across all failed saves: zero items, zero anchors, zero save traces.
    assert_eq!(count_all_items(&kernel, &ctx, &ws), 0);
    let traces = kernel
        .list_traces_filtered(50, Some(&ws), Some(TraceOpKind::Save))
        .unwrap();
    assert!(traces.is_empty());

    let conn = Connection::open(&kernel.config().db_path).unwrap();
    let raw_items: i64 = conn
        .query_row("SELECT COUNT(*) FROM items", [], |r| r.get(0))
        .unwrap();
    let raw_anchors: i64 = conn
        .query_row("SELECT COUNT(*) FROM anchors", [], |r| r.get(0))
        .unwrap();
    assert_eq!(raw_items, 0);
    assert_eq!(raw_anchors, 0);

    // Boundary check: exactly 16 valid anchors with 64-char verifier succeeds.
    let sixteen: Vec<AnchorInput> = (0..16)
        .map(|i| AnchorInput {
            verifier: "a".repeat(64),
            ref_json: json!({"path": format!("src/f{i}.ts")}),
            fingerprint: None,
        })
        .collect();
    let ok = save_with_anchors(
        &kernel,
        ctx.clone(),
        &ws,
        "Max 16",
        false,
        sixteen,
        Some(approval()),
    )
    .unwrap();
    let listed = kernel
        .list_anchors_for_items(&ctx, &chain, std::slice::from_ref(&ok.item.id))
        .unwrap();
    assert_eq!(listed.get(&ok.item.id).unwrap().len(), 16);
}

#[test]
fn rt37_injected_failure_on_nth_anchor_rolls_back_item_and_earlier_anchors() {
    let (_dir, kernel) = open_test_kernel();
    let ws = ensure_scope(&kernel, "ws:rt37-tx", None);
    let chain = ScopeChainRequest::single(ws.clone());
    let ctx = ctx_for(chain.clone(), Some("sess_tx"), "cli");

    // Inject a SQLite abort when the 2nd anchor for an item is inserted, AFTER item + 1st anchor already ran.
    let side = Connection::open(&kernel.config().db_path).unwrap();
    side.execute_batch(
        "CREATE TRIGGER fail_second_anchor BEFORE INSERT ON anchors
         WHEN (SELECT COUNT(*) FROM anchors WHERE item_id = NEW.item_id) >= 1
         BEGIN
           SELECT RAISE(ABORT, 'injected_second_anchor_failure');
         END;",
    )
    .unwrap();

    let err = save_with_anchors(
        &kernel,
        ctx.clone(),
        &ws,
        "Atomic rollback item",
        false,
        vec![
            AnchorInput {
                verifier: "file_exists".to_owned(),
                ref_json: json!({"path": "src/a.ts"}),
                fingerprint: None,
            },
            AnchorInput {
                verifier: "code_span".to_owned(),
                ref_json: json!({"path": "src/a.ts", "start_line": 1, "end_line": 10}),
                fingerprint: Some(fp(0xaa)),
            },
        ],
        Some(approval()),
    )
    .unwrap_err();
    assert!(
        matches!(err, KernelError::Storage(_)),
        "expected Storage error, got {err:?}"
    );

    side.execute_batch("DROP TRIGGER fail_second_anchor;")
        .unwrap();

    // Entire transaction rolled back: zero items, zero anchors, zero save traces.
    assert_eq!(count_all_items(&kernel, &ctx, &ws), 0);
    assert!(
        kernel
            .list_traces_filtered(10, Some(&ws), Some(TraceOpKind::Save))
            .unwrap()
            .is_empty()
    );
    let raw_items: i64 = side
        .query_row("SELECT COUNT(*) FROM items", [], |r| r.get(0))
        .unwrap();
    let raw_anchors: i64 = side
        .query_row("SELECT COUNT(*) FROM anchors", [], |r| r.get(0))
        .unwrap();
    assert_eq!(raw_items, 0);
    assert_eq!(raw_anchors, 0);
}

#[test]
fn rt37_quarantined_multi_anchor_item_hidden_until_approved_then_anchors_visible() {
    let (_dir, kernel) = open_test_kernel();
    let ws = ensure_scope(&kernel, "ws:rt37-approve", None);
    let chain = ScopeChainRequest::single(ws.clone());
    let ctx = ctx_for(chain.clone(), Some("sess_q"), "mcp-tool");

    // Unapproved pin enters Quarantine with 2 anchors.
    let saved = save_with_anchors(
        &kernel,
        ctx.clone(),
        &ws,
        "Pinned rule with anchors",
        true,
        vec![
            AnchorInput {
                verifier: "file_exists".to_owned(),
                ref_json: json!({"path": "src/auth/session.ts"}),
                fingerprint: None,
            },
            AnchorInput {
                verifier: "code_span".to_owned(),
                ref_json: json!({"path": "src/auth/session.ts", "start_line": 5, "end_line": 20}),
                fingerprint: Some(fp(0x55)),
            },
        ],
        None,
    )
    .unwrap();
    assert!(saved.requires_human_approval);

    // While quarantined, list_anchors_for_items MUST omit the item (no existence oracle).
    let before = kernel
        .list_anchors_for_items(&ctx, &chain, std::slice::from_ref(&saved.item.id))
        .unwrap();
    assert!(before.is_empty());

    // Approve the item -> becomes active & trusted -> both anchors are now listed.
    let approved = kernel
        .approve_item(&saved.item.id, true, approval())
        .unwrap();
    assert!(approved.pinned);

    let after = kernel
        .list_anchors_for_items(&ctx, &chain, std::slice::from_ref(&saved.item.id))
        .unwrap();
    let anchors = after
        .get(&saved.item.id)
        .expect("anchors must be visible after approve_item");
    assert_eq!(anchors.len(), 2);
}

#[test]
fn rt37_forget_hide_and_purge_clear_anchors_and_cache() {
    let (_dir, kernel) = open_test_kernel();
    let ws = ensure_scope(&kernel, "ws:rt37-forget", None);
    let chain = ScopeChainRequest::single(ws.clone());
    let ctx = ctx_for(chain.clone(), Some("sess_f"), "cli");
    let root_a = WorkspaceRoot::parse("/tmp/worktree-a").unwrap();
    let root_b = WorkspaceRoot::parse("/tmp/worktree-b").unwrap();

    // Item 1: will be hidden via ForgetMode::Hide.
    let item_hide = save_with_anchors(
        &kernel,
        ctx.clone(),
        &ws,
        "Item to hide",
        false,
        vec![AnchorInput {
            verifier: "file_exists".to_owned(),
            ref_json: json!({"path": "src/hide.ts"}),
            fingerprint: None,
        }],
        Some(approval()),
    )
    .unwrap()
    .item
    .id;

    // Item 2: will be purged via ForgetMode::Purge after populating anchor_cache on two worktrees.
    let item_purge = save_with_anchors(
        &kernel,
        ctx.clone(),
        &ws,
        "Item to purge",
        false,
        vec![
            AnchorInput {
                verifier: "code_span".to_owned(),
                ref_json: json!({"path": "src/purge.ts", "start_line": 1, "end_line": 10}),
                fingerprint: Some(fp(0x10)),
            },
            AnchorInput {
                verifier: "markdown_section".to_owned(),
                ref_json: json!({"path": "docs/purge.md", "heading": "## Secret"}),
                fingerprint: Some(fp(0x20)),
            },
        ],
        Some(approval()),
    )
    .unwrap()
    .item
    .id;

    let purge_anchors = kernel
        .list_anchors_for_items(&ctx, &chain, std::slice::from_ref(&item_purge))
        .unwrap()
        .remove(&item_purge)
        .unwrap();
    assert_eq!(purge_anchors.len(), 2);
    let purge_anchor_ids: Vec<AnchorId> = purge_anchors.iter().map(|a| a.id.clone()).collect();

    // Populate per-worktree anchor_cache entries for both roots.
    kernel
        .upsert_anchor_cache(&[
            AnchorCacheWrite {
                anchor_id: purge_anchor_ids[0].clone(),
                workspace_root: root_a.clone(),
                status: AnchorStatus::Current,
                cached_mtime_ms: Some(EpochMs(1_765_000_000_000)),
                cached_size: Some(512),
                shifted_ref_json: Some(
                    json!({"path": "src/purge.ts", "start_line": 3, "end_line": 12}),
                ),
                checked_at: EpochMs(1_765_000_005_000),
            },
            AnchorCacheWrite {
                anchor_id: purge_anchor_ids[1].clone(),
                workspace_root: root_a.clone(),
                status: AnchorStatus::Drifted,
                cached_mtime_ms: Some(EpochMs(1_765_000_001_000)),
                cached_size: Some(256),
                shifted_ref_json: None,
                checked_at: EpochMs(1_765_000_005_000),
            },
            AnchorCacheWrite {
                anchor_id: purge_anchor_ids[0].clone(),
                workspace_root: root_b.clone(),
                status: AnchorStatus::Missing,
                cached_mtime_ms: None,
                cached_size: None,
                shifted_ref_json: None,
                checked_at: EpochMs(1_765_000_006_000),
            },
        ])
        .unwrap();

    assert_eq!(
        kernel
            .read_anchor_cache(&ctx, &chain, &purge_anchor_ids, &root_a)
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        kernel
            .read_anchor_cache(&ctx, &chain, &purge_anchor_ids, &root_b)
            .unwrap()
            .len(),
        1
    );

    // Hide item_hide -> no longer returned by list_anchors_for_items.
    kernel
        .forget(
            TombstoneTarget::Item(item_hide.clone()),
            ForgetMode::Hide,
            "hide test",
            approval(),
        )
        .unwrap();
    assert!(
        kernel
            .list_anchors_for_items(&ctx, &chain, std::slice::from_ref(&item_hide))
            .unwrap()
            .is_empty()
    );

    // Purge item_purge -> list_anchors_for_items empty AND read_anchor_cache empty for all worktrees.
    kernel
        .forget(
            TombstoneTarget::Item(item_purge.clone()),
            ForgetMode::Purge,
            "purge test",
            approval(),
        )
        .unwrap();
    assert!(
        kernel
            .list_anchors_for_items(&ctx, &chain, std::slice::from_ref(&item_purge))
            .unwrap()
            .is_empty()
    );
    assert!(
        kernel
            .read_anchor_cache(&ctx, &chain, &purge_anchor_ids, &root_a)
            .unwrap()
            .is_empty()
    );
    assert!(
        kernel
            .read_anchor_cache(&ctx, &chain, &purge_anchor_ids, &root_b)
            .unwrap()
            .is_empty()
    );

    // Subsequent cache upsert referencing purged anchor_ids silently skips them without error.
    kernel
        .upsert_anchor_cache(&[AnchorCacheWrite {
            anchor_id: purge_anchor_ids[0].clone(),
            workspace_root: root_a.clone(),
            status: AnchorStatus::Current,
            cached_mtime_ms: Some(EpochMs(1_765_000_010_000)),
            cached_size: Some(128),
            shifted_ref_json: None,
            checked_at: EpochMs(1_765_000_012_000),
        }])
        .unwrap();
    assert!(
        kernel
            .read_anchor_cache(&ctx, &chain, &purge_anchor_ids, &root_a)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn list_anchors_enforces_scope_isolation_narrowing_bounds_and_chunking() {
    let (_dir, kernel) = open_test_kernel();
    let repo = ensure_scope(&kernel, "repo:main", None);
    let ws_a = ensure_scope(&kernel, "ws:a", Some("repo:main"));
    let ws_b = ensure_scope(&kernel, "ws:b", Some("repo:main"));

    let chain_a = ScopeChainRequest::single(ws_a.clone());
    let chain_b = ScopeChainRequest::single(ws_b.clone());
    let ctx_a = ctx_for(chain_a.clone(), Some("sess_a"), "cli");
    let ctx_b = ctx_for(chain_b.clone(), Some("sess_b"), "cli");

    let item_b = save_with_anchors(
        &kernel,
        ctx_b.clone(),
        &ws_b,
        "Sibling B item",
        false,
        vec![AnchorInput {
            verifier: "file_exists".to_owned(),
            ref_json: json!({"path": "src/secret_b.ts"}),
            fingerprint: None,
        }],
        Some(approval()),
    )
    .unwrap()
    .item
    .id;

    // Item in sibling scope ws:b is invisible to caller bound to ws:a (omitted identically to nonexistent ID).
    let fake_id = ItemId::generate(kernel.clock(), kernel.entropy());
    let res = kernel
        .list_anchors_for_items(&ctx_a, &chain_a, &[item_b.clone(), fake_id])
        .unwrap();
    assert!(res.is_empty());

    // Widening scope_chain outside binding fails with PrivilegeViolation EVEN when item_ids is empty!
    let err = kernel
        .list_anchors_for_items(&ctx_a, &chain_b, &[])
        .unwrap_err();
    assert!(matches!(err, KernelError::PrivilegeViolation(_)));

    // > 500 item_ids fails with InvalidInput.
    let too_many: Vec<ItemId> = (0..501)
        .map(|_| ItemId::generate(kernel.clock(), kernel.entropy()))
        .collect();
    let err = kernel
        .list_anchors_for_items(&ctx_a, &chain_a, &too_many)
        .unwrap_err();
    assert!(matches!(err, KernelError::InvalidInput(_)));

    // > 60 items (130 items across 3 chunks under SQLITE_LIMIT_VARIABLE_NUMBER = 64) all succeed cleanly.
    let mut created_ids = Vec::new();
    for i in 0..130 {
        let id = save_with_anchors(
            &kernel,
            ctx_a.clone(),
            &ws_a,
            &format!("Item {i}"),
            false,
            vec![AnchorInput {
                verifier: "file_exists".to_owned(),
                ref_json: json!({"path": format!("src/f{i}.ts")}),
                fingerprint: None,
            }],
            Some(approval()),
        )
        .unwrap()
        .item
        .id;
        created_ids.push(id);
    }
    // Also add one item in parent repo:main (visible via CoW inheritance in ws:a).
    let repo_ctx = ctx_for(
        ScopeChainRequest::single(repo.clone()),
        Some("sess_r"),
        "cli",
    );
    let repo_item = save_with_anchors(
        &kernel,
        repo_ctx,
        &repo,
        "Parent repo item",
        false,
        vec![AnchorInput {
            verifier: "file_exists".to_owned(),
            ref_json: json!({"path": "README.md"}),
            fingerprint: None,
        }],
        Some(approval()),
    )
    .unwrap()
    .item
    .id;
    created_ids.push(repo_item.clone());
    // Mix in sibling item_b (must be omitted).
    created_ids.push(item_b.clone());

    let listed = kernel
        .list_anchors_for_items(&ctx_a, &chain_a, &created_ids)
        .unwrap();
    assert_eq!(listed.len(), 131);
    assert!(listed.contains_key(&repo_item));
    assert!(!listed.contains_key(&item_b));

    // Also verify read_anchor_cache chunks cleanly across > 60 (131) distinct AnchorIds.
    let root = WorkspaceRoot::parse("/tmp/wt-chunk").unwrap();
    let all_anchor_ids: Vec<AnchorId> = listed
        .values()
        .flat_map(|v| v.iter().map(|a| a.id.clone()))
        .collect();
    assert_eq!(all_anchor_ids.len(), 131);
    let cache_writes: Vec<AnchorCacheWrite> = all_anchor_ids
        .iter()
        .map(|aid| AnchorCacheWrite {
            anchor_id: aid.clone(),
            workspace_root: root.clone(),
            status: AnchorStatus::Current,
            cached_mtime_ms: Some(EpochMs(1_765_000_000_000)),
            cached_size: Some(42),
            shifted_ref_json: None,
            checked_at: EpochMs(1_765_000_005_000),
        })
        .collect();
    kernel.upsert_anchor_cache(&cache_writes).unwrap();
    let cached = kernel
        .read_anchor_cache(&ctx_a, &chain_a, &all_anchor_ids, &root)
        .unwrap();
    assert_eq!(cached.len(), 131);

    // Superseding an item shadows it in scoped_items -> its anchors are no longer returned.
    let old_item = created_ids[0].clone();
    let replacement = kernel
        .save_item(SaveItemRequest {
            ctx: ctx_a.clone(),
            scope: ws_a.clone(),
            kind: "decision".to_owned(),
            title: "Supersedes item 0".to_owned(),
            body: "New truth".to_owned(),
            tags: String::new(),
            pinned: false,
            supersedes_id: Some(old_item.clone()),
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors: Vec::new(),
            meta: json!({}),
            approval: Some(approval()),
        })
        .unwrap();
    let after_supersede = kernel
        .list_anchors_for_items(&ctx_a, &chain_a, std::slice::from_ref(&old_item))
        .unwrap();
    assert!(after_supersede.is_empty());

    // A visible unanchored Item maps to an empty anchor list (distinct from invisible/nonexistent).
    let unanchored = kernel
        .list_anchors_for_items(&ctx_a, &chain_a, std::slice::from_ref(&replacement.item.id))
        .unwrap();
    assert_eq!(unanchored.get(&replacement.item.id), Some(&Vec::new()));
}

#[test]
fn anchor_cache_upsert_read_overwrite_skip_missing_and_bounds() {
    let (_dir, kernel) = open_test_kernel();
    let ws = ensure_scope(&kernel, "ws:cache", None);
    let chain = ScopeChainRequest::single(ws.clone());
    let ctx = ctx_for(chain.clone(), Some("sess_c"), "cli");
    let root = WorkspaceRoot::parse("/tmp/wt-cache").unwrap();

    let item = save_with_anchors(
        &kernel,
        ctx.clone(),
        &ws,
        "Cached item",
        false,
        vec![AnchorInput {
            verifier: "code_span".to_owned(),
            ref_json: json!({"path": "src/lib.rs", "start_line": 1, "end_line": 5}),
            fingerprint: Some(fp(0x77)),
        }],
        Some(approval()),
    )
    .unwrap()
    .item
    .id;

    let anchor_id = kernel
        .list_anchors_for_items(&ctx, &chain, &[item])
        .unwrap()
        .values()
        .next()
        .unwrap()[0]
        .id
        .clone();
    let missing_anchor = AnchorId::generate(kernel.clock(), kernel.entropy());

    // Batch with one real anchor and one nonexistent anchor: real one upserted, missing one silently skipped.
    kernel
        .upsert_anchor_cache(&[
            AnchorCacheWrite {
                anchor_id: missing_anchor.clone(),
                workspace_root: root.clone(),
                status: AnchorStatus::Missing,
                cached_mtime_ms: None,
                cached_size: None,
                shifted_ref_json: None,
                checked_at: EpochMs(100),
            },
            AnchorCacheWrite {
                anchor_id: anchor_id.clone(),
                workspace_root: root.clone(),
                status: AnchorStatus::Current,
                cached_mtime_ms: Some(EpochMs(90)),
                cached_size: Some(400),
                shifted_ref_json: None,
                checked_at: EpochMs(100),
            },
        ])
        .unwrap();

    let got = kernel
        .read_anchor_cache(
            &ctx,
            &chain,
            &[anchor_id.clone(), missing_anchor.clone()],
            &root,
        )
        .unwrap();
    assert_eq!(got.len(), 1);
    let entry = got.get(&anchor_id).unwrap();
    assert_eq!(entry.status, AnchorStatus::Current);
    assert_eq!(entry.cached_mtime_ms, Some(EpochMs(90)));
    assert_eq!(entry.cached_size, Some(400));
    assert_eq!(entry.shifted_ref_json, None);
    assert_eq!(entry.checked_at, EpochMs(100));

    // Overwrite existing entry with shifted ref and Drifted status.
    kernel
        .upsert_anchor_cache(&[AnchorCacheWrite {
            anchor_id: anchor_id.clone(),
            workspace_root: root.clone(),
            status: AnchorStatus::Drifted,
            cached_mtime_ms: Some(EpochMs(200)),
            cached_size: Some(450),
            shifted_ref_json: Some(json!({"path": "src/lib.rs", "start_line": 10, "end_line": 14})),
            checked_at: EpochMs(210),
        }])
        .unwrap();

    let updated = kernel
        .read_anchor_cache(&ctx, &chain, std::slice::from_ref(&anchor_id), &root)
        .unwrap();
    let entry2 = updated.get(&anchor_id).unwrap();
    assert_eq!(entry2.status, AnchorStatus::Drifted);
    assert_eq!(entry2.cached_mtime_ms, Some(EpochMs(200)));
    assert_eq!(entry2.cached_size, Some(450));
    assert_eq!(
        entry2.shifted_ref_json,
        Some(json!({"path": "src/lib.rs", "start_line": 10, "end_line": 14}))
    );
    assert_eq!(entry2.checked_at, EpochMs(210));

    // Invalid shifted_ref_json (non-object) returns InvalidInput and leaves cache unchanged.
    let err = kernel
        .upsert_anchor_cache(&[AnchorCacheWrite {
            anchor_id: anchor_id.clone(),
            workspace_root: root.clone(),
            status: AnchorStatus::Unknown,
            cached_mtime_ms: None,
            cached_size: None,
            shifted_ref_json: Some(json!("not-an-object")),
            checked_at: EpochMs(300),
        }])
        .unwrap_err();
    assert!(matches!(err, KernelError::InvalidInput(_)));
    let unchanged = kernel
        .read_anchor_cache(&ctx, &chain, std::slice::from_ref(&anchor_id), &root)
        .unwrap();
    assert_eq!(
        unchanged.get(&anchor_id).unwrap().status,
        AnchorStatus::Drifted
    );

    // > 1,000 entries fails with InvalidInput.
    let too_many_writes: Vec<AnchorCacheWrite> = (0..1001)
        .map(|_| AnchorCacheWrite {
            anchor_id: anchor_id.clone(),
            workspace_root: root.clone(),
            status: AnchorStatus::Current,
            cached_mtime_ms: None,
            cached_size: None,
            shifted_ref_json: None,
            checked_at: EpochMs(400),
        })
        .collect();
    let err = kernel.upsert_anchor_cache(&too_many_writes).unwrap_err();
    assert!(matches!(err, KernelError::InvalidInput(_)));

    // > 1,000 read IDs fails with InvalidInput.
    let too_many_reads: Vec<AnchorId> = (0..1001).map(|_| anchor_id.clone()).collect();
    let err = kernel
        .read_anchor_cache(&ctx, &chain, &too_many_reads, &root)
        .unwrap_err();
    assert!(matches!(err, KernelError::InvalidInput(_)));

    // Empty read/upsert succeed cleanly.
    assert_eq!(
        kernel.read_anchor_cache(&ctx, &chain, &[], &root).unwrap(),
        BTreeMap::new()
    );
    kernel.upsert_anchor_cache(&[]).unwrap();
}

#[test]
fn read_anchor_cache_returns_only_rows_of_items_visible_to_the_caller() {
    let (_dir, kernel) = open_test_kernel();
    let ws = ensure_scope(&kernel, "ws:cache-vis", None);
    let other = ensure_scope(&kernel, "ws:cache-other", None);
    let chain = ScopeChainRequest::single(ws.clone());
    let ctx = ctx_for(chain.clone(), Some("sess_v"), "cli");
    let other_chain = ScopeChainRequest::single(other);
    let other_ctx = ctx_for(other_chain.clone(), Some("sess_o"), "cli");
    let root = WorkspaceRoot::parse("/tmp/wt-cache-vis").unwrap();

    let item = save_with_anchors(
        &kernel,
        ctx.clone(),
        &ws,
        "Cached then quarantined",
        false,
        vec![AnchorInput {
            verifier: "file_exists".to_owned(),
            ref_json: json!({"path": "src/vis.rs"}),
            fingerprint: None,
        }],
        Some(approval()),
    )
    .unwrap()
    .item
    .id;
    let anchor_id = kernel
        .list_anchors_for_items(&ctx, &chain, std::slice::from_ref(&item))
        .unwrap()
        .remove(&item)
        .unwrap()[0]
        .id
        .clone();
    kernel
        .upsert_anchor_cache(&[AnchorCacheWrite {
            anchor_id: anchor_id.clone(),
            workspace_root: root.clone(),
            status: AnchorStatus::Current,
            cached_mtime_ms: Some(EpochMs(10)),
            cached_size: Some(1),
            shifted_ref_json: None,
            checked_at: EpochMs(5_000),
        }])
        .unwrap();
    let ids = std::slice::from_ref(&anchor_id);
    assert_eq!(
        kernel
            .read_anchor_cache(&ctx, &chain, ids, &root)
            .unwrap()
            .len(),
        1
    );

    // A caller bound to an unrelated Scope cannot read the row even with the AnchorId.
    assert!(
        kernel
            .read_anchor_cache(&other_ctx, &other_chain, ids, &root)
            .unwrap()
            .is_empty()
    );
    // Narrowing outside the binding is rejected like every scoped read.
    assert!(matches!(
        kernel.read_anchor_cache(&other_ctx, &chain, ids, &root),
        Err(KernelError::PrivilegeViolation(_))
    ));

    // Quarantine hides the owning Item, so its cache row disappears too.
    kernel.quarantine_item(&item, "rt-cache-vis").unwrap();
    assert!(
        kernel
            .read_anchor_cache(&ctx, &chain, ids, &root)
            .unwrap()
            .is_empty()
    );
}
