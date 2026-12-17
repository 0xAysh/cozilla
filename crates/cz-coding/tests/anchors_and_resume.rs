//! Live per-worktree Anchor verification, RT-19 guardrails, and fingerprinting tests
//! (`ANC-01`..`ANC-04`, `CON-06`, `CON-08`, `RT-19`, `OPEN-03`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support_helpers {
    use std::path::Path;

    use cz_coding::coding_kernel_config;
    use cz_core::{
        AuthorId, ChannelName, EnsureScopeRequest, HumanApproval, Kernel, RequestContext,
        ScopeChainRequest, ScopeId, SessionId, WorkspaceRoot,
    };
    use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};

    pub(super) type SimKernel = Kernel<SimClock, SimWorkspaceFs, SimEntropy>;
    pub(super) const START_MS: i64 = 1_765_000_000_000;

    pub(super) fn open(db: &Path, now_ms: i64, seed: u64) -> SimKernel {
        let mut cfg = coding_kernel_config(db);
        cfg.default_model_id = "claude-opus-5-5".to_owned();
        Kernel::open(
            cfg,
            SimClock::new(now_ms),
            SimWorkspaceFs::new(),
            SimEntropy::new(seed),
        )
        .unwrap()
    }

    pub(super) fn ensure_scope(kernel: &SimKernel, id: &str, parent: Option<&str>) {
        kernel.clock().advance_ms(2);
        kernel
            .ensure_scope(EnsureScopeRequest {
                id: ScopeId::parse(id).unwrap(),
                parent_id: parent.map(|p| ScopeId::parse(p).unwrap()),
                ephemeral: false,
                protected: false,
            })
            .unwrap();
    }

    pub(super) fn chain(primary: &str, extras: &[&str]) -> ScopeChainRequest {
        ScopeChainRequest {
            primary: ScopeId::parse(primary).unwrap(),
            extra_roots: extras.iter().map(|s| ScopeId::parse(*s).unwrap()).collect(),
        }
    }

    pub(super) fn ctx_with_root(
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

    pub(super) fn approval() -> HumanApproval {
        HumanApproval::from_explicit_human(AuthorId::parse("alice:human").unwrap(), "m2-test")
            .unwrap()
    }
}

use cz_coding::{
    AnchorVerification, CodingHarness, ItemVerificationResult, VerifyRequest, VerifyResponse,
};
use cz_core::{
    AnchorInput, AnchorStatus, ItemId, ItemStatus, KernelError, ListItemsRequest, RequestContext,
    SaveItemRequest, ScopeId, Sha256Hex, TraceOpKind, WorkspaceRoot,
};
use serde_json::json;
use tempfile::TempDir;

use support_helpers::{START_MS, SimKernel, approval, chain, ctx_with_root, ensure_scope, open};

fn save_item(
    kernel: &SimKernel,
    ctx: &RequestContext,
    scope: &str,
    title: &str,
    anchors: Vec<AnchorInput>,
) -> ItemId {
    kernel.clock().advance_ms(5);
    kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: ScopeId::parse(scope).unwrap(),
            kind: "decision".to_owned(),
            title: title.to_owned(),
            body: format!("Body for {title}"),
            tags: "auth".to_owned(),
            pinned: false,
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

#[test]
fn unanchored_items_incur_zero_fs_calls_and_return_none_status() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), START_MS, 1);
    ensure_scope(&kernel, "ws:a", None);

    let root = WorkspaceRoot::parse("/work/repo-a").unwrap();
    let sc = chain("ws:a", &[]);
    let ctx = ctx_with_root(Some("sess_1"), sc.clone(), Some(&root));
    let id = save_item(&kernel, &ctx, "ws:a", "Maya lives in SF", Vec::new());

    let harness = CodingHarness::with_default_policy(&kernel).unwrap();
    let resp: VerifyResponse = harness
        .verify_items(VerifyRequest {
            ctx,
            scope_chain: sc,
            item_ids: vec![id.clone()],
        })
        .unwrap();

    assert_eq!(kernel.fs().stat_calls(), 0);
    assert_eq!(kernel.fs().read_calls(), 0);
    assert_eq!(
        resp.results,
        vec![ItemVerificationResult {
            item_id: id.clone(),
            status: None,
            anchors: Vec::new(),
        }]
    );
    assert!(resp.elapsed_ms >= 0.0 && resp.elapsed_ms.is_finite());

    let trace = kernel.get_trace(&resp.trace_id).unwrap();
    assert_eq!(trace.op_kind, TraceOpKind::Verify);
    let payload = trace.verify_payload().expect("verify payload");
    assert_eq!(payload.item_ids, vec![id]);
    assert!(payload.statuses.is_empty());
}

#[test]
fn no_workspace_root_resolves_anchored_items_to_unknown_with_zero_fs_calls() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), START_MS, 2);
    ensure_scope(&kernel, "ws:a", None);

    let sc = chain("ws:a", &[]);
    let ctx = ctx_with_root(Some("sess_1"), sc.clone(), None);
    let id = save_item(
        &kernel,
        &ctx,
        "ws:a",
        "Anchored without root",
        vec![AnchorInput {
            verifier: "file_exists".to_owned(),
            ref_json: json!({"path": "src/auth/session.ts"}),
            fingerprint: None,
        }],
    );

    let harness = CodingHarness::with_default_policy(&kernel).unwrap();
    let resp = harness
        .verify_items(VerifyRequest {
            ctx,
            scope_chain: sc,
            item_ids: vec![id.clone()],
        })
        .unwrap();

    assert_eq!(kernel.fs().stat_calls(), 0);
    assert_eq!(kernel.fs().read_calls(), 0);
    assert_eq!(resp.results.len(), 1);
    assert_eq!(resp.results[0].item_id, id);
    assert_eq!(resp.results[0].status, Some(AnchorStatus::Unknown));
    assert_eq!(resp.results[0].anchors.len(), 1);
    assert_eq!(resp.results[0].anchors[0].verifier, "file_exists");
    assert_eq!(resp.results[0].anchors[0].status, AnchorStatus::Unknown);
    assert_eq!(resp.results[0].anchors[0].shifted_to, None);
}

#[test]
fn verify_items_bounds_dedup_order_narrowing_and_no_existence_oracle() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), START_MS, 3);
    ensure_scope(&kernel, "ws:a", None);
    ensure_scope(&kernel, "ws:b", None);

    let root = WorkspaceRoot::parse("/work/repo-a").unwrap();
    kernel
        .fs()
        .write_file(&root, "src/ok.rs", b"fn ok() {}\n", START_MS - 5_000);

    let sc_a = chain("ws:a", &[]);
    let sc_b = chain("ws:b", &[]);
    let ctx_a = ctx_with_root(Some("sess_a"), sc_a.clone(), Some(&root));
    let ctx_b = ctx_with_root(Some("sess_b"), sc_b.clone(), Some(&root));

    let item_a1 = save_item(&kernel, &ctx_a, "ws:a", "Unanchored A1", Vec::new());
    let item_a2 = save_item(
        &kernel,
        &ctx_a,
        "ws:a",
        "Anchored A2",
        vec![AnchorInput {
            verifier: "file_exists".to_owned(),
            ref_json: json!({"path": "src/ok.rs"}),
            fingerprint: None,
        }],
    );
    let item_b = save_item(
        &kernel,
        &ctx_b,
        "ws:b",
        "Secret sibling B",
        vec![AnchorInput {
            verifier: "file_exists".to_owned(),
            ref_json: json!({"path": "src/ok.rs"}),
            fingerprint: None,
        }],
    );
    let nonexistent = ItemId::generate(kernel.clock(), kernel.entropy());

    let harness = CodingHarness::with_default_policy(&kernel).unwrap();

    // 0 ids -> InvalidInput
    let err = harness
        .verify_items(VerifyRequest {
            ctx: ctx_a.clone(),
            scope_chain: sc_a.clone(),
            item_ids: Vec::new(),
        })
        .unwrap_err();
    assert!(matches!(err, KernelError::InvalidInput(_)));

    // 51 ids -> InvalidInput (even if duplicates)
    let err = harness
        .verify_items(VerifyRequest {
            ctx: ctx_a.clone(),
            scope_chain: sc_a.clone(),
            item_ids: vec![item_a1.clone(); 51],
        })
        .unwrap_err();
    assert!(matches!(err, KernelError::InvalidInput(_)));

    // Scope widening -> PrivilegeViolation
    let err = harness
        .verify_items(VerifyRequest {
            ctx: ctx_a.clone(),
            scope_chain: sc_b,
            item_ids: vec![item_a1.clone()],
        })
        .unwrap_err();
    assert!(matches!(err, KernelError::PrivilegeViolation(_)));

    // Preserves deduplicated request order; invisible sibling and nonexistent omitted identically.
    let resp = harness
        .verify_items(VerifyRequest {
            ctx: ctx_a,
            scope_chain: sc_a,
            item_ids: vec![
                item_b.clone(),
                item_a2.clone(),
                nonexistent.clone(),
                item_a1.clone(),
                item_a2.clone(),
            ],
        })
        .unwrap();

    let got_ids: Vec<ItemId> = resp.results.iter().map(|r| r.item_id.clone()).collect();
    assert_eq!(got_ids, vec![item_a2.clone(), item_a1.clone()]);
    assert_eq!(resp.results[0].status, Some(AnchorStatus::Current));
    assert_eq!(resp.results[1].status, None);

    // Trace only records visible items (never leaks sibling/nonexistent IDs).
    let trace = kernel.get_trace(&resp.trace_id).unwrap();
    let payload = trace.verify_payload().unwrap();
    assert_eq!(payload.item_ids, vec![item_a2.clone(), item_a1]);
    assert_eq!(payload.statuses.get(&item_a2), Some(&AnchorStatus::Current));
    assert!(!payload.statuses.contains_key(&item_b));
    assert!(!payload.statuses.contains_key(&nonexistent));
}

#[test]
fn rt19_secret_traversal_oversized_unknown_verifier_and_malformed_ref_resolve_unknown() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), START_MS, 4);
    ensure_scope(&kernel, "ws:rt19", None);

    let root = WorkspaceRoot::parse("/work/rt19").unwrap();
    let mtime = START_MS - 10_000;
    kernel
        .fs()
        .write_file(&root, ".env", b"API_KEY=secret\n", mtime);
    kernel
        .fs()
        .write_file(&root, "keys/prod.pem", b"-----BEGIN KEY-----\n", mtime);
    kernel
        .fs()
        .write_file(&root, "big.bin", vec![b'a'; 2 * 1024 * 1024], mtime);

    let sc = chain("ws:rt19", &[]);
    let ctx = ctx_with_root(Some("sess_19"), sc.clone(), Some(&root));
    let dummy_fp = Sha256Hex::from_digest([0x11; 32]);

    let item_env = save_item(
        &kernel,
        &ctx,
        "ws:rt19",
        "Env file",
        vec![AnchorInput {
            verifier: "code_span".to_owned(),
            ref_json: json!({"path": ".env", "start_line": 1, "end_line": 1}),
            fingerprint: Some(dummy_fp.clone()),
        }],
    );
    let item_pem = save_item(
        &kernel,
        &ctx,
        "ws:rt19",
        "Pem key",
        vec![AnchorInput {
            verifier: "file_exists".to_owned(),
            ref_json: json!({"path": "keys/prod.pem"}),
            fingerprint: None,
        }],
    );
    let item_trav = save_item(
        &kernel,
        &ctx,
        "ws:rt19",
        "Traversal",
        vec![AnchorInput {
            verifier: "file_exists".to_owned(),
            ref_json: json!({"path": "../../etc/passwd"}),
            fingerprint: None,
        }],
    );
    let item_unknown_ver = save_item(
        &kernel,
        &ctx,
        "ws:rt19",
        "Unknown verifier",
        vec![AnchorInput {
            verifier: "ast_symbol".to_owned(),
            ref_json: json!({"path": "src/a.rs", "symbol": "foo"}),
            fingerprint: Some(dummy_fp.clone()),
        }],
    );
    let item_malformed = save_item(
        &kernel,
        &ctx,
        "ws:rt19",
        "Malformed code_span",
        vec![AnchorInput {
            verifier: "code_span".to_owned(),
            ref_json: json!({"path": "src/a.rs", "start_line": 5, "end_line": 2}),
            fingerprint: Some(dummy_fp.clone()),
        }],
    );
    let item_no_fp = save_item(
        &kernel,
        &ctx,
        "ws:rt19",
        "Missing fingerprint",
        vec![AnchorInput {
            verifier: "code_span".to_owned(),
            ref_json: json!({"path": "src/a.rs", "start_line": 1, "end_line": 2}),
            fingerprint: None,
        }],
    );
    let item_big = save_item(
        &kernel,
        &ctx,
        "ws:rt19",
        "Oversized 2 MiB",
        vec![AnchorInput {
            verifier: "file_exists".to_owned(),
            ref_json: json!({"path": "big.bin"}),
            fingerprint: None,
        }],
    );

    let harness = CodingHarness::with_default_policy(&kernel).unwrap();

    // Unsafe/secret/unknown/malformed/no-fp must perform ZERO stat and ZERO read calls!
    let pre_guard_resp = harness
        .verify_items(VerifyRequest {
            ctx: ctx.clone(),
            scope_chain: sc.clone(),
            item_ids: vec![
                item_env,
                item_pem,
                item_trav,
                item_unknown_ver,
                item_malformed,
                item_no_fp,
            ],
        })
        .unwrap();
    assert_eq!(kernel.fs().stat_calls(), 0);
    assert_eq!(kernel.fs().read_calls(), 0);
    assert_eq!(pre_guard_resp.results.len(), 6);
    for r in &pre_guard_resp.results {
        assert_eq!(r.status, Some(AnchorStatus::Unknown));
    }

    // 2 MiB file: stat detects > 1 MiB and returns Unknown with 0 reads!
    let big_resp = harness
        .verify_items(VerifyRequest {
            ctx,
            scope_chain: sc,
            item_ids: vec![item_big],
        })
        .unwrap();
    assert_eq!(kernel.fs().stat_calls(), 1);
    assert_eq!(kernel.fs().read_calls(), 0);
    assert_eq!(big_resp.results[0].status, Some(AnchorStatus::Unknown));
}

#[test]
fn file_exists_current_missing_worst_wins_and_item_status_stays_active() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), START_MS, 5);
    ensure_scope(&kernel, "ws:fe", None);

    let root = WorkspaceRoot::parse("/work/fe").unwrap();
    kernel.fs().write_file(
        &root,
        "src/present.ts",
        b"export const x = 1;\n",
        START_MS - 5_000,
    );

    let sc = chain("ws:fe", &[]);
    let ctx = ctx_with_root(Some("sess_fe"), sc.clone(), Some(&root));

    let item_present = save_item(
        &kernel,
        &ctx,
        "ws:fe",
        "Present file",
        vec![AnchorInput {
            verifier: "file_exists".to_owned(),
            ref_json: json!({"path": "src/present.ts"}),
            fingerprint: None,
        }],
    );
    let item_missing = save_item(
        &kernel,
        &ctx,
        "ws:fe",
        "Missing file",
        vec![AnchorInput {
            verifier: "file_exists".to_owned(),
            ref_json: json!({"path": "src/verify.ts"}),
            fingerprint: None,
        }],
    );
    // Multi-anchor item: Current + Unknown + Missing -> worst-wins Missing.
    let item_mixed = save_item(
        &kernel,
        &ctx,
        "ws:fe",
        "Mixed anchors",
        vec![
            AnchorInput {
                verifier: "file_exists".to_owned(),
                ref_json: json!({"path": "src/present.ts"}),
                fingerprint: None,
            },
            AnchorInput {
                verifier: "file_exists".to_owned(),
                ref_json: json!({"path": ".env"}),
                fingerprint: None,
            },
            AnchorInput {
                verifier: "file_exists".to_owned(),
                ref_json: json!({"path": "src/verify.ts"}),
                fingerprint: None,
            },
        ],
    );

    let harness = CodingHarness::with_default_policy(&kernel).unwrap();
    let resp = harness
        .verify_items(VerifyRequest {
            ctx: ctx.clone(),
            scope_chain: sc.clone(),
            item_ids: vec![
                item_present.clone(),
                item_missing.clone(),
                item_mixed.clone(),
            ],
        })
        .unwrap();

    assert_eq!(kernel.fs().read_calls(), 0);
    assert_eq!(resp.results[0].status, Some(AnchorStatus::Current));
    assert_eq!(resp.results[1].status, Some(AnchorStatus::Missing));
    assert_eq!(resp.results[2].status, Some(AnchorStatus::Missing));
    // Each anchor result matches the persisted `(created_at ASC, id ASC)` order and exact expected status.
    let persisted = kernel
        .list_anchors_for_items(&ctx, &sc, std::slice::from_ref(&item_mixed))
        .unwrap()
        .remove(&item_mixed)
        .unwrap();
    assert_eq!(resp.results[2].anchors.len(), 3);
    for (got, rec) in resp.results[2].anchors.iter().zip(persisted.iter()) {
        let got: &AnchorVerification = got;
        assert_eq!(got.anchor_id, rec.id);
        let path = rec.ref_json.get("path").unwrap().as_str().unwrap();
        let expected = match path {
            "src/present.ts" => Some(AnchorStatus::Current),
            ".env" => Some(AnchorStatus::Unknown),
            "src/verify.ts" => Some(AnchorStatus::Missing),
            _ => None,
        };
        assert_eq!(Some(got.status), expected, "unexpected path {path}");
    }

    // OPEN-03: items.status MUST remain Active even after Missing!
    let listed = kernel
        .list_items(ListItemsRequest {
            ctx,
            scope_chain: sc,
            kind: None,
            pinned: None,
            cursor: None,
            limit: 50,
        })
        .unwrap();
    assert_eq!(listed.items.len(), 3);
    assert!(
        listed
            .items
            .iter()
            .all(|it| it.status == ItemStatus::Active)
    );
}
