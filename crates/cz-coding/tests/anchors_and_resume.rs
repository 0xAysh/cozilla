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
    AnchorInput, AnchorStatus, Clock, ItemId, ItemStatus, KernelError, ListItemsRequest,
    RequestContext, SaveItemRequest, ScopeId, Sha256Hex, TraceOpKind, WorkspaceRoot,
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

#[test]
fn code_span_literal_sha256_crlf_drifted_missing_and_no_rolling() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), START_MS, 6);
    ensure_scope(&kernel, "ws:cs", None);

    let root = WorkspaceRoot::parse("/work/cs").unwrap();
    // Independently computed SHA-256 of:
    // "pub fn refresh_token() -> bool {\n    acquire_mutex();\n    true\n}"
    let expected_sha =
        Sha256Hex::parse("f3c0a245cf97b30438e6877c661b19ce8336889e4d0a17e0272cbe159c2c2dd6")
            .unwrap();

    // Write with CRLF line endings to prove \r\n -> \n normalization.
    let crlf_file = concat!(
        "// header\r\n",
        "pub fn refresh_token() -> bool {\r\n",
        "    acquire_mutex();\r\n",
        "    true\r\n",
        "}\r\n",
        "// footer\r\n",
    );
    let mtime = START_MS - 5_000;
    kernel
        .fs()
        .write_file(&root, "src/session.rs", crlf_file.as_bytes(), mtime);

    let sc = chain("ws:cs", &[]);
    let ctx = ctx_with_root(Some("sess_cs"), sc.clone(), Some(&root));

    // Anchor WITHOUT "rolling" key: matches original span, skips relocation when shifted.
    let item_id = save_item(
        &kernel,
        &ctx,
        "ws:cs",
        "Refresh mutex",
        vec![AnchorInput {
            verifier: "code_span".to_owned(),
            ref_json: json!({"path": "src/session.rs", "start_line": 2, "end_line": 5}),
            fingerprint: Some(expected_sha),
        }],
    );

    let harness = CodingHarness::with_default_policy(&kernel).unwrap();
    let resp = harness
        .verify_items(VerifyRequest {
            ctx: ctx.clone(),
            scope_chain: sc.clone(),
            item_ids: vec![item_id.clone()],
        })
        .unwrap();
    assert_eq!(resp.results[0].status, Some(AnchorStatus::Current));
    assert_eq!(resp.results[0].anchors[0].shifted_to, None);

    // Insert 2 lines above: without "rolling", relocation is skipped -> Drifted.
    let shifted_file = format!("// line 0\n// line 1\n{crlf_file}");
    kernel.clock().advance_ms(5_000);
    kernel.fs().write_file(
        &root,
        "src/session.rs",
        shifted_file.as_bytes(),
        kernel.clock().now_ms().0,
    );
    kernel.clock().advance_ms(3_000);

    let drifted = harness
        .verify_items(VerifyRequest {
            ctx: ctx.clone(),
            scope_chain: sc.clone(),
            item_ids: vec![item_id.clone()],
        })
        .unwrap();
    assert_eq!(drifted.results[0].status, Some(AnchorStatus::Drifted));
    assert_eq!(drifted.results[0].anchors[0].shifted_to, None);

    // items.status remains Active after Drifted (OPEN-03).
    let listed = kernel
        .list_items(ListItemsRequest {
            ctx: ctx.clone(),
            scope_chain: sc.clone(),
            kind: None,
            pinned: None,
            cursor: None,
            limit: 10,
        })
        .unwrap();
    assert_eq!(listed.items[0].status, ItemStatus::Active);

    // Delete file -> Missing.
    kernel.fs().remove_file(&root, "src/session.rs");
    let missing = harness
        .verify_items(VerifyRequest {
            ctx,
            scope_chain: sc,
            item_ids: vec![item_id],
        })
        .unwrap();
    assert_eq!(missing.results[0].status, Some(AnchorStatus::Missing));
}

#[test]
fn code_span_shift_relocation_caches_shifted_ref_and_hits_cached_shift() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), START_MS, 7);
    ensure_scope(&kernel, "ws:shift", None);

    let root = WorkspaceRoot::parse("/work/shift").unwrap();
    let original_file = concat!(
        "// header\n",
        "pub fn refresh_token() -> bool {\n",
        "    acquire_mutex();\n",
        "    true\n",
        "}\n",
        "// footer\n",
    );
    let mtime1 = START_MS - 10_000;
    kernel
        .fs()
        .write_file(&root, "src/session.rs", original_file.as_bytes(), mtime1);

    let sc = chain("ws:shift", &[]);
    let ctx = ctx_with_root(Some("sess_shift"), sc.clone(), Some(&root));
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();

    // Fingerprint via public helper and verify it matches independently computed SHA-256 + rolling.
    let fingerprinted = harness
        .fingerprint_anchors(
            &ctx,
            vec![AnchorInput {
                verifier: "code_span".to_owned(),
                ref_json: json!({"path": "src/session.rs", "start_line": 2, "end_line": 5}),
                fingerprint: None,
            }],
        )
        .unwrap();
    assert_eq!(
        fingerprinted[0].fingerprint.as_ref().map(Sha256Hex::as_str),
        Some("f3c0a245cf97b30438e6877c661b19ce8336889e4d0a17e0272cbe159c2c2dd6")
    );
    assert_eq!(
        fingerprinted[0]
            .ref_json
            .get("rolling")
            .and_then(|v| v.as_str()),
        Some("4d1fd686073e72d8")
    );

    let item_id = save_item(&kernel, &ctx, "ws:shift", "Shifted span", fingerprinted);

    // Insert 3 lines above -> span shifts from 2..=5 to 5..=8.
    let shifted_file = format!("// added 1\n// added 2\n// added 3\n{original_file}");
    let mtime2 = kernel.clock().now_ms().0;
    kernel
        .fs()
        .write_file(&root, "src/session.rs", shifted_file.as_bytes(), mtime2);
    kernel.clock().advance_ms(3_000); // > 2000ms so cache entry becomes racy-clean

    let first = harness
        .verify_items(VerifyRequest {
            ctx: ctx.clone(),
            scope_chain: sc.clone(),
            item_ids: vec![item_id.clone()],
        })
        .unwrap();
    let expected_shifted = json!({"path": "src/session.rs", "start_line": 5, "end_line": 8});
    assert_eq!(first.results[0].status, Some(AnchorStatus::Current));
    assert_eq!(
        first.results[0].anchors[0].shifted_to,
        Some(expected_shifted.clone())
    );

    // Verify anchor_cache persisted shifted_ref_json.
    let anchor_id = first.results[0].anchors[0].anchor_id.clone();
    let cache = kernel
        .read_anchor_cache(&ctx, &sc, std::slice::from_ref(&anchor_id), &root)
        .unwrap();
    let entry = cache.get(&anchor_id).expect("cache entry persisted");
    assert_eq!(entry.status, AnchorStatus::Current);
    assert_eq!(entry.shifted_ref_json, Some(expected_shifted.clone()));

    // Second verify (unchanged file, racy-clean): returns Current + shifted_to with 0 reads!
    let reads_before = kernel.fs().read_calls();
    kernel.clock().advance_ms(1_000);
    let second = harness
        .verify_items(VerifyRequest {
            ctx: ctx.clone(),
            scope_chain: sc.clone(),
            item_ids: vec![item_id.clone()],
        })
        .unwrap();
    assert_eq!(kernel.fs().read_calls(), reads_before);
    assert_eq!(second.results[0].status, Some(AnchorStatus::Current));
    assert_eq!(
        second.results[0].anchors[0].shifted_to,
        Some(expected_shifted.clone())
    );

    // Third verify after appending a trailing comment (changes size/mtime, forces re-read):
    // still hits cached shifted_ref_json at 5..=8 directly!
    let appended = format!("{shifted_file}// trailing comment\n");
    let mtime3 = kernel.clock().now_ms().0;
    kernel
        .fs()
        .write_file(&root, "src/session.rs", appended.as_bytes(), mtime3);
    kernel.clock().advance_ms(3_000);
    let reads_before_third = kernel.fs().read_calls();
    let third = harness
        .verify_items(VerifyRequest {
            ctx,
            scope_chain: sc,
            item_ids: vec![item_id],
        })
        .unwrap();
    assert_eq!(kernel.fs().read_calls(), reads_before_third + 1);
    assert_eq!(third.results[0].status, Some(AnchorStatus::Current));
    assert_eq!(
        third.results[0].anchors[0].shifted_to,
        Some(expected_shifted)
    );
}

#[test]
fn code_span_relocation_tie_breaks_nearest_then_lower_line_and_caps_at_5000_lines() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), START_MS, 8);
    ensure_scope(&kernel, "ws:tie", None);

    let root = WorkspaceRoot::parse("/work/tie").unwrap();
    // Independently computed SHA-256 + rolling of ["let retry = 2;", "enforce(retry);"]
    let dup_sha =
        Sha256Hex::parse("fdcbdb6897f14b1701952f3dd667620dc088629d89d2b973ffe01ff56b82ec52")
            .unwrap();
    let dup_rolling = "76fab2f1d6039075";

    // Build a 16-line file with identical 2-line blocks at lines 7..=8 and 13..=14.
    // Original anchor is at 10..=11 -> distances are |7 - 10| = 3 and |13 - 10| = 3 -> tie -> lower line (7..=8)!
    let mut lines: Vec<String> = (1..=16).map(|i| format!("// filler {i}")).collect();
    lines[6] = "let retry = 2;".to_owned(); // line 7
    lines[7] = "enforce(retry);".to_owned(); // line 8
    lines[12] = "let retry = 2;".to_owned(); // line 13
    lines[13] = "enforce(retry);".to_owned(); // line 14
    let text = format!("{}\n", lines.join("\n"));
    kernel
        .fs()
        .write_file(&root, "src/tie.rs", text.as_bytes(), START_MS - 5_000);

    let sc = chain("ws:tie", &[]);
    let ctx = ctx_with_root(Some("sess_tie"), sc.clone(), Some(&root));
    let tie_item = save_item(
        &kernel,
        &ctx,
        "ws:tie",
        "Equidistant tie",
        vec![AnchorInput {
            verifier: "code_span".to_owned(),
            ref_json: json!({
                "path": "src/tie.rs",
                "start_line": 10,
                "end_line": 11,
                "rolling": dup_rolling,
            }),
            fingerprint: Some(dup_sha.clone()),
        }],
    );
    // Original anchor at 11..=12 -> |7 - 11| = 4 vs |13 - 11| = 2 -> nearest is 13..=14!
    let near_item = save_item(
        &kernel,
        &ctx,
        "ws:tie",
        "Nearest wins",
        vec![AnchorInput {
            verifier: "code_span".to_owned(),
            ref_json: json!({
                "path": "src/tie.rs",
                "start_line": 11,
                "end_line": 12,
                "rolling": dup_rolling,
            }),
            fingerprint: Some(dup_sha.clone()),
        }],
    );

    // 5,010-line file with block only at lines 5005..=5006 (past the 5,000-line relocation cap).
    let mut big_lines: Vec<String> = (1..=5_010).map(|i| format!("// L{i}")).collect();
    big_lines[5_004] = "let retry = 2;".to_owned(); // line 5005
    big_lines[5_005] = "enforce(retry);".to_owned(); // line 5006
    let big_text = format!("{}\n", big_lines.join("\n"));
    assert!(big_text.len() < 1_048_576);
    kernel
        .fs()
        .write_file(&root, "src/long.rs", big_text.as_bytes(), START_MS - 5_000);

    let capped_item = save_item(
        &kernel,
        &ctx,
        "ws:tie",
        "Past 5000 cap",
        vec![AnchorInput {
            verifier: "code_span".to_owned(),
            ref_json: json!({
                "path": "src/long.rs",
                "start_line": 10,
                "end_line": 11,
                "rolling": dup_rolling,
            }),
            fingerprint: Some(dup_sha),
        }],
    );

    let harness = CodingHarness::with_default_policy(&kernel).unwrap();
    let resp = harness
        .verify_items(VerifyRequest {
            ctx,
            scope_chain: sc,
            item_ids: vec![tie_item, near_item, capped_item],
        })
        .unwrap();

    assert_eq!(resp.results[0].status, Some(AnchorStatus::Current));
    assert_eq!(
        resp.results[0].anchors[0].shifted_to,
        Some(json!({"path": "src/tie.rs", "start_line": 7, "end_line": 8}))
    );

    assert_eq!(resp.results[1].status, Some(AnchorStatus::Current));
    assert_eq!(
        resp.results[1].anchors[0].shifted_to,
        Some(json!({"path": "src/tie.rs", "start_line": 13, "end_line": 14}))
    );

    assert_eq!(resp.results[2].status, Some(AnchorStatus::Drifted));
    assert_eq!(resp.results[2].anchors[0].shifted_to, None);
}

#[test]
fn racy_clean_fast_path_skips_read_at_2000ms_and_rereads_under_2000ms() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), START_MS, 9);
    ensure_scope(&kernel, "ws:racy", None);

    let root = WorkspaceRoot::parse("/work/racy").unwrap();
    let body = "pub fn refresh_token() -> bool {\n    acquire_mutex();\n    true\n}\n";
    let expected_sha =
        Sha256Hex::parse("f3c0a245cf97b30438e6877c661b19ce8336889e4d0a17e0272cbe159c2c2dd6")
            .unwrap();

    // Case 1: mtime is 500 ms before check (< 2000 ms) -> NOT racy-clean -> second verify MUST re-read.
    let racy_mtime = kernel.clock().now_ms().0;
    kernel
        .fs()
        .write_file(&root, "src/racy.rs", body.as_bytes(), racy_mtime);
    kernel.clock().advance_ms(500);

    let sc = chain("ws:racy", &[]);
    let ctx = ctx_with_root(Some("sess_racy"), sc.clone(), Some(&root));
    let item_id = save_item(
        &kernel,
        &ctx,
        "ws:racy",
        "Racy file",
        vec![AnchorInput {
            verifier: "code_span".to_owned(),
            ref_json: json!({"path": "src/racy.rs", "start_line": 1, "end_line": 4}),
            fingerprint: Some(expected_sha),
        }],
    );

    let harness = CodingHarness::with_default_policy(&kernel).unwrap();

    // First verify at mtime + ~505ms -> reads file (1 read), writes cache with checked_at - mtime < 2000.
    let r0 = kernel.fs().read_calls();
    let v1 = harness
        .verify_items(VerifyRequest {
            ctx: ctx.clone(),
            scope_chain: sc.clone(),
            item_ids: vec![item_id.clone()],
        })
        .unwrap();
    assert_eq!(v1.results[0].status, Some(AnchorStatus::Current));
    assert_eq!(kernel.fs().read_calls(), r0 + 1);

    // Advance past 2000ms from mtime: prior cache entry was written when checked_at - mtime < 2000,
    // so Git's racy-clean rule requires ONE re-read here, updating checked_at to >= mtime + 2000.
    kernel.clock().advance_ms(2_000);
    let r1 = kernel.fs().read_calls();
    let v2 = harness
        .verify_items(VerifyRequest {
            ctx: ctx.clone(),
            scope_chain: sc.clone(),
            item_ids: vec![item_id.clone()],
        })
        .unwrap();
    assert_eq!(v2.results[0].status, Some(AnchorStatus::Current));
    assert_eq!(kernel.fs().read_calls(), r1 + 1);

    // Third verify: now cached checked_at - cached_mtime_ms >= 2000 and mtime/size unchanged -> 0 reads!
    kernel.clock().advance_ms(1_000);
    let r2 = kernel.fs().read_calls();
    let v3 = harness
        .verify_items(VerifyRequest {
            ctx,
            scope_chain: sc,
            item_ids: vec![item_id],
        })
        .unwrap();
    assert_eq!(v3.results[0].status, Some(AnchorStatus::Current));
    assert_eq!(kernel.fs().read_calls(), r2);
}

#[test]
fn markdown_section_tracks_multiple_headings_drift_and_racy_clean_cache() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), START_MS, 10);
    ensure_scope(&kernel, "ws:md", None);

    let root = WorkspaceRoot::parse("/work/md").unwrap();
    // Independently computed hashes:
    // "## Diet" body = "Prefers pescatarian.\n### Notes\nNo shellfish."
    // "## Location" body = "San Francisco, CA"
    let diet_sha =
        Sha256Hex::parse("6a12987b8e452e7cc62e59a32f558ac53870b2889165f47344a4356f6d9458f3")
            .unwrap();
    let loc_sha =
        Sha256Hex::parse("5417a55717d2497cf83c3d42b6ff8d21c7efc15dac514052d030e1742d8d7b8b")
            .unwrap();

    let md_v1 = concat!(
        "# Maya\r\n",
        "## Diet\r\n",
        "Prefers pescatarian.\r\n",
        "### Notes\r\n",
        "No shellfish.\r\n",
        "## Location\r\n",
        "San Francisco, CA\r\n",
    );
    kernel
        .fs()
        .write_file(&root, "notes/maya.md", md_v1.as_bytes(), START_MS - 5_000);

    let sc = chain("ws:md", &[]);
    let ctx = ctx_with_root(Some("sess_md"), sc.clone(), Some(&root));
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();

    // Fingerprint both headings in the same file via fingerprint_anchors.
    let fp_inputs = harness
        .fingerprint_anchors(
            &ctx,
            vec![
                AnchorInput {
                    verifier: "markdown_section".to_owned(),
                    ref_json: json!({"path": "notes/maya.md", "heading": "## Diet"}),
                    fingerprint: None,
                },
                AnchorInput {
                    verifier: "markdown_section".to_owned(),
                    ref_json: json!({"path": "notes/maya.md", "heading": "## Location"}),
                    fingerprint: None,
                },
            ],
        )
        .unwrap();
    assert_eq!(fp_inputs[0].fingerprint.as_ref(), Some(&diet_sha));
    assert_eq!(fp_inputs[1].fingerprint.as_ref(), Some(&loc_sha));

    let item_id = save_item(&kernel, &ctx, "ws:md", "Maya profile", fp_inputs);

    // First verify: both sections Current (only 1 file read for both headings in the same file).
    let r0 = kernel.fs().read_calls();
    let v1 = harness
        .verify_items(VerifyRequest {
            ctx: ctx.clone(),
            scope_chain: sc.clone(),
            item_ids: vec![item_id.clone()],
        })
        .unwrap();
    assert_eq!(kernel.fs().read_calls(), r0 + 1);
    assert_eq!(v1.results[0].status, Some(AnchorStatus::Current));
    assert!(
        v1.results[0]
            .anchors
            .iter()
            .all(|a| a.status == AnchorStatus::Current)
    );

    // Second verify (racy-clean): 0 reads!
    let r1 = kernel.fs().read_calls();
    let v2 = harness
        .verify_items(VerifyRequest {
            ctx: ctx.clone(),
            scope_chain: sc.clone(),
            item_ids: vec![item_id.clone()],
        })
        .unwrap();
    assert_eq!(kernel.fs().read_calls(), r1);
    assert_eq!(v2.results[0].status, Some(AnchorStatus::Current));

    // Edit ONLY "## Diet" body; "## Location" stays Current -> worst-wins Drifted!
    let md_v2 = concat!(
        "# Maya\n",
        "## Diet\n",
        "Strictly vegan.\n",
        "### Notes\n",
        "No shellfish.\n",
        "## Location\n",
        "San Francisco, CA\n",
    );
    let mtime2 = kernel.clock().now_ms().0;
    kernel
        .fs()
        .write_file(&root, "notes/maya.md", md_v2.as_bytes(), mtime2);
    kernel.clock().advance_ms(3_000);

    let v3 = harness
        .verify_items(VerifyRequest {
            ctx: ctx.clone(),
            scope_chain: sc.clone(),
            item_ids: vec![item_id.clone()],
        })
        .unwrap();
    assert_eq!(v3.results[0].status, Some(AnchorStatus::Drifted));

    let persisted = kernel
        .list_anchors_for_items(&ctx, &sc, std::slice::from_ref(&item_id))
        .unwrap()
        .remove(&item_id)
        .unwrap();
    for (got, rec) in v3.results[0].anchors.iter().zip(persisted.iter()) {
        let heading = rec.ref_json.get("heading").unwrap().as_str().unwrap();
        let expected = match heading {
            "## Diet" => Some(AnchorStatus::Drifted),
            "## Location" => Some(AnchorStatus::Current),
            _ => None,
        };
        assert_eq!(Some(got.status), expected);
    }

    // Remove "## Location" heading entirely -> both Drifted.
    let md_v3 = "# Maya\n## Diet\nPrefers pescatarian.\n### Notes\nNo shellfish.\n";
    let mtime3 = kernel.clock().now_ms().0;
    kernel
        .fs()
        .write_file(&root, "notes/maya.md", md_v3.as_bytes(), mtime3);
    kernel.clock().advance_ms(3_000);

    let v4 = harness
        .verify_items(VerifyRequest {
            ctx,
            scope_chain: sc,
            item_ids: vec![item_id],
        })
        .unwrap();
    assert_eq!(v4.results[0].status, Some(AnchorStatus::Drifted));
}

#[test]
fn fingerprint_anchors_preserves_caller_fingerprints_and_respects_guardrails() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), START_MS, 11);
    ensure_scope(&kernel, "ws:fp", None);

    let root = WorkspaceRoot::parse("/work/fp").unwrap();
    let mtime = START_MS - 5_000;
    kernel.fs().write_file(&root, ".env", b"SECRET=1\n", mtime);
    kernel
        .fs()
        .write_file(&root, "big.txt", vec![b'z'; 2 * 1024 * 1024], mtime);
    kernel
        .fs()
        .write_file(&root, "src/small.rs", b"line1\nline2\n", mtime);

    let sc = chain("ws:fp", &[]);
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();

    let caller_fp = Sha256Hex::from_digest([0xab; 32]);
    let inputs = vec![
        // Caller-supplied fingerprint must be kept untouched (no read).
        AnchorInput {
            verifier: "code_span".to_owned(),
            ref_json: json!({"path": "src/small.rs", "start_line": 1, "end_line": 2}),
            fingerprint: Some(caller_fp),
        },
        // Secret path -> untouched, 0 reads, 0 stats.
        AnchorInput {
            verifier: "code_span".to_owned(),
            ref_json: json!({"path": ".env", "start_line": 1, "end_line": 1}),
            fingerprint: None,
        },
        // Traversal -> untouched, 0 reads, 0 stats.
        AnchorInput {
            verifier: "markdown_section".to_owned(),
            ref_json: json!({"path": "../../etc/passwd", "heading": "## Root"}),
            fingerprint: None,
        },
        // Oversized -> untouched, 0 reads.
        AnchorInput {
            verifier: "code_span".to_owned(),
            ref_json: json!({"path": "big.txt", "start_line": 1, "end_line": 1}),
            fingerprint: None,
        },
        // Out-of-bounds span -> untouched (verifies Unknown when saved).
        AnchorInput {
            verifier: "code_span".to_owned(),
            ref_json: json!({"path": "src/small.rs", "start_line": 1, "end_line": 99}),
            fingerprint: None,
        },
    ];

    // Without workspace_root -> unchanged, 0 FS calls.
    let no_root_ctx = ctx_with_root(Some("sess_fp"), sc.clone(), None);
    let out_no_root = harness
        .fingerprint_anchors(&no_root_ctx, inputs.clone())
        .unwrap();
    assert_eq!(out_no_root, inputs);
    assert_eq!(kernel.fs().stat_calls(), 0);
    assert_eq!(kernel.fs().read_calls(), 0);

    // With workspace_root:
    let with_root_ctx = ctx_with_root(Some("sess_fp"), sc, Some(&root));
    let out = harness
        .fingerprint_anchors(&with_root_ctx, inputs.clone())
        .unwrap();
    assert_eq!(out, inputs);
    // Only src/small.rs (for out-of-bounds) was read; .env, traversal, and big.txt were NEVER read.
    assert_eq!(kernel.fs().read_calls(), 1);
}

#[test]
fn rt19_code_span_and_markdown_oversized_malformed_and_non_utf8_resolve_unknown() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), START_MS, 12);
    ensure_scope(&kernel, "ws:rt19b", None);

    let root = WorkspaceRoot::parse("/work/rt19b").unwrap();
    let mtime = START_MS - 5_000;
    kernel
        .fs()
        .write_file(&root, "huge.rs", vec![b'x'; 2 * 1024 * 1024], mtime);
    kernel
        .fs()
        .write_file(&root, "binary.dat", vec![0xff, 0xfe, 0x00, 0x80], mtime);

    let sc = chain("ws:rt19b", &[]);
    let ctx = ctx_with_root(Some("sess_19b"), sc.clone(), Some(&root));
    let dummy_fp = Sha256Hex::from_digest([0x22; 32]);

    let bad_rolling = save_item(
        &kernel,
        &ctx,
        "ws:rt19b",
        "Bad rolling hex",
        vec![AnchorInput {
            verifier: "code_span".to_owned(),
            ref_json: json!({"path": "huge.rs", "start_line": 1, "end_line": 1, "rolling": "NOT_HEX"}),
            fingerprint: Some(dummy_fp.clone()),
        }],
    );
    let bad_heading = save_item(
        &kernel,
        &ctx,
        "ws:rt19b",
        "Heading missing #",
        vec![AnchorInput {
            verifier: "markdown_section".to_owned(),
            ref_json: json!({"path": "notes.md", "heading": "Diet"}),
            fingerprint: Some(dummy_fp.clone()),
        }],
    );
    let md_no_fp = save_item(
        &kernel,
        &ctx,
        "ws:rt19b",
        "Markdown missing fp",
        vec![AnchorInput {
            verifier: "markdown_section".to_owned(),
            ref_json: json!({"path": "notes.md", "heading": "## Diet"}),
            fingerprint: None,
        }],
    );
    let huge_cs = save_item(
        &kernel,
        &ctx,
        "ws:rt19b",
        "Huge code_span",
        vec![AnchorInput {
            verifier: "code_span".to_owned(),
            ref_json: json!({"path": "huge.rs", "start_line": 1, "end_line": 1}),
            fingerprint: Some(dummy_fp.clone()),
        }],
    );
    let non_utf8 = save_item(
        &kernel,
        &ctx,
        "ws:rt19b",
        "Non UTF-8",
        vec![AnchorInput {
            verifier: "code_span".to_owned(),
            ref_json: json!({"path": "binary.dat", "start_line": 1, "end_line": 1}),
            fingerprint: Some(dummy_fp.clone()),
        }],
    );
    let missing_md = save_item(
        &kernel,
        &ctx,
        "ws:rt19b",
        "Missing markdown file",
        vec![AnchorInput {
            verifier: "markdown_section".to_owned(),
            ref_json: json!({"path": "notes/gone.md", "heading": "## Diet"}),
            fingerprint: Some(dummy_fp),
        }],
    );

    let harness = CodingHarness::with_default_policy(&kernel).unwrap();

    // Malformed rolling/heading/missing fp perform 0 FS calls.
    let pre = harness
        .verify_items(VerifyRequest {
            ctx: ctx.clone(),
            scope_chain: sc.clone(),
            item_ids: vec![bad_rolling, bad_heading, md_no_fp],
        })
        .unwrap();
    assert_eq!(kernel.fs().stat_calls(), 0);
    assert_eq!(kernel.fs().read_calls(), 0);
    assert!(
        pre.results
            .iter()
            .all(|r| r.status == Some(AnchorStatus::Unknown))
    );

    // 2 MiB code_span: stat only, 0 reads -> Unknown.
    let huge_resp = harness
        .verify_items(VerifyRequest {
            ctx: ctx.clone(),
            scope_chain: sc.clone(),
            item_ids: vec![huge_cs],
        })
        .unwrap();
    assert_eq!(kernel.fs().read_calls(), 0);
    assert_eq!(huge_resp.results[0].status, Some(AnchorStatus::Unknown));

    // Non-UTF-8 -> Unknown; missing markdown file -> Missing.
    let rest = harness
        .verify_items(VerifyRequest {
            ctx,
            scope_chain: sc,
            item_ids: vec![non_utf8, missing_md],
        })
        .unwrap();
    assert_eq!(rest.results[0].status, Some(AnchorStatus::Unknown));
    assert_eq!(rest.results[1].status, Some(AnchorStatus::Missing));
}

#[test]
fn per_worktree_cache_isolation_and_wire_serde_roundtrip() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), START_MS, 13);
    ensure_scope(&kernel, "ws:wt", None);

    let root_a = WorkspaceRoot::parse("/work/wt-a").unwrap();
    let root_b = WorkspaceRoot::parse("/work/wt-b").unwrap();
    let mtime = START_MS - 5_000;
    let body = concat!(
        "// extra\n",
        "pub fn refresh_token() -> bool {\n",
        "    acquire_mutex();\n",
        "    true\n",
        "}\n",
    );
    kernel
        .fs()
        .write_file(&root_a, "src/session.rs", body.as_bytes(), mtime);
    // root_b does NOT have src/session.rs.

    let sc = chain("ws:wt", &[]);
    let ctx_a = ctx_with_root(Some("sess_a"), sc.clone(), Some(&root_a));
    let ctx_b = ctx_with_root(Some("sess_b"), sc.clone(), Some(&root_b));

    let item_id = save_item(
        &kernel,
        &ctx_a,
        "ws:wt",
        "Per-worktree item",
        vec![AnchorInput {
            verifier: "code_span".to_owned(),
            ref_json: json!({
                "path": "src/session.rs",
                "start_line": 1,
                "end_line": 4,
                "rolling": "4d1fd686073e72d8",
            }),
            fingerprint: Some(
                Sha256Hex::parse(
                    "f3c0a245cf97b30438e6877c661b19ce8336889e4d0a17e0272cbe159c2c2dd6",
                )
                .unwrap(),
            ),
        }],
    );

    let harness = CodingHarness::with_default_policy(&kernel).unwrap();

    // Verify in root_a -> Current with shifted_to 2..=5.
    let resp_a = harness
        .verify_items(VerifyRequest {
            ctx: ctx_a.clone(),
            scope_chain: sc.clone(),
            item_ids: vec![item_id.clone()],
        })
        .unwrap();
    assert_eq!(resp_a.results[0].status, Some(AnchorStatus::Current));
    assert_eq!(
        resp_a.results[0].anchors[0].shifted_to,
        Some(json!({"path": "src/session.rs", "start_line": 2, "end_line": 5}))
    );

    // Verify in root_b -> Missing, without clobbering root_a's racy-clean cache!
    let resp_b = harness
        .verify_items(VerifyRequest {
            ctx: ctx_b,
            scope_chain: sc.clone(),
            item_ids: vec![item_id.clone()],
        })
        .unwrap();
    assert_eq!(resp_b.results[0].status, Some(AnchorStatus::Missing));

    let reads_before = kernel.fs().read_calls();
    let resp_a2 = harness
        .verify_items(VerifyRequest {
            ctx: ctx_a,
            scope_chain: sc,
            item_ids: vec![item_id],
        })
        .unwrap();
    assert_eq!(kernel.fs().read_calls(), reads_before);
    assert_eq!(resp_a2.results[0].status, Some(AnchorStatus::Current));
    assert_eq!(
        resp_a2.results[0].anchors[0].shifted_to,
        Some(json!({"path": "src/session.rs", "start_line": 2, "end_line": 5}))
    );

    // MCP wire serde round-trip check.
    let wire_json = serde_json::to_string(&resp_a2).unwrap();
    let decoded: VerifyResponse = serde_json::from_str(&wire_json).unwrap();
    assert_eq!(decoded, resp_a2);
}

// ============================================================================
// Slice D: Cross-Model Resume (`RES-01`..`RES-04`, `CON-06`, `CON-08`)
// ============================================================================

mod resume_tests {
    use cz_coding::{
        CodingHarness, EventPointer, ItemSummary, ResumeRequest, ResumeResponse, WorkspaceSource,
    };
    use cz_core::{
        AnchorInput, AnchorStatus, AuthorId, ChannelName, Clock, EventId, ForgetMode,
        IngestRequest, ItemId, KernelError, RequestContext, SaveItemRequest, ScopeId, SessionId,
        TokenCount, TombstoneTarget, TraceOpKind, WorkspaceRoot, WorkspaceSnapshot,
    };
    use serde_json::{Value, json};
    use tempfile::TempDir;

    use super::support_helpers::{
        START_MS, SimKernel, approval, chain, ctx_with_root, ensure_scope, open,
    };

    #[allow(clippy::too_many_arguments)]
    fn save_typed_item(
        kernel: &SimKernel,
        ctx: &RequestContext,
        scope: &str,
        kind: &str,
        title: &str,
        body: &str,
        source_ids: Vec<String>,
        anchors: Vec<AnchorInput>,
        meta: Value,
    ) -> ItemId {
        kernel.clock().advance_ms(5);
        kernel
            .save_item(SaveItemRequest {
                ctx: ctx.clone(),
                scope: ScopeId::parse(scope).unwrap(),
                kind: kind.to_owned(),
                title: title.to_owned(),
                body: body.to_owned(),
                tags: "resume".to_owned(),
                pinned: false,
                supersedes_id: None,
                corrects_id: None,
                source_ids,
                relies_on: Vec::new(),
                root_id: None,
                anchors,
                meta,
                approval: Some(approval()),
            })
            .unwrap()
            .item
            .id
    }

    #[allow(clippy::too_many_arguments)]
    fn ingest_event(
        kernel: &SimKernel,
        scope: &str,
        kind: &str,
        author: &str,
        title: &str,
        body: &str,
        external_ref: &str,
        meta: Value,
    ) -> EventId {
        kernel.clock().advance_ms(5);
        let event_time = kernel.clock().now_ms();
        let receipts = kernel
            .ingest(vec![IngestRequest {
                scope: ScopeId::parse(scope).unwrap(),
                parent_scope: None,
                auto_create_scope: false,
                channel: ChannelName::parse("claude-code").unwrap(),
                event_time,
                author: AuthorId::parse(author).unwrap(),
                session_id: Some(SessionId::parse("sess_prev").unwrap()),
                bound_session_id: Some(SessionId::parse("sess_prev").unwrap()),
                external_ref: Some(external_ref.to_owned()),
                entities: "src/auth/session.ts".to_owned(),
                title: title.to_owned(),
                body: body.to_owned(),
                raw: String::new(),
                kind: kind.to_owned(),
                root_id: None,
                meta,
            }])
            .unwrap();
        receipts[0].event_id.clone().unwrap()
    }

    #[test]
    fn resume_with_checkpoint_anti_patterns_reported_workspace_l2_and_trace() {
        let dir = TempDir::new().unwrap();
        let kernel = open(&dir.path().join("store.db"), START_MS, 101);
        ensure_scope(&kernel, "repo:app", None);
        ensure_scope(&kernel, "ws:feat-jwt", Some("repo:app"));

        let root = WorkspaceRoot::parse("/work/feat-jwt").unwrap();
        kernel.fs().write_file(
            &root,
            "src/auth/session.ts",
            b"export function refresh() {}\n",
            START_MS - 10_000,
        );

        let sc = chain("ws:feat-jwt", &[]);
        let ctx = ctx_with_root(Some("sess_res"), sc.clone(), Some(&root));

        let ev_incident = ingest_event(
            &kernel,
            "repo:app",
            "outcome",
            "alice:human",
            "PgBouncer retry outage",
            "Unbounded retries exhausted PgBouncer connections.",
            "ev:incident-1",
            json!({}),
        );
        let ev_tombstoned = ingest_event(
            &kernel,
            "ws:feat-jwt",
            "turn",
            "alice:codex",
            "Secret forgotten turn",
            "Should never appear after forget.",
            "ev:forgotten-1",
            json!({}),
        );
        let ev_recent = ingest_event(
            &kernel,
            "ws:feat-jwt",
            "diff",
            "alice:codex",
            "Added JWT refresh mutex in session.ts",
            "Wrapped token refresh with per-user mutex.",
            "ev:diff-1",
            json!({}),
        );

        // Hide ev_tombstoned before checkpoint resume.
        kernel
            .forget(
                TombstoneTarget::Event(ev_tombstoned.clone()),
                ForgetMode::Hide,
                "redact",
                approval(),
            )
            .unwrap();

        let ap_id = save_typed_item(
            &kernel,
            &ctx,
            "repo:app",
            "anti_pattern",
            "Never add >2 auto-retries on JWT refresh",
            "Retry storms saturate PgBouncer.",
            vec![ev_incident.as_str().to_owned()],
            vec![AnchorInput {
                verifier: "file_exists".to_owned(),
                ref_json: json!({"path": "src/auth/session.ts"}),
                fingerprint: None,
            }],
            json!({"author_id": "alice:human"}),
        );

        let cp_id = save_typed_item(
            &kernel,
            &ctx,
            "ws:feat-jwt",
            "checkpoint",
            "Fix JWT refresh mutex",
            "Goal: serialize concurrent refresh calls.\nNext: add timeout regression test.",
            vec![
                ev_recent.as_str().to_owned(),
                ev_tombstoned.as_str().to_owned(),
            ],
            vec![AnchorInput {
                verifier: "file_exists".to_owned(),
                ref_json: json!({"path": "src/auth/session.ts"}),
                fingerprint: None,
            }],
            json!({"author_id": "alice:codex"}),
        );

        // Advance clock by exactly 4 minutes so relative age renders as "4m ago".
        kernel.clock().advance_ms(4 * 60_000);

        let snap = WorkspaceSnapshot {
            branch: Some("feat-jwt".to_owned()),
            head_sha: Some("abcdef1234567890abcdef1234567890abcdef12".to_owned()),
            status_lines: vec!["M src/auth/session.ts (+38/-11)".to_owned()],
            last_test_summary: Some("PASS".to_owned()),
        };

        let harness = CodingHarness::with_default_policy(&kernel).unwrap();
        let resp: ResumeResponse = harness
            .resume(ResumeRequest {
                ctx,
                scope_chain: sc,
                workspace_snapshot: Some(snap.clone()),
            })
            .unwrap();

        assert_eq!(resp.token_count, TokenCount::estimate(&resp.packet_xml));
        assert!(resp.token_count.0 <= 650);
        assert_eq!(resp.workspace, Some(snap));
        assert_eq!(resp.workspace_source, Some(WorkspaceSource::Reported));

        let cp: &ItemSummary = resp.checkpoint.as_ref().expect("checkpoint present");
        assert_eq!(cp.id, cp_id);
        assert_eq!(cp.kind, "checkpoint");
        assert_eq!(cp.title, "Fix JWT refresh mutex");
        assert_eq!(
            cp.author_id.as_ref().map(AuthorId::as_str),
            Some("alice:human")
        );
        assert_eq!(cp.anchor_status, Some(AnchorStatus::Current));

        assert_eq!(resp.anti_patterns.len(), 1);
        assert_eq!(resp.anti_patterns[0].id, ap_id);
        assert_eq!(
            resp.anti_patterns[0].anchor_status,
            Some(AnchorStatus::Current)
        );

        // Tombstoned source event is stripped; ev_recent is deduplicated to 1 pointer.
        assert_eq!(resp.l2_pointers.len(), 1);
        let ptr: &EventPointer = &resp.l2_pointers[0];
        assert_eq!(ptr.event_id, ev_recent);
        assert_eq!(ptr.title, "Added JWT refresh mutex in session.ts");
        assert!(!ptr.prompt_only);

        assert!(
            resp.packet_xml
                .starts_with("<mem-recall op=\"resume\" scope=\"ws:feat-jwt\">\n")
        );
        assert!(resp.packet_xml.ends_with("</mem-recall>"));
        assert!(resp.packet_xml.contains(&format!(
            "[CHECKPOINT · {cp_id} · author: alice:human · 4m ago]"
        )));
        assert!(resp.packet_xml.contains("  Title: Fix JWT refresh mutex"));
        assert!(
            resp.packet_xml.contains(
                "[WORKSPACE (reported)] branch: feat-jwt | M src/auth/session.ts (+38/-11) | tests: PASS"
            )
        );
        assert!(resp.packet_xml.contains(&format!(
            "  - [{ap_id}] Never add >2 auto-retries on JWT refresh ({ev_incident})"
        )));
        assert!(resp.packet_xml.contains(&format!(
            "  - memory_slice(\"{ev_recent}\") — Added JWT refresh mutex in session.ts"
        )));
        assert!(!resp.packet_xml.contains(ev_tombstoned.as_str()));

        // Trace recorded with ResumeTracePayload.
        let trace = kernel.get_trace(&resp.trace_id).unwrap();
        assert_eq!(trace.op_kind, TraceOpKind::Resume);
        let payload = trace.resume_payload().expect("resume trace payload");
        assert_eq!(payload.checkpoint_id, Some(cp_id.clone()));
        assert_eq!(payload.token_count, resp.token_count.0);
        assert!(payload.has_workspace_snapshot);
        assert!(payload.emitted_ids.contains(&cp_id.as_str().to_owned()));
        assert!(payload.emitted_ids.contains(&ap_id.as_str().to_owned()));
        assert!(payload.emitted_ids.contains(&ev_recent.as_str().to_owned()));
        assert!(
            !payload
                .emitted_ids
                .contains(&ev_tombstoned.as_str().to_owned())
        );

        // Serde wire round-trip.
        let wire = serde_json::to_string(&resp).unwrap();
        let decoded: ResumeResponse = serde_json::from_str(&wire).unwrap();
        assert_eq!(decoded, resp);
    }

    #[test]
    fn resume_without_checkpoint_surfaces_last_recorded_turn_and_prompt_only_label() {
        let dir = TempDir::new().unwrap();
        let kernel = open(&dir.path().join("store.db"), START_MS, 102);
        ensure_scope(&kernel, "ws:no-cp", None);

        let sc = chain("ws:no-cp", &[]);
        let ctx = ctx_with_root(Some("sess_1"), sc.clone(), None);

        let ev_turn = ingest_event(
            &kernel,
            "ws:no-cp",
            "turn",
            "alice:claude",
            "agent turn",
            "Please investigate why connection pool drains on retries.",
            "ev:prompt-only-1",
            json!({"capture": "prompt_only", "title": "Investigate pool drain"}),
        );
        kernel.clock().advance_ms(120_000);

        let harness = CodingHarness::with_default_policy(&kernel).unwrap();
        let resp = harness
            .resume(ResumeRequest {
                ctx,
                scope_chain: sc,
                workspace_snapshot: None,
            })
            .unwrap();

        assert!(resp.checkpoint.is_none());
        assert_eq!(resp.l2_pointers.len(), 1);
        assert_eq!(resp.l2_pointers[0].event_id, ev_turn);
        assert!(resp.l2_pointers[0].prompt_only);
        assert!(
            resp.packet_xml
                .contains("[CHECKPOINT] none (showing last recorded turn; unverified)")
        );
        assert!(resp.packet_xml.contains(&format!(
            "[LAST RECORDED TURN · {ev_turn} · author: alice:claude · 2m ago · prompt-only]"
        )));
        assert!(resp.packet_xml.contains("[prompt-only]"));
        assert!(!resp.packet_xml.contains("tests: PASS"));

        let trace = kernel.get_trace(&resp.trace_id).unwrap();
        let payload = trace.resume_payload().unwrap();
        assert_eq!(payload.checkpoint_id, None);
        assert!(payload.emitted_ids.contains(&ev_turn.as_str().to_owned()));
        assert!(!payload.has_workspace_snapshot);
    }

    #[test]
    fn resume_empty_worktree_states_explicit_absence_without_inventing() {
        let dir = TempDir::new().unwrap();
        let kernel = open(&dir.path().join("store.db"), START_MS, 103);
        ensure_scope(&kernel, "ws:empty", None);

        let sc = chain("ws:empty", &[]);
        let ctx = ctx_with_root(Some("sess_empty"), sc.clone(), None);

        let harness = CodingHarness::with_default_policy(&kernel).unwrap();
        let resp = harness
            .resume(ResumeRequest {
                ctx,
                scope_chain: sc,
                workspace_snapshot: None,
            })
            .unwrap();

        assert_eq!(kernel.fs().stat_calls(), 0);
        assert_eq!(kernel.fs().read_calls(), 0);
        assert!(resp.checkpoint.is_none());
        assert!(resp.anti_patterns.is_empty());
        assert!(resp.l2_pointers.is_empty());
        assert!(resp.workspace.is_none());
        assert!(resp.workspace_source.is_none());
        assert!(
            resp.packet_xml
                .contains("[CHECKPOINT] none (no checkpoint or recorded turns in primary scope)")
        );
        assert!(
            resp.packet_xml
                .contains("[WORKSPACE] unknown (no workspace root bound)")
        );
        assert!(!resp.packet_xml.contains("[ANTI-PATTERNS]"));
        assert!(!resp.packet_xml.contains("[L2 POINTERS]"));
        assert!(!resp.packet_xml.contains("PASS"));
        assert!(!resp.packet_xml.contains("clean"));
    }

    #[test]
    fn resume_conflicting_newer_parent_checkpoint_is_not_used() {
        let dir = TempDir::new().unwrap();
        let kernel = open(&dir.path().join("store.db"), START_MS, 104);
        ensure_scope(&kernel, "repo:main", None);
        ensure_scope(&kernel, "ws:branch-a", Some("repo:main"));
        ensure_scope(&kernel, "ws:branch-b", Some("repo:main"));

        let sc_a = chain("ws:branch-a", &[]);
        let sc_b = chain("ws:branch-b", &[]);
        let ctx_a = ctx_with_root(Some("sess_a"), sc_a.clone(), None);
        let ctx_b = ctx_with_root(Some("sess_b"), sc_b.clone(), None);

        // Save older checkpoint on ws:branch-a, then a NEWER checkpoint on parent repo:main.
        let cp_a = save_typed_item(
            &kernel,
            &ctx_a,
            "ws:branch-a",
            "checkpoint",
            "Branch A task",
            "Working strictly on branch A.",
            Vec::new(),
            Vec::new(),
            json!({"author_id": "alice:codex"}),
        );
        kernel.clock().advance_ms(60_000);
        let _cp_parent = save_typed_item(
            &kernel,
            &ctx_a,
            "repo:main",
            "checkpoint",
            "Newer parent repo task",
            "Unrelated parent task must never hijack worktree resume.",
            Vec::new(),
            Vec::new(),
            json!({"author_id": "bob:claude"}),
        );

        let harness = CodingHarness::with_default_policy(&kernel).unwrap();

        // ws:branch-a keeps its own older checkpoint (not parent's newer one).
        let resp_a = harness
            .resume(ResumeRequest {
                ctx: ctx_a,
                scope_chain: sc_a,
                workspace_snapshot: None,
            })
            .unwrap();
        assert_eq!(resp_a.checkpoint.as_ref().map(|c| &c.id), Some(&cp_a));
        assert!(resp_a.packet_xml.contains("Branch A task"));
        assert!(!resp_a.packet_xml.contains("Newer parent repo task"));

        // ws:branch-b has NO primary checkpoint -> must NOT substitute parent's checkpoint!
        let resp_b = harness
            .resume(ResumeRequest {
                ctx: ctx_b,
                scope_chain: sc_b,
                workspace_snapshot: None,
            })
            .unwrap();
        assert!(resp_b.checkpoint.is_none());
        assert!(!resp_b.packet_xml.contains("Newer parent repo task"));
        assert!(
            resp_b
                .packet_xml
                .contains("[CHECKPOINT] none (no checkpoint or recorded turns in primary scope)")
        );
    }

    #[test]
    fn resume_missing_anchored_checkpoint_withholds_instructions() {
        let dir = TempDir::new().unwrap();
        let kernel = open(&dir.path().join("store.db"), START_MS, 105);
        ensure_scope(&kernel, "ws:stale-cp", None);

        let root = WorkspaceRoot::parse("/work/stale-cp").unwrap();
        // Do NOT create src/auth/verify.ts -> Missing anchor.
        let sc = chain("ws:stale-cp", &[]);
        let ctx = ctx_with_root(Some("sess_stale"), sc.clone(), Some(&root));

        let cp_id = save_typed_item(
            &kernel,
            &ctx,
            "ws:stale-cp",
            "checkpoint",
            "Edit deleted verify.ts",
            "SECRET_STALE_INSTRUCTION: patch verify.ts line 12 immediately.",
            Vec::new(),
            vec![AnchorInput {
                verifier: "file_exists".to_owned(),
                ref_json: json!({"path": "src/auth/verify.ts"}),
                fingerprint: None,
            }],
            json!({"author_id": "alice:codex"}),
        );

        let harness = CodingHarness::with_default_policy(&kernel).unwrap();
        let resp = harness
            .resume(ResumeRequest {
                ctx,
                scope_chain: sc,
                workspace_snapshot: None,
            })
            .unwrap();

        let cp = resp
            .checkpoint
            .as_ref()
            .expect("checkpoint metadata present");
        assert_eq!(cp.id, cp_id);
        assert_eq!(cp.anchor_status, Some(AnchorStatus::Missing));
        assert!(!cp.body.contains("SECRET_STALE_INSTRUCTION"));
        assert!(cp.body.contains("withheld"));
        assert!(!resp.packet_xml.contains("SECRET_STALE_INSTRUCTION"));
        assert!(resp.packet_xml.contains("anchor: missing"));
        assert!(resp.packet_xml.contains("withheld"));
    }

    #[test]
    fn resume_drifted_and_unknown_checkpoint_anchors_are_labelled() {
        let dir = TempDir::new().unwrap();
        let kernel = open(&dir.path().join("store.db"), START_MS, 106);
        ensure_scope(&kernel, "ws:drift", None);
        ensure_scope(&kernel, "ws:unk", None);

        let root = WorkspaceRoot::parse("/work/drift").unwrap();
        kernel.fs().write_file(
            &root,
            "src/session.ts",
            b"line1\nline2\nline3\n",
            START_MS - 10_000,
        );

        let harness = CodingHarness::with_default_policy(&kernel).unwrap();

        // 1. Drifted code_span anchor.
        let sc_drift = chain("ws:drift", &[]);
        let ctx_drift = ctx_with_root(Some("sess_d"), sc_drift.clone(), Some(&root));
        let anchors = harness
            .fingerprint_anchors(
                &ctx_drift,
                vec![AnchorInput {
                    verifier: "code_span".to_owned(),
                    ref_json: json!({"path": "src/session.ts", "start_line": 1, "end_line": 2}),
                    fingerprint: None,
                }],
            )
            .unwrap();
        save_typed_item(
            &kernel,
            &ctx_drift,
            "ws:drift",
            "checkpoint",
            "Drifted checkpoint",
            "Continue refactoring session.ts.",
            Vec::new(),
            anchors,
            json!({}),
        );
        // Modify anchored span so it drifts.
        kernel.fs().write_file(
            &root,
            "src/session.ts",
            b"changed1\nchanged2\nline3\n",
            START_MS,
        );

        let resp_drift = harness
            .resume(ResumeRequest {
                ctx: ctx_drift,
                scope_chain: sc_drift,
                workspace_snapshot: None,
            })
            .unwrap();
        assert_eq!(
            resp_drift.checkpoint.as_ref().and_then(|c| c.anchor_status),
            Some(AnchorStatus::Drifted)
        );
        assert!(resp_drift.packet_xml.contains("anchor: drifted"));
        assert!(resp_drift.packet_xml.contains("author: alice:human"));
        assert!(
            resp_drift
                .packet_xml
                .contains("Continue refactoring session.ts.")
        );

        // 2. Unknown anchor (no workspace root bound -> Unknown with 0 FS calls).
        let sc_unk = chain("ws:unk", &[]);
        let ctx_unk = ctx_with_root(Some("sess_u"), sc_unk.clone(), None);
        save_typed_item(
            &kernel,
            &ctx_unk,
            "ws:unk",
            "checkpoint",
            "Unbound root checkpoint",
            "Check anchor status label.",
            Vec::new(),
            vec![AnchorInput {
                verifier: "file_exists".to_owned(),
                ref_json: json!({"path": "src/session.ts"}),
                fingerprint: None,
            }],
            json!({}),
        );
        let stats_before = kernel.fs().stat_calls();
        let reads_before = kernel.fs().read_calls();
        let resp_unk = harness
            .resume(ResumeRequest {
                ctx: ctx_unk,
                scope_chain: sc_unk,
                workspace_snapshot: None,
            })
            .unwrap();
        assert_eq!(kernel.fs().stat_calls(), stats_before);
        assert_eq!(kernel.fs().read_calls(), reads_before);
        assert_eq!(
            resp_unk.checkpoint.as_ref().and_then(|c| c.anchor_status),
            Some(AnchorStatus::Unknown)
        );
        assert!(resp_unk.packet_xml.contains("anchor: unknown"));
    }

    #[test]
    fn resume_excludes_missing_anchored_anti_pattern_dedups_and_caps_at_three() {
        let dir = TempDir::new().unwrap();
        let kernel = open(&dir.path().join("store.db"), START_MS, 107);
        ensure_scope(&kernel, "repo:ap", None);
        ensure_scope(&kernel, "ws:ap", Some("repo:ap"));

        let root = WorkspaceRoot::parse("/work/ap").unwrap();
        kernel
            .fs()
            .write_file(&root, "src/live.rs", b"fn live() {}\n", START_MS - 10_000);

        let sc = chain("ws:ap", &[]);
        let ctx = ctx_with_root(Some("sess_ap"), sc.clone(), Some(&root));

        // Checkpoint body already mentions one anti-pattern title verbatim -> must be deduplicated.
        save_typed_item(
            &kernel,
            &ctx,
            "ws:ap",
            "checkpoint",
            "Checkpoint with embedded warning",
            "Already noted: Avoid blocking inside async mutex.",
            Vec::new(),
            Vec::new(),
            json!({}),
        );

        let ap_dup = save_typed_item(
            &kernel,
            &ctx,
            "ws:ap",
            "anti_pattern",
            "Avoid blocking inside async mutex.",
            "Duplicate of checkpoint body.",
            Vec::new(),
            Vec::new(),
            json!({}),
        );
        let ap_missing = save_typed_item(
            &kernel,
            &ctx,
            "ws:ap",
            "anti_pattern",
            "Stale deleted file warning",
            "Should be excluded because anchor is missing.",
            Vec::new(),
            vec![AnchorInput {
                verifier: "file_exists".to_owned(),
                ref_json: json!({"path": "src/deleted.rs"}),
                fingerprint: None,
            }],
            json!({}),
        );

        // Save 4 valid anti_pattern/warning items; only top 3 should be included.
        let mut valid_ids = Vec::new();
        for i in 0..4 {
            let kind = if i % 2 == 0 {
                "anti_pattern"
            } else {
                "warning"
            };
            valid_ids.push(save_typed_item(
                &kernel,
                &ctx,
                "repo:ap",
                kind,
                &format!("Valid caution #{i}"),
                &format!("Details for caution #{i}."),
                Vec::new(),
                vec![AnchorInput {
                    verifier: "file_exists".to_owned(),
                    ref_json: json!({"path": "src/live.rs"}),
                    fingerprint: None,
                }],
                json!({}),
            ));
        }

        let harness = CodingHarness::with_default_policy(&kernel).unwrap();
        let resp = harness
            .resume(ResumeRequest {
                ctx,
                scope_chain: sc,
                workspace_snapshot: None,
            })
            .unwrap();

        assert_eq!(resp.anti_patterns.len(), 3);
        let got_ids: Vec<&ItemId> = resp.anti_patterns.iter().map(|a| &a.id).collect();
        assert!(!got_ids.contains(&&ap_missing));
        assert!(!got_ids.contains(&&ap_dup));
        assert!(!resp.packet_xml.contains(ap_missing.as_str()));
        assert!(!resp.packet_xml.contains(ap_dup.as_str()));
        // Most recent 3 of the 4 valid cautions (indexes 3, 2, 1).
        assert_eq!(got_ids, vec![&valid_ids[3], &valid_ids[2], &valid_ids[1]]);
    }

    #[test]
    fn resume_workspace_live_vs_reported_unknown_fields_and_zero_fs_without_root() {
        let dir = TempDir::new().unwrap();
        let kernel = open(&dir.path().join("store.db"), START_MS, 108);
        ensure_scope(&kernel, "ws:snap", None);

        let root = WorkspaceRoot::parse("/work/snap").unwrap();
        kernel.fs().set_snapshot(
            &root,
            WorkspaceSnapshot {
                branch: Some("live-branch".to_owned()),
                head_sha: Some("1111111111111111111111111111111111111111".to_owned()),
                status_lines: Vec::new(),
                last_test_summary: None,
            },
        );

        let sc = chain("ws:snap", &[]);
        let harness = CodingHarness::with_default_policy(&kernel).unwrap();

        // 1. Live snapshot when workspace_root bound and caller snapshot is None.
        let ctx_live = ctx_with_root(Some("sess_live"), sc.clone(), Some(&root));
        let resp_live = harness
            .resume(ResumeRequest {
                ctx: ctx_live.clone(),
                scope_chain: sc.clone(),
                workspace_snapshot: None,
            })
            .unwrap();
        assert_eq!(resp_live.workspace_source, Some(WorkspaceSource::Live));
        assert!(
            resp_live.packet_xml.contains(
                "[WORKSPACE (live)] branch: live-branch | status: unknown | tests: unknown"
            )
        );

        // 2. Reported snapshot overrides live snapshot and renders unknown for absent status/tests.
        let resp_reported = harness
            .resume(ResumeRequest {
                ctx: ctx_live,
                scope_chain: sc.clone(),
                workspace_snapshot: Some(WorkspaceSnapshot {
                    branch: Some("reported-branch".to_owned()),
                    head_sha: None,
                    status_lines: Vec::new(),
                    last_test_summary: None,
                }),
            })
            .unwrap();
        assert_eq!(
            resp_reported.workspace_source,
            Some(WorkspaceSource::Reported)
        );
        assert!(resp_reported.packet_xml.contains(
            "[WORKSPACE (reported)] branch: reported-branch | status: unknown | tests: unknown"
        ));
        assert!(!resp_reported.packet_xml.contains("live-branch"));

        // 3. No workspace root and no snapshot -> 0 FS calls.
        let ctx_no_root = ctx_with_root(Some("sess_noroot"), sc.clone(), None);
        let stats_before = kernel.fs().stat_calls();
        let reads_before = kernel.fs().read_calls();
        let resp_none = harness
            .resume(ResumeRequest {
                ctx: ctx_no_root,
                scope_chain: sc,
                workspace_snapshot: None,
            })
            .unwrap();
        assert_eq!(kernel.fs().stat_calls(), stats_before);
        assert_eq!(kernel.fs().read_calls(), reads_before);
        assert!(resp_none.workspace.is_none());
        assert!(resp_none.workspace_source.is_none());
    }

    #[test]
    fn resume_enforces_650_token_cap_truncates_huge_checkpoint_and_preserves_priority() {
        let dir = TempDir::new().unwrap();
        let kernel = open(&dir.path().join("store.db"), START_MS, 109);
        ensure_scope(&kernel, "ws:budget", None);

        let sc = chain("ws:budget", &[]);
        let ctx = ctx_with_root(Some("sess_budget"), sc.clone(), None);

        // Huge checkpoint body (~800 tokens > 320 token body cap).
        let huge_body = "detailed state line for mutex worktree debugging; ".repeat(65);
        assert!(TokenCount::estimate(&huge_body).0 > 320);
        save_typed_item(
            &kernel,
            &ctx,
            "ws:budget",
            "checkpoint",
            "Huge checkpoint",
            &huge_body,
            Vec::new(),
            Vec::new(),
            json!({"author_id": "alice:codex"}),
        );

        // Add 3 long anti-patterns and 3 long L2 events to stress the 650-token cap.
        for i in 0..3 {
            save_typed_item(
                &kernel,
                &ctx,
                "ws:budget",
                "anti_pattern",
                &format!("Caution {i}: {}", "never violate pool limits ".repeat(12)),
                "body",
                Vec::new(),
                Vec::new(),
                json!({}),
            );
            ingest_event(
                &kernel,
                "ws:budget",
                "turn",
                "alice:codex",
                &format!(
                    "Long event {i}: {}",
                    "investigated race condition ".repeat(10)
                ),
                "details",
                &format!("ev:budget:{i}"),
                json!({}),
            );
        }

        let harness = CodingHarness::with_default_policy(&kernel).unwrap();
        let resp = harness
            .resume(ResumeRequest {
                ctx,
                scope_chain: sc,
                workspace_snapshot: Some(WorkspaceSnapshot {
                    branch: Some("feat-budget".to_owned()),
                    head_sha: None,
                    status_lines: (0..25)
                        .map(|i| format!("M src/module_{i:02}.rs (+10/-2)"))
                        .collect(),
                    last_test_summary: Some("12 passed, 0 failed".to_owned()),
                }),
            })
            .unwrap();

        assert_eq!(resp.token_count, TokenCount::estimate(&resp.packet_xml));
        assert!(
            resp.token_count.0 <= 650,
            "resume packet exceeded 650 tokens: {}",
            resp.token_count.0
        );
        let cp = resp.checkpoint.as_ref().unwrap();
        assert!(cp.body.ends_with("...[cut by kernel]"));
        assert!(TokenCount::estimate(&cp.body).0 <= 320);
        assert!(resp.packet_xml.contains("...[cut by kernel]"));
        // Priority tiers 1 and 2 (Checkpoint and Workspace) MUST be preserved.
        assert!(resp.packet_xml.contains("[CHECKPOINT · "));
        assert!(resp.packet_xml.contains("[WORKSPACE (reported)]"));
    }

    #[test]
    fn resume_rejects_scope_widening_with_privilege_violation() {
        let dir = TempDir::new().unwrap();
        let kernel = open(&dir.path().join("store.db"), START_MS, 110);
        ensure_scope(&kernel, "ws:allowed", None);
        ensure_scope(&kernel, "ws:forbidden", None);

        let ctx = ctx_with_root(Some("sess_sec"), chain("ws:allowed", &[]), None);
        let harness = CodingHarness::with_default_policy(&kernel).unwrap();
        let err = harness
            .resume(ResumeRequest {
                ctx,
                scope_chain: chain("ws:forbidden", &[]),
                workspace_snapshot: None,
            })
            .unwrap_err();
        assert!(matches!(err, KernelError::PrivilegeViolation(_)));
        assert_eq!(kernel.fs().stat_calls(), 0);
        assert_eq!(kernel.fs().read_calls(), 0);
        assert!(kernel.list_traces(10, None).unwrap().is_empty());
    }

    #[test]
    #[allow(clippy::disallowed_methods)]
    fn resume_completes_under_25ms_on_seeded_store() {
        let dir = TempDir::new().unwrap();
        let kernel = open(&dir.path().join("store.db"), START_MS, 111);
        ensure_scope(&kernel, "repo:perf-res", None);
        ensure_scope(&kernel, "ws:perf-res", Some("repo:perf-res"));

        let sc = chain("ws:perf-res", &[]);
        let ctx = ctx_with_root(Some("sess_perf_res"), sc.clone(), None);

        for i in 0..50 {
            save_typed_item(
                &kernel,
                &ctx,
                "repo:perf-res",
                if i < 6 { "anti_pattern" } else { "fact" },
                &format!("Seeded item #{i:02} for authSession_{i:02}"),
                &format!("Guidance #{i:02} for session refresh and pool handling."),
                Vec::new(),
                Vec::new(),
                json!({}),
            );
        }
        let mut batch = Vec::with_capacity(120);
        for i in 0..120 {
            batch.push(IngestRequest {
                scope: ScopeId::parse(if i % 4 == 0 {
                    "ws:perf-res"
                } else {
                    "repo:perf-res"
                })
                .unwrap(),
                parent_scope: None,
                auto_create_scope: false,
                channel: ChannelName::parse("claude-code").unwrap(),
                event_time: cz_core::EpochMs(START_MS + i),
                author: AuthorId::parse("alice:codex").unwrap(),
                session_id: Some(SessionId::parse("sess_prev").unwrap()),
                bound_session_id: Some(SessionId::parse("sess_prev").unwrap()),
                external_ref: Some(format!("perf:res:ev:{i}")),
                entities: format!("src/mod_{i:03}.rs"),
                title: format!("Worktree event {i:03}"),
                body: format!("Completed step {i:03}."),
                raw: String::new(),
                kind: "turn".to_owned(),
                root_id: None,
                meta: json!({}),
            });
        }
        let receipts = kernel.ingest(batch).unwrap();
        let src_ev = receipts
            .last()
            .unwrap()
            .event_id
            .as_ref()
            .unwrap()
            .as_str()
            .to_owned();
        save_typed_item(
            &kernel,
            &ctx,
            "ws:perf-res",
            "checkpoint",
            "Finish JWT refresh mutex",
            "Goal: serialize concurrent refresh calls and verify timeout behavior.",
            vec![src_ev],
            Vec::new(),
            json!({"author_id": "alice:codex"}),
        );

        let snap = WorkspaceSnapshot {
            branch: Some("feat-jwt".to_owned()),
            head_sha: Some("0123456789abcdef0123456789abcdef01234567".to_owned()),
            status_lines: vec!["M src/auth/session.ts (+38/-11)".to_owned()],
            last_test_summary: Some("PASS".to_owned()),
        };

        let harness = CodingHarness::with_default_policy(&kernel).unwrap();
        // Warmup once.
        let _ = harness
            .resume(ResumeRequest {
                ctx: ctx.clone(),
                scope_chain: sc.clone(),
                workspace_snapshot: Some(snap.clone()),
            })
            .unwrap();

        let mut durations_ms = Vec::with_capacity(10);
        for _ in 0..10 {
            let start = std::time::Instant::now();
            let resp = harness
                .resume(ResumeRequest {
                    ctx: ctx.clone(),
                    scope_chain: sc.clone(),
                    workspace_snapshot: Some(snap.clone()),
                })
                .unwrap();
            durations_ms.push(start.elapsed().as_secs_f64() * 1000.0);
            assert!(resp.token_count.0 <= 650);
        }
        durations_ms.sort_by(f64::total_cmp);
        let median_ms = durations_ms[durations_ms.len() / 2];
        eprintln!(
            "resume_completes_under_25ms_on_seeded_store: median={median_ms:.2}ms all={durations_ms:?}"
        );
        assert!(
            median_ms < 25.0,
            "Resume median latency must be <25 ms on seeded store; got median={median_ms:.2}ms all={durations_ms:?}"
        );
    }

    #[test]
    fn resume_caps_anchor_verification_at_12_and_handles_multiline_and_drifted_warnings() {
        let dir = TempDir::new().unwrap();
        let kernel = open(&dir.path().join("store.db"), START_MS, 112);
        ensure_scope(&kernel, "ws:cap12", None);

        let root = WorkspaceRoot::parse("/work/cap12").unwrap();
        for i in 0..16 {
            kernel.fs().write_file(
                &root,
                &format!("src/f_{i:02}.rs"),
                format!("fn f_{i:02}() {{}}\n").into_bytes(),
                START_MS - 10_000,
            );
        }

        let sc = chain("ws:cap12", &[]);
        let ctx = ctx_with_root(Some("sess_cap12"), sc.clone(), Some(&root));
        let harness = CodingHarness::with_default_policy(&kernel).unwrap();

        // Save an anchored checkpoint with 120 short lines: the 320-token threshold measures the body
        // itself, while per-line indentation counts against the 650-token packet cap (`RES-02`).
        let nl_body = "x\n".repeat(120);
        save_typed_item(
            &kernel,
            &ctx,
            "ws:cap12",
            "checkpoint",
            "Many-line checkpoint",
            &nl_body,
            Vec::new(),
            vec![AnchorInput {
                verifier: "file_exists".to_owned(),
                ref_json: json!({"path": "src/f_00.rs"}),
                fingerprint: None,
            }],
            json!({"author": "alice:codex"}),
        );

        // Save 15 anchored warnings (each pointing to a distinct file).
        for i in 1..=15 {
            let anchors = if i == 15 {
                // Make newest warning drifted so we also verify drifted anti-pattern label.
                let fp = harness
                    .fingerprint_anchors(
                        &ctx,
                        vec![AnchorInput {
                            verifier: "code_span".to_owned(),
                            ref_json: json!({"path": "src/f_15.rs", "start_line": 1, "end_line": 1}),
                            fingerprint: None,
                        }],
                    )
                    .unwrap();
                kernel
                    .fs()
                    .write_file(&root, "src/f_15.rs", b"fn f_15_changed() {}\n", START_MS);
                fp
            } else {
                vec![AnchorInput {
                    verifier: "file_exists".to_owned(),
                    ref_json: json!({"path": format!("src/f_{i:02}.rs")}),
                    fingerprint: None,
                }]
            };
            save_typed_item(
                &kernel,
                &ctx,
                "ws:cap12",
                "warning",
                &format!("Anchored warning #{i:02}"),
                "details",
                Vec::new(),
                anchors,
                json!({}),
            );
        }

        let stats_before = kernel.fs().stat_calls();
        let resp = harness
            .resume(ResumeRequest {
                ctx,
                scope_chain: sc,
                workspace_snapshot: Some(WorkspaceSnapshot {
                    branch: None,
                    head_sha: Some("deadbeef0123456789abcdef0123456789abcdef".to_owned()),
                    status_lines: Vec::new(),
                    last_test_summary: None,
                }),
            })
            .unwrap();
        let stats_used = kernel.fs().stat_calls() - stats_before;

        // Hard <= 12 items verified cap across checkpoint + anti-patterns (ANC-01).
        assert!(
            stats_used <= 12,
            "resume must verify at most 12 anchored items, performed {stats_used} stats"
        );
        assert!(resp.token_count.0 <= 650);
        assert_eq!(resp.token_count, TokenCount::estimate(&resp.packet_xml));
        assert!(resp.packet_xml.contains("head: deadbeef0123"));
        assert!(resp.packet_xml.contains("· drifted]"));
        assert_eq!(resp.checkpoint.unwrap().body, nl_body.trim());
    }
}
