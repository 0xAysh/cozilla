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
        .read_anchor_cache(std::slice::from_ref(&anchor_id), &root)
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
