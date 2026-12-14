#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use dk_core::{
    AuthorId, ChannelName, EnsureScopeRequest, EpochMs, GateRequest, HumanApproval, IngestRequest,
    Kernel, KernelConfig, RequestContext, SaveItemRequest, ScopeChainRequest, ScopeId,
    SearchRequest, SessionId, SliceRequest, TokenCount, Zone1Request,
};
use dk_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use proptest::prelude::*;
use serde_json::json;
use tempfile::TempDir;

fn open_test_kernel() -> (TempDir, Kernel<SimClock, SimWorkspaceFs, SimEntropy>) {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("store.db");
    let kernel = Kernel::open(
        KernelConfig::for_db(db_path),
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::default(),
    )
    .unwrap();
    (dir, kernel)
}

fn ctx_for(scope: &str, extra: &[&str], sid: Option<&str>) -> RequestContext {
    RequestContext::new(
        sid.map(|s| SessionId::parse(s).unwrap()),
        AuthorId::parse("alice:human").unwrap(),
        ChannelName::parse("cli").unwrap(),
        ScopeChainRequest {
            primary: ScopeId::parse(scope).unwrap(),
            extra_roots: extra.iter().map(|s| ScopeId::parse(*s).unwrap()).collect(),
        },
        None,
    )
}

fn approval() -> HumanApproval {
    HumanApproval::from_explicit_human(AuthorId::parse("alice:human").unwrap(), "test").unwrap()
}

#[test]
fn p4_scoring_monotonicity_cold_start_and_self_echo_exclusion() {
    let (_dir, kernel) = open_test_kernel();
    let org = ScopeId::parse("org:acme").unwrap();
    let repo = ScopeId::parse("repo:pay").unwrap();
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
            id: repo.clone(),
            parent_id: Some(org.clone()),
            ephemeral: false,
            protected: false,
        })
        .unwrap();

    // Cold-start workspace with only 2 items: exact code symbol in narrower scope ranks strictly first (P4, US-07).
    let ctx_repo = ctx_for("repo:pay", &[], Some("sess_p4"));
    let broad = kernel
        .save_item(SaveItemRequest {
            ctx: ctx_for("org:acme", &[], Some("sess_p4")),
            scope: org,
            kind: "fact".to_owned(),
            title: "Generic auth notes".to_owned(),
            body: "Authentication middleware overview".to_owned(),
            tags: "auth".to_owned(),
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

    let narrow_exact = kernel
        .save_item(SaveItemRequest {
            ctx: ctx_repo.clone(),
            scope: repo.clone(),
            kind: "anti_pattern".to_owned(),
            title: "Never retry verifySession in src/auth/session.ts".to_owned(),
            body: "Causes PgBouncer pool exhaustion under load".to_owned(),
            tags: "verifySession src/auth/session.ts".to_owned(),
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

    let resp = kernel
        .search(SearchRequest {
            ctx: ctx_repo.clone(),
            scope_chain: ScopeChainRequest::single(repo.clone()),
            query: "fix verifySession in src/auth/session.ts".to_owned(),
            kind: None,
            limit: 8,
            include_events: true,
            include_items: true,
            verify_anchors: false,
            compact: true,
        })
        .unwrap();
    assert!(!resp.hits.is_empty());
    assert_eq!(resp.hits[0].id, narrow_exact.item.id.as_str());
    assert!(resp.hits[0].has_exact_entity_hit);
    if let Some(broad_hit) = resp.hits.iter().find(|h| h.id == broad.item.id.as_str()) {
        assert!(resp.hits[0].score > broad_hit.score);
    }

    // Gate fires on exact symbol match.
    let gate_hit = kernel
        .run_gate(GateRequest {
            ctx: ctx_repo.clone(),
            scope_chain: ScopeChainRequest::single(repo.clone()),
            prompt: "Please refactor verifySession in src/auth/session.ts".to_owned(),
            open_files: vec!["src/auth/session.ts".to_owned()],
            active_resources: Vec::new(),
            force_cold_refresh: false,
            turn_id: None,
            turn_cursor: None,
        })
        .unwrap();
    assert!(gate_hit.gate_fired);
    assert!(
        gate_hit
            .zone2_xml
            .as_deref()
            .unwrap()
            .contains("<mem-recall op=\"gate\"")
    );
    assert!(
        gate_hit
            .emitted_ids
            .contains(&narrow_exact.item.id.as_str().to_owned())
    );
    assert!(gate_hit.injected_tokens.0 <= 250);

    // Unrelated turn stays silent (INV-02).
    let gate_silent = kernel
        .run_gate(GateRequest {
            ctx: ctx_repo.clone(),
            scope_chain: ScopeChainRequest::single(repo.clone()),
            prompt: "what is the weather in tokyo tomorrow".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
            turn_id: None,
            turn_cursor: None,
        })
        .unwrap();
    assert!(!gate_silent.gate_fired);
    assert!(gate_silent.zone2_xml.is_none());
    assert_eq!(gate_silent.injected_tokens.0, 0);

    // Same-session Event exclusion (GAT-02): ingest a high-scoring `file_change` (score > 0.52!)
    // in sess_p4; run_gate in sess_p4 MUST NOT self-echo that event, while sess_other DOES fire on it!
    let ev_rec = kernel
        .ingest(vec![IngestRequest {
            scope: repo.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("claude-code").unwrap(),
            event_time: EpochMs(1_765_000_000_000),
            author: AuthorId::parse("alice:claude").unwrap(),
            session_id: Some(SessionId::parse("sess_p4").unwrap()),
            bound_session_id: Some(SessionId::parse("sess_p4").unwrap()),
            external_ref: None,
            entities: "uniqueSelfEchoSymbol".to_owned(),
            title: "File change touching uniqueSelfEchoSymbol".to_owned(),
            body: "Modified uniqueSelfEchoSymbol handler".to_owned(),
            raw: String::new(),
            kind: "file_change".to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap();
    let self_ev_id = ev_rec[0].event_id.clone().unwrap();

    let self_gate = kernel
        .run_gate(GateRequest {
            ctx: ctx_repo,
            scope_chain: ScopeChainRequest::single(repo.clone()),
            prompt: "continue working on uniqueSelfEchoSymbol".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
            turn_id: None,
            turn_cursor: None,
        })
        .unwrap();
    assert!(
        !self_gate
            .emitted_ids
            .contains(&self_ev_id.as_str().to_owned())
    );

    // A DIFFERENT session DOES fire Gate on the exact same high-scoring event!
    let other_gate = kernel
        .run_gate(GateRequest {
            ctx: ctx_for("repo:pay", &[], Some("sess_other")),
            scope_chain: ScopeChainRequest::single(repo.clone()),
            prompt: "continue working on uniqueSelfEchoSymbol".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
            turn_id: None,
            turn_cursor: None,
        })
        .unwrap();
    assert!(other_gate.gate_fired);
    assert!(
        other_gate
            .emitted_ids
            .contains(&self_ev_id.as_str().to_owned())
    );

    // A DIFFERENT session DOES see it via slice/search.
    let slice_resp = kernel
        .slice_events(SliceRequest {
            ctx: ctx_for("repo:pay", &[], Some("sess_other")),
            scope_chain: ScopeChainRequest::single(repo),
            event_id: self_ev_id.clone(),
            window: 2,
        })
        .unwrap();
    assert_eq!(slice_resp.center_event_id, self_ev_id);
    assert_eq!(slice_resp.events.len(), 1);
}

#[test]
fn p5_zone1_800_token_cap_overflow_warning_and_p6_compile_determinism() {
    let (_dir, kernel) = open_test_kernel();
    let scope = ScopeId::parse("repo:z1").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();

    let ctx = ctx_for("repo:z1", &[], Some("sess_z1"));

    // Save 45 large pinned items so total pin text vastly exceeds 800 tokens (P5).
    for i in 0..45 {
        kernel
            .save_item(SaveItemRequest {
                ctx: ctx.clone(),
                scope: scope.clone(),
                kind: "rule".to_owned(),
                title: format!("Pinned invariant number {i:02} for auth and storage safety"),
                body: format!(
                    "Detailed invariant rule #{i:02}: always enforce strict scope narrowing, zero raw SQL outside core, and deterministic timestamps across every worktree."
                ),
                tags: "security invariants".to_owned(),
                pinned: true,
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
    }

    let z1 = kernel
        .compile_zone1(Zone1Request {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(z1.recompiled);
    assert!(
        z1.token_count.0 <= 800,
        "Zone 1 exceeded 800 tokens: {}",
        z1.token_count.0
    );
    let warn = z1
        .overflow_warning
        .as_ref()
        .expect("expected overflow warning");
    assert!(!warn.omitted_pinned_ids.is_empty());
    assert!(!warn.suggested_unpin_ids.is_empty());

    // Warm second call returns recompiled == false with identical zone1_hash.
    let z1_warm = kernel
        .compile_zone1(Zone1Request {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(!z1_warm.recompiled);
    assert_eq!(z1_warm.zone1_hash, z1.zone1_hash);

    // P6: Ingest 3 events (stays inside bucket "1+"), force recompile -> byte-identical TOC!
    let mut batch = Vec::new();
    for i in 0..3 {
        batch.push(IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: EpochMs(1_765_000_000_000 + i),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: None,
            entities: String::new(),
            title: format!("Event {i}"),
            body: format!("Routine event body {i}"),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({}),
        });
    }
    kernel.ingest(batch).unwrap();

    let z1_a = kernel
        .compile_zone1(Zone1Request {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            force_cold_refresh: true,
        })
        .unwrap();
    // Ingest 2 more events (3 -> 5, STILL inside bucket "1+"), force recompile -> byte-identical!
    kernel
        .ingest(vec![
            IngestRequest {
                scope: scope.clone(),
                parent_scope: None,
                auto_create_scope: false,
                channel: ChannelName::parse("cli").unwrap(),
                event_time: EpochMs(1_765_000_000_100),
                author: AuthorId::parse("alice:human").unwrap(),
                session_id: None,
                bound_session_id: None,
                external_ref: None,
                entities: String::new(),
                title: "Event 4".to_owned(),
                body: "Routine event body 4".to_owned(),
                raw: String::new(),
                kind: "turn".to_owned(),
                root_id: None,
                meta: json!({}),
            },
            IngestRequest {
                scope: scope.clone(),
                parent_scope: None,
                auto_create_scope: false,
                channel: ChannelName::parse("cli").unwrap(),
                event_time: EpochMs(1_765_000_000_101),
                author: AuthorId::parse("alice:human").unwrap(),
                session_id: None,
                bound_session_id: None,
                external_ref: None,
                entities: String::new(),
                title: "Event 5".to_owned(),
                body: "Routine event body 5".to_owned(),
                raw: String::new(),
                kind: "turn".to_owned(),
                root_id: None,
                meta: json!({}),
            },
        ])
        .unwrap();

    let z1_b = kernel
        .compile_zone1(Zone1Request {
            ctx,
            scope_chain: ScopeChainRequest::single(scope),
            force_cold_refresh: true,
        })
        .unwrap();
    assert_eq!(z1_a.toc_markdown, z1_b.toc_markdown);
    assert_eq!(z1_a.zone1_hash, z1_b.zone1_hash);
}

#[test]
fn rt_26_scope_chain_change_forces_zone1_recompile_and_drops_private_pins() {
    let (_dir, kernel) = open_test_kernel();
    for s in ["org:acme", "repo:pay", "session:pair", "user:alice"] {
        kernel
            .ensure_scope(EnsureScopeRequest {
                id: ScopeId::parse(s).unwrap(),
                parent_id: None,
                ephemeral: false,
                protected: false,
            })
            .unwrap();
    }

    // Alice has a private pinned rule in user:alice.
    let alice_ctx = ctx_for(
        "session:pair",
        &["repo:pay", "user:alice"],
        Some("sess_rt26"),
    );
    kernel
        .save_item(SaveItemRequest {
            ctx: alice_ctx.clone(),
            scope: ScopeId::parse("user:alice").unwrap(),
            kind: "rule".to_owned(),
            title: "ALICE_PRIVATE_SECRET_PIN".to_owned(),
            body: "Only for Alice".to_owned(),
            tags: "private".to_owned(),
            pinned: true,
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

    // Warm Zone 1 initially compiled with user:alice in extra_roots.
    let z1_alice = kernel
        .compile_zone1(Zone1Request {
            ctx: alice_ctx.clone(),
            scope_chain: alice_ctx.binding().clone(),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(z1_alice.recompiled);
    assert!(z1_alice.toc_markdown.contains("ALICE_PRIVATE_SECRET_PIN"));

    // Same session rebound to pair compartment [session:pair, repo:pay, org:acme] while Zone 1 is warm!
    let pair_ctx = ctx_for("session:pair", &["repo:pay", "org:acme"], Some("sess_rt26"));
    let z1_pair = kernel
        .compile_zone1(Zone1Request {
            ctx: pair_ctx.clone(),
            scope_chain: pair_ctx.binding().clone(),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(
        z1_pair.recompiled,
        "RT-26: scope_chain_hash change MUST recompile warm Zone 1"
    );
    assert!(!z1_pair.toc_markdown.contains("ALICE_PRIVATE_SECRET_PIN"));
    assert_ne!(z1_pair.zone1_hash, z1_alice.zone1_hash);

    // Also prove scope_chain_hash triggers recompile even when the rendered Pin set is IDENTICAL (empty -> empty)!
    let pair_ctx_narrower = ctx_for("session:pair", &["repo:pay"], Some("sess_rt26"));
    let z1_narrow = kernel
        .compile_zone1(Zone1Request {
            ctx: pair_ctx_narrower.clone(),
            scope_chain: pair_ctx_narrower.binding().clone(),
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(
        z1_narrow.recompiled,
        "RT-26: chain change with unchanged Pin set MUST still recompile via scope_chain_hash"
    );
}

#[test]
fn p5_long_32_scope_chain_still_respects_800_token_zone1_cap() {
    let (_dir, kernel) = open_test_kernel();
    let mut extras = Vec::new();
    let primary = ScopeId::parse(format!("repo:{}", "p".repeat(110))).unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: primary.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    for i in 0..31 {
        let s = ScopeId::parse(format!("s{i:02}:{}", "x".repeat(110))).unwrap();
        kernel
            .ensure_scope(EnsureScopeRequest {
                id: s.clone(),
                parent_id: None,
                ephemeral: false,
                protected: false,
            })
            .unwrap();
        extras.push(s);
    }
    let chain = ScopeChainRequest {
        primary,
        extra_roots: extras,
    };
    let ctx = RequestContext::new(
        Some(SessionId::parse("sess_long32").unwrap()),
        AuthorId::parse("alice:human").unwrap(),
        ChannelName::parse("cli").unwrap(),
        chain.clone(),
        None,
    );
    let z1 = kernel
        .compile_zone1(Zone1Request {
            ctx,
            scope_chain: chain,
            force_cold_refresh: false,
        })
        .unwrap();
    assert!(z1.recompiled);
    assert!(z1.token_count.0 <= 800);
}

#[test]
fn p7_large_rows_readable_via_search_slice_and_gate() {
    let (_dir, kernel) = open_test_kernel();
    let scope = ScopeId::parse("repo:p7").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();

    let body_256k = format!("largeRowSearchAnchor {}", "x".repeat(256 * 1024 - 24));
    let raw_1m = "z".repeat(1024 * 1024);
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
            entities: "largeRowSearchAnchor".to_owned(),
            title: "Large row event".to_owned(),
            body: body_256k.clone(),
            raw: raw_1m,
            kind: "file_change".to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap();
    let ev_id = rec[0].event_id.clone().unwrap();
    let ctx = ctx_for("repo:p7", &[], Some("sess_p7"));

    let search = kernel
        .search(SearchRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            query: "largeRowSearchAnchor".to_owned(),
            kind: None,
            limit: 5,
            include_events: true,
            include_items: true,
            verify_anchors: false,
            compact: false,
        })
        .unwrap();
    assert_eq!(search.hits.len(), 1);
    assert_eq!(search.hits[0].body.len(), body_256k.len());

    let slice = kernel
        .slice_events(SliceRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            event_id: ev_id,
            window: 2,
        })
        .unwrap();
    assert_eq!(slice.events[0].body.len(), body_256k.len());
    assert!(slice.events[0].raw.len() <= 65_536);

    let gate = kernel
        .run_gate(GateRequest {
            ctx,
            scope_chain: ScopeChainRequest::single(scope),
            prompt: "inspect largeRowSearchAnchor".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
            turn_id: None,
            turn_cursor: None,
        })
        .unwrap();
    assert!(gate.gate_fired);
    assert!(gate.injected_tokens.0 <= 250);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn p3_fts5_query_crash_freedom(query in ".*") {
        let (_dir, kernel) = open_test_kernel();
        let scope = ScopeId::parse("repo:fts").unwrap();
        kernel.ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        }).unwrap();
        // Seed non-empty FTS5 indexes so every generated query hits real index segments.
        kernel.ingest(vec![IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: EpochMs(100),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: None,
            entities: "verifySession src/auth/session.ts".to_owned(),
            title: "Seeded auth event".to_owned(),
            body: "Contains NEAR NOT AND quotes \"test\" and symbols".to_owned(),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({}),
        }]).unwrap();
        let ctx = ctx_for("repo:fts", &[], None);
        let res = kernel.search(SearchRequest {
            ctx,
            scope_chain: ScopeChainRequest::single(scope),
            query,
            kind: None,
            limit: 8,
            include_events: true,
            include_items: true,
            verify_anchors: false,
            compact: true,
        });
        prop_assert!(res.is_ok(), "search must never fail with FTS5 syntax error: {:?}", res.err());
    }
}

#[test]
fn events_cold_start_fallback_discovers_sixth_token_and_caps_at_ten() {
    let (_dir, kernel) = open_test_kernel();
    let scope = ScopeId::parse("repo:ev_fallback").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    let ctx = ctx_for("repo:ev_fallback", &[], Some("sess_ev_fb"));

    // 1. Seed one event whose title contains the 6th code token (`m6_ff`) ONLY as a substring
    // (`prem6_ffsuf`), so FTS5 returns 0 hits and discovery requires iterating >= 6 code tokens (take(8)).
    let sixth_rec = kernel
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
            entities: String::new(),
            title: "prem6_ffsuf".to_owned(),
            body: "unique sixth token fallback body".to_owned(),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap();
    let sixth_id = sixth_rec[0].event_id.clone().unwrap();

    let sixth_resp = kernel
        .search(SearchRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            query: "m1_aa m2_bb m3_cc m4_dd m5_ee m6_ff".to_owned(),
            kind: None,
            limit: 20,
            include_events: true,
            include_items: false,
            verify_anchors: false,
            compact: true,
        })
        .unwrap();
    assert_eq!(sixth_resp.hits.len(), 1);
    assert_eq!(sixth_resp.hits[0].id, sixth_id.as_str());

    // 2. Seed 14 fallback-only events across two code tokens (7 matching `c1_aa`, 7 matching `c2_bb`).
    // Total fallback events MUST be capped at <= 10 across outer + inner loops.
    let mut batch = Vec::new();
    for i in 0..7 {
        batch.push(IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: EpochMs(1_765_000_001_000 + i),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: None,
            entities: String::new(),
            title: format!("prec1_aasuf{i:02}"),
            body: format!("distinct fallback event alpha_{i:02}"),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({}),
        });
        batch.push(IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: EpochMs(1_765_000_002_000 + i),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: None,
            entities: String::new(),
            title: format!("prec2_bbsuf{i:02}"),
            body: format!("distinct fallback event beta_{i:02}"),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({}),
        });
    }
    kernel.ingest(batch).unwrap();

    let cap_resp = kernel
        .search(SearchRequest {
            ctx,
            scope_chain: ScopeChainRequest::single(scope),
            query: "c1_aa c2_bb".to_owned(),
            kind: None,
            limit: 20,
            include_events: true,
            include_items: false,
            verify_anchors: false,
            compact: true,
        })
        .unwrap();
    assert_eq!(
        cap_resp.hits.len(),
        10,
        "events cold-start fallback must be capped at 10 total candidates"
    );
}

#[test]
fn src_01_high_df_vocab_drop_via_prepare_trusted_filters_ubiquitous_terms() {
    let (_dir, kernel) = open_test_kernel();
    let scope = ScopeId::parse("repo:df-drop").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();

    let ctx = ctx_for("repo:df-drop", &[], Some("sess_df"));
    let approval =
        HumanApproval::from_explicit_human(AuthorId::parse("alice:human").unwrap(), "df-test")
            .unwrap();

    // Seed 10 items (>= MIN_ROWS_FOR_DF_DROP = 8):
    //   - ALL 10 contain the ubiquitous term `ubiquitousterm` (DF = 10/10 = 100% > 50%).
    //   - ONLY 1 item contains the rare term `raresignal`.
    for i in 0..9 {
        kernel
            .save_item(SaveItemRequest {
                ctx: ctx.clone(),
                scope: scope.clone(),
                kind: "fact".to_owned(),
                title: format!("ubiquitousterm filler item {i}"),
                body: format!("ordinary ubiquitousterm details number {i}"),
                tags: "ubiquitousterm".to_owned(),
                pinned: false,
                supersedes_id: None,
                corrects_id: None,
                source_ids: Vec::new(),
                relies_on: Vec::new(),
                root_id: None,
                anchors: Vec::new(),
                meta: json!({}),
                approval: Some(approval.clone()),
            })
            .unwrap();
    }
    let rare_item = kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: scope.clone(),
            kind: "fact".to_owned(),
            title: "ubiquitousterm raresignal target".to_owned(),
            body: "contains raresignal marker".to_owned(),
            tags: "ubiquitousterm raresignal".to_owned(),
            pinned: false,
            supersedes_id: None,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors: Vec::new(),
            meta: json!({}),
            approval: Some(approval),
        })
        .unwrap();

    // Querying both `ubiquitousterm` (>50% DF, dropped via temp.it_vocab) and `raresignal`
    // must drop `ubiquitousterm` so ONLY the 1 `raresignal` item is returned!
    let item_resp = kernel
        .search(SearchRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            query: "ubiquitousterm raresignal".to_owned(),
            kind: None,
            limit: 10,
            include_events: false,
            include_items: true,
            verify_anchors: false,
            compact: true,
        })
        .unwrap();
    assert_eq!(item_resp.hits.len(), 1);
    assert_eq!(item_resp.hits[0].id, rare_item.item.id.as_str());

    // Also exercise temp.ev_vocab DF drop on >= 8 events (including Porter-stem suffix stripping `ubiquitousings`).
    let mut batch = Vec::new();
    for i in 0..9 {
        batch.push(IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: EpochMs(1_765_000_000_000 + i),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: None,
            entities: String::new(),
            title: format!("commonlog filler event {i}"),
            body: format!("commonlog payload {i}"),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({}),
        });
    }
    batch.push(IngestRequest {
        scope: scope.clone(),
        parent_scope: None,
        auto_create_scope: false,
        channel: ChannelName::parse("cli").unwrap(),
        event_time: EpochMs(1_765_000_000_100),
        author: AuthorId::parse("alice:human").unwrap(),
        session_id: None,
        bound_session_id: None,
        external_ref: None,
        entities: String::new(),
        title: "commonlog needlemarker".to_owned(),
        body: "commonlog needlemarker payload".to_owned(),
        raw: String::new(),
        kind: "turn".to_owned(),
        root_id: None,
        meta: json!({}),
    });
    let receipts = kernel.ingest(batch).unwrap();
    let needle_ev_id = receipts[9].event_id.clone().unwrap();

    let ev_resp = kernel
        .search(SearchRequest {
            ctx,
            scope_chain: ScopeChainRequest::single(scope),
            query: "commonlogs needlemarker".to_owned(),
            kind: None,
            limit: 10,
            include_events: true,
            include_items: false,
            verify_anchors: false,
            compact: true,
        })
        .unwrap();
    assert_eq!(ev_resp.hits.len(), 1);
    assert_eq!(ev_resp.hits[0].id, needle_ev_id.as_str());
}

#[test]
fn src_01_df_drop_is_strictly_scope_local() {
    let (_dir, kernel) = open_test_kernel();
    let other = ScopeId::parse("repo:other-corpus").unwrap();
    let mine = ScopeId::parse("repo:mine-corpus").unwrap();
    for s in [&other, &mine] {
        kernel
            .ensure_scope(EnsureScopeRequest {
                id: s.clone(),
                parent_id: None,
                ephemeral: false,
                protected: false,
            })
            .unwrap();
    }

    let ctx_other = ctx_for("repo:other-corpus", &[], Some("sess_other_df"));
    let ctx_mine = ctx_for("repo:mine-corpus", &[], Some("sess_mine_df"));

    // Seed 12 items in `repo:other-corpus`, ALL containing `crossScopeToken` (100% DF there).
    for i in 0..12 {
        kernel
            .save_item(SaveItemRequest {
                ctx: ctx_other.clone(),
                scope: other.clone(),
                kind: "fact".to_owned(),
                title: format!("crossScopeToken noisy item {i}"),
                body: format!("crossScopeToken corpus filler {i}"),
                tags: "crossScopeToken".to_owned(),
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
    }

    // Seed 10 items in `repo:mine-corpus`: only 1 has `crossScopeToken` (10% DF locally),
    // 1 has `otherRareTerm`, and 8 are neutral fillers.
    let target = kernel
        .save_item(SaveItemRequest {
            ctx: ctx_mine.clone(),
            scope: mine.clone(),
            kind: "fact".to_owned(),
            title: "crossScopeToken precious note".to_owned(),
            body: "Local rare signal for crossScopeToken".to_owned(),
            tags: "crossScopeToken".to_owned(),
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
    let second = kernel
        .save_item(SaveItemRequest {
            ctx: ctx_mine.clone(),
            scope: mine.clone(),
            kind: "fact".to_owned(),
            title: "otherRareTerm note".to_owned(),
            body: "Local signal for otherRareTerm".to_owned(),
            tags: "otherRareTerm".to_owned(),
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
    for i in 0..8 {
        kernel
            .save_item(SaveItemRequest {
                ctx: ctx_mine.clone(),
                scope: mine.clone(),
                kind: "fact".to_owned(),
                title: format!("neutral local note {i}"),
                body: format!("ordinary neutral body {i}"),
                tags: "neutral".to_owned(),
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
    }

    // Searching `repo:mine-corpus` for `"crossScopeToken otherRareTerm"` MUST keep `crossScopeToken`
    // (returning both local targets), proving `repo:other-corpus` never leaks DF statistics!
    let resp = kernel
        .search(SearchRequest {
            ctx: ctx_mine,
            scope_chain: ScopeChainRequest::single(mine),
            query: "crossScopeToken otherRareTerm".to_owned(),
            kind: None,
            limit: 10,
            include_events: false,
            include_items: true,
            verify_anchors: false,
            compact: true,
        })
        .unwrap();
    let hit_ids: Vec<&str> = resp.hits.iter().map(|h| h.id.as_str()).collect();
    assert!(
        hit_ids.contains(&target.item.id.as_str()),
        "sibling scope DF must not drop locally rare term; got {hit_ids:?}"
    );
    assert!(hit_ids.contains(&second.item.id.as_str()));
}

#[test]
fn gate_skips_trace_under_writer_contention_and_restores_busy_timeout() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("store.db");
    // Deliberately long default busy_timeout (5000 ms) to prove Gate uses its bounded <=25 ms commit cap.
    let cfg = KernelConfig::for_db(db_path.clone());
    assert_eq!(cfg.busy_timeout_ms, 5000);
    let kernel = Kernel::open(
        cfg,
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::default(),
    )
    .unwrap();

    let scope = ScopeId::parse("repo:busy-gate").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    let ctx = ctx_for("repo:busy-gate", &[], Some("sess_busy_gate"));
    kernel
        .save_item(SaveItemRequest {
            ctx: ctx.clone(),
            scope: scope.clone(),
            kind: "anti_pattern".to_owned(),
            title: "Never ignore contentionGuardToken during WAL writes".to_owned(),
            body: "Holding write locks blocks concurrent callers unless contentionGuardToken is bounded."
                .to_owned(),
            tags: "contentionGuardToken".to_owned(),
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

    // Hold a competing SQLite write lock from another connection.
    let competing = rusqlite::Connection::open(&db_path).unwrap();
    competing.execute_batch("BEGIN IMMEDIATE;").unwrap();

    let started = std::time::Instant::now();
    let resp = kernel
        .run_gate(GateRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            prompt: "How should we handle contentionGuardToken?".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
            turn_id: Some("turn_busy_1".to_owned()),
            turn_cursor: Some(json!({"offset": 12})),
        })
        .unwrap();
    let elapsed = started.elapsed();

    assert!(
        elapsed < std::time::Duration::from_millis(1000),
        "Gate waited too long under writer contention ({elapsed:?}); expected <=25 ms commit timeout"
    );
    assert!(
        resp.gate_fired,
        "Gate must still deliver recall even when trace commit is skipped"
    );
    assert!(resp.zone2_xml.is_some());
    assert!(
        resp.trace_id.is_none(),
        "skipped trace commit must return trace_id=None"
    );
    assert!(
        resp.turn_id.is_none(),
        "skipped trace commit must return turn_id=None"
    );

    // Release external write lock and verify normal Gate commits succeed again.
    competing.execute_batch("ROLLBACK;").unwrap();
    drop(competing);

    let after = kernel
        .run_gate(GateRequest {
            ctx,
            scope_chain: ScopeChainRequest::single(scope),
            prompt: "How should we handle contentionGuardToken?".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
            turn_id: Some("turn_busy_2".to_owned()),
            turn_cursor: None,
        })
        .unwrap();
    assert!(after.gate_fired);
    assert!(after.trace_id.is_some());
    assert_eq!(after.turn_id.as_deref(), Some("turn_busy_2"));
}

#[test]
fn gate_completes_under_50ms_on_seeded_store() {
    let (_dir, kernel) = open_test_kernel();
    let scope = ScopeId::parse("repo:perf-gate").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    let ctx = ctx_for("repo:perf-gate", &[], Some("sess_perf"));

    // Seed 60 curated items (8 pinned, 52 unpinned) + 120 events across realistic code tokens.
    for i in 0..60 {
        kernel
            .save_item(SaveItemRequest {
                ctx: ctx.clone(),
                scope: scope.clone(),
                kind: if i < 8 { "rule" } else { "fact" }.to_owned(),
                title: format!("Module policy {i:02} for authHandler_{i:02} and cacheLayer"),
                body: format!(
                    "Detailed engineering guidance #{i:02}: keep authHandler_{i:02} idempotent and verify token bounds."
                ),
                tags: format!("authHandler_{i:02} policy"),
                pinned: i < 8,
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
    }
    let mut batch = Vec::with_capacity(120);
    for i in 0..120 {
        batch.push(IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: EpochMs(1_765_000_000_000 + i),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: Some(SessionId::parse("sess_prior").unwrap()),
            bound_session_id: Some(SessionId::parse("sess_prior").unwrap()),
            external_ref: Some(format!("perf:ev:{i}")),
            entities: format!("src/module_{i:03}.rs workerStep_{i:03}"),
            title: format!("Historical turn {i:03} touching src/module_{i:03}.rs"),
            body: format!("Investigated workerStep_{i:03} latency and verified rollback safety."),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({}),
        });
    }
    kernel.ingest(batch).unwrap();

    // Warm Zone 1 once, then measure 10 realistic warm turns (mix of firing and silent prompts).
    kernel
        .run_gate(GateRequest {
            ctx: ctx.clone(),
            scope_chain: ScopeChainRequest::single(scope.clone()),
            prompt: "warmup authHandler_25".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
            turn_id: None,
            turn_cursor: None,
        })
        .unwrap();

    let prompts = [
        "Fix bug in authHandler_12 during retry",
        "What is the weather like today?",
        "Inspect src/module_042.rs and workerStep_042",
        "Explain Rust lifetime elision",
        "Check authHandler_37 token bounds",
        "Rename temporary loop variable",
        "Debug workerStep_099 rollback path",
        "List open TODOs",
        "Review authHandler_55 idempotency",
        "Summarize git diff",
    ];
    let mut durations_ms = Vec::with_capacity(prompts.len());
    for (idx, prompt) in prompts.iter().enumerate() {
        let start = std::time::Instant::now();
        let resp = kernel
            .run_gate(GateRequest {
                ctx: ctx.clone(),
                scope_chain: ScopeChainRequest::single(scope.clone()),
                prompt: (*prompt).to_owned(),
                open_files: vec!["src/module_042.rs".to_owned()],
                active_resources: Vec::new(),
                force_cold_refresh: false,
                turn_id: Some(format!("perf_turn_{idx}")),
                turn_cursor: None,
            })
            .unwrap();
        durations_ms.push(start.elapsed().as_secs_f64() * 1000.0);
        assert!(resp.trace_id.is_some());
    }
    durations_ms.sort_by(f64::total_cmp);
    let median_ms = durations_ms[durations_ms.len() / 2];
    assert!(
        median_ms < 50.0,
        "Gate median latency must be <50 ms on seeded store; got median={median_ms:.2}ms all={durations_ms:?}"
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn p5_proptest_zone1_never_exceeds_800_tokens_and_is_deterministic(
        pin_specs in prop::collection::vec((1usize..=160, 0usize..=260), 0..=40),
        extra_scope_count in 0usize..=6,
    ) {
        let (_dir, kernel) = open_test_kernel();
        let primary = ScopeId::parse("repo:p5prop").unwrap();
        kernel
            .ensure_scope(EnsureScopeRequest {
                id: primary.clone(),
                parent_id: None,
                ephemeral: false,
                protected: false,
            })
            .unwrap();

        let mut extra_roots = Vec::with_capacity(extra_scope_count);
        for s_idx in 0..extra_scope_count {
            let sid = ScopeId::parse(format!("org:extra_{s_idx}_{}", "a".repeat(24))).unwrap();
            kernel
                .ensure_scope(EnsureScopeRequest {
                    id: sid.clone(),
                    parent_id: None,
                    ephemeral: false,
                    protected: false,
                })
                .unwrap();
            extra_roots.push(sid);
        }

        let chain = ScopeChainRequest {
            primary: primary.clone(),
            extra_roots,
        };
        let ctx = RequestContext::new(
            Some(SessionId::parse("sess_p5prop").unwrap()),
            AuthorId::parse("alice:human").unwrap(),
            ChannelName::parse("cli").unwrap(),
            chain.clone(),
            None,
        );

        for (i, (title_len, body_len)) in pin_specs.iter().enumerate() {
            let title = format!("P{i:02} {}", "x".repeat(*title_len));
            let body = "y".repeat(*body_len);
            kernel
                .save_item(SaveItemRequest {
                    ctx: ctx.clone(),
                    scope: primary.clone(),
                    kind: "rule".to_owned(),
                    title,
                    body,
                    tags: format!("tag_{i:02} invariant"),
                    pinned: true,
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
        }

        let first = kernel
            .compile_zone1(Zone1Request {
                ctx: ctx.clone(),
                scope_chain: chain.clone(),
                force_cold_refresh: true,
            })
            .unwrap();
        prop_assert!(
            first.token_count.0 <= 800,
            "P5 violated: Zone 1 token_count={} > 800 for {} pins",
            first.token_count.0,
            pin_specs.len()
        );
        prop_assert_eq!(TokenCount::estimate(&first.toc_markdown), first.token_count);

        // P6: forced cold recompile over identical state must be byte-identical.
        let second = kernel
            .compile_zone1(Zone1Request {
                ctx,
                scope_chain: chain,
                force_cold_refresh: true,
            })
            .unwrap();
        prop_assert_eq!(first.toc_markdown, second.toc_markdown);
        prop_assert_eq!(first.zone1_hash, second.zone1_hash);
    }
}
