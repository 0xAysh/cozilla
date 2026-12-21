#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use cz_core::{
    AuthorId, ChannelName, EnsureScopeRequest, EpochMs, HumanApproval, IngestRequest, KernelConfig,
    RequestContext, SaveItemRequest, ScopeChainRequest, ScopeId, SearchRequest,
};
use cz_testkit::kernel_fixtures::{SimKernel, approval, chain, ctx, temp_sim_kernel};
use proptest::prelude::*;
use serde_json::json;
use tempfile::TempDir;

fn open_test_kernel() -> (TempDir, SimKernel) {
    temp_sim_kernel(KernelConfig::for_db)
}

fn ctx_for(scope: &str, extra: &[&str], sid: Option<&str>) -> RequestContext {
    ctx(sid, chain(scope, extra))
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
            since: None,
            until: None,
            sort_by: cz_core::SearchSortOrder::Relevance,
            mmr_mode: cz_core::MmrMode::Auto,
            compact: true,
            external_candidates: Vec::new(),
            as_of: None,
            include_historical: false,
            expand_links: true,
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
                valid_from: None,
                valid_to: None,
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
            valid_from: None,
            valid_to: None,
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
                valid_from: None,
                valid_to: None,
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
            valid_from: None,
            valid_to: None,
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
            valid_from: None,
            valid_to: None,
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
                valid_from: None,
                valid_to: None,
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
    let hit_ids: Vec<&str> = resp.hits.iter().map(|h| h.id.as_str()).collect();
    assert!(
        hit_ids.contains(&target.item.id.as_str()),
        "sibling scope DF must not drop locally rare term; got {hit_ids:?}"
    );
    assert!(hit_ids.contains(&second.item.id.as_str()));
}
