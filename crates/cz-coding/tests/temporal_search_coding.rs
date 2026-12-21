#![allow(clippy::unwrap_used, clippy::expect_used)]

//! `CodingHarness::search` temporal hints and chronological order (`SRC-07`).

use cz_coding::{CodingHarness, coding_kernel_config};
use cz_core::{
    AuthorId, ChannelName, Clock, EpochMs, IngestRequest, ItemId, MmrMode, RequestContext, ScopeId,
    SearchRequest, SearchSortOrder, WorkspaceRoot,
};
use cz_testkit::kernel_fixtures::{
    START_MS, SimKernel, chain, ctx, ctx_with_root, ensure_scope_ticking, item_request,
    open_sim_kernel, save_item_after,
};
use serde_json::json;
use tempfile::TempDir;

const SCOPE: &str = "ws:time";
const DAY: i64 = 86_400_000;
/// 2025-03-01T00:00:00Z / 2025-02-01T00:00:00Z.
const MAR_1: i64 = 1_740_787_200_000;
const FEB_1: i64 = 1_738_368_000_000;

fn open(dir: &TempDir) -> SimKernel {
    open_sim_kernel(
        coding_kernel_config(dir.path().join("store.db")),
        START_MS,
        7,
    )
}

fn event(kernel: &SimKernel, event_time: i64, title: &str) -> String {
    kernel.clock().advance_ms(2);
    kernel
        .ingest(vec![IngestRequest {
            scope: ScopeId::parse(SCOPE).unwrap(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: EpochMs(event_time),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: None,
            entities: String::new(),
            title: title.to_owned(),
            body: "rollout details".to_owned(),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap()[0]
        .event_id
        .clone()
        .unwrap()
        .as_str()
        .to_owned()
}

fn request(ctx: &RequestContext, query: &str) -> SearchRequest {
    SearchRequest {
        ctx: ctx.clone(),
        scope_chain: chain(SCOPE, &[]),
        query: query.to_owned(),
        kind: None,
        limit: 25,
        include_events: true,
        include_items: true,
        verify_anchors: false,
        compact: false,
        external_candidates: Vec::new(),
        since: None,
        until: None,
        sort_by: SearchSortOrder::Relevance,
        mmr_mode: MmrMode::Auto,
        as_of: None,
        include_historical: false,
        expand_links: true,
    }
}

fn sorted_ids(resp: &cz_core::SearchResponse) -> Vec<String> {
    let mut ids: Vec<String> = resp.hits.iter().map(|h| h.id.clone()).collect();
    ids.sort();
    ids
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v
}

/// Events in Feb, Mar and "yesterday / 3 days ago / 20 days ago" relative to the Sim clock.
struct Timeline {
    _dir: TempDir,
    kernel: SimKernel,
    ctx: RequestContext,
    feb: String,
    mar_a: String,
    mar_b: String,
    yesterday: String,
    three_days: String,
    twenty_days: String,
}

fn timeline() -> Timeline {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir);
    ensure_scope_ticking(&kernel, SCOPE, None);
    let ctx = ctx(None, chain(SCOPE, &[]));
    let now = kernel.clock().now_ms().0;
    let start_today = now.div_euclid(DAY) * DAY;
    let feb = event(&kernel, FEB_1 + 5 * DAY, "deploy february");
    let mar_a = event(&kernel, MAR_1 + 4 * DAY, "deploy march early");
    let mar_b = event(&kernel, MAR_1 + 20 * DAY, "deploy march late");
    let yesterday = event(&kernel, start_today - DAY + 3_600_000, "deploy yesterday");
    let three_days = event(&kernel, now - 3 * DAY, "deploy three days ago");
    let twenty_days = event(&kernel, now - 20 * DAY, "deploy twenty days ago");
    Timeline {
        _dir: dir,
        kernel,
        ctx,
        feb,
        mar_a,
        mar_b,
        yesterday,
        three_days,
        twenty_days,
    }
}

#[test]
fn harness_search_applies_a_month_hint_from_the_query() {
    let t = timeline();
    let harness = CodingHarness::with_default_policy(&t.kernel).unwrap();
    for q in ["deploy in March 2025", "deploy 2025-03", "deploy Mar 2025"] {
        let resp = harness.search(request(&t.ctx, q)).unwrap();
        assert_eq!(
            sorted_ids(&resp),
            sorted(vec![t.mar_a.clone(), t.mar_b.clone()]),
            "{q}"
        );
    }
    let resp = harness
        .search(request(&t.ctx, "deploy between 2025-02-01 and 2025-03-31"))
        .unwrap();
    assert_eq!(
        sorted_ids(&resp),
        sorted(vec![t.feb.clone(), t.mar_a.clone(), t.mar_b.clone()])
    );
    let resp = harness
        .search(request(&t.ctx, "deploy before March 2025"))
        .unwrap();
    assert_eq!(sorted_ids(&resp), vec![t.feb.clone()]);
}

#[test]
fn harness_search_applies_relative_hints_from_the_kernel_clock() {
    let t = timeline();
    let harness = CodingHarness::with_default_policy(&t.kernel).unwrap();
    let ids = |q: &str| sorted_ids(&harness.search(request(&t.ctx, q)).unwrap());
    assert_eq!(ids("deploy yesterday"), vec![t.yesterday.clone()]);
    assert_eq!(
        ids("deploy last week"),
        sorted(vec![t.yesterday.clone(), t.three_days.clone()])
    );
    assert_eq!(
        ids("deploy past month"),
        sorted(vec![
            t.yesterday.clone(),
            t.three_days.clone(),
            t.twenty_days.clone()
        ])
    );
    assert_eq!(
        ids("deploy last 5 days"),
        sorted(vec![t.yesterday.clone(), t.three_days.clone()])
    );
}

#[test]
fn explicit_bounds_are_never_overridden_and_the_query_is_never_rewritten() {
    let t = timeline();
    let harness = CodingHarness::with_default_policy(&t.kernel).unwrap();
    // Explicit `since` suppresses the "in March 2025" hint entirely (no half-merge).
    let mut req = request(&t.ctx, "deploy in March 2025");
    req.since = Some(EpochMs(FEB_1));
    req.until = Some(EpochMs(MAR_1 - 1));
    let resp = harness.search(req).unwrap();
    assert_eq!(sorted_ids(&resp), vec![t.feb.clone()]);

    let mut req = request(&t.ctx, "deploy in March 2025");
    req.until = Some(EpochMs(MAR_1 - 1));
    let resp = harness.search(req).unwrap();
    assert_eq!(sorted_ids(&resp), vec![t.feb.clone()]);

    // The hint never touches the query text: the date words still match lexically.
    let spare = event(&t.kernel, MAR_1 + DAY, "deploy 2025-03 notes");
    let resp = harness.search(request(&t.ctx, "deploy 2025-03")).unwrap();
    assert!(resp.hits.iter().any(|h| h.id == spare));
}

#[test]
fn invalid_or_inverted_hints_are_ignored_not_errors() {
    let t = timeline();
    let harness = CodingHarness::with_default_policy(&t.kernel).unwrap();
    let all = sorted(vec![
        t.feb.clone(),
        t.mar_a.clone(),
        t.mar_b.clone(),
        t.yesterday.clone(),
        t.three_days.clone(),
        t.twenty_days.clone(),
    ]);
    for q in [
        "deploy 2025-02-30",
        "deploy between 2025-03-20 and 2025-03-10",
        "deploy port 2025",
        "deploy",
    ] {
        let resp = harness.search(request(&t.ctx, q)).unwrap();
        assert_eq!(sorted_ids(&resp), all, "{q}");
    }
}

#[test]
fn chronological_order_survives_anchor_verification_rescoring() {
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir);
    ensure_scope_ticking(&kernel, SCOPE, None);
    let root = WorkspaceRoot::parse("/work/repo-chrono").unwrap();
    let sc = chain(SCOPE, &[]);
    let ctx = ctx_with_root(Some("sess_chrono"), sc.clone(), Some(&root));
    kernel
        .fs()
        .write_file(&root, "src/current.rs", b"pub fn cur() {}\n", START_MS);
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();

    let save = |title: &str, anchor_path: Option<&str>| -> ItemId {
        let mut r = item_request(&ctx, SCOPE, title);
        r.tags = "chronoKey".to_owned();
        if let Some(path) = anchor_path {
            r.anchors = vec![cz_core::AnchorInput {
                verifier: "file_exists".to_owned(),
                ref_json: json!({ "path": path }),
                fingerprint: None,
            }];
        }
        save_item_after(&kernel, 5, r)
    };
    // Oldest item is the one whose anchor is Missing (score * 0.25, demoted by verification).
    let missing = save("chronoKey rule alpha", Some("src/gone.rs"));
    let current = save("chronoKey rule beta", Some("src/current.rs"));
    let plain = save("chronoKey rule gamma", None);

    let mut req = request(&ctx, "chronoKey");
    req.verify_anchors = true;
    req.mmr_mode = MmrMode::Off;
    let relevance = harness.search(req.clone()).unwrap();
    assert_eq!(
        relevance.hits.last().unwrap().id,
        missing.as_str(),
        "verification demotes the Missing item to the end"
    );

    req.sort_by = SearchSortOrder::Chronological;
    let chrono = harness.search(req).unwrap();
    let order: Vec<&str> = chrono.hits.iter().map(|h| h.id.as_str()).collect();
    assert_eq!(
        order,
        vec![missing.as_str(), current.as_str(), plain.as_str()]
    );
    // Verification still applied: the Missing hit keeps its penalty and badge.
    assert!(chrono.hits[0].stale_badge.is_some());
    assert!((chrono.hits[0].anchor_mult - 0.25).abs() < 1e-12);
}
