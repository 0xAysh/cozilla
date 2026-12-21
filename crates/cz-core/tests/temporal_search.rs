#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

//! `M4a` temporal range, chronological sort and query-adaptive MMR (`SRC-07`, `CON-08`).

use cz_core::{
    AuthorId, ChannelName, Clock, EpochMs, ExternalCandidate, IngestRequest, KernelConfig,
    KernelError, MmrMode, RequestContext, ScopeId, SearchHit, SearchRequest, SearchSortOrder,
};
use cz_testkit::kernel_fixtures::{
    START_MS, SimKernel, chain, ctx, ensure_scope, item_request, save_item_after, temp_sim_kernel,
};
use serde_json::json;
use tempfile::TempDir;

const SCOPE: &str = "repo:active";

struct World {
    _dir: TempDir,
    kernel: SimKernel,
    ctx: RequestContext,
}

fn world(scope_local_idf: bool) -> World {
    let (dir, kernel) = temp_sim_kernel(|path| {
        let mut config = KernelConfig::for_db(path);
        config.scoring_profile.use_scope_local_idf = scope_local_idf;
        config
    });
    ensure_scope(&kernel, SCOPE, None);
    let ctx = ctx(None, chain(SCOPE, &[]));
    World {
        _dir: dir,
        kernel,
        ctx,
    }
}

fn event(w: &World, event_time: i64, title: &str, body: &str) -> String {
    w.kernel.clock().advance_ms(2);
    w.kernel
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
            body: body.to_owned(),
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

fn request(w: &World, query: &str) -> SearchRequest {
    SearchRequest {
        ctx: w.ctx.clone(),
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

fn ids(hits: &[SearchHit]) -> Vec<String> {
    hits.iter().map(|h| h.id.clone()).collect()
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v
}

fn window(since: Option<i64>, until: Option<i64>) -> (Option<EpochMs>, Option<EpochMs>) {
    (since.map(EpochMs), until.map(EpochMs))
}

#[test]
fn event_window_is_inclusive_on_event_time_for_both_scoring_paths() {
    for scope_local in [true, false] {
        let w = world(scope_local);
        let t = START_MS;
        let e1 = event(&w, t + 1_000, "migration one", "step");
        let e2 = event(&w, t + 2_000, "migration two", "step");
        let e3 = event(&w, t + 3_000, "migration three", "step");
        let e4 = event(&w, t + 4_000, "migration four", "step");

        let run = |since: Option<i64>, until: Option<i64>| {
            let mut req = request(&w, "migration");
            (req.since, req.until) = window(since, until);
            sorted(ids(&w.kernel.search(req).unwrap().hits))
        };
        assert_eq!(
            run(None, None),
            sorted(vec![e1.clone(), e2.clone(), e3.clone(), e4.clone()]),
            "scope_local={scope_local}"
        );
        assert_eq!(
            run(Some(t + 2_000), None),
            sorted(vec![e2.clone(), e3.clone(), e4.clone()]),
            "since is inclusive, scope_local={scope_local}"
        );
        assert_eq!(
            run(None, Some(t + 3_000)),
            sorted(vec![e1.clone(), e2.clone(), e3.clone()]),
            "until is inclusive, scope_local={scope_local}"
        );
        assert_eq!(
            run(Some(t + 2_000), Some(t + 3_000)),
            sorted(vec![e2.clone(), e3.clone()]),
            "both bounds, scope_local={scope_local}"
        );
        assert_eq!(
            run(Some(t + 2_500), Some(t + 2_500)),
            Vec::<String>::new(),
            "empty window, scope_local={scope_local}"
        );
        assert_eq!(
            run(Some(t + 3_000), Some(t + 3_000)),
            vec![e3],
            "since == until is a point window, scope_local={scope_local}"
        );
    }
}

#[test]
fn item_window_filters_on_updated_at_for_both_scoring_paths() {
    for scope_local in [true, false] {
        let w = world(scope_local);
        let a = save_item_after(
            &w.kernel,
            10,
            item_request(&w.ctx, SCOPE, "rollout plan alpha"),
        );
        let a_at = w.kernel.clock().now_ms().0;
        let b = save_item_after(
            &w.kernel,
            10,
            item_request(&w.ctx, SCOPE, "rollout plan beta"),
        );
        let b_at = w.kernel.clock().now_ms().0;
        let c = save_item_after(
            &w.kernel,
            10,
            item_request(&w.ctx, SCOPE, "rollout plan gamma"),
        );
        let c_at = w.kernel.clock().now_ms().0;
        assert!(a_at < b_at && b_at < c_at);

        let run = |since: Option<i64>, until: Option<i64>| {
            let mut req = request(&w, "rollout");
            (req.since, req.until) = window(since, until);
            let hits = w.kernel.search(req).unwrap().hits;
            for h in &hits {
                assert!(since.is_none_or(|s| h.timestamp_ms.0 >= s));
                assert!(until.is_none_or(|u| h.timestamp_ms.0 <= u));
            }
            sorted(ids(&hits))
        };
        assert_eq!(
            run(Some(b_at), None),
            sorted(vec![b.as_str().to_owned(), c.as_str().to_owned()])
        );
        assert_eq!(
            run(None, Some(b_at)),
            sorted(vec![a.as_str().to_owned(), b.as_str().to_owned()])
        );
        assert_eq!(run(Some(b_at), Some(b_at)), vec![b.as_str().to_owned()]);
        assert_eq!(run(Some(c_at + 1), None), Vec::<String>::new());
    }
}

#[test]
fn window_is_applied_before_the_candidate_limit() {
    // 45 strongly matching late events would fill the 40-row pre-selection; the three weak early
    // events only survive when the window is pushed into SQL BEFORE `LIMIT`.
    for scope_local in [true, false] {
        let w = world(scope_local);
        let t = START_MS;
        let mut early = Vec::new();
        for i in 0..3 {
            early.push(event(
                &w,
                t + 100 + i,
                &format!("noise early {i}"),
                "ledger mentioned once in passing among many unrelated filler words",
            ));
        }
        for i in 0..45 {
            event(
                &w,
                t + 10_000 + i,
                &format!("ledger ledger ledger {i}"),
                "ledger ledger ledger ledger",
            );
        }
        let mut req = request(&w, "ledger");
        req.since = Some(EpochMs(t));
        req.until = Some(EpochMs(t + 1_000));
        let hits = w.kernel.search(req).unwrap().hits;
        assert_eq!(
            sorted(ids(&hits)),
            sorted(early),
            "scope_local={scope_local}"
        );
    }
}

#[test]
fn invalid_windows_are_invalid_input() {
    let w = world(true);
    event(&w, START_MS, "migration one", "step");
    for (since, until) in [
        (Some(-1), None),
        (None, Some(-5)),
        (Some(10), Some(9)),
        (Some(-3), Some(-2)),
    ] {
        let mut req = request(&w, "migration");
        req.since = since.map(EpochMs);
        req.until = until.map(EpochMs);
        let err = w.kernel.search(req).unwrap_err();
        assert!(
            matches!(err, KernelError::InvalidInput(_)),
            "{since:?}..{until:?}: {err:?}"
        );
    }
    let mut req = request(&w, "migration");
    req.since = Some(EpochMs(0));
    req.until = Some(EpochMs(0));
    w.kernel.search(req).unwrap();
}

#[test]
fn external_candidates_are_filtered_by_the_window() {
    let w = world(true);
    let t = START_MS;
    let old = event(&w, t + 1_000, "semantic only record", "unrelated words");
    let recent = event(&w, t + 9_000, "another semantic record", "other words");
    let ext = |id: &str, rank: u32| ExternalCandidate {
        id: id.to_owned(),
        rank,
        similarity: 0.9,
    };
    let mut req = request(&w, "zzzunmatchable");
    req.external_candidates = vec![ext(&old, 1), ext(&recent, 2)];
    assert_eq!(
        sorted(ids(&w.kernel.search(req.clone()).unwrap().hits)),
        sorted(vec![old.clone(), recent.clone()])
    );
    req.since = Some(EpochMs(t + 5_000));
    assert_eq!(
        ids(&w.kernel.search(req.clone()).unwrap().hits),
        vec![recent]
    );
    req.since = None;
    req.until = Some(EpochMs(t + 5_000));
    assert_eq!(ids(&w.kernel.search(req).unwrap().hits), vec![old]);
}

#[test]
fn substring_fallback_respects_the_window() {
    let w = world(true);
    let t = START_MS;
    // `xauth_service_v2` substring-matches the code token but never FTS-matches `auth service v2`.
    let old = event(&w, t + 1_000, "xauth_service_v2 old", "body");
    let recent = event(&w, t + 9_000, "xauth_service_v2 recent", "body");
    let all = sorted(ids(&w
        .kernel
        .search(request(&w, "auth_service_v2"))
        .unwrap()
        .hits));
    assert_eq!(all, sorted(vec![old.clone(), recent.clone()]));
    let mut req = request(&w, "auth_service_v2");
    req.since = Some(EpochMs(t + 5_000));
    assert_eq!(ids(&w.kernel.search(req).unwrap().hits), vec![recent]);
}

#[test]
fn chronological_sort_orders_selected_hits_by_time_then_id() {
    for scope_local in [true, false] {
        let w = world(scope_local);
        let t = START_MS;
        // Strongest match is the NEWEST event, so relevance order differs from time order.
        let a = event(&w, t + 3_000, "deploy deploy deploy", "deploy deploy");
        let b = event(&w, t + 1_000, "deploy once", "filler text here and there");
        let c = event(&w, t + 2_000, "deploy twice deploy", "filler");
        let mut req = request(&w, "deploy");
        req.mmr_mode = MmrMode::Off;
        let relevance = ids(&w.kernel.search(req.clone()).unwrap().hits);
        assert_eq!(relevance[0], a, "scope_local={scope_local}");
        req.sort_by = SearchSortOrder::Chronological;
        let chrono = w.kernel.search(req).unwrap().hits;
        assert_eq!(ids(&chrono), vec![b, c, a], "scope_local={scope_local}");
        assert!(
            chrono
                .windows(2)
                .all(|p| (p[0].timestamp_ms, &p[0].id) <= (p[1].timestamp_ms, &p[1].id))
        );
    }
}

#[test]
fn chronological_ties_break_by_id_ascending() {
    let w = world(true);
    let t = START_MS + 500;
    let mut made: Vec<String> = (0..4)
        .map(|i| event(&w, t, &format!("handoff note {i}"), "same instant"))
        .collect();
    made.sort();
    let mut req = request(&w, "handoff");
    req.sort_by = SearchSortOrder::Chronological;
    assert_eq!(ids(&w.kernel.search(req).unwrap().hits), made);
}

/// `A` and `B` are near-duplicates matching both query words; `C` matches one word and shares
/// almost no vocabulary, so MMR prefers `[A, C]` over `[A, B]` at `limit = 2`.
fn near_duplicate_world() -> (World, String, String, String) {
    let w = world(true);
    let a = save_item_after(
        &w.kernel,
        10,
        item_request(&w.ctx, SCOPE, "release checklist"),
    );
    let mut dup = item_request(&w.ctx, SCOPE, "release checklist");
    dup.body = "Body for release checklist".to_owned();
    let b = save_item_after(&w.kernel, 10, dup);
    let mut other = item_request(&w.ctx, SCOPE, "release notes");
    other.body = "changelog highlights compiled from merged pull requests".to_owned();
    let c = save_item_after(&w.kernel, 10, other);
    (
        w,
        a.as_str().to_owned(),
        b.as_str().to_owned(),
        c.as_str().to_owned(),
    )
}

fn pair(mut ids: Vec<String>) -> Vec<String> {
    ids.sort();
    ids
}

#[test]
fn mmr_mode_on_suppresses_near_duplicates_and_off_keeps_them() {
    let (w, a, b, c) = near_duplicate_world();
    let mut req = request(&w, "release checklist");
    req.limit = 2;
    req.mmr_mode = MmrMode::On;
    let on = ids(&w.kernel.search(req.clone()).unwrap().hits);
    assert_eq!(pair(on), pair(vec![a.clone(), c.clone()]));
    req.mmr_mode = MmrMode::Off;
    let off = ids(&w.kernel.search(req).unwrap().hits);
    assert_eq!(pair(off), pair(vec![a, b]));
}

#[test]
fn mmr_auto_diversifies_plain_queries_and_skips_for_aggregation_cues() {
    let (w, a, b, c) = near_duplicate_world();
    let run = |query: &str, sort_by: SearchSortOrder| {
        let mut req = request(&w, query);
        req.limit = 2;
        req.mmr_mode = MmrMode::Auto;
        req.sort_by = sort_by;
        pair(ids(&w.kernel.search(req).unwrap().hits))
    };
    let diverse = pair(vec![a.clone(), c.clone()]);
    let duplicates = pair(vec![a.clone(), b.clone()]);
    assert_eq!(
        run("release checklist", SearchSortOrder::Relevance),
        diverse
    );
    for cue_query in [
        "list all release checklist",
        "how many release checklist",
        "every release checklist",
        "release checklist in order",
        "release checklist timeline",
    ] {
        assert_eq!(
            run(cue_query, SearchSortOrder::Relevance),
            duplicates,
            "{cue_query}"
        );
    }
    assert_eq!(
        run("release checklist", SearchSortOrder::Chronological),
        duplicates
    );
}

#[test]
fn defaults_match_the_historical_search_behavior() {
    let (w, ..) = near_duplicate_world();
    let mut req = request(&w, "release checklist");
    req.limit = 2;
    let default = ids(&w.kernel.search(req.clone()).unwrap().hits);
    req.mmr_mode = MmrMode::On;
    assert_eq!(default, ids(&w.kernel.search(req).unwrap().hits));
}

/// `SRC-06` large-scope latency (`slow_`: skipped by `make check-fast`). 12.5K Events in one Scope
/// plus a sibling Scope; reports the median `Kernel::search` wall time and bounds it generously.
#[test]
fn slow_large_single_scope_search_latency_is_bounded() {
    use std::time::Instant;

    let w = world(true);
    let t = START_MS;
    for chunk in 0..25_i64 {
        let batch: Vec<IngestRequest> = (0..500_i64)
            .map(|j| {
                let i = chunk * 500 + j;
                IngestRequest {
                    scope: ScopeId::parse(SCOPE).unwrap(),
                    parent_scope: None,
                    auto_create_scope: false,
                    channel: ChannelName::parse("cli").unwrap(),
                    event_time: EpochMs(t + i),
                    author: AuthorId::parse("alice:human").unwrap(),
                    session_id: None,
                    bound_session_id: None,
                    external_ref: None,
                    entities: format!("deploy{}", i % 7),
                    title: format!("ledger entry {i} rollout {}", i % 13),
                    body: format!(
                        "ledger rollout notes for entry {i}: the quick brown fox jumps over the \
                         lazy dog while services deploy and ledger totals reconcile {}",
                        i % 29
                    ),
                    raw: String::new(),
                    kind: "turn".to_owned(),
                    root_id: None,
                    meta: json!({}),
                }
            })
            .collect();
        w.kernel.clock().advance_ms(2);
        w.kernel.ingest(batch).unwrap();
    }
    let mut samples: Vec<f64> = (0..5)
        .map(|_| {
            let req = request(&w, "ledger rollout deploy reconcile");
            let started = Instant::now();
            let resp = w.kernel.search(req).unwrap();
            let ms = started.elapsed().as_secs_f64() * 1_000.0;
            assert!(!resp.hits.is_empty());
            ms
        })
        .collect();
    samples.sort_by(f64::total_cmp);
    let median = samples[samples.len() / 2];
    eprintln!(
        "12.5K-event single-scope Kernel::search median: {median:.1} ms (samples {samples:?})"
    );
    assert!(
        median < 3_000.0,
        "12.5K-event search must stay far below the highlight() era ({median:.1} ms)"
    );
}

#[test]
fn clipped_32kib_multibyte_fts5_term_does_not_fail_utf8_decoding() {
    let w = world(true);
    // 10,923 three-byte CJK chars = 32,769 UTF-8 bytes: exceeds SQLite FTS5's 32,768-byte term
    // clip, splitting a multibyte UTF-8 scalar inside `fts5vocab.term`.
    let long_cjk = "漢".repeat(10_923);
    assert_eq!(long_cjk.len(), 32_769);
    let ev = event(&w, 100, "long cjk", &long_cjk);
    let resp = w.kernel.search(request(&w, &long_cjk)).unwrap();
    assert_eq!(resp.hits.len(), 1);
    assert_eq!(resp.hits[0].id, ev);
}
