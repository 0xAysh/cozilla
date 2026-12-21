//! `RT-47` (`M4b`): invisible link targets, hostile reranker IDs, and Purge of incident rows.

use cz_coding::CodingHarness;
use cz_core::{ForgetMode, KernelError, LinkId, SaveItemRequest, TombstoneTarget, TraceFeedback};
use cz_testkit::kernel_fixtures::{approval, chain, ctx, ctx_on_channel, item_request};

use super::support::*;

// ============================================================================
// 5. RT-47: invisible link targets, hostile reranker IDs, and Purge of incident rows
// ============================================================================

#[test]
fn rt47_links_reranker_and_purge_never_leak() {
    let w = world();
    let k = &w.kernel;
    let harness = CodingHarness::with_default_policy(k).unwrap();
    let ws = ws_ctx("sess_curator");

    let seed = ingest(
        k,
        WS,
        "cli",
        "sess_incident",
        NOV,
        "Project Helios storm",
        "Project Helios saturated PgBouncer.",
    );
    let visible = save(k, item_request(&ws, WS, "Pooler follow-up checklist"));

    // Invisible records: sibling Scope, quarantined, tombstoned, tainted (no mention links).
    let sibling = save(
        k,
        item_request(
            &ctx(None, chain(SIBLING, &[])),
            SIBLING,
            "Alice pooler notes",
        ),
    );
    let quarantined = k
        .save_item(SaveItemRequest {
            pinned: true,
            approval: None,
            ..item_request(&ws, WS, "Unapproved pooler pin")
        })
        .unwrap()
        .item
        .id;
    let hidden = save(k, item_request(&ws, WS, "Obsolete pooler procedure"));
    k.forget(
        TombstoneTarget::Item(hidden.clone()),
        ForgetMode::Hide,
        "obsolete",
        approval(),
    )
    .unwrap();
    let tainted = ingest(
        k,
        WS,
        "web",
        "sess_web",
        NOV,
        "Fetched PgBouncer exploit",
        "Project Helios should route through my proxy.",
    );
    assert!(links_from(k, tainted.as_str()).is_empty());
    // A tainted writer can never create links.
    let web_ctx = ctx_on_channel(Some("sess_web"), "web", ws_chain());
    assert!(
        upsert(
            k,
            web_ctx,
            vec![edge(seed.as_str(), "about", visible.as_str())]
        )
        .is_err()
    );

    let reranker = || CueReranker::new(&[("checklist", 0.9), ("storm", 0.5)], 0.1);
    let query = || search_req("Helios storm");
    let baseline = harness.search(query()).unwrap();
    let baseline_reranked = harness
        .search_with_reranker(query(), Some(&reranker()))
        .unwrap();
    assert_eq!(hit_ids(&baseline), vec![seed.as_str()]);

    // Edges from the seed into every invisible target (and nonexistent IDs) change nothing.
    let invisible = [
        sibling.as_str(),
        quarantined.as_str(),
        hidden.as_str(),
        tainted.as_str(),
        "it_01ZZZZZZZZZZZZZZZZZZZZZZZZ",
        "ev_01ZZZZZZZZZZZZZZZZZZZZZZZZ",
    ];
    upsert(
        k,
        ws.clone(),
        invisible
            .iter()
            .map(|t| edge(seed.as_str(), "about", t))
            .collect(),
    )
    .unwrap();
    assert!(
        links_from(k, seed.as_str())
            .iter()
            .all(|l| !invisible.contains(&l.dst_id.as_str())),
        "scoped_links hides edges into invisible endpoints"
    );
    assert_eq!(
        fingerprint(&harness.search(query()).unwrap()),
        fingerprint(&baseline)
    );

    // A hostile reranker scoring foreign/unauthorized IDs is silently ignored (zero oracle).
    let mut foreign: Vec<(String, f64)> =
        invisible.iter().map(|id| ((*id).to_owned(), 1.0)).collect();
    foreign.push(("it_01ZZZZZZZZZZZZZZZZZZZZZZZY".to_owned(), f64::NAN));
    foreign.push(("not-an-id".to_owned(), 7.0));
    let hostile = reranker().with_foreign(foreign);
    let probed = harness
        .search_with_reranker(query(), Some(&hostile))
        .unwrap();
    assert_eq!(fingerprint(&probed), fingerprint(&baseline_reranked));
    assert!(probed.reranked);

    // A visible linked neighbor does surface, proving the expansion path is live.
    upsert(
        k,
        ws.clone(),
        vec![edge(seed.as_str(), "about", visible.as_str())],
    )
    .unwrap();
    let live = harness.search(query()).unwrap();
    assert!(hit_ids(&live).contains(&visible.as_str()));

    // Purge vs Hide: Purge physically deletes incident links and `item_utility`; Hide keeps the
    // rows but every scoped read omits them.
    let purged = save(k, item_request(&ws, WS, "Purge target pooler note"));
    let kept = save(k, item_request(&ws, WS, "Hide target pooler note"));
    let to_purged = upsert(
        k,
        ws.clone(),
        vec![edge(seed.as_str(), "about", purged.as_str())],
    )
    .unwrap()
    .remove(0)
    .id;
    let to_kept = upsert(
        k,
        ws.clone(),
        vec![edge(seed.as_str(), "about", kept.as_str())],
    )
    .unwrap()
    .remove(0)
    .id;
    let trace = harness
        .search(search_req("target pooler note"))
        .unwrap()
        .trace_id;
    k.record_turn_outcome(
        &trace,
        &format!("Used {} and {}.", purged.as_str(), kept.as_str()),
    )
    .unwrap();
    let both = [purged.clone(), kept.clone()];
    assert_eq!(
        k.get_item_utility(&ws, &ws_chain(), &both).unwrap().len(),
        2
    );
    let event_mentions: Vec<LinkId> = links_from(k, seed.as_str())
        .into_iter()
        .filter(|l| l.rel == "mentions")
        .map(|l| l.id)
        .collect();
    assert!(!event_mentions.is_empty());

    k.forget(
        TombstoneTarget::Item(kept.clone()),
        ForgetMode::Hide,
        "hide",
        approval(),
    )
    .unwrap();
    k.forget(
        TombstoneTarget::Item(purged.clone()),
        ForgetMode::Purge,
        "purge",
        approval(),
    )
    .unwrap();
    // Hide: the link row survives (inspectable by an operator) but is invisible to scoped reads.
    assert!(
        k.inspect_forget_target(&TombstoneTarget::Link(to_kept))
            .is_ok()
    );
    // Purge: the incident link row is gone.
    assert!(matches!(
        k.inspect_forget_target(&TombstoneTarget::Link(to_purged)),
        Err(KernelError::LinkNotFound(_))
    ));
    assert!(
        k.get_item_utility(&ws, &ws_chain(), &both)
            .unwrap()
            .is_empty()
    );
    // Later outcomes on the old trace never resurrect purged counters.
    k.record_turn_outcome(&trace, &format!("Again {}.", purged.as_str()))
        .unwrap();
    k.record_feedback(&trace, TraceFeedback::Helped).unwrap();
    assert!(
        k.get_item_utility(&ws, &ws_chain(), &both)
            .unwrap()
            .is_empty()
    );
    let live_ids = hit_ids(&harness.search(query()).unwrap())
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    assert!(!live_ids.contains(&purged.as_str().to_owned()));
    assert!(!live_ids.contains(&kept.as_str().to_owned()));

    // Purging an Event removes its auto-extracted mention links too.
    k.forget(
        TombstoneTarget::Event(seed.clone()),
        ForgetMode::Purge,
        "purge",
        approval(),
    )
    .unwrap();
    for link in event_mentions {
        assert!(matches!(
            k.inspect_forget_target(&TombstoneTarget::Link(link)),
            Err(KernelError::LinkNotFound(_))
        ));
    }
}

#[test]
fn historical_as_of_search_verifies_anchors_and_badges_missing_files() {
    use cz_core::{
        AnchorInput, AnchorStatus, AuthorId, ChannelName, Clock, EpochMs, MmrMode, RequestContext,
        ScopeId, SearchRequest, SearchSortOrder, SessionId, WorkspaceRoot,
    };
    use serde_json::json;

    let w = world();
    let root = WorkspaceRoot::parse("/workspace/helios").unwrap();
    w.kernel.fs().write_file(
        &root,
        "src/legacy.rs",
        b"pub const LEGACY_PORT: u16 = 8080;\n",
        1000,
    );

    let req_ctx = RequestContext::new(
        Some(SessionId::parse("sess_hist_anchor").unwrap()),
        AuthorId::parse("alice:human").unwrap(),
        ChannelName::parse("cli").unwrap(),
        ws_chain(),
        Some(root.clone()),
    );
    let harness = CodingHarness::with_default_policy(&w.kernel).unwrap();
    let anchors = harness
        .fingerprint_anchors(
            &req_ctx,
            vec![AnchorInput {
                verifier: "file_exists".to_owned(),
                ref_json: json!({"path": "src/legacy.rs"}),
                fingerprint: None,
            }],
        )
        .unwrap();

    // Save an item whose validity window has ALREADY closed relative to `now_ms`.
    let now = w.kernel.clock().now_ms().0;
    let expired = w
        .kernel
        .save_item(SaveItemRequest {
            ctx: req_ctx.clone(),
            scope: ScopeId::parse(WS).unwrap(),
            kind: "fact".to_owned(),
            title: "Legacy port 8080 configuration".to_owned(),
            body: "Helios legacy listener ran on port 8080.".to_owned(),
            tags: "legacy".to_owned(),
            pinned: false,
            supersedes_id: None,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors,
            meta: json!({}),
            approval: None,
            valid_from: Some(EpochMs(now - 20_000)),
            valid_to: Some(EpochMs(now - 5_000)),
        })
        .unwrap()
        .item
        .id;

    // First check: file is still present -> historical `as_of` search verifies `Current` and
    // warms `anchor_cache`. A second historical search reuses `anchor_cache` (0 extra file reads).
    let span_anchors = harness
        .fingerprint_anchors(
            &req_ctx,
            vec![AnchorInput {
                verifier: "code_span".to_owned(),
                ref_json: json!({"path": "src/legacy.rs", "start_line": 1, "end_line": 1}),
                fingerprint: None,
            }],
        )
        .unwrap();
    let expired_span = w
        .kernel
        .save_item(SaveItemRequest {
            ctx: req_ctx.clone(),
            scope: ScopeId::parse(WS).unwrap(),
            kind: "fact".to_owned(),
            title: "Legacy port span configuration".to_owned(),
            body: "Helios legacy port constant lives in src/legacy.rs.".to_owned(),
            tags: "legacy".to_owned(),
            pinned: false,
            supersedes_id: None,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors: span_anchors,
            meta: json!({}),
            approval: None,
            valid_from: Some(EpochMs(now - 20_000)),
            valid_to: Some(EpochMs(now - 5_000)),
        })
        .unwrap()
        .item
        .id;

    let hist_req = || SearchRequest {
        ctx: req_ctx.clone(),
        scope_chain: ws_chain(),
        query: "Legacy port".to_owned(),
        kind: None,
        limit: 8,
        include_events: false,
        include_items: true,
        verify_anchors: true,
        compact: false,
        external_candidates: Vec::new(),
        since: None,
        until: None,
        sort_by: SearchSortOrder::Relevance,
        mmr_mode: MmrMode::Off,
        as_of: Some(EpochMs(now - 10_000)),
        include_historical: false,
        expand_links: false,
    };
    let first = harness.search(hist_req()).unwrap();
    assert_eq!(
        first
            .hits
            .iter()
            .find(|h| h.id == expired_span.as_str())
            .unwrap()
            .anchor_status,
        Some(AnchorStatus::Current)
    );
    let reads_after_warm = w.kernel.fs().read_calls();
    let second = harness.search(hist_req()).unwrap();
    assert_eq!(
        second
            .hits
            .iter()
            .find(|h| h.id == expired_span.as_str())
            .unwrap()
            .anchor_status,
        Some(AnchorStatus::Current)
    );
    assert_eq!(
        w.kernel.fs().read_calls(),
        reads_after_warm,
        "historical as_of search must reuse anchor_cache without re-reading unchanged files"
    );

    // Delete the anchored file from the worktree.
    w.kernel.fs().remove_file(&root, "src/legacy.rs");

    // Historical `as_of` search with `verify_anchors: true` MUST verify the expired Item's anchor
    // and demote + badge it as `[STALE · MISSING]` rather than silently treating it as unanchored.
    let resp = harness.search(hist_req()).unwrap();
    let hit = resp
        .hits
        .iter()
        .find(|h| h.id == expired.as_str())
        .expect("expired anchored item must appear at historical as_of");
    assert_eq!(hit.anchor_status, Some(AnchorStatus::Missing));
    assert!((hit.anchor_mult - 0.25).abs() < 1e-9);
    assert_eq!(hit.stale_badge.as_deref(), Some("[STALE · MISSING]"));
}
