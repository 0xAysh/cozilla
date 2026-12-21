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
