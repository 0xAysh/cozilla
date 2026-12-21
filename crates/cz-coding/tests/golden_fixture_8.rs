#![allow(clippy::unwrap_used, clippy::expect_used)]

//! M4b Golden Fixture 8 (`VER-05`): Multi-Hop Links, Bi-Temporal `as_of`, Chronological Ordering,
//! Reranked Recall, and opt-in `item_utility` salience — end to end through `CodingHarness` on a
//! real SQLite WAL store with the deterministic Sim adapters.
//!
//! Covers `STO-11` (Bi-Temporal validity), `STO-12` / `SRC-08a` (scoped `Links`, untainted entity
//! mentions, 1-hop expansion), `SRC-05b` (lexical-exact floor), `SRC-07` (chronological order and
//! query-adaptive MMR), `SRC-08b` (`RecallReranker` seam and utility salience), `TRC-02b`
//! (`item_utility` counters), `TRC-03` (replay non-regression), and the `RT-47` red-team row.
//!
//! The reranker in `golden_fixture_8/support.rs` is a transparent, test-only cue table: passing here says "given scores of
//! this shape, the pipeline revalidates, blends, and ignores foreign IDs correctly", never "a real
//! cross-encoder finds these answers".

use std::collections::{BTreeMap, BTreeSet};

use cz_coding::{
    CodingHarness, GatePolicy, GateResponse, ReplayRequest, SalienceConfig,
    utility_salience_multiplier,
};
use cz_core::{
    Clock, EpochMs, ExternalCandidate, ItemId, KernelError, ListItemsRequest, MmrMode,
    SaveItemRequest, SearchRequest, SearchResponse, SearchSortOrder, TraceFeedback, TraceId,
    TrustTier,
};
use cz_testkit::kernel_fixtures::{ctx_on_channel, item_request};
use serde::Serialize;

#[path = "golden_fixture_8/rt47.rs"]
mod rt47;
#[path = "golden_fixture_8/support.rs"]
mod support;

use support::*;

// ============================================================================
// 1. Bi-Temporal fact evolution across dates and Scopes (STO-11, RT-47)
// ============================================================================

#[derive(Serialize)]
struct TemporalView {
    view: &'static str,
    search: Vec<String>,
    list_items: Vec<String>,
}

#[test]
fn bitemporal_as_of_recovers_history_without_corrupting_present_truth() {
    let mut w = world();
    let k = &w.kernel;
    let harness = CodingHarness::with_default_policy(k).unwrap();

    // Session 1 (March): repo-wide pool sizing, a wrong gateway port, and a closed rate-limit window.
    let pool20 = save(
        k,
        fact(
            "sess_march",
            REPO,
            "Helios pgbouncer pool_size is 20",
            "Initial pooler sizing.",
            (Some(MARCH), None),
        ),
    );
    let port_wrong = save(
        k,
        fact(
            "sess_march",
            WS,
            "Helios gateway listens on 8080",
            "Recorded from a stale runbook.",
            (Some(MARCH), None),
        ),
    );
    let rate_old = save(
        k,
        fact(
            "sess_march",
            WS,
            "Helios rate limiter answers 429 above 50 rps",
            "Temporary launch throttle.",
            (Some(MARCH), Some(JUNE)),
        ),
    );
    // Session 2 (November): the workstream supersedes the pool size and corrects the port.
    let pool64 = save(
        k,
        SaveItemRequest {
            supersedes_id: Some(pool20.clone()),
            ..fact(
                "sess_november",
                WS,
                "Helios pgbouncer pool_size is 64",
                "Raised after the connection storm.",
                (Some(NOV), None),
            )
        },
    );
    let port_fixed = save(
        k,
        SaveItemRequest {
            corrects_id: Some(port_wrong.clone()),
            ..fact(
                "sess_november",
                WS,
                "Helios gateway listens on 8443",
                "Verified against the live listener.",
                (Some(NOV), None),
            )
        },
    );
    for (id, alias) in [
        (&pool20, "<it:pool_size_20@march>"),
        (&port_wrong, "<it:port_8080_wrong>"),
        (&rate_old, "<it:rate_429@march..june>"),
        (&pool64, "<it:pool_size_64@nov>"),
        (&port_fixed, "<it:port_8443_corrected>"),
    ] {
        w.aliases.register(id.as_str(), alias);
    }

    let sorted = |ids: Vec<String>| -> Vec<String> {
        let set: BTreeSet<String> = ids.into_iter().collect();
        set.into_iter().collect()
    };
    let view = |name: &'static str, as_of: Option<i64>, include_historical: bool| {
        let resp = harness
            .search(SearchRequest {
                as_of: as_of.map(EpochMs),
                include_historical,
                ..search_req("Helios")
            })
            .unwrap();
        let listed = k
            .list_items(ListItemsRequest {
                ctx: ws_ctx("sess_reader"),
                scope_chain: ws_chain(),
                kind: None,
                pinned: None,
                cursor: None,
                limit: 500,
                as_of: as_of.map(EpochMs),
                include_historical,
            })
            .unwrap();
        TemporalView {
            view: name,
            search: sorted(w.aliases.aliases_of(hit_ids(&resp))),
            list_items: sorted(
                w.aliases
                    .aliases_of(listed.items.iter().map(|i| i.id.as_str())),
            ),
        }
    };
    let views = vec![
        view("present", None, false),
        view("present+include_historical", None, true),
        view("as_of=2025-03-01T-1ms", Some(MARCH - 1), false),
        view("as_of=2025-04-01", Some(APRIL), false),
        view("as_of=2025-06-01", Some(JUNE), false),
        view("as_of=2025-12-01", Some(DEC), false),
        view("present(again)", None, false),
    ];
    let ids =
        |aliases: &[&str]| -> Vec<String> { aliases.iter().map(|a| (*a).to_owned()).collect() };
    for v in &views {
        assert_eq!(v.search, v.list_items, "{}: search and list agree", v.view);
    }
    // Present truth: successors shadow; the closed window is hidden.
    assert_eq!(
        views[0].search,
        ids(&["<it:pool_size_64@nov>", "<it:port_8443_corrected>"])
    );
    // include_historical drops only the validity cutoff (shadowing still applies).
    assert_eq!(
        views[1].search,
        ids(&[
            "<it:pool_size_64@nov>",
            "<it:port_8443_corrected>",
            "<it:rate_429@march..june>",
        ])
    );
    assert!(views[2].search.is_empty());
    // April: the superseded March fact is historical truth across Scopes (repo fact, workstream
    // successor not yet valid); the corrected port stays hidden (it was never true).
    assert_eq!(
        views[3].search,
        ids(&["<it:pool_size_20@march>", "<it:rate_429@march..june>"])
    );
    assert!(!views[3].search.contains(&"<it:port_8080_wrong>".to_owned()));
    // June is outside the half-open [March, June) window.
    assert_eq!(views[4].search, ids(&["<it:pool_size_20@march>"]));
    assert_eq!(views[5].search, views[0].search);
    // Historical reads never corrupt present-day recall.
    assert_eq!(views[6].search, views[0].search);

    insta::assert_snapshot!("bitemporal_views", w.aliases.redact(&views));
}

// ============================================================================
// 2. Chronological order + query-adaptive MMR over a multi-session timeline (SRC-07)
// ============================================================================

#[derive(Serialize)]
struct TimelineOutcome {
    query: &'static str,
    sort_by: SearchSortOrder,
    mmr_mode: MmrMode,
    limit: usize,
    hits: Vec<(String, i64)>,
    deploy_count: usize,
}

#[test]
fn chronological_auto_mmr_preserves_exact_event_order_and_full_list_counts() {
    let mut w = world();
    let k = &w.kernel;
    let harness = CodingHarness::with_default_policy(k).unwrap();

    // Eight near-duplicate deploy Events, one per Session, ingested out of timeline order.
    let deploy_days: [i64; 8] = [40, 10, 70, 0, 50, 20, 60, 30];
    let mut deploys: Vec<(i64, String)> = Vec::new();
    for (n, day) in deploy_days.iter().enumerate() {
        let at = MARCH + day * DAY_MS;
        let id = ingest(
            k,
            WS,
            "cli",
            &format!("sess_deploy_{n}"),
            at,
            "Helios deploy to production",
            &format!("Helios deploy shipped build {day} to production."),
        );
        w.aliases
            .register(id.as_str(), &format!("<ev:deploy@day{day:02}>"));
        deploys.push((at, id.as_str().to_owned()));
    }
    deploys.sort();
    // Diverse distractors that also mention Helios (what Jaccard MMR would rather surface).
    for (n, (title, body)) in [
        (
            "Helios dashboard palette",
            "Switched charts to the accessible palette.",
        ),
        ("Helios oncall rotation", "Added a weekend secondary."),
        ("Helios billing export", "CSV columns now match finance."),
        ("Helios docs refresh", "Rewrote the onboarding guide."),
    ]
    .into_iter()
    .enumerate()
    {
        let id = ingest(
            k,
            WS,
            "cli",
            &format!("sess_misc_{n}"),
            MARCH + (5 + 10 * i64::try_from(n).unwrap()) * DAY_MS,
            title,
            body,
        );
        w.aliases.register(id.as_str(), &format!("<ev:misc_{n}>"));
    }
    // Unrelated chatter from other Sessions keeps every query term under the `SRC-01` 50%
    // document-frequency drop, as in a real multi-session stream.
    for n in 0..14i64 {
        let id = ingest(
            k,
            WS,
            "cli",
            &format!("sess_chat_{n}"),
            MARCH + (2 + 5 * n) * DAY_MS,
            &format!("Standup note {n}"),
            &format!("Reviewed ticket backlog item {n} with the team."),
        );
        w.aliases
            .register(id.as_str(), &format!("<ev:standup_{n:02}>"));
    }
    let deploy_ids: BTreeSet<&str> = deploys.iter().map(|(_, id)| id.as_str()).collect();

    let run = |query: &'static str, sort_by: SearchSortOrder, mmr_mode: MmrMode| {
        let resp = harness
            .search(SearchRequest {
                sort_by,
                mmr_mode,
                limit: 8,
                expand_links: false,
                ..search_req(query)
            })
            .unwrap();
        TimelineOutcome {
            query,
            sort_by,
            mmr_mode,
            limit: 8,
            deploy_count: resp
                .hits
                .iter()
                .filter(|h| deploy_ids.contains(h.id.as_str()))
                .count(),
            hits: resp
                .hits
                .iter()
                .map(|h| (w.aliases.alias(&h.id), (h.timestamp_ms.0 - MARCH) / DAY_MS))
                .collect(),
        }
    };
    let chrono_auto = run(
        "Helios deploy to production",
        SearchSortOrder::Chronological,
        MmrMode::Auto,
    );
    let chrono_on = run(
        "Helios deploy to production",
        SearchSortOrder::Chronological,
        MmrMode::On,
    );
    let list_auto = run(
        "list all Helios deploy to production",
        SearchSortOrder::Relevance,
        MmrMode::Auto,
    );
    let relevance_on = run(
        "list all Helios deploy to production",
        SearchSortOrder::Relevance,
        MmrMode::On,
    );

    // Chronological + Auto: every deploy, in exact event-time order (no Jaccard suppression).
    let expected: Vec<String> = deploys.iter().map(|(_, id)| w.aliases.alias(id)).collect();
    let got: Vec<String> = chrono_auto.hits.iter().map(|(a, _)| a.clone()).collect();
    assert_eq!(got, expected);
    assert_eq!(chrono_auto.deploy_count, 8);
    // A list/count cue keeps the full count under relevance order too.
    assert_eq!(list_auto.deploy_count, 8);
    // Control: forced diversity trades repeated matches for unrelated diverse Events.
    assert!(
        relevance_on.deploy_count < 8,
        "MmrMode::On must diversify: {:?}",
        relevance_on.hits
    );
    assert!(chrono_on.deploy_count < 8);
    // Chronological output is always time-ordered.
    for outcome in [&chrono_auto, &chrono_on] {
        assert!(outcome.hits.windows(2).all(|p| p[0].1 <= p[1].1));
    }

    // A time window composes with chronological order (`since`/`until` pushed into SQL).
    let windowed = harness
        .search(SearchRequest {
            sort_by: SearchSortOrder::Chronological,
            since: Some(EpochMs(MARCH + 25 * DAY_MS)),
            until: Some(EpochMs(MARCH + 55 * DAY_MS)),
            limit: 25,
            expand_links: false,
            ..search_req("Helios deploy to production")
        })
        .unwrap();
    let window_deploys: Vec<String> = windowed
        .hits
        .iter()
        .filter(|h| deploy_ids.contains(h.id.as_str()))
        .map(|h| w.aliases.alias(&h.id))
        .collect();
    assert_eq!(
        window_deploys,
        [
            "<ev:deploy@day30>",
            "<ev:deploy@day40>",
            "<ev:deploy@day50>"
        ]
    );
    assert!(
        windowed
            .hits
            .windows(2)
            .all(|p| p[0].timestamp_ms <= p[1].timestamp_ms)
    );
    assert!(
        windowed
            .hits
            .iter()
            .all(|h| { (MARCH + 25 * DAY_MS..=MARCH + 55 * DAY_MS).contains(&h.timestamp_ms.0) })
    );

    insta::assert_snapshot!(
        "chronological_timeline",
        w.aliases
            .redact(&vec![chrono_auto, chrono_on, list_auto, relevance_on])
    );
}

// ============================================================================
// 3. Bridge entities, typed Links, 1-hop expansion, stub reranker, exact floor (SRC-05b, SRC-08)
// ============================================================================

#[derive(Serialize)]
struct RankedHit {
    id: String,
    score: f64,
    bm25_norm: f64,
}

#[derive(Serialize)]
struct BridgeOutcome {
    case: &'static str,
    reranked: bool,
    hits: Vec<RankedHit>,
}

fn ranked(aliases: &AliasMap, case: &'static str, resp: &SearchResponse) -> BridgeOutcome {
    BridgeOutcome {
        case,
        reranked: resp.reranked,
        hits: resp
            .hits
            .iter()
            .map(|h| RankedHit {
                id: aliases.alias(&h.id),
                score: round4(h.score),
                bm25_norm: round4(h.bm25_norm),
            })
            .collect(),
    }
}

/// Long bodies bury each identifier (weak BM25, no title match): exactly where a confident
/// semantic-only hit used to displace exact numeric/identifier matches.
const EXACT_ITEMS: [(&str, &str, &str, &str); 3] = [
    (
        "<it:gateway_8443>",
        "Gateway listener notes",
        "The edge gateway terminates TLS for every regional pool and sidecar, then forwards \
         internal traffic that listens on 8443 after the handshake completes.",
        "port 8443",
    ),
    (
        "<it:limiter_429>",
        "Rate limiter notes",
        "The token bucket refills each second for every tenant and route, and the limiter \
         responds with 429 once the bucket drains under sustained bursts.",
        "status 429",
    ),
    (
        "<it:pooler_pool_size>",
        "Pooler sizing notes",
        "Each database keeps a bounded set of server connections behind the pooler, and \
         pool_size stays at 64 per database after the storm review.",
        "pool_size",
    ),
];

#[test]
fn bridge_entities_links_and_reranker_keep_exact_hits_undisplaced() {
    let mut w = world();
    let k = &w.kernel;
    let harness = CodingHarness::with_default_policy(k).unwrap();
    let ws = ws_ctx("sess_curator");

    // Session 1 reports the outage (mentions Project Helios and PgBouncer); session 2 holds the
    // answer and shares only the PgBouncer entity with it; a runbook Item is linked by a typed edge.
    let seed = ingest(
        k,
        WS,
        "cli",
        "sess_incident",
        NOV,
        "Project Helios outage",
        "Project Helios traffic saturated PgBouncer during the launch window.",
    );
    let bridge = ingest(
        k,
        WS,
        "cli",
        "sess_tuning",
        NOV + DAY_MS,
        "Pooler tuning review",
        "PgBouncer max_client_conn raised to 800 after load testing.",
    );
    let unrelated = ingest(
        k,
        WS,
        "cli",
        "sess_lunch",
        NOV + 2 * DAY_MS,
        "Team lunch",
        "Tacos on Friday.",
    );
    let runbook = save(
        k,
        SaveItemRequest {
            kind: "rule".to_owned(),
            body: "Pause traffic and wait for active transactions to finish.".to_owned(),
            tags: String::new(),
            ..item_request(&ws, WS, "Drain connections before pooler restarts")
        },
    );
    for (id, alias) in [
        (seed.as_str(), "<ev:helios_outage>"),
        (bridge.as_str(), "<ev:pgbouncer_tuning>"),
        (unrelated.as_str(), "<ev:lunch>"),
        (runbook.as_str(), "<it:drain_runbook>"),
    ] {
        w.aliases.register(id, alias);
    }

    // Untainted ingest auto-linked both Events to `entity:pgbouncer` (`ING-06`, `SRC-08a`).
    for event in [&seed, &bridge] {
        let mentions: Vec<String> = links_from(k, event.as_str())
            .into_iter()
            .filter(|l| l.rel == "mentions")
            .map(|l| l.dst_id)
            .collect();
        assert!(
            mentions.contains(&"entity:pgbouncer".to_owned()),
            "{mentions:?}"
        );
    }
    assert!(
        links_from(k, seed.as_str())
            .iter()
            .any(|l| l.dst_id == "entity:project_helios")
    );
    // Explicit typed associative edge.
    let typed = upsert(
        k,
        ws.clone(),
        vec![edge(runbook.as_str(), "fixes", seed.as_str())],
    )
    .unwrap();
    assert_eq!(typed.len(), 1);
    assert_eq!(typed[0].trust_tier, TrustTier::Trusted);

    let query = |expand_links: bool| SearchRequest {
        expand_links,
        ..search_req("Helios outage")
    };
    let plain = harness.search(query(false)).unwrap();
    let expanded = harness.search(query(true)).unwrap();
    let reranker = CueReranker::new(&[("max_client_conn", 0.95), ("outage", 0.40)], 0.05);
    let reranked = harness
        .search_with_reranker(query(true), Some(&reranker))
        .unwrap();

    // Without expansion only the lexical seed answers.
    assert_eq!(hit_ids(&plain), vec![seed.as_str()]);
    // 1-hop expansion pulls the entity bridge and the typed neighbor strictly below the seed.
    let expanded_ids: BTreeSet<&str> = hit_ids(&expanded).into_iter().collect();
    assert_eq!(
        expanded_ids,
        BTreeSet::from([seed.as_str(), bridge.as_str(), runbook.as_str()])
    );
    assert_eq!(expanded.hits[0].id, seed.as_str());
    for h in &expanded.hits[1..] {
        assert!(h.score < expanded.hits[0].score, "{h:?}");
        assert_eq!(h.raw_bm25, 0.0);
    }
    assert!(!expanded.reranked);
    // The stub reranker surfaces the bridge-entity answer first.
    assert!(reranked.reranked);
    assert_eq!(reranked.hits[0].id, bridge.as_str());
    assert!(!hit_ids(&reranked).contains(&unrelated.as_str()));

    // SRC-05b: with the reranker off, a confident semantic-only hit never displaces an exact
    // numeric or identifier match (graph expansion on, as in ordinary searches).
    let paraphrase = save(
        k,
        SaveItemRequest {
            tags: String::new(),
            ..item_request(&ws, WS, "Ingress proxy configuration")
        },
    );
    w.aliases
        .register(paraphrase.as_str(), "<it:semantic_only>");
    let mut exact_outcomes = Vec::new();
    for (alias, title, body, probe) in EXACT_ITEMS {
        let id = save(
            k,
            SaveItemRequest {
                body: body.to_owned(),
                tags: String::new(),
                ..item_request(&ws, WS, title)
            },
        );
        w.aliases.register(id.as_str(), alias);
        let hybrid = SearchRequest {
            external_candidates: vec![ExternalCandidate {
                id: paraphrase.as_str().to_owned(),
                rank: 1,
                similarity: 1.0,
            }],
            ..search_req(probe)
        };
        let resp = harness.search(hybrid.clone()).unwrap();
        assert_eq!(
            resp.hits[0].id,
            id.as_str(),
            "{probe}: {:?}",
            hit_ids(&resp)
        );
        assert!(
            hit(&resp, paraphrase.as_str()).score < hit(&resp, id.as_str()).score,
            "{probe}"
        );
        exact_outcomes.push(ranked(&w.aliases, probe_case(probe), &resp));
    }

    let mut outcomes = vec![
        ranked(&w.aliases, "expand_links=false", &plain),
        ranked(&w.aliases, "expand_links=true", &expanded),
        ranked(&w.aliases, "expand_links=true+stub_reranker", &reranked),
    ];
    outcomes.extend(exact_outcomes);
    insta::assert_snapshot!("bridge_and_reranker", w.aliases.redact(&outcomes));
}

fn probe_case(probe: &str) -> &'static str {
    match probe {
        "port 8443" => "exact_floor:port 8443",
        "status 429" => "exact_floor:status 429",
        _ => "exact_floor:pool_size",
    }
}

// ============================================================================
// 4. Opt-in item_utility salience: boost, demotion, decay, Gate + replay (SRC-08b, TRC-02b, TRC-03)
// ============================================================================

#[derive(Serialize)]
struct UtilityRow {
    id: String,
    trust: TrustTier,
    shown: u64,
    cited: u64,
    helped: u64,
    hurt: u64,
}

#[derive(Serialize)]
struct SalienceSample {
    elapsed_days: i64,
    multipliers: BTreeMap<String, f64>,
    ranking_off: Vec<String>,
    ranking_on: Vec<String>,
}

#[derive(Serialize)]
struct SalienceReport {
    counters: Vec<UtilityRow>,
    samples: Vec<SalienceSample>,
    gate_off_emitted: Vec<String>,
    gate_off_candidates: Vec<(String, f64)>,
    gate_on_emitted: Vec<String>,
    gate_on_candidates: Vec<(String, f64)>,
}

#[test]
fn opt_in_utility_salience_boosts_useful_and_demotes_hurt_or_ignored_items_and_decays() {
    let mut w = world();
    let k = &w.kernel;
    let ws = ws_ctx("sess_curator");
    let item = |title: &str, body: &str| SaveItemRequest {
        kind: "rule".to_owned(),
        body: body.to_owned(),
        tags: "helios".to_owned(),
        ..item_request(&ws, WS, title)
    };
    let hurt = save(
        k,
        item(
            "Helios cache eviction jitter",
            "Randomize expiry by ten percent.",
        ),
    );
    let ignored = save(
        k,
        item("Helios cache metrics dashboard", "Chart hit ratios."),
    );
    let neutral = save(
        k,
        item("Helios cache sizing", "Keep the working set in memory."),
    );
    // Same `hurt` outcome through an agent channel: provisional, so demoted harder (`CUR-05`).
    let provisional_ctx = ctx_on_channel(Some("sess_agent"), "mcp-tool", ws_chain());
    let agent_hurt = save(
        k,
        SaveItemRequest {
            approval: None,
            ..SaveItemRequest {
                ctx: provisional_ctx,
                ..item("Helios cache bypass header", "Skip the cache for admins.")
            }
        },
    );
    // Saved last with a longer body: without salience it trails its peers (weaker BM25, larger id).
    let useful = save(
        k,
        item(
            "Helios cache warmup singleflight",
            "Coalesce concurrent fills behind one upstream request per key.",
        ),
    );
    for (id, alias) in [
        (&useful, "<it:useful_singleflight>"),
        (&hurt, "<it:hurt_jitter>"),
        (&ignored, "<it:ignored_dashboard>"),
        (&neutral, "<it:unobserved_sizing>"),
        (&agent_hurt, "<it:provisional_hurt_bypass>"),
    ] {
        w.aliases.register(id.as_str(), alias);
    }

    let plain = CodingHarness::with_default_policy(k).unwrap();
    let salient = CodingHarness::with_default_policy(k)
        .unwrap()
        .with_utility_salience(true)
        .with_salience_config(SalienceConfig::default())
        .unwrap();
    // Invalid configurations are rejected at construction.
    let rejected = CodingHarness::with_default_policy(k)
        .unwrap()
        .with_salience_config(SalienceConfig {
            min_mult: 0.0,
            ..SalienceConfig::default()
        });
    assert!(matches!(rejected, Err(KernelError::InvalidInput(_))));

    // Before any outcome, enabling salience changes no score bit (unobserved = exactly 1.0).
    let probe = || SearchRequest {
        expand_links: false,
        mmr_mode: MmrMode::Off,
        ..search_req("Helios cache")
    };
    assert_eq!(
        fingerprint(&plain.search(probe()).unwrap()),
        fingerprint(&salient.search(probe()).unwrap())
    );

    // Multi-session Gate turns through the default (salience-off) harness feed `item_utility`.
    let mut turn = 0usize;
    let mut fire = |prompt: &str, session: &str, expect: &ItemId| -> TraceId {
        turn += 1;
        k.clock().advance_ms(1_000);
        let resp = gate(&plain, session, prompt, &format!("turn_{turn}"));
        assert!(resp.gate_fired, "{prompt}: {resp:?}");
        assert_eq!(
            resp.emitted_ids,
            vec![expect.as_str().to_owned()],
            "{prompt}"
        );
        resp.trace_id.unwrap()
    };
    for n in 0..3 {
        let trace = fire("singleflight warmup", &format!("sess_dev_{n}"), &useful);
        let receipt = k
            .record_turn_outcome(&trace, &format!("Applied {} as recalled.", useful.as_str()))
            .unwrap();
        assert!(receipt.cited, "{receipt:?}");
        k.record_feedback(&trace, TraceFeedback::Helped).unwrap();
    }
    for (prompt, id) in [("eviction jitter", &hurt), ("bypass header", &agent_hurt)] {
        let trace = fire(prompt, "sess_dev_hurt", id);
        k.record_turn_outcome(&trace, "Ignored the recall entirely.")
            .unwrap();
        k.record_feedback(&trace, TraceFeedback::Hurt).unwrap();
    }
    for n in 0..5 {
        let trace = fire("metrics dashboard", &format!("sess_ops_{n}"), &ignored);
        k.record_turn_outcome(&trace, "Unrelated answer.").unwrap();
    }

    let all = [&useful, &hurt, &ignored, &neutral, &agent_hurt];
    let all_ids: Vec<ItemId> = all.iter().map(|id| (*id).clone()).collect();
    let utilities = k.get_item_utility(&ws, &ws_chain(), &all_ids).unwrap();
    let baseline = plain.search(probe()).unwrap();
    let trust_of = |id: &ItemId| hit(&baseline, id.as_str()).trust_tier;
    assert_eq!(trust_of(&useful), TrustTier::Trusted);
    assert_eq!(trust_of(&agent_hurt), TrustTier::Provisional);
    let counters: Vec<UtilityRow> = all
        .iter()
        .map(|id| {
            let u = &utilities[*id];
            UtilityRow {
                id: w.aliases.alias(id.as_str()),
                trust: trust_of(id),
                shown: u.shown_count,
                cited: u.cited_count,
                helped: u.helped_count,
                hurt: u.hurt_count,
            }
        })
        .collect();
    assert_eq!(
        (
            utilities[&useful].cited_count,
            utilities[&useful].helped_count
        ),
        (3, 3)
    );
    assert_eq!(utilities[&hurt].hurt_count, 1);
    assert_eq!(utilities[&agent_hurt].hurt_count, 1);
    assert_eq!(
        (
            utilities[&ignored].shown_count,
            utilities[&ignored].cited_count
        ),
        (5, 0)
    );

    let config = SalienceConfig::default();
    let mut samples = Vec::new();
    let mut previous: Option<BTreeMap<String, f64>> = None;
    let t0 = k.clock().now_ms().0;
    for elapsed_days in [0, 7, 90, 365] {
        k.clock().set_now_ms(t0 + elapsed_days * DAY_MS);
        let now = k.clock().now_ms();
        let off = plain.search(probe()).unwrap();
        let on = salient.search(probe()).unwrap();
        let mut multipliers = BTreeMap::new();
        let mut raw = BTreeMap::new();
        for id in all {
            let expected = utility_salience_multiplier(&utilities[id], trust_of(id), now, &config);
            // The harness applies exactly the pure multiplier to the Kernel's score.
            assert_eq!(
                hit(&on, id.as_str()).score.to_bits(),
                (hit(&off, id.as_str()).score * expected).to_bits(),
                "{}",
                w.aliases.alias(id.as_str())
            );
            multipliers.insert(w.aliases.alias(id.as_str()), round4(expected));
            raw.insert(w.aliases.alias(id.as_str()), expected);
        }
        let m = |alias: &str| raw[alias];
        assert!(m("<it:useful_singleflight>") > 1.0);
        assert_eq!(m("<it:unobserved_sizing>"), 1.0);
        assert!(m("<it:hurt_jitter>") < 1.0);
        assert!(m("<it:ignored_dashboard>") < 1.0);
        assert!(m("<it:provisional_hurt_bypass>") < m("<it:hurt_jitter>"));
        assert_eq!(on.hits[0].id, useful.as_str());
        if let Some(prev) = &previous {
            // Clean decay: the boost fades and ignore evidence recovers; hurt stays put.
            assert!(m("<it:useful_singleflight>") <= prev["<it:useful_singleflight>"]);
            assert!(m("<it:ignored_dashboard>") >= prev["<it:ignored_dashboard>"]);
            assert_eq!(m("<it:hurt_jitter>"), prev["<it:hurt_jitter>"]);
        }
        // Chronological order is never disturbed by salience.
        let chrono = |h: &CodingHarness<'_, _, _, _>| {
            h.search(SearchRequest {
                sort_by: SearchSortOrder::Chronological,
                ..probe()
            })
            .unwrap()
            .hits
            .into_iter()
            .map(|hit| hit.id)
            .collect::<Vec<_>>()
        };
        assert_eq!(chrono(&plain), chrono(&salient));
        previous = Some(raw);
        samples.push(SalienceSample {
            elapsed_days,
            multipliers,
            ranking_off: w.aliases.aliases_of(hit_ids(&off)),
            ranking_on: w.aliases.aliases_of(hit_ids(&on)),
        });
    }
    assert!(
        samples[0].ranking_off[0] != "<it:useful_singleflight>",
        "the useful Item must not already lead without salience: {:?}",
        samples[0].ranking_off
    );

    // Gate: salience re-ranks candidates before threshold/margin/packing; the trace stores the
    // salient scores, so replay under the same policy reproduces every decision.
    turn += 1;
    let gate_off = gate(
        &plain,
        "sess_final",
        "Helios cache",
        &format!("turn_{turn}"),
    );
    turn += 1;
    let gate_on = gate(
        &salient,
        "sess_final",
        "Helios cache",
        &format!("turn_{turn}"),
    );
    let candidates = |resp: &GateResponse| -> Vec<(String, f64)> {
        k.get_trace(resp.trace_id.as_ref().unwrap())
            .unwrap()
            .gate_payload()
            .unwrap()
            .candidates
            .into_iter()
            .map(|c| (w.aliases.alias(&c.id), round4(c.score)))
            .collect()
    };
    let gate_off_candidates = candidates(&gate_off);
    let gate_on_candidates = candidates(&gate_on);
    assert_eq!(gate_on_candidates[0].0, "<it:useful_singleflight>");
    assert_ne!(gate_off_candidates[0].0, "<it:useful_singleflight>");
    // Both Gates fire on these lexically related candidates; without salience the repeatedly
    // ignored Item leads the card, with it the proven useful Item does.
    assert!(gate_off.gate_fired && gate_on.gate_fired);
    assert_eq!(gate_off.emitted_ids[0], ignored.as_str());
    assert_eq!(gate_on.emitted_ids[0], useful.as_str());

    let replay = salient
        .replay_traces(ReplayRequest::new(50, GatePolicy::default()))
        .unwrap();
    assert!(replay.passed_non_regression, "{replay:?}");
    assert_eq!(replay.helped_lost, 0);
    assert_eq!(replay.unevaluable_traces, 0);
    assert_eq!(replay.baseline_fired, replay.candidate_fired);

    insta::assert_snapshot!(
        "utility_salience",
        w.aliases.redact(&SalienceReport {
            counters,
            samples,
            gate_off_emitted: w
                .aliases
                .aliases_of(gate_off.emitted_ids.iter().map(String::as_str)),
            gate_off_candidates,
            gate_on_emitted: w
                .aliases
                .aliases_of(gate_on.emitted_ids.iter().map(String::as_str)),
            gate_on_candidates,
        })
    );
}
