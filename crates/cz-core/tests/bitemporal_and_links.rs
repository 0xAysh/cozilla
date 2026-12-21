//! `M4b` (schema `v5`): Bi-Temporal Validity on Items (`STO-11`), Scoped `Links` + `scoped_links`
//! (`STO-12`, `SBX-02`), untainted entity-mention extraction (`ING-06`, `SRC-08a`), 1-hop graph
//! expansion (`SRC-08a`), the lexical-exact RRF floor and `RecallReranker` seam (`SRC-05b`,
//! `SRC-08b`), `item_utility` counters (`TRC-02b`), and the `RT-47` red-team matrix.
//!
//! Every test runs through the public `Kernel` interface on a real SQLite WAL store.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

#[path = "support/recall.rs"]
mod recall;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use cz_core::{
    AuthorId, ChannelName, Clock, CommitRecallRequest, EchoMarker, EnsureScopeRequest, EpochMs,
    EventId, ExternalCandidate, FinalizeTurnRequest, ForgetMode, IngestRequest, ItemId,
    ItemUtility, KernelConfig, KernelError, LinkInput, LinkRecord, ListItemsRequest,
    ListLinksRequest, MmrMode, OpTracePayload, QuerySqlRequest, RecallCandidatesRequest,
    RecallReranker, RecordOpTraceRequest, RequestContext, RerankCandidate, RerankScore,
    ResumeTracePayload, SaveItemRequest, ScopeChainRequest, ScopeId, SearchRequest, SearchResponse,
    SearchSortOrder, SessionId, Sha256Hex, TokenCount, TombstoneTarget, TraceFeedback, TraceId,
    TrustTier, UpsertLinksRequest,
};
use cz_testkit::kernel_fixtures::{
    SimKernel, approval, chain, ctx, ctx_on_channel, ensure_scope, item_request, temp_sim_kernel,
};
use recall::payload_from;
use serde_json::{Value, json};
use tempfile::TempDir;

// 2025-03-01, 2025-06-01, 2025-11-01, 2025-12-01 (UTC); the Sim clock starts at 2025-12-06.
const MARCH: i64 = 1_740_787_200_000;
const JUNE: i64 = 1_748_736_000_000;
const NOV: i64 = 1_761_955_200_000;
const DEC: i64 = 1_764_547_200_000;
/// 2026-01-01: after the Sim clock start, so windows ending here are still open "now".
const FUTURE: i64 = 1_767_225_600_000;

const REPO: &str = "repo:pay";
const WS: &str = "ws:feat";
const SIBLING: &str = "ws:alice";

fn kernel() -> (TempDir, SimKernel) {
    kernel_with(|_| {})
}

fn kernel_with(tweak: impl FnOnce(&mut KernelConfig)) -> (TempDir, SimKernel) {
    // The echo marker is vertical-supplied configuration; one is enough to prove link `meta` is
    // echo-stripped like every other write path (`ING-02`).
    let (dir, kernel) = temp_sim_kernel(|path| {
        let mut config = KernelConfig::for_db(path);
        config.echo_markers = vec![EchoMarker::xml_tag("mem-recall").unwrap()];
        tweak(&mut config);
        config
    });
    ensure_scope(&kernel, REPO, None);
    ensure_scope(&kernel, WS, Some(REPO));
    ensure_scope(&kernel, SIBLING, Some(REPO));
    (dir, kernel)
}

fn ws_ctx() -> RequestContext {
    ctx(Some("sess_ws"), chain(WS, &[]))
}

fn ws_chain() -> ScopeChainRequest {
    chain(WS, &[])
}

fn save(kernel: &SimKernel, req: SaveItemRequest) -> ItemId {
    kernel.clock().advance_ms(2);
    kernel.save_item(req).unwrap().item.id
}

fn dated(
    scope: &str,
    title: &str,
    valid_from: Option<i64>,
    valid_to: Option<i64>,
) -> SaveItemRequest {
    SaveItemRequest {
        valid_from: valid_from.map(EpochMs),
        valid_to: valid_to.map(EpochMs),
        tags: "maya".to_owned(),
        ..item_request(&ws_ctx(), scope, title)
    }
}

fn search_req(query: &str) -> SearchRequest {
    SearchRequest {
        ctx: ws_ctx(),
        scope_chain: ws_chain(),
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
        mmr_mode: MmrMode::Off,
        as_of: None,
        include_historical: false,
        expand_links: false,
    }
}

fn hit_ids(resp: &SearchResponse) -> Vec<String> {
    resp.hits.iter().map(|h| h.id.clone()).collect()
}

fn ids_of(kernel: &SimKernel, req: SearchRequest) -> BTreeSet<String> {
    kernel
        .search(req)
        .unwrap()
        .hits
        .into_iter()
        .map(|h| h.id)
        .collect()
}

fn set(ids: &[&ItemId]) -> BTreeSet<String> {
    ids.iter().map(|id| id.as_str().to_owned()).collect()
}

fn list_ids(kernel: &SimKernel, as_of: Option<i64>, include_historical: bool) -> BTreeSet<String> {
    kernel
        .list_items(ListItemsRequest {
            ctx: ws_ctx(),
            scope_chain: ws_chain(),
            kind: None,
            pinned: None,
            cursor: None,
            limit: 500,
            as_of: as_of.map(EpochMs),
            include_historical,
        })
        .unwrap()
        .items
        .into_iter()
        .map(|i| i.id.as_str().to_owned())
        .collect()
}

fn query(
    kernel: &SimKernel,
    sql: &str,
    as_of: Option<i64>,
) -> Result<Vec<Vec<Value>>, KernelError> {
    kernel
        .query_sql(QuerySqlRequest {
            ctx: ws_ctx(),
            scope_chain: ws_chain(),
            sql: sql.to_owned(),
            as_of: as_of.map(EpochMs),
        })
        .map(|r| r.rows)
}

fn query_ids(kernel: &SimKernel, sql: &str, as_of: Option<i64>) -> BTreeSet<String> {
    query(kernel, sql, as_of)
        .unwrap()
        .into_iter()
        .map(|row| row[0].as_str().unwrap().to_owned())
        .collect()
}

// ============================================================================
// STO-11: Bi-Temporal Validity
// ============================================================================

#[test]
fn save_item_rejects_inverted_empty_or_negative_validity_windows_and_writes_nothing() {
    let (_dir, kernel) = kernel();
    for (from, to) in [
        (Some(JUNE), Some(JUNE)),
        (Some(JUNE), Some(MARCH)),
        (Some(-1), None),
        (None, Some(-5)),
    ] {
        let err = kernel
            .save_item(dated(WS, "Maya lives in Brooklyn", from, to))
            .unwrap_err();
        assert!(
            matches!(err, KernelError::InvalidInput(_)),
            "({from:?}, {to:?}) -> {err:?}"
        );
    }
    assert!(list_ids(&kernel, None, true).is_empty());
}

#[test]
fn validity_window_round_trips_through_save_list_and_json() {
    let (_dir, kernel) = kernel();
    let receipt = kernel
        .save_item(dated(WS, "Maya lives in Brooklyn", Some(MARCH), Some(DEC)))
        .unwrap();
    assert_eq!(receipt.item.valid_from, Some(EpochMs(MARCH)));
    assert_eq!(receipt.item.valid_to, Some(EpochMs(DEC)));
    let page = kernel
        .list_items(ListItemsRequest {
            ctx: ws_ctx(),
            scope_chain: ws_chain(),
            kind: None,
            pinned: None,
            cursor: None,
            limit: 10,
            as_of: Some(EpochMs(JUNE)),
            include_historical: false,
        })
        .unwrap();
    assert_eq!(page.items, vec![receipt.item.clone()]);
    let json = serde_json::to_value(&receipt.item).unwrap();
    assert_eq!(json["valid_from"], json!(MARCH));
    assert_eq!(json["valid_to"], json!(DEC));

    // Undated Items keep their pre-`M4b` JSON shape (no validity keys at all).
    let undated = kernel
        .save_item(item_request(&ws_ctx(), WS, "Undated rule"))
        .unwrap()
        .item;
    let json = serde_json::to_value(&undated).unwrap();
    assert!(json.get("valid_from").is_none() && json.get("valid_to").is_none());
}

#[test]
fn expired_closed_windows_are_hidden_by_default_and_visible_via_as_of_or_include_historical() {
    let (_dir, kernel) = kernel();
    let expired = save(
        &kernel,
        dated(WS, "Maya was vegan", Some(MARCH), Some(JUNE)),
    );
    let open_ended = save(&kernel, dated(WS, "Maya likes jazz", Some(MARCH), None));
    let future_end = save(
        &kernel,
        dated(WS, "Maya rents downtown", None, Some(FUTURE)),
    );

    // Default current truth: the closed window is gone everywhere (search, list, SQL).
    let current = set(&[&open_ended, &future_end]);
    assert_eq!(ids_of(&kernel, search_req("Maya")), current);
    assert_eq!(list_ids(&kernel, None, false), current);
    assert_eq!(
        query_ids(&kernel, "SELECT id FROM scoped_items", None),
        current
    );

    // include_historical drops only the validity cutoff.
    let all = set(&[&expired, &open_ended, &future_end]);
    let historical = SearchRequest {
        include_historical: true,
        ..search_req("Maya")
    };
    assert_eq!(ids_of(&kernel, historical), all);
    assert_eq!(list_ids(&kernel, None, true), all);

    // as_of inside the window sees it; as_of == valid_to is outside the half-open window.
    let april = MARCH + 30 * 86_400_000;
    let at = |ts: i64| SearchRequest {
        as_of: Some(EpochMs(ts)),
        ..search_req("Maya")
    };
    assert_eq!(ids_of(&kernel, at(april)), all);
    assert_eq!(ids_of(&kernel, at(JUNE)), set(&[&open_ended, &future_end]));
    assert_eq!(ids_of(&kernel, at(MARCH - 1)), set(&[&future_end]));
    assert_eq!(list_ids(&kernel, Some(april), false), all);
    assert_eq!(
        query_ids(&kernel, "SELECT id FROM scoped_items", Some(april)),
        all
    );

    // Advancing the clock past a window's end retires it from current truth without a write.
    kernel.clock().set_now_ms(FUTURE);
    assert_eq!(list_ids(&kernel, None, false), set(&[&open_ended]));
}

#[test]
fn as_of_supersession_keeps_history_while_correction_always_shadows_across_scopes() {
    let (_dir, kernel) = kernel();
    // Repo-level March fact, superseded in the child workstream from November.
    let march = save(
        &kernel,
        dated(REPO, "Maya lives in Brooklyn", Some(MARCH), None),
    );
    let nov = save(
        &kernel,
        SaveItemRequest {
            supersedes_id: Some(march.clone()),
            ..dated(WS, "Maya moved to SF", Some(NOV), None)
        },
    );
    // A fact that was wrong when recorded, corrected in November.
    let wrong = save(
        &kernel,
        dated(WS, "Maya is allergic to nuts", Some(MARCH), None),
    );
    let fixed = save(
        &kernel,
        SaveItemRequest {
            corrects_id: Some(wrong.clone()),
            ..dated(WS, "Maya is allergic to shellfish", Some(NOV), None)
        },
    );
    // A legacy (undated) Supersession shadows at every as_of.
    let legacy_old = save(&kernel, dated(WS, "Maya drinks tea", None, None));
    let legacy_new = save(
        &kernel,
        SaveItemRequest {
            supersedes_id: Some(legacy_old.clone()),
            ..dated(WS, "Maya drinks coffee", None, None)
        },
    );

    let at = |ts: Option<i64>| SearchRequest {
        as_of: ts.map(EpochMs),
        ..search_req("Maya")
    };
    // Present truth is untouched by the historical machinery.
    assert_eq!(ids_of(&kernel, at(None)), set(&[&nov, &fixed, &legacy_new]));
    // June: the superseded March fact is historical truth again; the correction still hides the
    // wrong fact (it was never true), and the not-yet-valid successors are absent.
    assert_eq!(ids_of(&kernel, at(Some(JUNE))), set(&[&march, &legacy_new]));
    // December: the November successors are valid and shadow.
    assert_eq!(
        ids_of(&kernel, at(Some(DEC))),
        set(&[&nov, &fixed, &legacy_new])
    );
    // A broader ancestor never shadows a narrower child: from the repo's own chain the November
    // workstream successor is invisible, so the March fact is current there.
    let repo_ids: BTreeSet<String> = kernel
        .search(SearchRequest {
            ctx: ctx(Some("sess_repo"), chain(REPO, &[])),
            scope_chain: chain(REPO, &[]),
            ..search_req("Maya")
        })
        .unwrap()
        .hits
        .into_iter()
        .map(|h| h.id)
        .collect();
    assert_eq!(repo_ids, set(&[&march]));
}

#[test]
fn search_rejects_negative_as_of_before_any_read() {
    let (_dir, kernel) = kernel();
    for err in [
        kernel
            .search(SearchRequest {
                as_of: Some(EpochMs(-1)),
                ..search_req("Maya")
            })
            .unwrap_err(),
        query(&kernel, "SELECT 1", Some(-1)).unwrap_err(),
    ] {
        assert!(matches!(err, KernelError::InvalidInput(_)), "{err:?}");
    }
}

#[test]
fn time_window_and_chronological_order_use_the_validity_window_for_dated_items() {
    // Both lexical paths (scope-local `SRC-06` and global FTS5 `bm25()`) and the external path.
    for scope_local_idf in [true, false] {
        let (_dir, kernel) =
            kernel_with(|config| config.scoring_profile.use_scope_local_idf = scope_local_idf);
        // Saved "now" (December) but valid from March: dated by its validity, not its write time.
        let dated_item = save(
            &kernel,
            dated(WS, "Maya joined the choir", Some(MARCH), Some(NOV)),
        );
        let undated = save(&kernel, dated(WS, "Maya joined the gym", None, None));

        // `include_historical` keeps the (already closed) dated window visible: only the
        // time-window mapping is under test here.
        let window = |query: &str, since: i64, until: i64| SearchRequest {
            since: Some(EpochMs(since)),
            until: Some(EpochMs(until)),
            include_historical: true,
            ..search_req(query)
        };
        // April..May overlaps [March, November); the undated Item was written in December.
        let april = MARCH + 30 * 86_400_000;
        let dec_window = (DEC, DEC + 30 * 86_400_000);
        assert_eq!(
            ids_of(&kernel, window("Maya joined", april, JUNE)),
            set(&[&dated_item]),
            "scope_local_idf={scope_local_idf}"
        );
        // A window after the validity end excludes it; the undated Item matches by updated_at.
        assert_eq!(
            ids_of(&kernel, window("Maya joined", dec_window.0, dec_window.1)),
            set(&[&undated])
        );
        // The external revalidation path applies the same mapping.
        let external = |since: i64, until: i64| SearchRequest {
            external_candidates: vec![semantic(dated_item.as_str(), 1, 0.9)],
            ..window("singing hobby", since, until)
        };
        assert_eq!(ids_of(&kernel, external(april, JUNE)), set(&[&dated_item]));
        assert!(ids_of(&kernel, external(dec_window.0, dec_window.1)).is_empty());

        // Chronological order sorts by COALESCE(valid_from, updated_at).
        let resp = kernel
            .search(SearchRequest {
                sort_by: SearchSortOrder::Chronological,
                include_historical: true,
                ..search_req("Maya joined")
            })
            .unwrap();
        assert_eq!(
            hit_ids(&resp),
            vec![dated_item.as_str().to_owned(), undated.as_str().to_owned()]
        );
        assert_eq!(resp.hits[0].timestamp_ms, EpochMs(MARCH));
    }
}

#[test]
fn writer_revalidation_matches_the_default_view_once_a_window_closes() {
    let (_dir, kernel) = kernel();
    let soon = DEC + 10 * 86_400_000;
    let item = save(&kernel, dated(WS, "Maya visits Lisbon", None, Some(soon)));
    let resume = |kernel: &SimKernel| {
        kernel.record_op_trace(RecordOpTraceRequest {
            ctx: ws_ctx(),
            scope_chain: ws_chain(),
            latency_ms: 1.0,
            model_id: None,
            payload: OpTracePayload::Resume(ResumeTracePayload {
                checkpoint_id: None,
                emitted_ids: vec![item.as_str().to_owned()],
                token_count: 10,
                has_workspace_snapshot: false,
            }),
        })
    };
    resume(&kernel).unwrap();
    kernel.clock().set_now_ms(soon);
    assert!(matches!(resume(&kernel), Err(KernelError::Conflict(_))));
}

// ============================================================================
// STO-12: Scoped Links, scoped_links, SBX-02, ING-06 auto-links, forget / purge / GC
// ============================================================================

fn ingest_on(
    kernel: &SimKernel,
    scope: &str,
    channel: &str,
    session: Option<&str>,
    fields: [&str; 4],
) -> EventId {
    kernel.clock().advance_ms(2);
    let [entities, title, body, raw] = fields;
    kernel
        .ingest(vec![IngestRequest {
            scope: ScopeId::parse(scope).unwrap(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse(channel).unwrap(),
            event_time: kernel.clock().now_ms(),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: session.map(|s| SessionId::parse(s).unwrap()),
            bound_session_id: None,
            external_ref: None,
            entities: entities.to_owned(),
            title: title.to_owned(),
            body: body.to_owned(),
            raw: raw.to_owned(),
            kind: "note".to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap()
        .remove(0)
        .event_id
        .unwrap()
}

fn edge(src: &str, rel: &str, dst: &str) -> LinkInput {
    LinkInput {
        src_id: src.to_owned(),
        rel: rel.to_owned(),
        dst_id: dst.to_owned(),
        weight: 1.0,
        meta: json!({}),
    }
}

fn upsert_as(
    kernel: &SimKernel,
    ctx: RequestContext,
    scope: &str,
    links: Vec<LinkInput>,
) -> Result<Vec<LinkRecord>, KernelError> {
    kernel.clock().advance_ms(2);
    kernel.upsert_links(UpsertLinksRequest {
        ctx,
        scope_id: ScopeId::parse(scope).unwrap(),
        links,
    })
}

fn upsert(kernel: &SimKernel, scope: &str, links: Vec<LinkInput>) -> Vec<LinkRecord> {
    upsert_as(kernel, ws_ctx(), scope, links).unwrap()
}

fn links_req(src: Option<&str>) -> ListLinksRequest {
    ListLinksRequest {
        ctx: ws_ctx(),
        scope_chain: ws_chain(),
        src_id: src.map(str::to_owned),
        dst_id: None,
        rel: None,
        limit: 200,
        as_of: None,
        include_historical: false,
    }
}

fn visible_links(kernel: &SimKernel, req: ListLinksRequest) -> Vec<(String, String, String)> {
    kernel
        .list_links(req)
        .unwrap()
        .into_iter()
        .map(|l| (l.src_id, l.rel, l.dst_id))
        .collect()
}

fn store(kernel: &SimKernel) -> rusqlite::Connection {
    rusqlite::Connection::open(&kernel.config().db_path).unwrap()
}

fn raw_count(kernel: &SimKernel, sql: &str, id: &str) -> i64 {
    store(kernel).query_row(sql, [id], |r| r.get(0)).unwrap()
}

fn total_links(kernel: &SimKernel) -> i64 {
    store(kernel)
        .query_row("SELECT COUNT(*) FROM links", [], |r| r.get(0))
        .unwrap()
}

#[test]
fn upsert_links_validates_every_edge_before_writing_anything() {
    let (_dir, kernel) = kernel();
    let good = edge("entity:a", "about", "entity:b");
    let mut cases: Vec<Vec<LinkInput>> = vec![
        vec![good.clone(); 65],
        vec![edge("entity:a", "", "entity:b")],
        vec![edge("entity:a", "Mentions", "entity:b")],
        vec![edge("entity:a", "depends on", "entity:b")],
        vec![edge("entity:a", &"r".repeat(65), "entity:b")],
        vec![edge("", "about", "entity:b")],
        vec![edge(" entity:a", "about", "entity:b")],
        vec![edge("entity:a", "about", "entity:\u{7}b")],
        vec![edge(
            "entity:a",
            "about",
            &format!("entity:{}", "x".repeat(250)),
        )],
        vec![edge("it_not_a_ulid", "about", "entity:b")],
        vec![edge("entity:a", "about", "ev_0000")],
        vec![edge("opaque_endpoint", "about", "entity:b")],
        vec![edge("entity:", "about", "entity:b")],
        vec![edge("entity:has space", "about", "entity:b")],
        vec![LinkInput {
            meta: json!([1, 2]),
            ..good.clone()
        }],
        vec![LinkInput {
            meta: json!({ "blob": "x".repeat(5_000) }),
            ..good.clone()
        }],
    ];
    for weight in [0.0, -1.0, 1000.5, f64::NAN, f64::INFINITY] {
        cases.push(vec![
            good.clone(),
            LinkInput {
                weight,
                ..good.clone()
            },
        ]);
    }
    for links in cases {
        let err = upsert_as(&kernel, ws_ctx(), WS, links).unwrap_err();
        assert!(matches!(err, KernelError::InvalidInput(_)), "{err:?}");
    }
    assert_eq!(total_links(&kernel), 0);
    // Boundary values are accepted.
    upsert(
        &kernel,
        WS,
        vec![
            LinkInput {
                weight: 1000.0,
                ..edge("entity:a", &"r".repeat(64), "entity:b")
            },
            edge(
                "entity:a",
                "a:b_c-0",
                &format!("entity:{}", "x".repeat(249)),
            ),
        ],
    );
    assert_eq!(total_links(&kernel), 2);
}

#[test]
fn upsert_links_refuses_tainted_writers_and_foreign_scopes_with_zero_rows() {
    let (_dir, kernel) = kernel();
    let links = vec![edge("entity:a", "about", "entity:b")];
    // Tainted channel.
    let web = ctx_on_channel(Some("sess_web_links"), "web", chain(WS, &[]));
    let err = upsert_as(&kernel, web, WS, links.clone()).unwrap_err();
    assert!(matches!(err, KernelError::PrivilegeViolation(_)), "{err:?}");
    // Tainted Session on a trusted channel.
    kernel
        .mark_session_tainted(
            &SessionId::parse("sess_ws").unwrap(),
            &ScopeId::parse(WS).unwrap(),
            &AuthorId::parse("alice:human").unwrap(),
            "read untrusted README",
        )
        .unwrap();
    let err = upsert_as(&kernel, ws_ctx(), WS, links.clone()).unwrap_err();
    assert!(matches!(err, KernelError::PrivilegeViolation(_)), "{err:?}");
    // A Scope outside the binding (sibling workstream).
    let clean = ctx(Some("sess_clean"), chain(WS, &[]));
    let err = upsert_as(&kernel, clean, SIBLING, links).unwrap_err();
    assert!(matches!(err, KernelError::PrivilegeViolation(_)), "{err:?}");
    assert_eq!(total_links(&kernel), 0);
}

#[test]
fn upsert_is_idempotent_sanitizes_meta_and_never_downgrades_trusted_links() {
    let (_dir, kernel) = kernel();
    let secret = "sk-ant-abcdefghijklmnopqrstuvwxyz0123456789";
    let first = upsert(
        &kernel,
        WS,
        vec![LinkInput {
            weight: 2.0,
            meta: json!({ "note": format!("key {secret} <mem-recall>echo</mem-recall> kept") }),
            ..edge("entity:helios", "depends_on", "entity:pgbouncer")
        }],
    )
    .remove(0);
    assert_eq!(first.trust_tier, TrustTier::Trusted);
    let note = first.meta["note"].as_str().unwrap();
    assert!(
        !note.contains(secret) && note.contains("[REDACTED:TOKEN]"),
        "{note}"
    );
    assert!(
        !note.contains("mem-recall") && note.ends_with("kept"),
        "{note}"
    );

    // A provisional writer cannot touch the trusted edge.
    let agent = ctx_on_channel(Some("sess_agent"), "mcp-tool", chain(WS, &[]));
    let same = upsert_as(
        &kernel,
        agent.clone(),
        WS,
        vec![LinkInput {
            weight: 9.0,
            ..edge("entity:helios", "depends_on", "entity:pgbouncer")
        }],
    )
    .unwrap()
    .remove(0);
    assert_eq!(same, first);
    // The trusted writer refreshes weight/meta in place (same id, same created_at).
    let refreshed = upsert(
        &kernel,
        WS,
        vec![LinkInput {
            weight: 3.0,
            ..edge("entity:helios", "depends_on", "entity:pgbouncer")
        }],
    )
    .remove(0);
    assert_eq!(
        (refreshed.id.clone(), refreshed.created_at, refreshed.weight),
        (first.id.clone(), first.created_at, 3.0)
    );
    assert_eq!(refreshed.meta, json!({}));
    // A provisional-only edge is upgraded (never downgraded) by a trusted re-assertion.
    let prov = upsert_as(
        &kernel,
        agent,
        WS,
        vec![edge("entity:x", "about", "entity:y")],
    )
    .unwrap()
    .remove(0);
    assert_eq!(prov.trust_tier, TrustTier::Provisional);
    let promoted = upsert(&kernel, WS, vec![edge("entity:x", "about", "entity:y")]).remove(0);
    assert_eq!(
        (promoted.id, promoted.trust_tier),
        (prov.id, TrustTier::Trusted)
    );
    assert_eq!(total_links(&kernel), 2);
}

#[test]
fn scoped_links_enforce_endpoint_visibility_tombstones_taint_and_trust_preserving_cow() {
    let (_dir, kernel) = kernel();
    let visible = save(&kernel, item_request(&ws_ctx(), WS, "Helios rule"));
    let quarantined = kernel
        .save_item(SaveItemRequest {
            pinned: true,
            approval: None,
            ..item_request(&ws_ctx(), WS, "Pinned without approval")
        })
        .unwrap()
        .item
        .id;
    let sibling = save(
        &kernel,
        item_request(&ctx(None, chain(SIBLING, &[])), SIBLING, "Alice private"),
    );
    let forgotten = save(&kernel, item_request(&ws_ctx(), WS, "Soon forgotten"));
    let superseded = save(&kernel, item_request(&ws_ctx(), WS, "Old fact"));
    save(
        &kernel,
        SaveItemRequest {
            supersedes_id: Some(superseded.clone()),
            ..item_request(&ws_ctx(), WS, "New fact")
        },
    );
    let expired = save(&kernel, dated(WS, "Expired fact", Some(MARCH), Some(JUNE)));
    let tainted_ev = ingest_on(&kernel, WS, "web", None, ["", "Fetched page", "body", ""]);
    let nonexistent = "it_01ZZZZZZZZZZZZZZZZZZZZZZZZ";
    kernel
        .forget(
            TombstoneTarget::Item(forgotten.clone()),
            ForgetMode::Hide,
            "test",
            approval(),
        )
        .unwrap();

    let targets = [
        visible.as_str(),
        quarantined.as_str(),
        sibling.as_str(),
        forgotten.as_str(),
        superseded.as_str(),
        expired.as_str(),
        tainted_ev.as_str(),
        nonexistent,
    ];
    let links: Vec<LinkInput> = targets
        .iter()
        .map(|t| edge("entity:helios", "about", t))
        .chain(targets.iter().map(|t| edge(t, "mentions", "entity:helios")))
        .collect();
    upsert(&kernel, WS, links);
    let hidden_link = upsert(
        &kernel,
        WS,
        vec![edge("entity:helios", "about", "entity:gone")],
    );
    kernel
        .forget(
            TombstoneTarget::Link(hidden_link[0].id.clone()),
            ForgetMode::Hide,
            "test",
            approval(),
        )
        .unwrap();
    // A tainted edge can only exist through a direct write; the view must still drop it.
    store(&kernel)
        .execute(
            "INSERT INTO links(id, scope_id, src_id, rel, dst_id, trust_tier, created_at)
             VALUES ('lk_01ZZZZZZZZZZZZZZZZZZZZZZZZ', ?1, 'entity:helios', 'about',
                     'entity:poison', 'tainted', 1)",
            [WS],
        )
        .unwrap();

    // Only the visible Item's edges survive; every invisible endpoint is dropped identically to a
    // nonexistent ID (zero existence oracle, RT-47).
    let expected = vec![
        (
            "entity:helios".to_owned(),
            "about".to_owned(),
            visible.as_str().to_owned(),
        ),
        (
            visible.as_str().to_owned(),
            "mentions".to_owned(),
            "entity:helios".to_owned(),
        ),
    ];
    let mut got = visible_links(&kernel, links_req(None));
    got.sort();
    let mut want = expected.clone();
    want.sort();
    assert_eq!(got, want);
    let via_sql: Vec<Vec<Value>> = query(
        &kernel,
        "SELECT src_id, rel, dst_id FROM scoped_links ORDER BY src_id, dst_id",
        None,
    )
    .unwrap();
    assert_eq!(via_sql.len(), 2);

    // Bi-Temporal: the expired Item's edges come back historically.
    let historical = visible_links(
        &kernel,
        ListLinksRequest {
            include_historical: true,
            ..links_req(None)
        },
    );
    assert_eq!(historical.len(), 4);
    let at_april = visible_links(
        &kernel,
        ListLinksRequest {
            as_of: Some(EpochMs(MARCH + 30 * 86_400_000)),
            ..links_req(None)
        },
    );
    assert_eq!(at_april.len(), 4);

    // Trust-preserving CoW shadowing of duplicate (src, rel, dst) across Scope depths.
    let agent_ws = ctx_on_channel(Some("sess_agent"), "mcp-tool", chain(WS, &[]));
    let repo_ctx = ctx(Some("sess_repo"), chain(REPO, &[]));
    upsert_as(
        &kernel,
        repo_ctx.clone(),
        REPO,
        vec![edge("entity:cow", "about", "entity:t")],
    )
    .unwrap();
    upsert_as(
        &kernel,
        agent_ws,
        WS,
        vec![edge("entity:cow", "about", "entity:t")],
    )
    .unwrap();
    let cow = |kernel: &SimKernel| {
        kernel
            .list_links(ListLinksRequest {
                src_id: Some("entity:cow".to_owned()),
                ..links_req(None)
            })
            .unwrap()
            .into_iter()
            .map(|l| (l.scope_id.as_str().to_owned(), l.trust_tier))
            .collect::<Vec<_>>()
    };
    // A provisional child edge never shadows the trusted ancestor edge.
    assert_eq!(
        cow(&kernel),
        vec![
            (WS.to_owned(), TrustTier::Provisional),
            (REPO.to_owned(), TrustTier::Trusted)
        ]
    );
    // A trusted child edge does.
    upsert(&kernel, WS, vec![edge("entity:cow", "about", "entity:t")]);
    assert_eq!(cow(&kernel), vec![(WS.to_owned(), TrustTier::Trusted)]);
}

#[test]
fn list_links_filters_and_limits() {
    let (_dir, kernel) = kernel();
    upsert(
        &kernel,
        WS,
        vec![
            edge("entity:a", "about", "entity:b"),
            edge("entity:a", "fixes", "entity:c"),
            edge("entity:d", "about", "entity:b"),
        ],
    );
    let by = |src: Option<&str>, dst: Option<&str>, rel: Option<&str>| {
        visible_links(
            &kernel,
            ListLinksRequest {
                src_id: src.map(str::to_owned),
                dst_id: dst.map(str::to_owned),
                rel: rel.map(str::to_owned),
                ..links_req(None)
            },
        )
        .len()
    };
    assert_eq!(by(Some("entity:a"), None, None), 2);
    assert_eq!(by(None, Some("entity:b"), None), 2);
    assert_eq!(by(Some("entity:a"), None, Some("about")), 1);
    assert_eq!(by(None, None, Some("depends_on")), 0);
    for limit in [0, 201] {
        let err = kernel
            .list_links(ListLinksRequest {
                limit,
                ..links_req(None)
            })
            .unwrap_err();
        assert!(matches!(err, KernelError::InvalidInput(_)));
    }
    let one = kernel
        .list_links(ListLinksRequest {
            limit: 1,
            ..links_req(None)
        })
        .unwrap();
    assert_eq!(one.len(), 1);
    // A wider chain than the binding is a privilege violation even with no rows.
    let err = kernel
        .list_links(ListLinksRequest {
            scope_chain: chain(WS, &[SIBLING]),
            ..links_req(None)
        })
        .unwrap_err();
    assert!(matches!(err, KernelError::PrivilegeViolation(_)), "{err:?}");
}

#[test]
fn memory_query_exposes_scoped_links_but_denies_base_tables_masquerades_and_item_utility() {
    let (_dir, kernel) = kernel();
    upsert(&kernel, WS, vec![edge("entity:a", "about", "entity:b")]);
    let rows = query(
        &kernel,
        "SELECT src_id, rel, dst_id, scope_depth FROM scoped_links",
        None,
    )
    .unwrap();
    assert_eq!(
        rows,
        vec![vec![
            json!("entity:a"),
            json!("about"),
            json!("entity:b"),
            json!(0)
        ]]
    );
    // Joining the scoped views together is allowed.
    let joined = query(
        &kernel,
        "SELECT COUNT(*) FROM scoped_links l LEFT JOIN scoped_items i ON i.id = l.dst_id",
        None,
    )
    .unwrap();
    assert_eq!(joined, vec![vec![json!(1)]]);
    for denied in [
        "SELECT * FROM links",
        "SELECT * FROM item_utility",
        "SELECT * FROM main.links",
        "WITH scoped_links AS (SELECT * FROM links) SELECT * FROM scoped_links",
        "WITH scoped_items AS (SELECT * FROM item_utility) SELECT * FROM scoped_items",
        "SELECT (SELECT COUNT(*) FROM item_utility) FROM scoped_links",
        "SELECT * FROM scoped_links WHERE id IN (SELECT target_id FROM tombstones)",
        "SELECT name FROM sqlite_master WHERE name LIKE '_cz_lk_%'",
    ] {
        let err = query(&kernel, denied, None).unwrap_err();
        assert!(
            matches!(err, KernelError::SandboxDenied(_)),
            "{denied}: {err:?}"
        );
    }
}

#[test]
fn forget_link_hides_previews_and_purge_scrubs_it_idempotently() {
    let (_dir, kernel) = kernel();
    let link = upsert(
        &kernel,
        WS,
        vec![edge("entity:secret", "about", "entity:plan")],
    )
    .remove(0);
    let target = TombstoneTarget::Link(link.id.clone());
    let preview = kernel.inspect_forget_target(&target).unwrap();
    assert_eq!(
        (
            preview.kind.as_str(),
            preview.title.as_str(),
            preview.already_tombstoned
        ),
        ("about", "entity:secret -> entity:plan", false)
    );
    assert_eq!(TombstoneTarget::parse(link.id.as_str()).unwrap(), target);

    kernel
        .forget(target.clone(), ForgetMode::Hide, "hide", approval())
        .unwrap();
    assert!(visible_links(&kernel, links_req(None)).is_empty());
    let preview = kernel.inspect_forget_target(&target).unwrap();
    assert_eq!(preview.title, "[withheld]");

    for _ in 0..2 {
        let rec = kernel
            .forget(target.clone(), ForgetMode::Purge, "purge", approval())
            .unwrap();
        assert!(rec.purge_audit_event_id.is_some());
    }
    let scrubbed: (String, String, String, String) = store(&kernel)
        .query_row(
            "SELECT src_id, rel, dst_id, meta_json FROM links WHERE id = ?1",
            [link.id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        scrubbed,
        (
            String::new(),
            "-".to_owned(),
            String::new(),
            "{}".to_owned()
        )
    );

    let missing = TombstoneTarget::parse("lk_01ZZZZZZZZZZZZZZZZZZZZZZZZ").unwrap();
    for err in [
        kernel.inspect_forget_target(&missing).unwrap_err(),
        kernel
            .forget(missing, ForgetMode::Hide, "x", approval())
            .unwrap_err(),
    ] {
        assert!(matches!(err, KernelError::LinkNotFound(_)), "{err:?}");
        assert_eq!(
            (err.wire_code(), err.http_status(), err.cli_exit_code()),
            ("ERR_NOT_FOUND", 404, 4)
        );
    }
}

#[test]
fn purging_an_event_or_item_deletes_every_incident_link() {
    let (_dir, kernel) = kernel();
    let ev = ingest_on(
        &kernel,
        WS,
        "cli",
        None,
        ["", "Project Helios outage", "PgBouncer pool exhausted", ""],
    );
    let item = save(&kernel, item_request(&ws_ctx(), WS, "Helios runbook"));
    upsert(
        &kernel,
        WS,
        vec![
            edge(ev.as_str(), "about", item.as_str()),
            edge(item.as_str(), "fixes", "entity:pgbouncer"),
        ],
    );
    let incident = "SELECT COUNT(*) FROM links WHERE src_id = ?1 OR dst_id = ?1";
    assert!(raw_count(&kernel, incident, ev.as_str()) >= 3);
    // Hide only filters through the views; the edges stay until purge.
    kernel
        .forget(
            TombstoneTarget::Event(ev.clone()),
            ForgetMode::Hide,
            "h",
            approval(),
        )
        .unwrap();
    assert!(raw_count(&kernel, incident, ev.as_str()) >= 3);
    assert!(
        visible_links(&kernel, links_req(None))
            .iter()
            .all(|(s, _, d)| s != ev.as_str() && d != ev.as_str())
    );
    kernel
        .forget(
            TombstoneTarget::Event(ev.clone()),
            ForgetMode::Purge,
            "p",
            approval(),
        )
        .unwrap();
    assert_eq!(raw_count(&kernel, incident, ev.as_str()), 0);
    kernel
        .forget(
            TombstoneTarget::Item(item.clone()),
            ForgetMode::Purge,
            "p",
            approval(),
        )
        .unwrap();
    assert_eq!(raw_count(&kernel, incident, item.as_str()), 0);
    assert_eq!(total_links(&kernel), 0);
}

#[test]
fn gc_tombstones_ephemeral_links_and_keeps_the_referenced_scope_row() {
    let (_dir, kernel) = kernel();
    let scratch = ScopeId::parse("run:scratch").unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scratch.clone(),
            parent_id: Some(ScopeId::parse(WS).unwrap()),
            ephemeral: true,
            protected: false,
        })
        .unwrap();
    let run_ctx = ctx(Some("sess_run"), chain("run:scratch", &[]));
    let link = upsert_as(
        &kernel,
        run_ctx,
        "run:scratch",
        vec![edge("entity:a", "about", "entity:b")],
    )
    .unwrap()
    .remove(0);
    kernel.clock().advance_ms(10);
    let report = kernel.gc_ephemeral_scopes(kernel.clock().now_ms()).unwrap();
    assert_eq!(report.scopes_collected, vec![scratch]);
    let reason: String = store(&kernel)
        .query_row(
            "SELECT reason FROM tombstones WHERE target_id = ?1",
            [link.id.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(reason, "ephemeral_scope_gc");
    // The link row still FK-references the scope, so the scope row is kept (`STO-07` step 3).
    assert_eq!(
        raw_count(
            &kernel,
            "SELECT COUNT(*) FROM scopes WHERE id = ?1",
            "run:scratch"
        ),
        1
    );
    assert_eq!(kernel.doctor().unwrap().foreign_key_violations, 0);
}

#[test]
fn untainted_ingest_auto_links_entity_mentions_and_tainted_ingest_never_does() {
    let (_dir, kernel) = kernel();
    let ev = ingest_on(
        &kernel,
        WS,
        "cli",
        None,
        [
            "",
            "Project Helios connection storm",
            "Since 2025-03 Project Helios routes through PgBouncer; see src/db/pool.rs.",
            "raw-only RawOnlySymbol never_linked_token",
        ],
    );
    let mut mentions = kernel.list_links(links_req(Some(ev.as_str()))).unwrap();
    mentions.sort_by(|a, b| a.dst_id.cmp(&b.dst_id));
    let dsts: Vec<&str> = mentions.iter().map(|l| l.dst_id.as_str()).collect();
    assert_eq!(
        dsts,
        [
            "entity:2025-03",
            "entity:pgbouncer",
            "entity:project_helios",
            "entity:src/db/pool.rs"
        ]
    );
    assert!(mentions.iter().all(|l| l.rel == "mentions"
        && l.weight == 1.0
        && l.trust_tier == TrustTier::Trusted
        && l.meta == json!({})));
    // Deterministic IDs: a mention edge never draws from the shared Entropy stream.
    assert!(mentions.iter().all(|l| l.id.as_str().starts_with("lk_")));

    // Provisional channel → provisional edges.
    let agent_ev = ingest_on(
        &kernel,
        WS,
        "mcp-tool",
        None,
        ["", "PgBouncer tuning", "", ""],
    );
    let agent = kernel
        .list_links(links_req(Some(agent_ev.as_str())))
        .unwrap();
    assert_eq!(agent.len(), 1);
    assert_eq!(agent[0].trust_tier, TrustTier::Provisional);

    // Tainted channel, and contagious Session Taint on a trusted channel: zero rows written.
    let web_ev = ingest_on(
        &kernel,
        WS,
        "web",
        Some("sess_reader"),
        ["", "Project Helios leak", "PgBouncer exploit", ""],
    );
    let contagious = ingest_on(
        &kernel,
        WS,
        "cli",
        Some("sess_reader"),
        ["", "Project Helios follow-up", "PgBouncer again", ""],
    );
    for id in [&web_ev, &contagious] {
        assert_eq!(
            raw_count(
                &kernel,
                "SELECT COUNT(*) FROM links WHERE src_id = ?1",
                id.as_str()
            ),
            0
        );
    }

    // At most 16 keys per Event.
    let body: String = (0..40).map(|i| format!("mod_{i:02}.rs ")).collect();
    let big = ingest_on(&kernel, WS, "cli", None, ["", "", &body, ""]);
    assert_eq!(
        raw_count(
            &kernel,
            "SELECT COUNT(*) FROM links WHERE src_id = ?1",
            big.as_str()
        ),
        16
    );
}

// ============================================================================
// SRC-08a: 1-hop scoped_links graph expansion
// ============================================================================

fn note(kernel: &SimKernel, scope: &str, title: &str, body: &str) -> EventId {
    ingest_on(kernel, scope, "cli", None, ["", title, body, ""])
}

fn graph_search(query: &str, expand: bool) -> SearchRequest {
    SearchRequest {
        expand_links: expand,
        ..search_req(query)
    }
}

/// `(id, score bits, bm25_norm bits)` for exact response comparison.
fn fingerprint(resp: &SearchResponse) -> (Vec<(String, u64, u64)>, usize) {
    (
        resp.hits
            .iter()
            .map(|h| (h.id.clone(), h.score.to_bits(), h.bm25_norm.to_bits()))
            .collect(),
        resp.total_candidates,
    )
}

#[test]
fn expansion_pulls_entity_bridge_and_direct_neighbors_below_the_exact_seed() {
    let (_dir, kernel) = kernel();
    let seed = note(
        &kernel,
        WS,
        "Project Helios connection storm",
        "Helios exhausted max_client_conn on PgBouncer during the deploy.",
    );
    let bridge = note(
        &kernel,
        WS,
        "Pool sizing decision",
        "We raised default_pool_size on PgBouncer to 64.",
    );
    let runbook = save(
        &kernel,
        item_request(&ws_ctx(), WS, "Restart the pooler gracefully"),
    );
    upsert(
        &kernel,
        WS,
        vec![edge(seed.as_str(), "fixes", runbook.as_str())],
    );

    let plain = kernel.search(graph_search("storm", false)).unwrap();
    assert_eq!(hit_ids(&plain), vec![seed.as_str().to_owned()]);

    let expanded = kernel.search(graph_search("storm", true)).unwrap();
    let ids: BTreeSet<String> = hit_ids(&expanded).into_iter().collect();
    let want: BTreeSet<String> = [seed.as_str(), bridge.as_str(), runbook.as_str()]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(ids, want);
    assert_eq!(expanded.hits[0].id, seed.as_str());
    let seed_hit = &expanded.hits[0];
    for hit in &expanded.hits[1..] {
        assert!(hit.score < seed_hit.score, "{hit:?}");
        assert!(hit.bm25_norm <= 0.5 * seed_hit.bm25_norm + 1e-12, "{hit:?}");
        assert_eq!(hit.raw_bm25, 0.0);
    }
    // Direct edges carry more of the seed's relevance than two-edge entity bridges.
    let norm = |id: &str| expanded.hits.iter().find(|h| h.id == id).unwrap().bm25_norm;
    assert!(norm(runbook.as_str()) > norm(bridge.as_str()));

    // Every request filter applies to graph neighbors too.
    let items_only = kernel
        .search(SearchRequest {
            include_events: false,
            ..graph_search("Restart pooler", true)
        })
        .unwrap();
    assert_eq!(hit_ids(&items_only), vec![runbook.as_str().to_owned()]);
    let events_only = kernel
        .search(SearchRequest {
            include_items: false,
            ..graph_search("storm", true)
        })
        .unwrap();
    assert!(!hit_ids(&events_only).contains(&runbook.as_str().to_owned()));
    let decisions_only = kernel
        .search(SearchRequest {
            kind: Some("decision".to_owned()),
            ..graph_search("storm", true)
        })
        .unwrap();
    assert!(decisions_only.hits.is_empty());
}

#[test]
fn expansion_never_traverses_into_invisible_targets_and_leaks_nothing() {
    let (_dir, kernel) = kernel();
    let seed = note(&kernel, WS, "Project Helios storm", "PgBouncer saturated.");
    let baseline = kernel.search(graph_search("storm", true)).unwrap();
    assert_eq!(hit_ids(&baseline), vec![seed.as_str().to_owned()]);

    // Sibling-Scope, quarantined, tombstoned, superseded, expired, tainted, and nonexistent
    // targets, reachable both directly and through the shared `entity:pgbouncer` bridge.
    note(
        &kernel,
        SIBLING,
        "Alice private",
        "Alice tuned PgBouncer for her branch.",
    );
    let sibling_item = save(
        &kernel,
        item_request(&ctx(None, chain(SIBLING, &[])), SIBLING, "Alice notes"),
    );
    let quarantined = kernel
        .save_item(SaveItemRequest {
            pinned: true,
            approval: None,
            ..item_request(&ws_ctx(), WS, "Unapproved pin")
        })
        .unwrap()
        .item
        .id;
    let hidden = note(&kernel, WS, "Hidden note", "PgBouncer secret workaround.");
    kernel
        .forget(
            TombstoneTarget::Event(hidden),
            ForgetMode::Hide,
            "h",
            approval(),
        )
        .unwrap();
    let old = save(&kernel, item_request(&ws_ctx(), WS, "Old pooler setting"));
    save(
        &kernel,
        SaveItemRequest {
            supersedes_id: Some(old.clone()),
            ..item_request(&ws_ctx(), WS, "Unrelated successor")
        },
    );
    let expired = save(
        &kernel,
        dated(WS, "Expired pooler fact", Some(MARCH), Some(JUNE)),
    );
    let tainted = ingest_on(
        &kernel,
        WS,
        "web",
        None,
        ["", "Fetched", "PgBouncer exploit", ""],
    );
    store(&kernel)
        .execute(
            "INSERT INTO links(id, scope_id, src_id, rel, dst_id, trust_tier, created_at)
             VALUES ('lk_01ZZZZZZZZZZZZZZZZZZZZZZZY', ?1, ?2, 'mentions', 'entity:pgbouncer',
                     'trusted', 1)",
            [WS, tainted.as_str()],
        )
        .unwrap();
    let targets = [
        sibling_item.as_str(),
        quarantined.as_str(),
        old.as_str(),
        expired.as_str(),
        tainted.as_str(),
        "it_01ZZZZZZZZZZZZZZZZZZZZZZZZ",
        "ev_01ZZZZZZZZZZZZZZZZZZZZZZZZ",
    ];
    upsert(
        &kernel,
        WS,
        targets
            .iter()
            .map(|t| edge(seed.as_str(), "about", t))
            .collect(),
    );

    // Byte-identical to the response without any of those edges (zero existence oracle, RT-47).
    let after = kernel.search(graph_search("storm", true)).unwrap();
    assert_eq!(fingerprint(&after), fingerprint(&baseline));
}

#[test]
fn expansion_gathers_at_most_24_neighbors_deterministically() {
    let (_dir, kernel) = kernel();
    let seed = note(&kernel, WS, "Hub outage report", "The JWKS cache failed.");
    for i in 0..30 {
        note(
            &kernel,
            WS,
            &format!("Follow-up {i}"),
            "JWKS rotation note.",
        );
    }
    let first = kernel.search(graph_search("outage", true)).unwrap();
    assert_eq!(first.total_candidates, 1 + 24);
    assert_eq!(first.hits.len(), 25);
    assert_eq!(first.hits[0].id, seed.as_str());
    let again = kernel.search(graph_search("outage", true)).unwrap();
    assert_eq!(fingerprint(&again), fingerprint(&first));
}

// ============================================================================
// SRC-05b lexical-exact floor and SRC-08b RecallReranker seam
// ============================================================================

/// Deterministic offline stub reranker: fixed relevance per ID, recording what it was offered.
struct StubReranker {
    scores: Vec<(String, f64)>,
    offered: Mutex<Vec<RerankCandidate>>,
}

impl StubReranker {
    fn new(scores: &[(&str, f64)]) -> Self {
        Self {
            scores: scores
                .iter()
                .map(|(id, r)| ((*id).to_owned(), *r))
                .collect(),
            offered: Mutex::new(Vec::new()),
        }
    }

    fn offered_ids(&self) -> BTreeSet<String> {
        self.offered
            .lock()
            .unwrap()
            .iter()
            .map(|c| c.id.clone())
            .collect()
    }
}

impl RecallReranker for StubReranker {
    fn rerank(
        &self,
        _query: &str,
        candidates: &[RerankCandidate],
    ) -> Result<Vec<RerankScore>, KernelError> {
        *self.offered.lock().unwrap() = candidates.to_vec();
        Ok(self
            .scores
            .iter()
            .map(|(id, relevance)| RerankScore {
                id: id.clone(),
                relevance: *relevance,
            })
            .collect())
    }
}

fn semantic(id: &str, rank: u32, similarity: f64) -> ExternalCandidate {
    ExternalCandidate {
        id: id.to_owned(),
        rank,
        similarity,
    }
}

#[test]
fn lexical_exact_floor_keeps_numeric_and_code_hits_above_semantic_only_hits() {
    let (_dir, kernel) = kernel();
    // The identifiers sit deep in long bodies (weak BM25, no title boost): exactly the case where
    // a confident semantic-only hit used to displace them (the ATM-Bench `number` dilution).
    let exact = save(
        &kernel,
        SaveItemRequest {
            body: "The edge gateway terminates TLS for every regional pool and sidecar, then \
                   forwards internal traffic that listens on 8443 after the handshake completes."
                .to_owned(),
            ..item_request(&ws_ctx(), WS, "Gateway listener notes")
        },
    );
    let code = save(
        &kernel,
        SaveItemRequest {
            body: "Calling verifySession after the refresh token already expired throws a \
                   stale-claims error deep inside the middleware path for every tenant."
                .to_owned(),
            ..item_request(&ws_ctx(), WS, "Session middleware notes")
        },
    );
    let paraphrase = save(
        &kernel,
        item_request(&ws_ctx(), WS, "Ingress proxy configuration"),
    );
    let hybrid = |query: &str| SearchRequest {
        external_candidates: vec![semantic(paraphrase.as_str(), 1, 1.0)],
        ..search_req(query)
    };

    for (query, lexical) in [("port 8443", &exact), ("verifySession expiry", &code)] {
        let resp = kernel.search(hybrid(query)).unwrap();
        let ids = hit_ids(&resp);
        assert_eq!(ids[0], lexical.as_str(), "{query}: {ids:?}");
        let score = |id: &ItemId| {
            resp.hits
                .iter()
                .find(|h| h.id == id.as_str())
                .unwrap()
                .score
        };
        assert!(score(&paraphrase) < score(lexical), "{query}");

        // Empty / degraded reranker (`reranked == false`) MUST preserve the exact-identifier floor
        // (`SRC-05b`, `CON-06`: semantic-only hits never displace exact matches on fallback).
        let empty_stub = StubReranker::new(&[]);
        let fallback = kernel
            .search_with_reranker(hybrid(query), Some(&empty_stub))
            .unwrap();
        assert!(
            !fallback.reranked,
            "an empty reranker answer degrades cleanly"
        );
        assert_eq!(fallback.hits[0].id, lexical.as_str(), "{query}");

        // Only when the reranker actually scores candidates (`reranked == true`) may it promote
        // the paraphrase above the exact-identifier hit.
        let active_stub =
            StubReranker::new(&[(paraphrase.as_str(), 0.99), (lexical.as_str(), 0.10)]);
        let reranked = kernel
            .search_with_reranker(hybrid(query), Some(&active_stub))
            .unwrap();
        assert!(reranked.reranked);
        assert_eq!(reranked.hits[0].id, paraphrase.as_str(), "{query}");
    }

    // A paraphrase query with no code or numeric token keeps the exact SRC-05 formula.
    let resp = kernel.search(hybrid("gateway listening")).unwrap();
    let hit = resp
        .hits
        .iter()
        .find(|h| h.id == paraphrase.as_str())
        .unwrap();
    let sem_norm = (1.0 / 61.0) / (2.0 / 61.0) * 0.65 + 0.35 * 1.0;
    let expected =
        (0.60 * sem_norm + hit.entity_boost + hit.scope_bonus + hit.kind_bonus) * hit.trust_mult;
    assert_eq!(hit.score.to_bits(), expected.to_bits());
    assert_eq!(resp.hits[0].id, paraphrase.as_str());
}

#[test]
fn reranker_sees_only_revalidated_candidates_and_unknown_ids_change_nothing() {
    let (_dir, kernel) = kernel();
    let a = save(&kernel, item_request(&ws_ctx(), WS, "Helios cache warmup"));
    let b = save(
        &kernel,
        item_request(&ws_ctx(), WS, "Helios cache eviction"),
    );
    let sibling = save(
        &kernel,
        item_request(
            &ctx(None, chain(SIBLING, &[])),
            SIBLING,
            "Helios cache secret",
        ),
    );
    let quarantined = kernel
        .save_item(SaveItemRequest {
            pinned: true,
            approval: None,
            ..item_request(&ws_ctx(), WS, "Helios cache pin")
        })
        .unwrap()
        .item
        .id;
    let req = || SearchRequest {
        external_candidates: vec![
            semantic(sibling.as_str(), 1, 0.99),
            semantic(quarantined.as_str(), 2, 0.99),
        ],
        ..search_req("Helios cache")
    };

    let clean = StubReranker::new(&[(b.as_str(), 0.9), (a.as_str(), 0.1)]);
    let resp = kernel.search_with_reranker(req(), Some(&clean)).unwrap();
    assert!(resp.reranked);
    assert_eq!(
        clean.offered_ids(),
        [a.as_str(), b.as_str()].map(str::to_owned).into()
    );
    assert_eq!(
        hit_ids(&resp),
        vec![b.as_str().to_owned(), a.as_str().to_owned()]
    );
    let top = &resp.hits[0];
    assert_eq!(
        top.score.to_bits(),
        ((0.9 + top.scope_bonus + top.kind_bonus) * top.trust_mult).to_bits()
    );
    assert_eq!(
        serde_json::to_value(&resp).unwrap()["reranked"],
        json!(true)
    );

    // Scoring invisible, quarantined, or nonexistent IDs is ignored without any signal.
    let hostile = StubReranker::new(&[
        (sibling.as_str(), 1.0),
        (quarantined.as_str(), 1.0),
        ("it_01ZZZZZZZZZZZZZZZZZZZZZZZZ", f64::NAN),
        ("not-an-id", 7.0),
        (b.as_str(), 0.9),
        (a.as_str(), 0.1),
    ]);
    let probed = kernel.search_with_reranker(req(), Some(&hostile)).unwrap();
    assert_eq!(fingerprint(&probed), fingerprint(&resp));
    assert!(probed.reranked);

    // Without a reranker nothing is reranked and the flag stays off the wire.
    let plain = kernel.search(req()).unwrap();
    assert!(!plain.reranked);
    assert!(
        serde_json::to_value(&plain)
            .unwrap()
            .get("reranked")
            .is_none()
    );
}

#[test]
fn reranker_out_of_range_relevance_for_an_offered_candidate_is_invalid_input() {
    let (_dir, kernel) = kernel();
    let a = save(&kernel, item_request(&ws_ctx(), WS, "Helios cache warmup"));
    for bad in [-0.01, 1.01, f64::NAN, f64::INFINITY] {
        let stub = StubReranker::new(&[(a.as_str(), bad)]);
        let err = kernel
            .search_with_reranker(search_req("Helios"), Some(&stub))
            .unwrap_err();
        assert!(
            matches!(err, KernelError::InvalidInput(_)),
            "{bad}: {err:?}"
        );
    }
    let dup = StubReranker::new(&[(a.as_str(), 0.2), (a.as_str(), 0.3)]);
    let err = kernel
        .search_with_reranker(search_req("Helios"), Some(&dup))
        .unwrap_err();
    assert!(matches!(err, KernelError::InvalidInput(_)), "{err:?}");
}

#[test]
fn reranker_sees_at_most_80_candidates_before_mmr_and_limit() {
    let (_dir, kernel) = kernel();
    let mut items = Vec::new();
    for i in 0..70 {
        items.push(save(
            &kernel,
            item_request(&ws_ctx(), WS, &format!("Widget note {i}")),
        ));
        note(&kernel, WS, &format!("Widget event {i}"), "widget");
    }
    let stub = StubReranker::new(&[(items[0].as_str(), 1.0)]);
    let resp = kernel
        .search_with_reranker(
            SearchRequest {
                // Semantic-only items beyond the lexical `LIMIT 40` grow the pool past 80.
                external_candidates: items
                    .iter()
                    .take(60)
                    .enumerate()
                    .map(|(i, id)| semantic(id.as_str(), u32::try_from(i).unwrap() + 1, 0.9))
                    .collect(),
                mmr_mode: MmrMode::On,
                expand_links: false,
                ..search_req("widget")
            },
            Some(&stub),
        )
        .unwrap();
    assert!(resp.total_candidates > 80, "{}", resp.total_candidates);
    assert_eq!(stub.offered.lock().unwrap().len(), 80);
    assert_eq!(resp.hits.len(), 25);
    assert!(resp.reranked);
}

// ============================================================================
// TRC-02b: item_utility counters
// ============================================================================

/// Commit one Gate turn over the current candidates of `query`, emitting `emit`.
fn gate_commit(kernel: &SimKernel, query: &str, emit: &[&str]) -> TraceId {
    let resp = kernel
        .retrieve_recall_candidates(RecallCandidatesRequest {
            ctx: ws_ctx(),
            scope_chain: ws_chain(),
            query: query.to_owned(),
            kind: None,
            include_events: true,
            include_items: true,
            compact: true,
            exclude_caller_session_events: false,
            exclude_pinned_items: false,
            limit: 10,
            external_candidates: Vec::new(),
        })
        .unwrap();
    kernel.clock().advance_ms(2);
    kernel
        .commit_recall(CommitRecallRequest {
            ctx: ws_ctx(),
            scope_chain: ws_chain(),
            zone1_update: None,
            rendered_pin_ids: Vec::new(),
            zone1_hash: Sha256Hex::from_digest([7; 32]),
            candidates_payload: payload_from(&resp),
            emitted_ids: emit.iter().map(|id| (*id).to_owned()).collect(),
            referenced_source_ids: Vec::new(),
            exclude_caller_session_events: false,
            exclude_pinned_items: false,
            gate_fired: !emit.is_empty(),
            injected_tokens: TokenCount(if emit.is_empty() { 0 } else { 30 }),
            turn_id: None,
            turn_cursor: None,
            start_us: kernel.clock().monotonic_us(),
        })
        .unwrap()
        .trace_id
}

fn utility(kernel: &SimKernel, ids: &[&ItemId]) -> BTreeMap<ItemId, ItemUtility> {
    let ids: Vec<ItemId> = ids.iter().map(|id| (*id).clone()).collect();
    kernel
        .get_item_utility(&ws_ctx(), &ws_chain(), &ids)
        .unwrap()
}

fn counters(kernel: &SimKernel, id: &ItemId) -> (u64, u64, u64, u64) {
    let u = &utility(kernel, &[id])[id];
    (u.shown_count, u.cited_count, u.helped_count, u.hurt_count)
}

#[test]
fn commit_recall_counts_shown_items_atomically_with_the_gate_trace() {
    let (_dir, kernel) = kernel();
    let a = save(&kernel, item_request(&ws_ctx(), WS, "Helios pool rule"));
    let ev = note(&kernel, WS, "Helios pool event", "pool");
    assert_eq!(counters(&kernel, &a), (0, 0, 0, 0));
    assert_eq!(utility(&kernel, &[&a])[&a].last_shown_at, None);

    gate_commit(&kernel, "Helios pool", &[a.as_str(), ev.as_str()]);
    let first_at = kernel.clock().now_ms();
    gate_commit(&kernel, "Helios pool", &[a.as_str()]);
    gate_commit(&kernel, "Helios pool", &[]);
    let u = &utility(&kernel, &[&a])[&a];
    assert_eq!((u.shown_count, u.cited_count), (2, 0));
    assert!(u.last_shown_at > Some(first_at));
    // Events never get a utility row.
    assert_eq!(
        raw_count(
            &kernel,
            "SELECT COUNT(*) FROM item_utility WHERE item_id = ?1",
            ev.as_str()
        ),
        0
    );
}

#[test]
fn citations_count_once_per_trace_and_follow_re_evaluation() {
    let (_dir, kernel) = kernel();
    let a = save(&kernel, item_request(&ws_ctx(), WS, "Helios pool rule"));
    let b = save(&kernel, item_request(&ws_ctx(), WS, "Helios pool sizing"));
    let trace = kernel.search(search_req("Helios pool")).unwrap().trace_id;
    let cite_a = format!("Per {} we cap the pool.", a.as_str());
    kernel.record_turn_outcome(&trace, &cite_a).unwrap();
    let cited_at = kernel.clock().now_ms();
    kernel.clock().advance_ms(5);
    kernel.record_turn_outcome(&trace, &cite_a).unwrap();
    assert_eq!(counters(&kernel, &a), (0, 1, 0, 0));
    assert_eq!(utility(&kernel, &[&a])[&a].last_useful_at, Some(cited_at));
    assert_eq!(counters(&kernel, &b), (0, 0, 0, 0));

    // Re-evaluating with different text moves the credit instead of accumulating it.
    kernel
        .record_turn_outcome(&trace, &format!("Actually {} applies.", b.as_str()))
        .unwrap();
    assert_eq!(counters(&kernel, &a), (0, 0, 0, 0));
    assert_eq!(counters(&kernel, &b), (0, 1, 0, 0));

    // finalize_turn runs the same in-transaction path for the Session's Gate turn.
    let gate = gate_commit(&kernel, "Helios pool", &[a.as_str()]);
    let receipt = kernel
        .finalize_turn(FinalizeTurnRequest {
            session_id: SessionId::parse("sess_ws").unwrap(),
            turn_id: None,
            assistant_text: cite_a.clone(),
            observed_model: None,
        })
        .unwrap();
    assert_eq!(receipt.evaluated_trace_ids, vec![gate]);
    assert_eq!(counters(&kernel, &a), (1, 1, 0, 0));
}

#[test]
fn feedback_is_transactional_idempotent_and_switches_cleanly() {
    let (_dir, kernel) = kernel();
    let a = save(&kernel, item_request(&ws_ctx(), WS, "Helios pool rule"));
    let b = save(&kernel, item_request(&ws_ctx(), WS, "Helios pool sizing"));
    // Emitted-only trace: feedback credits the emitted Items.
    let shown = gate_commit(&kernel, "Helios pool", &[a.as_str(), b.as_str()]);
    kernel
        .record_feedback(&shown, TraceFeedback::Helped)
        .unwrap();
    let helped_at = kernel.clock().now_ms();
    kernel.clock().advance_ms(5);
    kernel
        .record_feedback(&shown, TraceFeedback::Helped)
        .unwrap();
    assert_eq!(counters(&kernel, &a), (1, 0, 1, 0));
    assert_eq!(counters(&kernel, &b), (1, 0, 1, 0));
    assert_eq!(utility(&kernel, &[&a])[&a].last_useful_at, Some(helped_at));
    kernel.record_feedback(&shown, TraceFeedback::Hurt).unwrap();
    assert_eq!(counters(&kernel, &a), (1, 0, 0, 1));
    kernel.record_feedback(&shown, TraceFeedback::Hurt).unwrap();
    assert_eq!(counters(&kernel, &b), (1, 0, 0, 1));

    // A trace with citations credits only the cited Items.
    let cited = gate_commit(&kernel, "Helios pool", &[a.as_str(), b.as_str()]);
    kernel
        .record_turn_outcome(&cited, &format!("{} fixed it", b.as_str()))
        .unwrap();
    kernel
        .record_feedback(&cited, TraceFeedback::Helped)
        .unwrap();
    assert_eq!(counters(&kernel, &a), (2, 0, 0, 1));
    assert_eq!(counters(&kernel, &b), (2, 1, 1, 1));

    let missing = TraceId::parse("tr_01ZZZZZZZZZZZZZZZZZZZZZZZZ").unwrap();
    let err = kernel
        .record_feedback(&missing, TraceFeedback::Helped)
        .unwrap_err();
    assert!(matches!(err, KernelError::TraceNotFound(_)));
}

#[test]
fn get_item_utility_is_scoped_bounded_and_leaks_no_existence() {
    let (_dir, kernel) = kernel();
    let visible = save(&kernel, item_request(&ws_ctx(), WS, "Helios pool rule"));
    let sibling = save(
        &kernel,
        item_request(
            &ctx(None, chain(SIBLING, &[])),
            SIBLING,
            "Helios pool private",
        ),
    );
    let quarantined = kernel
        .save_item(SaveItemRequest {
            pinned: true,
            approval: None,
            ..item_request(&ws_ctx(), WS, "Helios pool pin")
        })
        .unwrap()
        .item
        .id;
    let expired = save(
        &kernel,
        dated(WS, "Helios pool expired", Some(MARCH), Some(JUNE)),
    );
    let missing = ItemId::parse("it_01ZZZZZZZZZZZZZZZZZZZZZZZZ").unwrap();
    // Give every real Item a utility row first, so omission cannot be explained by "no row".
    store(&kernel)
        .execute(
            "INSERT INTO item_utility(item_id, shown_count) SELECT id, 3 FROM items",
            [],
        )
        .unwrap();

    let got = utility(
        &kernel,
        &[
            &visible,
            &sibling,
            &quarantined,
            &expired,
            &missing,
            &visible,
        ],
    );
    assert_eq!(got.keys().collect::<Vec<_>>(), vec![&visible]);
    assert_eq!(got[&visible].shown_count, 3);

    let too_many: Vec<ItemId> = (0..501).map(|_| visible.clone()).collect();
    let err = kernel
        .get_item_utility(&ws_ctx(), &ws_chain(), &too_many)
        .unwrap_err();
    assert!(matches!(err, KernelError::InvalidInput(_)));
    let err = kernel
        .get_item_utility(&ws_ctx(), &chain(WS, &[SIBLING]), &[])
        .unwrap_err();
    assert!(matches!(err, KernelError::PrivilegeViolation(_)), "{err:?}");
}

#[test]
fn purge_deletes_item_utility_and_forgotten_items_are_never_recounted() {
    let (_dir, kernel) = kernel();
    let a = save(&kernel, item_request(&ws_ctx(), WS, "Helios pool rule"));
    let b = save(&kernel, item_request(&ws_ctx(), WS, "Helios pool sizing"));
    let trace = gate_commit(&kernel, "Helios pool", &[a.as_str(), b.as_str()]);
    let row = "SELECT COUNT(*) FROM item_utility WHERE item_id = ?1";
    assert_eq!(raw_count(&kernel, row, a.as_str()), 1);

    // Hide keeps the counters but the scoped read omits them.
    kernel
        .forget(
            TombstoneTarget::Item(b.clone()),
            ForgetMode::Hide,
            "h",
            approval(),
        )
        .unwrap();
    assert_eq!(raw_count(&kernel, row, b.as_str()), 1);
    assert!(utility(&kernel, &[&b]).is_empty());

    // Purge deletes the row explicitly (the lineage row stays, so no cascade fires).
    kernel
        .forget(
            TombstoneTarget::Item(a.clone()),
            ForgetMode::Purge,
            "p",
            approval(),
        )
        .unwrap();
    assert_eq!(raw_count(&kernel, row, a.as_str()), 0);
    // Later outcomes on the old trace can never resurrect it.
    kernel
        .record_turn_outcome(&trace, &format!("{} and {}", a.as_str(), b.as_str()))
        .unwrap();
    kernel
        .record_feedback(&trace, TraceFeedback::Helped)
        .unwrap();
    assert_eq!(raw_count(&kernel, row, a.as_str()), 0);
}

#[test]
fn graph_neighbors_never_outrank_the_weakest_exact_lexical_hit() {
    // Coding-style Item bonus, so a trusted primary-Scope Item neighbor scores high.
    let (_dir, kernel) = temp_sim_kernel(|path| {
        let mut config = KernelConfig::for_db(path);
        config.scoring_profile.item_base_bonus = 0.10;
        config
    });
    ensure_scope(&kernel, REPO, None);
    ensure_scope(&kernel, WS, Some(REPO));
    ensure_scope(&kernel, "user:alice", None);
    let wide = || ctx(Some("sess_ws"), chain(WS, &["user:alice"]));
    // A weak exact hit: provisional, in an extra root two Scopes away, the term once in a body.
    let weak = ingest_on(
        &kernel,
        "user:alice",
        "mcp-tool",
        None,
        [
            "",
            "Misc notes",
            "routine notes that mention zebracorn once",
            "",
        ],
    );
    for i in 0..60 {
        note(
            &kernel,
            WS,
            &format!("Filler {i}"),
            "unrelated platform chatter",
        );
    }
    // A dense, semantically confirmed seed linked straight to a trusted primary-Scope runbook.
    let seed = note(&kernel, WS, "zebracorn zebracorn", "zebracorn zebracorn");
    let runbook = save(&kernel, item_request(&wide(), WS, "Restart the gateway"));
    upsert_as(
        &kernel,
        wide(),
        WS,
        vec![edge(seed.as_str(), "fixes", runbook.as_str())],
    )
    .unwrap();

    let resp = kernel
        .search(SearchRequest {
            ctx: wide(),
            scope_chain: chain(WS, &["user:alice"]),
            external_candidates: vec![semantic(seed.as_str(), 1, 1.0)],
            ..graph_search("zebracorn", true)
        })
        .unwrap();
    let hit = |id: &str| resp.hits.iter().find(|h| h.id == id).unwrap().clone();
    let (weak, seed, runbook) = (
        hit(weak.as_str()),
        hit(seed.as_str()),
        hit(runbook.as_str()),
    );
    assert!(weak.has_exact_entity_hit && seed.has_exact_entity_hit);
    // Uncapped, graph relevance would lift the runbook past the weak exact hit...
    let uncapped =
        (0.60 * runbook.bm25_norm + runbook.scope_bonus + runbook.kind_bonus) * runbook.trust_mult;
    assert!(uncapped > weak.score, "fixture must exercise the cap");
    // ...but it stays strictly below every exact lexical hit.
    assert!(runbook.score < weak.score && weak.score < seed.score);
    assert_eq!(runbook.score, weak.score.next_down());
}

#[test]
fn feedback_then_citation_then_feedback_switch_reconciles_utility_without_leaking() {
    let (_dir, kernel) = kernel();
    let item_a = save(
        &kernel,
        item_request(&ws_ctx(), WS, "Helios alpha rate limit rule"),
    );
    let item_b = save(
        &kernel,
        item_request(&ws_ctx(), WS, "Helios beta pool sizing rule"),
    );

    let tid = gate_commit(&kernel, "Helios rule", &[item_a.as_str(), item_b.as_str()]);

    // 1. Feedback before any citation credits both emitted items A and B.
    kernel.record_feedback(&tid, TraceFeedback::Helped).unwrap();
    assert_eq!(counters(&kernel, &item_a), (1, 0, 1, 0));
    assert_eq!(counters(&kernel, &item_b), (1, 0, 1, 0));

    // 2. Turn outcome later cites ONLY item A: existing Helped feedback moves off B onto A only.
    kernel
        .record_turn_outcome(&tid, &format!("Applied {}", item_a.as_str()))
        .unwrap();
    assert_eq!(counters(&kernel, &item_a), (1, 1, 1, 0));
    assert_eq!(
        counters(&kernel, &item_b),
        (1, 0, 0, 0),
        "uncited B must release prior emitted-level helped_count"
    );

    // 3. Switching feedback to Hurt moves A from helped->hurt and leaves B at 0/0.
    kernel.record_feedback(&tid, TraceFeedback::Hurt).unwrap();
    assert_eq!(counters(&kernel, &item_a), (1, 1, 0, 1));
    assert_eq!(counters(&kernel, &item_b), (1, 0, 0, 0));
}

#[test]
fn purging_sole_cited_item_clears_trace_feedback_so_other_items_keep_their_credits() {
    let (_dir, kernel) = kernel();
    let item_a = save(&kernel, item_request(&ws_ctx(), WS, "Helios purge target"));
    let item_b = save(&kernel, item_request(&ws_ctx(), WS, "Helios bystander"));

    // Separate trace T2 gives bystander B a genuine Helped credit.
    let t2 = gate_commit(&kernel, "Helios bystander", &[item_b.as_str()]);
    kernel.record_feedback(&t2, TraceFeedback::Helped).unwrap();
    assert_eq!(counters(&kernel, &item_b), (1, 0, 1, 0));

    // Trace T1 emits [A, B], cites ONLY A, and gets Helped feedback (credited to A only).
    let t1 = gate_commit(&kernel, "Helios", &[item_a.as_str(), item_b.as_str()]);
    kernel
        .record_turn_outcome(&t1, &format!("Used {}", item_a.as_str()))
        .unwrap();
    kernel.record_feedback(&t1, TraceFeedback::Helped).unwrap();
    assert_eq!(counters(&kernel, &item_a), (1, 1, 1, 0));
    assert_eq!(counters(&kernel, &item_b), (2, 0, 1, 0));

    // Purge A: T1's sole cited item is scrubbed and T1's feedback clears so switching T1's
    // feedback later cannot steal T2's Helped credit from bystander B.
    kernel
        .forget(
            TombstoneTarget::Item(item_a),
            ForgetMode::Purge,
            "purge sole cited",
            approval(),
        )
        .unwrap();
    kernel.record_feedback(&t1, TraceFeedback::Hurt).unwrap();
    assert_eq!(
        counters(&kernel, &item_b),
        (2, 0, 1, 1),
        "B must retain its genuine Helped credit from T2 and never have it decremented by T1"
    );
}

#[test]
fn reranker_fallback_preserves_exact_hit_even_when_sharing_root_id_with_semantic_hit() {
    let (_dir, kernel) = kernel();
    let shared_root = "root_shared_exact_fallback".to_owned();
    let mut exact_req = item_request(&ws_ctx(), WS, "Runbook for ERR_4092_CONN_RESET mitigation");
    exact_req.root_id = Some(shared_root.clone());
    exact_req.body = "Handle ERR_4092_CONN_RESET by resetting pool.".to_owned();
    let exact_id = save(&kernel, exact_req);

    // Semantic-only sibling sharing the SAME `root_id` with zero lexical overlap for the code token.
    let mut sem_req = item_request(&ws_ctx(), WS, "General resilience summary");
    sem_req.root_id = Some(shared_root);
    sem_req.body = "Abstract overview with no identifier tokens.".to_owned();
    let sem_id = save(&kernel, sem_req);

    let req = SearchRequest {
        external_candidates: vec![ExternalCandidate {
            id: sem_id.as_str().to_owned(),
            rank: 1,
            similarity: 0.99,
        }],
        ..search_req("ERR_4092_CONN_RESET")
    };
    let no_reranker = kernel.search(req.clone()).unwrap();
    assert_eq!(no_reranker.hits[0].id, exact_id.as_str());

    // A configured reranker that returns empty scores (`reranked == false`) must fall back to the
    // exact same pre-dedup lexical-exact floor so Origin Root dedup keeps `exact_id`, not `sem_id`.
    let empty_reranker = StubReranker::new(&[]);
    let fallback = kernel
        .search_with_reranker(req, Some(&empty_reranker))
        .unwrap();
    assert!(!fallback.reranked);
    assert_eq!(fallback.hits[0].id, exact_id.as_str());
    assert_eq!(fallback.total_candidates, no_reranker.total_candidates);
}
