//! `RT-41` — bounded scoped reads (`list_events`, `get_events`, `list_items`, `scope_stats`,
//! `citation_counts_for_items`) against a real SQLite WAL store (`PRV-06`, `CON-06`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use cz_core::{
    AuthorId, ChannelName, EnsureScopeRequest, EpochMs, EventCursor, EventId, EventRecord,
    ForgetMode, GetEventsRequest, HumanApproval, IngestRequest, ItemCursor, ItemId, Kernel,
    KernelConfig, KernelError, ListEventsRequest, ListItemsRequest, RequestContext,
    SaveItemRequest, ScopeChainRequest, ScopeId, SessionId, TombstoneTarget, TrustTier,
};
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use rusqlite::{Connection, params};
use serde_json::json;
use tempfile::TempDir;

type SimKernel = Kernel<SimClock, SimWorkspaceFs, SimEntropy>;

const NOW_MS: i64 = 1_765_000_000_000;
const DAY_MS: i64 = 86_400_000;

fn scope(s: &str) -> ScopeId {
    ScopeId::parse(s).unwrap()
}

fn chain(primary: &str) -> ScopeChainRequest {
    ScopeChainRequest::single(scope(primary))
}

fn ctx_for(primary: &str, sid: Option<&str>) -> RequestContext {
    RequestContext::new(
        sid.map(|s| SessionId::parse(s).unwrap()),
        AuthorId::parse("alice:human").unwrap(),
        ChannelName::parse("cli").unwrap(),
        chain(primary),
        None,
    )
}

fn approval() -> HumanApproval {
    HumanApproval::from_explicit_human(AuthorId::parse("alice:human").unwrap(), "test").unwrap()
}

fn open_kernel() -> (TempDir, PathBuf, SimKernel) {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("store.db");
    let kernel = Kernel::open(
        KernelConfig::for_db(db_path.clone()),
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::default(),
    )
    .unwrap();
    (dir, db_path, kernel)
}

fn ensure(kernel: &SimKernel, id: &str, parent: Option<&str>) {
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope(id),
            parent_id: parent.map(scope),
            ephemeral: false,
            protected: false,
        })
        .unwrap();
}

/// Ingest one Event and advance the clock so ULIDs sort in insertion order.
fn ingest_event(
    kernel: &SimKernel,
    scope_id: &str,
    channel: &str,
    kind: &str,
    entities: &str,
    n: usize,
) -> (EventId, TrustTier) {
    kernel.clock().advance_ms(1);
    let rec = kernel
        .ingest(vec![IngestRequest {
            scope: scope(scope_id),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse(channel).unwrap(),
            event_time: EpochMs(NOW_MS + i64::try_from(n).unwrap()),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: Some(format!("rt41:{n}")),
            entities: entities.to_owned(),
            title: format!("Event {n}"),
            body: format!("Body {n}"),
            raw: String::new(),
            kind: kind.to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap()
        .remove(0);
    (rec.event_id.unwrap(), rec.trust_tier)
}

fn forget_hide(kernel: &SimKernel, target: TombstoneTarget) {
    kernel
        .forget(target, ForgetMode::Hide, "rt41", approval())
        .unwrap();
}

fn save_item(
    kernel: &SimKernel,
    scope_id: &str,
    kind: &str,
    title: &str,
    tags: &str,
    pinned: bool,
) -> ItemId {
    kernel.clock().advance_ms(1);
    kernel
        .save_item(SaveItemRequest {
            ctx: ctx_for(scope_id, None),
            scope: scope(scope_id),
            kind: kind.to_owned(),
            title: title.to_owned(),
            body: format!("{title} body"),
            tags: tags.to_owned(),
            pinned,
            supersedes_id: None,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors: Vec::new(),
            meta: json!({}),
            approval: Some(approval()),
        })
        .unwrap()
        .item
        .id
}

struct EventFixture {
    _dir: TempDir,
    kernel: SimKernel,
    ctx: RequestContext,
    /// Visible Event IDs in insertion (ascending lamport) order with their kinds.
    visible: Vec<(EventId, String)>,
    foreign: Vec<EventId>,
    tainted: Vec<EventId>,
    tombstoned: Vec<EventId>,
    /// Every ingested Event ID in insertion order (all classes).
    all: Vec<EventId>,
}

fn nonexistent_event_id() -> EventId {
    EventId::parse(format!("ev_{}", "0".repeat(26))).unwrap()
}

/// 240 Events across `ws:a`, `repo:root` (visible chain) and foreign `user:secret`,
/// with a mix of trusted, tainted and tombstoned rows.
fn event_fixture() -> EventFixture {
    let (dir, _db_path, kernel) = open_kernel();
    ensure(&kernel, "repo:root", None);
    ensure(&kernel, "ws:a", Some("repo:root"));
    ensure(&kernel, "user:secret", None);

    let kinds = ["turn", "note", "decision"];
    let mut visible = Vec::new();
    let mut foreign = Vec::new();
    let mut tainted = Vec::new();
    let mut tombstoned = Vec::new();
    let mut all = Vec::new();

    for n in 0..240usize {
        let scope_id = match n % 3 {
            0 => "ws:a",
            1 => "repo:root",
            _ => "user:secret",
        };
        let kind = kinds[(n / 3) % 3];
        let is_tainted_row = n % 7 == 0;
        let channel = if is_tainted_row {
            "untrusted:web"
        } else {
            "cli"
        };
        let (id, tier) = ingest_event(&kernel, scope_id, channel, kind, "", n);
        all.push(id.clone());
        if is_tainted_row {
            assert_eq!(tier, TrustTier::Tainted);
        }
        if scope_id == "user:secret" {
            foreign.push(id);
        } else if is_tainted_row {
            tainted.push(id);
        } else if n % 11 == 0 {
            forget_hide(&kernel, TombstoneTarget::Event(id.clone()));
            tombstoned.push(id);
        } else {
            visible.push((id, kind.to_owned()));
        }
    }

    EventFixture {
        _dir: dir,
        kernel,
        ctx: ctx_for("ws:a", None),
        visible,
        foreign,
        tainted,
        tombstoned,
        all,
    }
}

impl EventFixture {
    fn list(
        &self,
        kinds: &[&str],
        cursor: Option<EventCursor>,
        limit: usize,
    ) -> Result<cz_core::EventPage, KernelError> {
        self.kernel.list_events(ListEventsRequest {
            ctx: self.ctx.clone(),
            scope_chain: chain("ws:a"),
            kinds: kinds.iter().map(|s| (*s).to_owned()).collect(),
            primary_scope_only: false,
            cursor,
            limit,
        })
    }

    fn get(&self, ids: Vec<EventId>) -> Result<Vec<EventRecord>, KernelError> {
        self.kernel.get_events(GetEventsRequest {
            ctx: self.ctx.clone(),
            scope_chain: chain("ws:a"),
            event_ids: ids,
        })
    }

    /// Expected descending `(lamport_ts, id)` order of visible IDs, optionally kind-filtered.
    fn expected_desc(&self, kinds: &[&str]) -> Vec<EventId> {
        self.visible
            .iter()
            .rev()
            .filter(|(_, k)| kinds.is_empty() || kinds.contains(&k.as_str()))
            .map(|(id, _)| id.clone())
            .collect()
    }
}

fn ids(events: &[EventRecord]) -> Vec<EventId> {
    events.iter().map(|e| e.id.clone()).collect()
}

fn is_privilege_violation<T: std::fmt::Debug>(r: &Result<T, KernelError>) -> bool {
    matches!(r, Err(KernelError::PrivilegeViolation(_)))
}

#[test]
fn rt41_scope_widening_fails_with_privilege_violation_even_for_empty_inputs() {
    let fx = event_fixture();
    let widened = [
        chain("user:secret"),
        ScopeChainRequest {
            primary: scope("ws:a"),
            extra_roots: vec![scope("user:secret")],
        },
    ];
    for w in widened {
        let listed = fx.kernel.list_events(ListEventsRequest {
            ctx: fx.ctx.clone(),
            scope_chain: w.clone(),
            kinds: Vec::new(),
            primary_scope_only: false,
            cursor: None,
            limit: 10,
        });
        assert!(is_privilege_violation(&listed), "list_events: {listed:?}");

        // Empty id list MUST still open the scoped handle and surface the violation.
        let got = fx.kernel.get_events(GetEventsRequest {
            ctx: fx.ctx.clone(),
            scope_chain: w.clone(),
            event_ids: Vec::new(),
        });
        assert!(is_privilege_violation(&got), "get_events(empty): {got:?}");

        let items = fx.kernel.list_items(ListItemsRequest {
            ctx: fx.ctx.clone(),
            scope_chain: w.clone(),
            kind: None,
            pinned: None,
            cursor: None,
            limit: 10,
        });
        assert!(is_privilege_violation(&items), "list_items: {items:?}");

        let stats = fx.kernel.scope_stats(&fx.ctx, &w);
        assert!(is_privilege_violation(&stats), "scope_stats: {stats:?}");

        let cites = fx
            .kernel
            .citation_counts_for_items(&fx.ctx, &w, &[], EpochMs(0));
        assert!(
            is_privilege_violation(&cites),
            "citation_counts_for_items(empty): {cites:?}"
        );
    }
}

#[test]
fn rt41_limits_are_enforced_as_invalid_input() {
    let fx = event_fixture();
    for bad in [0usize, 101] {
        assert!(matches!(
            fx.list(&[], None, bad),
            Err(KernelError::InvalidInput(_))
        ));
    }
    assert!(fx.list(&[], None, 1).is_ok());
    assert!(fx.list(&[], None, 100).is_ok());

    let too_many_kinds: Vec<&str> = vec!["turn"; 17];
    assert!(matches!(
        fx.list(&too_many_kinds, None, 5),
        Err(KernelError::InvalidInput(_))
    ));
    assert!(fx.list(&vec!["turn"; 16], None, 5).is_ok());
    assert!(matches!(
        fx.list(&["bad\0kind"], None, 5),
        Err(KernelError::InvalidInput(_))
    ));

    let ids_129: Vec<EventId> = std::iter::repeat_n(nonexistent_event_id(), 129).collect();
    assert!(matches!(fx.get(ids_129), Err(KernelError::InvalidInput(_))));

    for bad in [0usize, 501] {
        let r = fx.kernel.list_items(ListItemsRequest {
            ctx: fx.ctx.clone(),
            scope_chain: chain("ws:a"),
            kind: None,
            pinned: None,
            cursor: None,
            limit: bad,
        });
        assert!(matches!(r, Err(KernelError::InvalidInput(_))), "{r:?}");
    }
    let ok = fx.kernel.list_items(ListItemsRequest {
        ctx: fx.ctx.clone(),
        scope_chain: chain("ws:a"),
        kind: None,
        pinned: None,
        cursor: None,
        limit: 500,
    });
    assert!(ok.is_ok());
}

#[test]
fn rt41_list_events_paginates_losslessly_with_exclusive_descending_cursor() {
    let fx = event_fixture();
    let expected = fx.expected_desc(&[]);
    assert!(expected.len() > 100, "fixture must exceed one max page");

    for limit in [1usize, 7, 100] {
        let mut collected: Vec<EventId> = Vec::new();
        let mut cursor: Option<EventCursor> = None;
        let mut pages = 0usize;
        loop {
            let page = fx.list(&[], cursor.clone(), limit).unwrap();
            pages += 1;
            assert!(page.events.len() <= limit);
            if let Some(prev) = &cursor {
                // Exclusive: the cursor row itself never reappears.
                assert!(page.events.iter().all(|e| e.id != prev.event_id));
            }
            collected.extend(ids(&page.events));
            assert_eq!(page.has_more, page.next_cursor.is_some());
            match page.next_cursor {
                Some(c) => {
                    let last = page.events.last().unwrap();
                    assert_eq!((c.lamport_ts, &c.event_id), (last.lamport_ts, &last.id));
                    cursor = Some(c);
                }
                None => break,
            }
        }
        assert_eq!(
            collected, expected,
            "limit {limit}: lossless, ordered, deduped"
        );
        assert!(pages >= 2);
    }

    // Strictly descending (lamport_ts, id) within a page.
    let page = fx.list(&[], None, 100).unwrap();
    for pair in page.events.windows(2) {
        assert!(
            (pair[0].lamport_ts, &pair[0].id) > (pair[1].lamport_ts, &pair[1].id),
            "descending order"
        );
    }

    // Exactly-full final page reports has_more == false.
    let total = expected.len();
    let first = fx.list(&[], None, 100).unwrap();
    assert!(first.has_more);
    let rest = fx
        .list(&[], first.next_cursor.clone(), 100.min(total - 100))
        .unwrap();
    assert_eq!(rest.events.len(), total - 100);
    assert!(!rest.has_more && rest.next_cursor.is_none());
}

#[test]
fn rt41_list_events_cursor_tie_break_uses_event_id_descending() {
    let fx = event_fixture();
    let anchor = fx.expected_desc(&[])[3].clone();
    let rec = fx.get(vec![anchor.clone()]).unwrap().remove(0);

    // Same lamport, cursor id above the row's id => the row is still after the cursor.
    let high = EventId::parse(format!("ev_7{}", "Z".repeat(25))).unwrap();
    let page = fx
        .list(
            &[],
            Some(EventCursor {
                lamport_ts: rec.lamport_ts,
                event_id: high,
            }),
            5,
        )
        .unwrap();
    assert_eq!(page.events[0].id, anchor);

    // Same lamport, cursor id below the row's id => the row is excluded.
    let low = nonexistent_event_id();
    let page = fx
        .list(
            &[],
            Some(EventCursor {
                lamport_ts: rec.lamport_ts,
                event_id: low,
            }),
            5,
        )
        .unwrap();
    assert_eq!(page.events[0].id, fx.expected_desc(&[])[4]);
}

#[test]
fn rt41_list_events_kinds_filter_applies_before_limit() {
    let fx = event_fixture();
    for kinds in [&["decision"][..], &["note", "decision"][..]] {
        let expected = fx.expected_desc(kinds);
        let page = fx.list(kinds, None, 5).unwrap();
        // If the filter ran after LIMIT the page would be short; it must be full.
        assert_eq!(page.events.len(), 5, "{kinds:?}");
        assert!(page.has_more);
        assert_eq!(ids(&page.events), expected[..5].to_vec());
        assert!(page.events.iter().all(|e| kinds.contains(&e.kind.as_str())));

        // Paginate the filtered stream losslessly.
        let mut collected = Vec::new();
        let mut cursor = None;
        loop {
            let p = fx.list(kinds, cursor, 9).unwrap();
            collected.extend(ids(&p.events));
            match p.next_cursor {
                Some(c) => cursor = Some(c),
                None => break,
            }
        }
        assert_eq!(collected, expected);
    }
    // A kind that matches nothing is an empty page, not an error.
    let none = fx.list(&["nonexistent_kind"], None, 5).unwrap();
    assert!(none.events.is_empty() && !none.has_more && none.next_cursor.is_none());
}

#[test]
fn rt41_list_events_primary_scope_only_filters_before_limit() {
    let fx = event_fixture();
    let page = |cursor: Option<EventCursor>, limit: usize| {
        fx.kernel
            .list_events(ListEventsRequest {
                ctx: fx.ctx.clone(),
                scope_chain: chain("ws:a"),
                kinds: vec!["turn".to_owned()],
                primary_scope_only: true,
                cursor,
                limit,
            })
            .unwrap()
    };
    let mut expected = Vec::new();
    let mut cursor = None;
    loop {
        let p = fx.list(&["turn"], cursor, 100).unwrap();
        expected.extend(
            p.events
                .iter()
                .filter(|e| e.scope_id.as_str() == "ws:a")
                .map(|e| e.id.clone()),
        );
        match p.next_cursor {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
    assert!(expected.len() > 5);

    let first = page(None, 5);
    assert_eq!(ids(&first.events), expected[..5].to_vec());
    assert!(first.has_more);
    let mut collected = Vec::new();
    let mut cursor = None;
    loop {
        let p = page(cursor, 4);
        assert!(p.events.iter().all(|e| e.scope_id.as_str() == "ws:a"));
        collected.extend(ids(&p.events));
        match p.next_cursor {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
    assert_eq!(collected, expected);
}

#[test]
fn rt41_get_events_128_batch_chunks_dedupes_and_omits_invisible_identically() {
    let fx = event_fixture();

    // 125 distinct ids interleaving every class (reverse insertion order),
    // plus a duplicate of the first visible id and a nonexistent id => 128 total.
    let mut request: Vec<EventId> = fx.all.iter().rev().take(125).cloned().collect();
    let first_visible = request
        .iter()
        .find(|id| fx.visible.iter().any(|(v, _)| v == *id))
        .unwrap()
        .clone();
    request.push(first_visible);
    request.push(nonexistent_event_id());
    request.push(nonexistent_event_id());
    assert_eq!(request.len(), 128);

    let visible_set: BTreeSet<&EventId> = fx.visible.iter().map(|(id, _)| id).collect();
    let mut seen = BTreeSet::new();
    let expected: Vec<EventId> = request
        .iter()
        .filter(|id| visible_set.contains(id) && seen.insert((*id).clone()))
        .cloned()
        .collect();
    assert!(
        expected.len() > 60,
        "must span more than one 60-bind chunk, got {}",
        expected.len()
    );

    let got = fx.get(request).unwrap();
    assert_eq!(ids(&got), expected, "first-occurrence order, deduped");

    // Invisible classes are indistinguishable from nonexistent: Ok(empty) every time.
    for (label, bucket) in [
        ("foreign", &fx.foreign),
        ("tainted", &fx.tainted),
        ("tombstoned", &fx.tombstoned),
    ] {
        assert!(!bucket.is_empty(), "{label} fixture must be non-empty");
        let r = fx.get(bucket.iter().take(10).cloned().collect()).unwrap();
        assert!(r.is_empty(), "{label} ids must be omitted");
    }
    assert!(fx.get(vec![nonexistent_event_id()]).unwrap().is_empty());
    assert!(fx.get(Vec::new()).unwrap().is_empty());

    // Records are complete and tombstoned/tainted rows never leak through a mixed request.
    let mixed = vec![
        fx.tombstoned[0].clone(),
        fx.visible[0].0.clone(),
        fx.tainted[0].clone(),
        fx.foreign[0].clone(),
    ];
    let got = fx.get(mixed).unwrap();
    assert_eq!(ids(&got), vec![fx.visible[0].0.clone()]);
    assert_eq!(got[0].scope_id, scope("repo:root"));
}

#[test]
fn rt41_list_events_never_returns_invisible_classes() {
    let fx = event_fixture();
    let mut all_returned: BTreeSet<EventId> = BTreeSet::new();
    let mut cursor = None;
    loop {
        let p = fx.list(&[], cursor, 100).unwrap();
        all_returned.extend(ids(&p.events));
        match p.next_cursor {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
    for id in fx.foreign.iter().chain(&fx.tainted).chain(&fx.tombstoned) {
        assert!(!all_returned.contains(id));
    }
    assert_eq!(all_returned.len(), fx.visible.len());
}

#[test]
fn rt41_scope_stats_excludes_invisible_rows_from_counts() {
    let fx = event_fixture();
    let stats = fx.kernel.scope_stats(&fx.ctx, &chain("ws:a")).unwrap();
    let total: usize = stats.scopes.iter().map(|s| s.event_count).sum();
    assert_eq!(total, fx.visible.len());
    assert!(
        stats
            .scopes
            .iter()
            .all(|s| s.scope_id != scope("user:secret"))
    );
}

// ---------------------------------------------------------------------------
// citation_counts_for_items
// ---------------------------------------------------------------------------

fn insert_trace(db_path: &PathBuf, trace_id: &str, created_at: i64, cited: &[&ItemId]) {
    insert_trace_in(db_path, "ws:a", trace_id, created_at, cited);
}

fn insert_trace_in(
    db_path: &PathBuf,
    scope_id: &str,
    trace_id: &str,
    created_at: i64,
    cited: &[&ItemId],
) {
    let conn = Connection::open(db_path).unwrap();
    let cited_json =
        serde_json::to_string(&cited.iter().map(|i| i.as_str()).collect::<Vec<_>>()).unwrap();
    conn.execute(
        "INSERT INTO traces (trace_id, scope_id, channel, model_id, op_kind, latency_ms,
                             gate_fired, injected_tokens, cited, cited_ids_json, created_at)
         VALUES (?1, ?4, 'cli', 'm', 'gate', 1.0, 0, 0, 1, ?2, ?3)",
        params![trace_id, cited_json, created_at, scope_id],
    )
    .unwrap();
}

#[test]
fn rt41_citation_counts_omit_foreign_and_invisible_item_ids() {
    let (_dir, db, kernel) = open_kernel();
    ensure(&kernel, "repo:root", None);
    ensure(&kernel, "ws:a", Some("repo:root"));
    ensure(&kernel, "user:secret", None);

    let a = save_item(&kernel, "ws:a", "fact", "Visible A", "a1", true);
    let b = save_item(&kernel, "repo:root", "fact", "Visible B", "b1", true);
    let uncited = save_item(&kernel, "ws:a", "fact", "Uncited", "u1", true);
    let foreign = save_item(&kernel, "user:secret", "fact", "Foreign", "f1", true);
    let doomed = save_item(&kernel, "ws:a", "fact", "Doomed", "d1", true);
    forget_hide(&kernel, TombstoneTarget::Item(doomed.clone()));

    let since = EpochMs(NOW_MS - 30 * DAY_MS);
    // Inside the window.
    insert_trace(
        &db,
        "tr_00000000000000000000000001",
        NOW_MS - DAY_MS,
        &[&a, &b, &foreign, &doomed],
    );
    insert_trace(
        &db,
        "tr_00000000000000000000000002",
        NOW_MS - 2 * DAY_MS,
        &[&a, &foreign],
    );
    insert_trace(
        &db,
        "tr_00000000000000000000000003",
        NOW_MS - 29 * DAY_MS,
        &[&a],
    );
    // Outside the window: must not count.
    insert_trace(
        &db,
        "tr_00000000000000000000000004",
        NOW_MS - 31 * DAY_MS,
        &[&a, &b],
    );

    let ctx = ctx_for("ws:a", None);
    let counts = kernel
        .citation_counts_for_items(
            &ctx,
            &chain("ws:a"),
            &[
                a.clone(),
                b.clone(),
                uncited.clone(),
                foreign.clone(),
                doomed.clone(),
                a.clone(),
            ],
            since,
        )
        .unwrap();

    let expected: BTreeMap<ItemId, usize> = [(a.clone(), 3), (b.clone(), 1)].into_iter().collect();
    assert_eq!(counts, expected);
    assert!(
        !counts.contains_key(&foreign),
        "foreign id must get no entry"
    );
    assert!(
        !counts.contains_key(&doomed),
        "tombstoned id must get no entry"
    );
    assert!(!counts.contains_key(&uncited));

    // Empty id list on a valid chain is Ok(empty).
    assert!(
        kernel
            .citation_counts_for_items(&ctx, &chain("ws:a"), &[], since)
            .unwrap()
            .is_empty()
    );

    // A wider window counts the older trace too.
    let wide = kernel
        .citation_counts_for_items(&ctx, &chain("ws:a"), &[a.clone(), b.clone()], EpochMs(0))
        .unwrap();
    assert_eq!(wide.get(&a), Some(&4));
    assert_eq!(wide.get(&b), Some(&2));
}

/// Citation counts only include Traces recorded in the caller's own Scope Chain: a sibling Scope's
/// Trace citing a shared ancestor Item must not change what this caller sees (no cross-Scope disclosure).
#[test]
fn rt41_citation_counts_ignore_traces_from_sibling_scopes() {
    let (_dir, db, kernel) = open_kernel();
    ensure(&kernel, "repo:root", None);
    ensure(&kernel, "ws:a", Some("repo:root"));
    ensure(&kernel, "ws:b", Some("repo:root"));
    let shared = save_item(&kernel, "repo:root", "fact", "Shared pin", "shared", true);

    insert_trace_in(
        &db,
        "ws:a",
        "tr_00000000000000000000000001",
        NOW_MS - DAY_MS,
        &[&shared],
    );
    insert_trace_in(
        &db,
        "ws:b",
        "tr_00000000000000000000000002",
        NOW_MS - DAY_MS,
        &[&shared],
    );
    insert_trace_in(
        &db,
        "ws:b",
        "tr_00000000000000000000000003",
        NOW_MS - 2 * DAY_MS,
        &[&shared],
    );

    let count_from = |primary: &str| {
        kernel
            .citation_counts_for_items(
                &ctx_for(primary, None),
                &chain(primary),
                std::slice::from_ref(&shared),
                EpochMs(0),
            )
            .unwrap()
            .get(&shared)
            .copied()
    };
    assert_eq!(
        count_from("ws:a"),
        Some(1),
        "ws:b traces must not leak into ws:a"
    );
    assert_eq!(count_from("ws:b"), Some(2));
    // The parent Scope's own chain contains neither child, so it sees no citations.
    assert_eq!(count_from("repo:root"), None);
}

/// An invisible-but-cited id must cost the same as a nonexistent id: no work may depend on whether a
/// hidden Item was ever cited (timing oracle), and repeated ids are checked once.
/// Wall-clock based, so `slow_`: skipped by `check-fast`, run by `check-deep`.
#[test]
fn slow_rt41_citation_counts_do_not_leak_hidden_item_citations_through_timing() {
    let (_dir, db, kernel) = open_kernel();
    ensure(&kernel, "ws:a", None);
    ensure(&kernel, "user:secret", None);
    let hidden = save_item(&kernel, "user:secret", "fact", "Hidden", "h", true);
    insert_trace(
        &db,
        "tr_00000000000000000000000001",
        NOW_MS - DAY_MS,
        &[&hidden],
    );
    let nonexistent = ItemId::parse(format!("it_{}", "0".repeat(26))).unwrap();

    let ctx = ctx_for("ws:a", None);
    let best_of = |id: &ItemId| {
        let ids = vec![id.clone(); 10_000];
        (0..5)
            .map(|_| {
                let start = std::time::Instant::now();
                let counts = kernel
                    .citation_counts_for_items(&ctx, &chain("ws:a"), &ids, EpochMs(0))
                    .unwrap();
                assert!(counts.is_empty());
                start.elapsed()
            })
            .min()
            .unwrap()
    };
    let hidden_time = best_of(&hidden);
    let absent_time = best_of(&nonexistent);
    assert!(
        hidden_time <= absent_time * 3 + std::time::Duration::from_millis(3),
        "hidden cited id took {hidden_time:?} vs nonexistent {absent_time:?}"
    );
}

// ---------------------------------------------------------------------------
// list_items: source references and keyset pagination
// ---------------------------------------------------------------------------

#[test]
fn rt41_list_items_hides_unseen_internal_source_ids_but_keeps_external_references() {
    let (_dir, db, kernel) = open_kernel();
    ensure(&kernel, "repo:root", None);
    ensure(&kernel, "ws:a", Some("repo:root"));
    ensure(&kernel, "user:secret", None);

    let (visible_ev, _) = ingest_event(&kernel, "ws:a", "cli", "turn", "", 1);
    let (foreign_ev, _) = ingest_event(&kernel, "user:secret", "cli", "turn", "", 2);
    let (doomed_ev, _) = ingest_event(&kernel, "ws:a", "cli", "turn", "", 3);
    forget_hide(&kernel, TombstoneTarget::Event(doomed_ev.clone()));
    let visible_item = save_item(&kernel, "repo:root", "fact", "Visible source", "v", false);
    let foreign_item = save_item(&kernel, "user:secret", "fact", "Foreign source", "f", false);
    let holder = save_item(&kernel, "ws:a", "fact", "Holder", "holder", true);

    let sources = [
        visible_ev.as_str(),
        foreign_ev.as_str(),
        doomed_ev.as_str(),
        visible_item.as_str(),
        foreign_item.as_str(),
        "https://example.com/spec",
    ];
    Connection::open(&db)
        .unwrap()
        .execute(
            "UPDATE items SET source_ids = ?1 WHERE id = ?2",
            params![serde_json::to_string(&sources).unwrap(), holder.as_str()],
        )
        .unwrap();

    let page = kernel
        .list_items(ListItemsRequest {
            ctx: ctx_for("ws:a", None),
            scope_chain: chain("ws:a"),
            kind: None,
            pinned: Some(true),
            cursor: None,
            limit: 10,
        })
        .unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(
        page.items[0].source_ids,
        vec![
            visible_ev.as_str().to_owned(),
            visible_item.as_str().to_owned(),
            "https://example.com/spec".to_owned()
        ]
    );
}

/// `>500` pins page losslessly in the exact `(scope_depth, updated_at DESC, id)` order that Zone 1's
/// `load_visible_pinned` uses, including rows that tie on `updated_at`.
#[test]
fn rt41_list_items_keyset_pages_over_500_pins_in_zone1_order() {
    let (_dir, db, kernel) = open_kernel();
    ensure(&kernel, "repo:root", None);
    ensure(&kernel, "ws:a", Some("repo:root"));
    for n in 0..520usize {
        let scope_id = if n % 2 == 0 { "ws:a" } else { "repo:root" };
        save_item(&kernel, scope_id, "fact", &format!("Pin {n}"), "t", true);
    }
    save_item(&kernel, "ws:a", "fact", "Not pinned", "t", false);
    // Collapse timestamps into 5 buckets so most rows tie on `updated_at`.
    let conn = Connection::open(&db).unwrap();
    conn.execute("UPDATE items SET updated_at = 1000 + (rowid % 5)", [])
        .unwrap();
    let expected: Vec<String> = conn
        .prepare(
            "SELECT id FROM items WHERE pinned = 1
             ORDER BY CASE scope_id WHEN 'ws:a' THEN 0 ELSE 1 END, updated_at DESC, id ASC",
        )
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(expected.len(), 520);

    let ctx = ctx_for("ws:a", None);
    let page_at = |cursor: Option<ItemCursor>, limit: usize| {
        kernel
            .list_items(ListItemsRequest {
                ctx: ctx.clone(),
                scope_chain: chain("ws:a"),
                kind: None,
                pinned: Some(true),
                cursor,
                limit,
            })
            .unwrap()
    };

    let first = page_at(None, 500);
    assert_eq!(first.items.len(), 500);
    assert!(first.next_cursor.is_some(), "520 pins exceed one 500 page");

    for limit in [500usize, 137, 1] {
        let mut got: Vec<String> = Vec::new();
        let mut cursor = None;
        let mut pages = 0;
        loop {
            let page = page_at(cursor, limit);
            assert!(page.items.len() <= limit);
            got.extend(page.items.iter().map(|i| i.id.as_str().to_owned()));
            pages += 1;
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        assert_eq!(pages, expected.len().div_ceil(limit), "limit {limit}");
        assert_eq!(got, expected, "limit {limit} must page losslessly in order");
    }
}

// ---------------------------------------------------------------------------
// Stored identities written before the canonical-whitespace rule stay readable
// ---------------------------------------------------------------------------

#[test]
fn rt41_reads_decode_stored_identities_with_surrounding_whitespace() {
    let (_dir, db, kernel) = open_kernel();
    ensure(&kernel, "ws:a", None);
    let (id, _) = ingest_event(&kernel, "ws:a", "cli", "turn", "", 1);
    Connection::open(&db)
        .unwrap()
        .execute(
            "UPDATE events SET author_id = ' alice ', session_id = ' sess ' WHERE id = ?1",
            params![id.as_str()],
        )
        .unwrap();

    let ctx = ctx_for("ws:a", None);
    let got = kernel
        .get_events(GetEventsRequest {
            ctx: ctx.clone(),
            scope_chain: chain("ws:a"),
            event_ids: vec![id.clone()],
        })
        .unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].author_id.as_str(), " alice ");
    assert_eq!(
        got[0].session_id.as_ref().map(|s| s.as_str()),
        Some(" sess ")
    );

    let page = kernel
        .list_events(ListEventsRequest {
            ctx,
            scope_chain: chain("ws:a"),
            kinds: Vec::new(),
            primary_scope_only: false,
            cursor: None,
            limit: 10,
        })
        .unwrap();
    assert_eq!(page.events.len(), 1);

    // Session state rows decode through the same lenient path.
    let sid = SessionId::parse("sess_pad").unwrap();
    let author = AuthorId::parse("alice:human").unwrap();
    kernel
        .mark_session_tainted(&sid, &scope("ws:a"), &author, "test")
        .unwrap();
    Connection::open(&db)
        .unwrap()
        .execute(
            "UPDATE session_state SET author_id = ' alice ' WHERE session_id = 'sess_pad'",
            [],
        )
        .unwrap();
    let state = kernel
        .mark_session_tainted(&sid, &scope("ws:a"), &author, "again")
        .unwrap();
    assert_eq!(state.author_id.as_str(), " alice ");

    // Ingress stays strict.
    assert!(AuthorId::parse(" alice ").is_err());
    assert!(SessionId::parse(" sess ").is_err());
    assert!(serde_json::from_str::<AuthorId>("\" alice \"").is_err());
}

// ---------------------------------------------------------------------------
// Item meta: bounded depth at ingress, tolerant decoding of stored rows
// ---------------------------------------------------------------------------

/// `{"k":{"k":…}}` nested `depth` object levels deep (the root object counts as level 1).
fn nested_meta(depth: usize) -> serde_json::Value {
    let mut v = json!({});
    for _ in 1..depth {
        v = json!({ "k": v });
    }
    v
}

fn save_with_meta(
    kernel: &SimKernel,
    meta: serde_json::Value,
) -> Result<cz_core::SaveItemReceipt, KernelError> {
    kernel.clock().advance_ms(1);
    kernel.save_item(SaveItemRequest {
        ctx: ctx_for("ws:a", None),
        scope: scope("ws:a"),
        kind: "fact".to_owned(),
        title: "Deep meta pin".to_owned(),
        body: "deep meta pin body".to_owned(),
        tags: "deep".to_owned(),
        pinned: true,
        supersedes_id: None,
        corrects_id: None,
        source_ids: Vec::new(),
        relies_on: Vec::new(),
        root_id: None,
        anchors: Vec::new(),
        meta,
        approval: Some(approval()),
    })
}

/// Deepest container nesting `serde_json` can write and read back (default settings): a 128th open
/// array/object aborts the decoder. Proven against serde_json itself in `sanitize` unit tests.
const MAX_META_DEPTH: usize = 127;

/// `save_item` rejects exactly the `meta` that `serde_json` could not read back (`CON-13`): depth
/// `MAX_META_DEPTH` (far deeper than the old 64) is stored and decoded, one more is refused.
#[test]
fn rt41_save_item_accepts_meta_up_to_the_serde_json_round_trip_limit() {
    let (_dir, _db, kernel) = open_kernel();
    ensure(&kernel, "ws:a", None);

    let at_limit = save_with_meta(&kernel, nested_meta(MAX_META_DEPTH))
        .expect("the serde_json round-trip limit is inclusive")
        .item
        .id;
    save_with_meta(&kernel, nested_meta(65)).expect("v3 accepted depth 65");
    let page = kernel
        .list_items(ListItemsRequest {
            ctx: ctx_for("ws:a", None),
            scope_chain: chain("ws:a"),
            kind: None,
            pinned: Some(true),
            cursor: None,
            limit: 10,
        })
        .unwrap();
    let stored = page.items.iter().find(|i| i.id == at_limit).unwrap();
    let mut expected = nested_meta(MAX_META_DEPTH);
    expected["author_id"] = json!("alice:human");
    assert_eq!(
        stored.meta, expected,
        "metadata must round-trip at the depth limit"
    );

    let err = save_with_meta(&kernel, nested_meta(MAX_META_DEPTH + 1)).unwrap_err();
    assert!(
        matches!(err, KernelError::InvalidInput(_)),
        "depth {} must be ERR_INVALID_INPUT: {err:?}",
        MAX_META_DEPTH + 1
    );
    let err = save_with_meta(&kernel, nested_meta(200)).unwrap_err();
    assert!(matches!(err, KernelError::InvalidInput(_)), "{err:?}");
}

fn ingest_with_meta(kernel: &SimKernel, meta: serde_json::Value) -> Result<EventId, KernelError> {
    kernel.clock().advance_ms(1);
    kernel
        .ingest(vec![IngestRequest {
            scope: scope("ws:a"),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: EpochMs(NOW_MS),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: None,
            entities: String::new(),
            title: "Deep meta event".to_owned(),
            body: "deep meta event body".to_owned(),
            raw: String::new(),
            kind: "note".to_owned(),
            root_id: None,
            meta,
        }])
        .map(|mut r| r.remove(0).event_id.unwrap())
}

/// Event `meta` is bounded at ingest before the recursive echo-strip / redaction passes (`CON-13`).
#[test]
fn rt41_ingest_bounds_event_meta_at_the_serde_json_round_trip_limit() {
    let (_dir, _db, kernel) = open_kernel();
    ensure(&kernel, "ws:a", None);

    let id = ingest_with_meta(&kernel, nested_meta(MAX_META_DEPTH)).expect("inclusive limit");
    let stored = kernel
        .get_events(GetEventsRequest {
            ctx: ctx_for("ws:a", None),
            scope_chain: chain("ws:a"),
            event_ids: vec![id],
        })
        .unwrap();
    assert_eq!(
        stored[0].meta,
        nested_meta(MAX_META_DEPTH),
        "decoded, not null"
    );

    for depth in [MAX_META_DEPTH + 1, 200] {
        let err = ingest_with_meta(&kernel, nested_meta(depth)).unwrap_err();
        assert!(
            matches!(err, KernelError::InvalidInput(_)),
            "depth {depth} must be ERR_INVALID_INPUT: {err:?}"
        );
    }
}

/// An `events` row whose `meta_json` cannot be decoded reads back as `null` through `list_events`,
/// `get_events` and `diff` instead of failing the whole scoped read.
#[test]
fn rt41_event_reads_tolerate_stored_meta_that_cannot_be_decoded() {
    let (_dir, db, kernel) = open_kernel();
    ensure(&kernel, "ws:a", None);
    let good = ingest_with_meta(&kernel, json!({"ok": true})).unwrap();
    let deep = ingest_with_meta(&kernel, json!({})).unwrap();
    let too_deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    let conn = Connection::open(&db).unwrap();
    conn.execute(
        "UPDATE events SET meta_json = ?1 WHERE id = ?2",
        params![too_deep, deep.as_str()],
    )
    .unwrap();
    drop(conn);

    let check = |events: &[EventRecord], what: &str| {
        let by_id: BTreeMap<_, _> = events.iter().map(|e| (e.id.clone(), e)).collect();
        assert_eq!(by_id.len(), 2, "{what}");
        assert_eq!(by_id[&deep].meta, serde_json::Value::Null, "{what}");
        assert_eq!(by_id[&good].meta, json!({"ok": true}), "{what}");
    };
    let page = kernel
        .list_events(ListEventsRequest {
            ctx: ctx_for("ws:a", None),
            scope_chain: chain("ws:a"),
            kinds: Vec::new(),
            primary_scope_only: false,
            cursor: None,
            limit: 10,
        })
        .expect("list_events must tolerate one undecodable meta");
    check(&page.events, "list_events");
    let got = kernel
        .get_events(GetEventsRequest {
            ctx: ctx_for("ws:a", None),
            scope_chain: chain("ws:a"),
            event_ids: vec![good.clone(), deep.clone()],
        })
        .expect("get_events must tolerate one undecodable meta");
    check(&got, "get_events");
    let report = kernel
        .diff(&ctx_for("ws:a", None), &chain("ws:a"), EpochMs(0))
        .expect("diff must tolerate one undecodable meta");
    check(&report.events, "diff");
}

/// A stored row whose `meta_json` the decoder cannot parse (older store or foreign writer) degrades
/// to `Value::Null` instead of failing the whole scoped read (Zone 1 availability, `ZON-01`).
#[test]
fn rt41_list_items_tolerates_stored_meta_that_cannot_be_decoded() {
    let (_dir, db, kernel) = open_kernel();
    ensure(&kernel, "ws:a", None);
    let good = save_item(&kernel, "ws:a", "fact", "Healthy pin", "ok", true);
    let deep = save_item(&kernel, "ws:a", "fact", "Deep meta pin", "deep", true);

    // 200 levels exceeds serde_json's 128-level recursion limit when decoding.
    let too_deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    Connection::open(&db)
        .unwrap()
        .execute(
            "UPDATE items SET meta_json = ?1 WHERE id = ?2",
            params![too_deep, deep.as_str()],
        )
        .unwrap();

    let page = kernel
        .list_items(ListItemsRequest {
            ctx: ctx_for("ws:a", None),
            scope_chain: chain("ws:a"),
            kind: None,
            pinned: Some(true),
            cursor: None,
            limit: 10,
        })
        .expect("one undecodable meta must not fail the scoped read");
    let by_id: BTreeMap<_, _> = page.items.iter().map(|i| (i.id.clone(), i)).collect();
    assert_eq!(by_id.len(), 2);
    assert_eq!(by_id[&deep].meta, serde_json::Value::Null);
    assert!(by_id[&good].meta.is_object());
}

/// `approve_item` rewrites `meta`; a stored row that decoded to the `Null` sentinel is normalized to
/// an empty object instead of persisting the literal `null`.
#[test]
fn rt41_approve_item_normalizes_undecodable_stored_meta_to_an_object() {
    let (_dir, db, kernel) = open_kernel();
    ensure(&kernel, "ws:a", None);
    let id = save_item(&kernel, "ws:a", "fact", "Needs review", "review", false);
    kernel.quarantine_item(&id, "test").unwrap();
    let too_deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    let conn = Connection::open(&db).unwrap();
    conn.execute(
        "UPDATE items SET meta_json = ?1 WHERE id = ?2",
        params![too_deep, id.as_str()],
    )
    .unwrap();

    let approved = kernel.approve_item(&id, false, approval()).unwrap();
    assert_eq!(approved.meta, json!({}));
    let stored: String = conn
        .query_row(
            "SELECT meta_json FROM items WHERE id = ?1",
            params![id.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stored, "{}");
}
