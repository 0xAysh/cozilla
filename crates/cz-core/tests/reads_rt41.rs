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
    Zone1Request,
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

// ---------------------------------------------------------------------------
// list_items
// ---------------------------------------------------------------------------

#[test]
fn rt41_list_items_filters_before_limit_and_matches_zone1_pin_order() {
    let (_dir, _db, kernel) = open_kernel();
    ensure(&kernel, "repo:root", None);
    ensure(&kernel, "ws:a", Some("repo:root"));
    ensure(&kernel, "user:secret", None);

    // Interleave scopes/kinds/pins across distinct updated_at values.
    let mut pinned_all = Vec::new();
    let mut by_kind_fact = Vec::new();
    for n in 0..30usize {
        let scope_id = if n % 2 == 0 { "ws:a" } else { "repo:root" };
        let kind = if n % 5 == 0 { "fact" } else { "rule" };
        let pinned = n % 3 == 0;
        let id = save_item(
            &kernel,
            scope_id,
            kind,
            &format!("Item number {n}"),
            &format!("tag{n}"),
            pinned,
        );
        if pinned {
            pinned_all.push(id.clone());
        }
        if kind == "fact" {
            by_kind_fact.push(id);
        }
    }
    // Foreign and tombstoned rows must stay invisible.
    save_item(
        &kernel,
        "user:secret",
        "fact",
        "Foreign fact",
        "secret",
        true,
    );
    let doomed = save_item(&kernel, "ws:a", "fact", "Doomed fact", "doomed", true);
    forget_hide(&kernel, TombstoneTarget::Item(doomed.clone()));

    let ctx = ctx_for("ws:a", Some("sess_items"));
    let list = |kind: Option<&str>, pinned: Option<bool>, limit: usize| {
        kernel
            .list_items(ListItemsRequest {
                ctx: ctx.clone(),
                scope_chain: chain("ws:a"),
                kind: kind.map(str::to_owned),
                pinned,
                cursor: None,
                limit,
            })
            .unwrap()
            .items
    };

    let all = list(None, None, 500);
    assert_eq!(all.len(), 30);
    assert!(all.iter().all(|i| i.id != doomed));
    assert!(all.iter().all(|i| i.scope_id != scope("user:secret")));
    // (scope_depth ASC, updated_at DESC, id ASC)
    let depth = |s: &ScopeId| usize::from(s.as_str() != "ws:a");
    for pair in all.windows(2) {
        let a = (depth(&pair[0].scope_id), -pair[0].updated_at.0, &pair[0].id);
        let b = (depth(&pair[1].scope_id), -pair[1].updated_at.0, &pair[1].id);
        assert!(a < b, "order violated: {a:?} !< {b:?}");
    }

    // Filters apply BEFORE limit: a small limit still returns a full page of matches.
    let facts = list(Some("fact"), None, 3);
    assert_eq!(facts.len(), 3);
    assert!(facts.iter().all(|i| i.kind == "fact"));
    let all_facts = list(Some("fact"), None, 500);
    assert_eq!(all_facts.len(), by_kind_fact.len());
    assert_eq!(ids_of(&facts), ids_of(&all_facts)[..3].to_vec());

    let unpinned = list(None, Some(false), 4);
    assert_eq!(unpinned.len(), 4);
    assert!(unpinned.iter().all(|i| !i.pinned));
    assert_eq!(list(None, Some(false), 500).len(), 30 - pinned_all.len());

    // pinned = Some(true) must equal the Zone 1 pin order exactly.
    let pins = list(None, Some(true), 500);
    assert_eq!(pins.len(), pinned_all.len());
    assert!(pins.iter().all(|i| i.pinned));
    let zone1 = kernel
        .compile_zone1(Zone1Request {
            ctx: ctx.clone(),
            scope_chain: chain("ws:a"),
            force_cold_refresh: true,
        })
        .unwrap();
    let zone1_ids: Vec<ItemId> = zone1.pinned_ids.clone();
    let list_ids = ids_of(&pins);
    assert_eq!(
        list_ids[..zone1_ids.len()],
        zone1_ids[..],
        "list_items(pinned) must be the Zone 1 pin order"
    );
}

fn ids_of(items: &[cz_core::ItemRecord]) -> Vec<ItemId> {
    items.iter().map(|i| i.id.clone()).collect()
}

// ---------------------------------------------------------------------------
// scope_stats
// ---------------------------------------------------------------------------

fn bucket(n: usize) -> String {
    match n {
        0 => "0".to_owned(),
        1..=9 => "1+".to_owned(),
        10..=99 => "10+".to_owned(),
        100..=999 => "100+".to_owned(),
        _ => unreachable!("fixtures stay below 1000 rows"),
    }
}

/// Parse `- scope: A items, B events (t1, t2)` Memory Map lines from a Zone 1 TOC.
fn memory_map_lines(toc: &str) -> Vec<String> {
    let map = toc.split("## Memory Map\n").nth(1).expect("memory map");
    map.lines()
        .take_while(|l| l.starts_with("- "))
        .map(str::to_owned)
        .collect()
}

fn stored_scope_chain_hash(db_path: &PathBuf, session: &str) -> String {
    let conn = Connection::open(db_path).unwrap();
    conn.query_row(
        "SELECT scope_chain_hash FROM session_state WHERE session_id = ?1",
        params![session],
        |r| r.get(0),
    )
    .unwrap()
}

fn assert_stats_match_toc(kernel: &SimKernel, db_path: &PathBuf, primary: &str, sid: &str) {
    let ctx = ctx_for(primary, Some(sid));
    let stats = kernel.scope_stats(&ctx, &chain(primary)).unwrap();
    let zone1 = kernel
        .compile_zone1(Zone1Request {
            ctx: ctx.clone(),
            scope_chain: chain(primary),
            force_cold_refresh: true,
        })
        .unwrap();
    let rendered = memory_map_lines(&zone1.toc_markdown);
    assert_eq!(rendered.len(), stats.scopes.len());
    for (line, s) in rendered.iter().zip(&stats.scopes) {
        let head = format!(
            "- {}: {} items, {} events",
            s.scope_id,
            bucket(s.item_count),
            bucket(s.event_count)
        );
        let expected = if s.top_tokens.is_empty() {
            head
        } else {
            format!("{head} ({})", s.top_tokens.join(", "))
        };
        assert_eq!(line, &expected);
        assert!(s.top_tokens.len() <= 5);
    }
    assert_eq!(
        stats.scope_chain_hash.as_str(),
        stored_scope_chain_hash(db_path, sid),
        "scope_chain_hash must be the one Zone 1 persists"
    );
}

#[test]
fn rt41_scope_stats_matches_zone1_memory_map_tag_path() {
    let (_dir, db, kernel) = open_kernel();
    ensure(&kernel, "repo:root", None);
    ensure(&kernel, "ws:a", Some("repo:root"));

    // Tag path: mixed case, duplicates, 1-byte tokens dropped, > 5 distinct tokens, ties.
    save_item(
        &kernel,
        "ws:a",
        "fact",
        "A",
        "Auth auth session x db",
        false,
    );
    save_item(
        &kernel,
        "ws:a",
        "fact",
        "B",
        "AUTH session cache queue",
        false,
    );
    save_item(&kernel, "ws:a", "fact", "C", "cache zeta alpha beta", false);
    save_item(&kernel, "repo:root", "fact", "D", "root_only deploy", false);
    ingest_event(&kernel, "ws:a", "cli", "turn", "ignoredEntity", 1);

    let ctx = ctx_for("ws:a", None);
    let stats = kernel.scope_stats(&ctx, &chain("ws:a")).unwrap();
    assert_eq!(stats.scopes.len(), 2);
    let primary = &stats.scopes[0];
    assert_eq!((primary.scope_id.as_str(), primary.depth), ("ws:a", 0));
    assert_eq!((primary.item_count, primary.event_count), (3, 1));
    // (count DESC, token ASC): auth=2, cache=2, session=2, then alpha/beta/queue/zeta=1; "x" dropped.
    assert_eq!(
        primary.top_tokens,
        ["auth", "cache", "session", "alpha", "beta"]
    );
    assert_eq!(stats.scopes[1].depth, 1);
    assert_eq!(stats.scopes[1].scope_id.as_str(), "repo:root");

    assert_stats_match_toc(&kernel, &db, "ws:a", "sess_tags");
}

#[test]
fn rt41_scope_stats_entity_fallback_reads_oldest_200_events_like_v3() {
    let (_dir, db, kernel) = open_kernel();
    ensure(&kernel, "ws:a", None);

    // No item tags => entity fallback. The 200 OLDEST events carry "alpha"; the newest carry
    // a more frequent "omega". v3 only reads the oldest 200 (ORDER BY id ASC LIMIT 200),
    // so omega MUST NOT appear. This known quirk is preserved deliberately.
    for n in 0..200usize {
        ingest_event(&kernel, "ws:a", "cli", "turn", "alpha", n);
    }
    for n in 200..215usize {
        ingest_event(&kernel, "ws:a", "cli", "turn", "omega omega2 omega3", n);
    }

    let ctx = ctx_for("ws:a", None);
    let stats = kernel.scope_stats(&ctx, &chain("ws:a")).unwrap();
    assert_eq!(stats.scopes[0].event_count, 215);
    assert_eq!(stats.scopes[0].item_count, 0);
    // Ingest derives extra entity tokens, so assert on the quirk itself: only the oldest 200 rows
    // are read, so tokens unique to the newest 15 rows must never surface.
    let top = &stats.scopes[0].top_tokens;
    assert_eq!(top[0], "alpha");
    assert!(top.iter().all(|t| !t.starts_with("omega")), "{top:?}");

    assert_stats_match_toc(&kernel, &db, "ws:a", "sess_entities");

    // Once any item tag token exists, the fallback is skipped entirely.
    save_item(&kernel, "ws:a", "fact", "Tagged", "tagged", false);
    let stats = kernel.scope_stats(&ctx, &chain("ws:a")).unwrap();
    assert_eq!(stats.scopes[0].top_tokens, ["tagged"]);
    assert_stats_match_toc(&kernel, &db, "ws:a", "sess_entities_2");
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
