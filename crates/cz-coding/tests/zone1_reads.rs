#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

use cz_coding::{CodingHarness, GateRequest, Zone1Request, coding_kernel_config};
use cz_core::{
    AuthorId, ChannelName, Clock, EnsureScopeRequest, EpochMs, EventId, ForgetMode, HumanApproval,
    IngestRequest, ItemId, Kernel, ListItemsRequest, RequestContext, SaveItemRequest,
    ScopeChainRequest, ScopeId, SessionId, TombstoneTarget, TrustTier,
};
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use serde_json::json;
use tempfile::TempDir;

type SimKernel = Kernel<SimClock, SimWorkspaceFs, SimEntropy>;

const NOW_MS: i64 = 1_765_000_000_000;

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

fn open_kernel() -> (TempDir, SimKernel) {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("store.db");
    let kernel = Kernel::open(
        coding_kernel_config(db_path),
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::default(),
    )
    .unwrap();
    (dir, kernel)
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

// ---------------------------------------------------------------------------
// list_items
// ---------------------------------------------------------------------------

#[test]
fn rt41_list_items_filters_before_limit_and_matches_zone1_pin_order() {
    let (_dir, kernel) = open_kernel();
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
    let zone1 = CodingHarness::with_default_policy(&kernel)
        .unwrap()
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

fn assert_stats_match_toc(kernel: &SimKernel, primary: &str, sid: &str) {
    let ctx = ctx_for(primary, Some(sid));
    let stats = kernel.scope_stats(&ctx, &chain(primary)).unwrap();
    let zone1 = CodingHarness::with_default_policy(kernel)
        .unwrap()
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
        kernel
            .inspect_zone1_state(&ctx, &chain(primary))
            .unwrap()
            .warm
            .unwrap()
            .scope_chain_hash
            .unwrap()
            .as_str(),
        "scope_chain_hash must be the one Zone 1 persists"
    );
}

#[test]
fn rt41_scope_stats_matches_zone1_memory_map_tag_path() {
    let (_dir, kernel) = open_kernel();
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

    assert_stats_match_toc(&kernel, "ws:a", "sess_tags");
}

#[test]
fn rt41_scope_stats_entity_fallback_reads_oldest_200_events_like_v3() {
    let (_dir, kernel) = open_kernel();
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

    assert_stats_match_toc(&kernel, "ws:a", "sess_entities");

    // Once any item tag token exists, the fallback is skipped entirely.
    save_item(&kernel, "ws:a", "fact", "Tagged", "tagged", false);
    let stats = kernel.scope_stats(&ctx, &chain("ws:a")).unwrap();
    assert_eq!(stats.scopes[0].top_tokens, ["tagged"]);
    assert_stats_match_toc(&kernel, "ws:a", "sess_entities_2");
}

#[test]
fn inspect_zone1_state_reports_warm_state_and_pulls_rendered_pins() {
    let (_dir, kernel) = open_kernel();
    let primary = "repo:rc";
    ensure(&kernel, primary, None);
    let pin_a = save_item(
        &kernel,
        primary,
        "rule",
        "Always run cargo fmt",
        "fmt",
        true,
    );
    let pin_b = save_item(
        &kernel,
        primary,
        "rule",
        "Never commit secrets",
        "secrets",
        true,
    );
    let ctx = ctx_for(primary, Some("sess_rc"));
    let chain = chain(primary);
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();
    let gate_request = || GateRequest {
        ctx: ctx.clone(),
        scope_chain: chain.clone(),
        prompt: "check pins".to_owned(),
        open_files: Vec::new(),
        active_resources: Vec::new(),
        force_cold_refresh: false,
        turn_id: None,
        turn_cursor: None,
    };
    let cold = kernel.inspect_zone1_state(&ctx, &chain).unwrap();
    assert_eq!(cold.resolved_scopes, vec![(scope(primary), 0)]);
    assert!(cold.warm.is_none());
    assert!(cold.observed_zone1_compiled_at.is_none());
    assert!(!cold.any_rendered_pin_missing);

    let gate = harness.run_gate(gate_request()).unwrap();
    let z1 = gate.zone1.expect("first turn compiles Zone 1");
    let warm = kernel.inspect_zone1_state(&ctx, &chain).unwrap();
    assert_eq!(warm.scope_chain_hash, cold.scope_chain_hash);
    let w = warm.warm.clone().expect("warm state after a Gate turn");
    assert_eq!(w.zone1_hash, z1.zone1_hash);
    assert_eq!(w.pinned_ids, z1.pinned_ids);
    assert_eq!(w.scope_chain_hash, Some(warm.scope_chain_hash.clone()));
    assert_eq!(w.last_turn_at, Some(kernel.clock().now_ms()));
    assert_eq!(w.zone1_compiled_at, Some(kernel.clock().now_ms()));
    assert_eq!(warm.observed_zone1_compiled_at, w.zone1_compiled_at);
    assert!(!warm.any_rendered_pin_missing);

    // Unbound callers never see Session state.
    let unbound = kernel
        .inspect_zone1_state(&ctx_for(primary, None), &chain)
        .unwrap();
    assert!(unbound.warm.is_none());

    kernel
        .forget(
            TombstoneTarget::Item(pin_b),
            ForgetMode::Hide,
            "obsolete",
            approval(),
        )
        .unwrap();
    let after = kernel.inspect_zone1_state(&ctx, &chain).unwrap();
    assert!(after.any_rendered_pin_missing);
    // ... exactly as v3's warm path decides: the next Gate turn recompiles with critical invalidation.
    let g2 = harness.run_gate(gate_request()).unwrap();
    assert!(g2.zone1.as_ref().unwrap().critical_invalidation);
    assert!(
        !kernel
            .inspect_zone1_state(&ctx, &chain)
            .unwrap()
            .any_rendered_pin_missing
    );
    assert_eq!(g2.zone1.unwrap().pinned_ids, vec![pin_a]);
}

/// A pin whose `meta` sits exactly at serde_json's 127-level round-trip limit renders in Zone 1; one
/// level more is rejected at `save_item`, so no stored row can make a scope's Zone 1 uncompilable. (The
/// undecodable-stored-row side lives in `cz-core`'s `rt41_list_items_tolerates_*`: `cz-coding` has
/// no SQLite access to forge such a row.)
#[test]
fn zone1_renders_pin_with_meta_at_the_depth_bound_and_save_rejects_deeper() {
    let (_dir, kernel) = open_kernel();
    ensure(&kernel, "ws:a", None);
    let nested = |levels: usize| (1..levels).fold(json!({}), |inner, _| json!({ "k": inner }));
    let save = |meta: serde_json::Value| {
        kernel.clock().advance_ms(1);
        kernel.save_item(SaveItemRequest {
            ctx: ctx_for("ws:a", None),
            scope: scope("ws:a"),
            kind: "fact".to_owned(),
            title: "Deeply annotated pin".to_owned(),
            body: "pin with nested meta".to_owned(),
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
    };
    let pin = save(nested(127)).unwrap().item.id;
    assert!(matches!(
        save(nested(128)).unwrap_err(),
        cz_core::KernelError::InvalidInput(_)
    ));

    let zone1 = CodingHarness::with_default_policy(&kernel)
        .unwrap()
        .compile_zone1(Zone1Request {
            ctx: ctx_for("ws:a", Some("sess_deep")),
            scope_chain: chain("ws:a"),
            force_cold_refresh: true,
        })
        .unwrap();
    assert_eq!(zone1.pinned_ids, vec![pin]);
    assert!(zone1.toc_markdown.contains("Deeply annotated pin"));
}

/// `warm.pinned_ids` only ever names Pins the caller can see right now: a narrower-bound caller in
/// the same Session must not learn Pin IDs from a wider chain (`PRV-06`), and a forgotten Pin drops
/// out of the list while `any_rendered_pin_missing` still reports it (`ZON-02`).
#[test]
fn inspect_zone1_state_returns_only_pins_visible_to_the_caller() {
    let (_dir, kernel) = open_kernel();
    ensure(&kernel, "ws:a", None);
    ensure(&kernel, "user:x", None);
    let pin_a = save_item(&kernel, "ws:a", "rule", "Alpha rule", "alpha", true);
    let pin_x = save_item(&kernel, "user:x", "rule", "Private rule", "private", true);
    let pin_gone = save_item(&kernel, "ws:a", "rule", "Doomed rule", "doomed", true);

    let wide_chain = ScopeChainRequest {
        primary: scope("ws:a"),
        extra_roots: vec![scope("user:x")],
    };
    let sid = Some(SessionId::parse("sess_pins").unwrap());
    let bound = |binding: ScopeChainRequest| {
        RequestContext::new(
            sid.clone(),
            AuthorId::parse("alice:human").unwrap(),
            ChannelName::parse("cli").unwrap(),
            binding,
            None,
        )
    };
    let wide_ctx = bound(wide_chain.clone());
    let narrow_ctx = bound(chain("ws:a"));

    let harness = CodingHarness::with_default_policy(&kernel).unwrap();
    let zone1 = harness
        .compile_zone1(Zone1Request {
            ctx: wide_ctx.clone(),
            scope_chain: wide_chain.clone(),
            force_cold_refresh: true,
        })
        .unwrap();
    assert!(
        zone1.pinned_ids.contains(&pin_x),
        "wide chain renders the user pin"
    );

    // (a) Narrower chain, same Session: the foreign Pin ID is neither listed nor trusted as rendered.
    let narrow = kernel
        .inspect_zone1_state(&narrow_ctx, &chain("ws:a"))
        .unwrap();
    let warm = narrow
        .warm
        .expect("warm state exists for the bound Session");
    assert!(
        !warm.pinned_ids.contains(&pin_x),
        "leaked {pin_x}: {:?}",
        warm.pinned_ids
    );
    assert!(warm.pinned_ids.contains(&pin_a));
    assert!(
        narrow.any_rendered_pin_missing,
        "a stored pin is not visible to this caller"
    );

    // The caller that compiled it still sees everything and nothing is missing.
    let wide = kernel.inspect_zone1_state(&wide_ctx, &wide_chain).unwrap();
    assert!(!wide.any_rendered_pin_missing);
    assert_eq!(wide.warm.unwrap().pinned_ids, zone1.pinned_ids);

    // (b) A forgotten Pin disappears from the list but still flags the cache as stale.
    for mode in [ForgetMode::Hide, ForgetMode::Purge] {
        kernel
            .forget(
                TombstoneTarget::Item(pin_gone.clone()),
                mode,
                "obsolete",
                approval(),
            )
            .unwrap();
        let after = kernel.inspect_zone1_state(&wide_ctx, &wide_chain).unwrap();
        let ids = after.warm.unwrap().pinned_ids;
        assert!(!ids.contains(&pin_gone), "{mode:?} left {pin_gone} listed");
        assert!(ids.contains(&pin_a) && ids.contains(&pin_x));
        assert!(after.any_rendered_pin_missing, "{mode:?}");
    }
}
