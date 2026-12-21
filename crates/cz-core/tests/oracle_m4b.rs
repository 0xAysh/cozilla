#![allow(clippy::unwrap_used, clippy::disallowed_methods, clippy::panic)]
//! `VER-01` step-by-step differential conformance tests for M4b (`STO-11`, `STO-12`, `TRC-02b`).
//!
//! Drives `256` deterministic randomized sequences of `40` ops covering Bi-Temporal `Items`,
//! Supersession/Correction shadowing across multi-level Scopes, Scoped `Links` (Events, Items,
//! canonical `entity:*` endpoints, and CoW shadowing), `item_utility` accounting across Gate
//! commits, citation changes, and feedback switches (including feedback before citation), plus
//! `ForgetMode::{Hide, Purge}` and clock advances. Compares `Kernel` against pure-Rust
//! `ReferenceOracle` **after every single step** (sampling a random chain + temporal query), plus
//! an exhaustive check over all chains and temporal queries at the end of each sequence.

use std::collections::{BTreeMap, BTreeSet};

use cz_core::{
    AuthorId, ChannelName, Clock, CommitRecallRequest, EnsureScopeRequest, EpochMs, EventId,
    ForgetMode, GateCandidatesPayload, GateDecisionReason, HitSource, HumanApproval, IngestRequest,
    ItemId, Kernel, KernelConfig, LinkId, LinkInput, ListItemsRequest, ListLinksRequest,
    QuerySqlRequest, RequestContext, SaveItemRequest, ScopeChainRequest, ScopeId, Sha256Hex,
    TokenCount, TombstoneTarget, TraceCandidateSummary, TraceFeedback, TraceId, TrustTier,
    UpsertLinksRequest,
};
use cz_testkit::oracle::{OracleItem, OracleLink, OracleUtility, ReferenceOracle};
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use serde_json::json;
use tempfile::TempDir;

/// Deterministic splitmix64 PRNG so every seed reproduces identically across runs and platforms.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_add(0x9E37_79B9_7F4A_7C15))
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }

    fn chance(&mut self, num: usize, den: usize) -> bool {
        self.range(den) < num
    }
}

struct TrackedTrace {
    trace_id: TraceId,
    emitted: Vec<ItemId>,
    cited: Vec<ItemId>,
    feedback: Option<bool>,
}

impl TrackedTrace {
    fn feedback_targets(&self) -> &[ItemId] {
        if self.cited.is_empty() {
            &self.emitted
        } else {
            &self.cited
        }
    }
}

fn ctx_for(primary: &ScopeId, extra: &[ScopeId], channel: &str) -> RequestContext {
    let chain = ScopeChainRequest {
        primary: primary.clone(),
        extra_roots: extra.to_vec(),
    };
    RequestContext::new(
        None,
        AuthorId::parse("alice:human").unwrap(),
        ChannelName::parse(channel).unwrap(),
        chain,
        None,
    )
}

fn list_all_items_ordered(
    kernel: &Kernel<SimClock, SimWorkspaceFs, SimEntropy>,
    chain: &ScopeChainRequest,
    as_of: Option<EpochMs>,
    include_historical: bool,
) -> Vec<ItemId> {
    let ctx = ctx_for(&chain.primary, &chain.extra_roots, "cli");
    let mut cursor = None;
    let mut out = Vec::new();
    loop {
        let page = kernel
            .list_items(ListItemsRequest {
                ctx: ctx.clone(),
                scope_chain: chain.clone(),
                kind: None,
                pinned: None,
                cursor,
                limit: 100,
                as_of,
                include_historical,
            })
            .unwrap();
        for item in page.items {
            out.push(item.id);
        }
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    out
}

fn list_all_links(
    kernel: &Kernel<SimClock, SimWorkspaceFs, SimEntropy>,
    chain: &ScopeChainRequest,
    as_of: Option<EpochMs>,
    include_historical: bool,
) -> BTreeSet<LinkId> {
    let ctx = ctx_for(&chain.primary, &chain.extra_roots, "cli");
    kernel
        .list_links(ListLinksRequest {
            ctx,
            scope_chain: chain.clone(),
            src_id: None,
            dst_id: None,
            rel: None,
            limit: 200,
            as_of,
            include_historical,
        })
        .unwrap()
        .into_iter()
        .map(|l| l.id)
        .collect()
}

fn query_id_depths<T: Ord>(
    kernel: &Kernel<SimClock, SimWorkspaceFs, SimEntropy>,
    chain: &ScopeChainRequest,
    as_of: Option<EpochMs>,
    view: &str,
    parse: impl Fn(&str) -> T,
) -> BTreeMap<T, usize> {
    let ctx = ctx_for(&chain.primary, &chain.extra_roots, "cli");
    let resp = kernel
        .query_sql(QuerySqlRequest {
            ctx,
            scope_chain: chain.clone(),
            sql: format!("SELECT id, scope_depth FROM {view} ORDER BY id"),
            as_of,
        })
        .unwrap();
    assert!(!resp.truncated, "{view} query unexpectedly truncated");
    resp.rows
        .into_iter()
        .map(|row| {
            let id = parse(row[0].as_str().unwrap());
            let depth = usize::try_from(row[1].as_i64().unwrap()).unwrap();
            (id, depth)
        })
        .collect()
}

fn assert_query_matches_oracle(
    label: &str,
    kernel: &Kernel<SimClock, SimWorkspaceFs, SimEntropy>,
    oracle: &ReferenceOracle,
    chain: &ScopeChainRequest,
    as_of: Option<EpochMs>,
    include_historical: bool,
    all_items: &[ItemId],
) {
    let now_ms = kernel.clock().now_ms();
    let actual_ordered = list_all_items_ordered(kernel, chain, as_of, include_historical);
    let actual_items: BTreeSet<ItemId> = actual_ordered.iter().cloned().collect();
    let expected_map = oracle.visible_items_at(chain, as_of, include_historical, now_ms);
    let expected_items: BTreeSet<ItemId> = expected_map.keys().cloned().collect();
    assert_eq!(
        actual_items, expected_items,
        "{label}: scoped_items diverged for chain={chain:?} as_of={as_of:?} hist={include_historical}"
    );
    // Verify depth ordering matches ReferenceOracle (`list_items` orders by `scope_depth ASC`).
    let mut prev_depth = 0usize;
    for id in &actual_ordered {
        let depth = expected_map[id];
        assert!(
            depth >= prev_depth,
            "{label}: list_items returned depth {depth} after {prev_depth} for chain={chain:?}"
        );
        prev_depth = depth;
    }

    let actual_links = list_all_links(kernel, chain, as_of, include_historical);
    let expected_link_map = oracle.visible_links_at(chain, as_of, include_historical, now_ms);
    let expected_links: BTreeSet<LinkId> = expected_link_map.keys().cloned().collect();
    assert_eq!(
        actual_links, expected_links,
        "{label}: scoped_links diverged for chain={chain:?} as_of={as_of:?} hist={include_historical}"
    );

    // For Current and AsOf modes (what `scoped_items` / `scoped_links` / `scoped_events` expose),
    // also assert exact `(id -> scope_depth)` map equality directly against the TEMP VIEWs (`VER-01`).
    if !include_historical {
        let sql_items = query_id_depths(kernel, chain, as_of, "scoped_items", |s| {
            ItemId::parse(s).unwrap()
        });
        assert_eq!(
            sql_items, expected_map,
            "{label}: exact scoped_items (id, depth) diverged for chain={chain:?} as_of={as_of:?}"
        );
        let sql_links = query_id_depths(kernel, chain, as_of, "scoped_links", |s| {
            LinkId::parse(s).unwrap()
        });
        assert_eq!(
            sql_links, expected_link_map,
            "{label}: exact scoped_links (id, depth) diverged for chain={chain:?} as_of={as_of:?}"
        );
        let sql_events = query_id_depths(kernel, chain, as_of, "scoped_events", |s| {
            EventId::parse(s).unwrap()
        });
        let expected_events = oracle.visible_events(chain);
        assert_eq!(
            sql_events, expected_events,
            "{label}: exact scoped_events (id, depth) diverged for chain={chain:?}"
        );
    }

    if as_of.is_none() && !include_historical && !all_items.is_empty() {
        let ctx = ctx_for(&chain.primary, &chain.extra_roots, "cli");
        let actual_u: BTreeMap<ItemId, OracleUtility> = kernel
            .get_item_utility(&ctx, chain, all_items)
            .unwrap()
            .into_iter()
            .map(|(id, u)| {
                (
                    id,
                    OracleUtility {
                        shown_count: u.shown_count,
                        cited_count: u.cited_count,
                        helped_count: u.helped_count,
                        hurt_count: u.hurt_count,
                    },
                )
            })
            .collect();
        let expected_u = oracle.visible_utility(chain, all_items, now_ms);
        assert_eq!(
            actual_u, expected_u,
            "{label}: item_utility diverged for chain={chain:?} at now={now_ms:?}"
        );
    }
}

fn run_seed(seed: u64) {
    let dir = TempDir::new().unwrap();
    let base_time = 1_765_000_000_000_i64;
    let kernel = Kernel::open(
        KernelConfig::for_db(dir.path().join("store.db")),
        SimClock::new(base_time),
        SimWorkspaceFs::new(),
        SimEntropy::new(seed ^ 0x5A5A_1234_ABCD_0001),
    )
    .unwrap();
    let mut oracle = ReferenceOracle::new();
    let mut rng = Rng::new(seed);

    let scopes = [
        ScopeId::parse("repo:m4b").unwrap(),
        ScopeId::parse("ws:m4b-a").unwrap(),
        ScopeId::parse("ws:m4b-b").unwrap(),
    ];
    for (idx, sid) in scopes.iter().enumerate() {
        let parent = if idx == 0 {
            None
        } else {
            Some(scopes[0].clone())
        };
        kernel
            .ensure_scope(EnsureScopeRequest {
                id: sid.clone(),
                parent_id: parent.clone(),
                ephemeral: false,
                protected: false,
            })
            .unwrap();
        oracle
            .ensure_scope(sid.clone(), parent, false, false)
            .unwrap();
    }

    let chains = [
        ScopeChainRequest::single(scopes[0].clone()),
        ScopeChainRequest::single(scopes[1].clone()),
        ScopeChainRequest::single(scopes[2].clone()),
        ScopeChainRequest {
            primary: scopes[1].clone(),
            extra_roots: vec![scopes[2].clone()],
        },
    ];
    let as_of_samples = [EpochMs(base_time + 5_000), EpochMs(base_time + 25_000)];
    let approval = HumanApproval::from_explicit_human(
        AuthorId::parse("alice:human").unwrap(),
        "m4b oracle approval",
    )
    .unwrap();
    let zero_hash = Sha256Hex::parse("0".repeat(64)).unwrap();
    let entities = ["entity:pgbouncer", "entity:auth_pool"];

    let mut item_ids: Vec<ItemId> = Vec::new();
    let mut item_tokens: BTreeMap<ItemId, String> = BTreeMap::new();
    let mut event_ids: Vec<EventId> = Vec::new();
    let mut link_ids: Vec<LinkId> = Vec::new();
    let mut traces: Vec<TrackedTrace> = Vec::new();

    for step in 0..40usize {
        let op = rng.range(10);
        match op {
            // 0..=2: Save bi-temporal Item with optional Supersession/Correction
            0..=2 => {
                let scope = &scopes[rng.range(scopes.len())];
                let trusted = rng.chance(3, 4);
                let channel = if trusted { "cli" } else { "mcp-tool" };
                let ctx = ctx_for(scope, &[], channel);
                let lineage = rng.range(4);
                let target = if item_ids.is_empty() || lineage == 0 {
                    None
                } else {
                    Some(item_ids[rng.range(item_ids.len())].clone())
                };
                let (supersedes_id, corrects_id) = match lineage {
                    1 => (target, None),
                    2 => (None, target),
                    _ => (None, None),
                };
                let (valid_from, valid_to) = match rng.range(5) {
                    0 => (None, None),
                    1 => (Some(EpochMs(base_time)), Some(EpochMs(base_time + 15_000))),
                    2 => (Some(EpochMs(base_time + 10_000)), None),
                    3 => (
                        Some(EpochMs(base_time + 5_000)),
                        Some(EpochMs(base_time + 30_000)),
                    ),
                    _ => (None, Some(EpochMs(base_time + 20_000))),
                };
                // Fixed-width, delimiter-terminated token so no token is a substring of another.
                let tok = format!("tok_{seed:04}_{step:02}_end");
                let res = kernel.save_item(SaveItemRequest {
                    ctx,
                    scope: scope.clone(),
                    kind: "fact".to_owned(),
                    title: format!("item {step} {tok}"),
                    body: format!("plain body {step} {tok}"),
                    tags: tok.clone(),
                    pinned: false,
                    supersedes_id,
                    corrects_id,
                    source_ids: Vec::new(),
                    relies_on: Vec::new(),
                    root_id: None,
                    anchors: Vec::new(),
                    meta: json!({}),
                    approval: if rng.chance(1, 2) {
                        Some(approval.clone())
                    } else {
                        None
                    },
                    valid_from,
                    valid_to,
                });
                if let Ok(rec) = res {
                    oracle.record_item_with_validity(
                        OracleItem {
                            id: rec.item.id.clone(),
                            scope_id: rec.item.scope_id.clone(),
                            status: rec.item.status,
                            trust_tier: rec.item.trust_tier,
                            supersedes_id: rec.item.supersedes_id.clone(),
                            corrects_id: rec.item.corrects_id.clone(),
                            pinned: rec.item.pinned,
                        },
                        rec.item.valid_from,
                        rec.item.valid_to,
                    );
                    item_tokens.insert(rec.item.id.clone(), tok);
                    item_ids.push(rec.item.id);
                }
            }
            // 3: Ingest plain Event (no automatic entity extraction so oracle tracks all links)
            3 => {
                let scope = &scopes[rng.range(scopes.len())];
                let tainted = rng.chance(1, 4);
                let channel = if tainted { "web-fetch" } else { "cli" };
                let recs = kernel
                    .ingest(vec![IngestRequest {
                        scope: scope.clone(),
                        parent_scope: None,
                        auto_create_scope: false,
                        channel: ChannelName::parse(channel).unwrap(),
                        event_time: kernel.clock().now_ms(),
                        author: AuthorId::parse("alice:human").unwrap(),
                        session_id: None,
                        bound_session_id: None,
                        external_ref: Some(format!("m4b:ev:{seed}:{step}")),
                        entities: String::new(),
                        title: format!("event {step}"),
                        body: format!("plain event body {step}"),
                        raw: String::new(),
                        kind: "turn".to_owned(),
                        root_id: None,
                        meta: json!({}),
                    }])
                    .unwrap();
                if let Some(ev_id) = recs[0].event_id.clone() {
                    oracle.record_event(ev_id.clone(), scope.clone(), recs[0].trust_tier);
                    event_ids.push(ev_id);
                }
            }
            // 4: Upsert Scoped Link across Events / Items / canonical entity:*
            4 => {
                let scope = &scopes[rng.range(scopes.len())];
                let trusted = rng.chance(2, 3);
                let channel = if trusted { "cli" } else { "mcp-tool" };
                let ctx = ctx_for(scope, &[], channel);
                let pick_ep = |rng: &mut Rng| -> String {
                    match rng.range(3) {
                        0 if !item_ids.is_empty() => {
                            item_ids[rng.range(item_ids.len())].as_str().to_owned()
                        }
                        1 if !event_ids.is_empty() => {
                            event_ids[rng.range(event_ids.len())].as_str().to_owned()
                        }
                        _ => entities[rng.range(entities.len())].to_owned(),
                    }
                };
                let src_id = pick_ep(&mut rng);
                let dst_id = pick_ep(&mut rng);
                let rel = ["about", "depends_on", "mentions"][rng.range(3)].to_owned();
                if let Ok(saved) = kernel.upsert_links(UpsertLinksRequest {
                    ctx,
                    scope_id: scope.clone(),
                    links: vec![LinkInput {
                        src_id,
                        rel,
                        dst_id,
                        weight: 1.0,
                        meta: json!({}),
                    }],
                }) {
                    for l in saved {
                        oracle.record_link(OracleLink {
                            id: l.id.clone(),
                            scope_id: l.scope_id,
                            src_id: l.src_id,
                            rel: l.rel,
                            dst_id: l.dst_id,
                            trust_tier: l.trust_tier,
                        });
                        if !link_ids.contains(&l.id) {
                            link_ids.push(l.id);
                        }
                    }
                }
            }
            // 5: Commit Gate recall emitting 1..=2 currently visible Items (`shown_count`)
            5 => {
                let chain = &chains[rng.range(chains.len())];
                let now_ms = kernel.clock().now_ms();
                let visible: Vec<ItemId> = oracle
                    .visible_items_at(chain, None, false, now_ms)
                    .into_keys()
                    .collect();
                if !visible.is_empty() {
                    let count = (rng.range(2) + 1).min(visible.len());
                    let mut chosen: Vec<ItemId> = Vec::with_capacity(count);
                    for _ in 0..count {
                        let id = visible[rng.range(visible.len())].clone();
                        if !chosen.contains(&id) {
                            chosen.push(id);
                        }
                    }
                    let candidates: Vec<TraceCandidateSummary> = chosen
                        .iter()
                        .map(|id| TraceCandidateSummary {
                            id: id.as_str().to_owned(),
                            source: HitSource::Item,
                            score: 0.85,
                            raw_bm25: 1.0,
                            bm25_norm: 0.85,
                            entity_boost: 0.0,
                            scope_bonus: 0.0,
                            kind_bonus: 0.0,
                            trust_mult: 1.0,
                            anchor_mult: 1.0,
                            scope_depth: 0,
                            anchor_status: None,
                            has_exact_entity_hit: false,
                            token_cost: 12,
                            byte_cost: Some(48),
                            root_id: id.as_str().to_owned(),
                            citation_tokens: vec![item_tokens.get(id).cloned().unwrap_or_default()],
                            pinned: false,
                        })
                        .collect();
                    let pairs = GateCandidatesPayload::expected_pair_count(candidates.len());
                    let emitted_strs: Vec<String> =
                        chosen.iter().map(|id| id.as_str().to_owned()).collect();
                    let ctx = ctx_for(&chain.primary, &chain.extra_roots, "cli");
                    let receipt = kernel
                        .commit_recall(CommitRecallRequest {
                            ctx,
                            scope_chain: chain.clone(),
                            zone1_update: None,
                            rendered_pin_ids: Vec::new(),
                            zone1_hash: zero_hash.clone(),
                            candidates_payload: GateCandidatesPayload {
                                candidates,
                                pairwise_jaccard: vec![0.0; pairs],
                                card_overhead_tokens: 10,
                                card_overhead_bytes: Some(40),
                                decision_reason: Some(GateDecisionReason::FiredUncontested {
                                    top_score: 0.85,
                                    threshold: 0.45,
                                }),
                                trigger_candidate_id: Some(emitted_strs[0].clone()),
                                zone1_recompiled: Some(false),
                                zone1_critical_invalidation: Some(false),
                                erasure_affected: false,
                            },
                            emitted_ids: emitted_strs,
                            referenced_source_ids: Vec::new(),
                            exclude_caller_session_events: false,
                            exclude_pinned_items: false,
                            gate_fired: true,
                            injected_tokens: TokenCount(24),
                            turn_id: None,
                            turn_cursor: None,
                            start_us: 0,
                        })
                        .unwrap();
                    let actually_emitted: Vec<ItemId> = receipt
                        .emitted_ids
                        .iter()
                        .map(|s| ItemId::parse(s).unwrap())
                        .collect();
                    oracle.record_shown(&actually_emitted);
                    traces.push(TrackedTrace {
                        trace_id: receipt.trace_id,
                        emitted: actually_emitted,
                        cited: Vec::new(),
                        feedback: None,
                    });
                }
            }
            // 6: Record / update turn citations (`record_turn_outcome`, including after feedback!)
            6 => {
                if !traces.is_empty() {
                    let idx = rng.range(traces.len());
                    let emitted = traces[idx].emitted.clone();
                    let mut text = String::from("assistant response:");
                    let mut next_cited = Vec::new();
                    for id in &emitted {
                        if rng.chance(1, 2)
                            && let Some(tok) = item_tokens.get(id)
                        {
                            text.push(' ');
                            text.push_str(tok);
                            next_cited.push(id.clone());
                        }
                    }
                    let receipt = kernel
                        .record_turn_outcome(&traces[idx].trace_id, &text)
                        .unwrap();
                    let actual_cited: Vec<ItemId> = receipt
                        .cited_ids
                        .iter()
                        .filter_map(|s| ItemId::parse(s).ok())
                        .collect();
                    assert_eq!(
                        actual_cited.iter().collect::<BTreeSet<_>>(),
                        next_cited.iter().collect::<BTreeSet<_>>(),
                        "citation extraction drifted for seed={seed} step={step}"
                    );
                    let prev_cited = traces[idx].cited.clone();
                    let prev_targets = traces[idx].feedback_targets().to_vec();
                    let prev_fb = traces[idx].feedback;
                    oracle.record_cited_delta(&prev_cited, &actual_cited);
                    traces[idx].cited = actual_cited;
                    if let Some(fb) = prev_fb {
                        let next_targets = traces[idx].feedback_targets().to_vec();
                        oracle.record_feedback_delta(
                            &prev_targets,
                            Some(fb),
                            &next_targets,
                            Some(fb),
                        );
                    }
                }
            }
            // 7: Record / flip operator feedback (`helped` <-> `hurt`)
            7 => {
                if !traces.is_empty() {
                    let idx = rng.range(traces.len());
                    let next_helped = rng.chance(1, 2);
                    let fb = if next_helped {
                        TraceFeedback::Helped
                    } else {
                        TraceFeedback::Hurt
                    };
                    let _ = kernel.record_feedback(&traces[idx].trace_id, fb).unwrap();
                    let targets = traces[idx].feedback_targets().to_vec();
                    let prev_fb = traces[idx].feedback;
                    if prev_fb != Some(next_helped) {
                        oracle.record_feedback_delta(
                            &targets,
                            prev_fb,
                            &targets,
                            Some(next_helped),
                        );
                        traces[idx].feedback = Some(next_helped);
                    }
                }
            }
            // 8: Forget (Hide or Purge) an Item, Event, or Link
            8 => {
                let mode = if rng.chance(1, 2) {
                    ForgetMode::Purge
                } else {
                    ForgetMode::Hide
                };
                match rng.range(3) {
                    0 if !item_ids.is_empty() => {
                        let id = item_ids[rng.range(item_ids.len())].clone();
                        let scope = oracle.items.get(&id).unwrap().scope_id.clone();
                        if let Ok(rec) = kernel.forget(
                            TombstoneTarget::Item(id.clone()),
                            mode,
                            "oracle forget item",
                            approval.clone(),
                        ) {
                            oracle.forget(&TombstoneTarget::Item(id.clone()), mode);
                            if mode == ForgetMode::Purge {
                                for t in &mut traces {
                                    t.emitted.retain(|e| e != &id);
                                    let had_cited = t.cited.iter().any(|c| c == &id);
                                    t.cited.retain(|c| c != &id);
                                    if had_cited && t.cited.is_empty() {
                                        t.feedback = None;
                                    }
                                }
                            }
                            if let Some(audit_id) = rec.purge_audit_event_id {
                                oracle.record_event(audit_id, scope, TrustTier::Trusted);
                            }
                        }
                    }
                    1 if !event_ids.is_empty() => {
                        let id = event_ids[rng.range(event_ids.len())].clone();
                        let scope = oracle.events.get(&id).unwrap().scope_id.clone();
                        if let Ok(rec) = kernel.forget(
                            TombstoneTarget::Event(id.clone()),
                            mode,
                            "oracle forget event",
                            approval.clone(),
                        ) {
                            oracle.forget(&TombstoneTarget::Event(id), mode);
                            if let Some(audit_id) = rec.purge_audit_event_id {
                                oracle.record_event(audit_id, scope, TrustTier::Trusted);
                            }
                        }
                    }
                    2 if !link_ids.is_empty() => {
                        let id = link_ids[rng.range(link_ids.len())].clone();
                        if let Ok(rec) = kernel.forget(
                            TombstoneTarget::Link(id.clone()),
                            mode,
                            "oracle forget link",
                            approval.clone(),
                        ) {
                            let scope = oracle.links.get(&id).map(|l| l.scope_id.clone());
                            oracle.forget(&TombstoneTarget::Link(id), mode);
                            if let (Some(audit_id), Some(scope)) = (rec.purge_audit_event_id, scope)
                            {
                                oracle.record_event(audit_id, scope, TrustTier::Trusted);
                            }
                        }
                    }
                    _ => {}
                }
            }
            // 9: Advance SimClock across Bi-Temporal validity windows
            _ => {
                kernel.clock().advance_ms(4_000);
            }
        }

        // VER-01: after EVERY step, sample a random ScopeChain and a Current/AsOf mode to assert
        // 100% exact `(id, scope_depth)` equality for scoped_items, scoped_links, and scoped_events
        // (plus item_utility on Current), and also sample `include_historical` alongside it.
        let sampled_chain = &chains[rng.range(chains.len())];
        let as_of = match rng.range(3) {
            0 => None,
            1 => Some(as_of_samples[0]),
            _ => Some(as_of_samples[1]),
        };
        assert_query_matches_oracle(
            &format!("seed={seed} step={step}"),
            &kernel,
            &oracle,
            sampled_chain,
            as_of,
            false,
            &item_ids,
        );
        if rng.chance(1, 3) {
            assert_query_matches_oracle(
                &format!("seed={seed} step={step} hist"),
                &kernel,
                &oracle,
                sampled_chain,
                None,
                true,
                &item_ids,
            );
        }
    }

    // Final exhaustive check across all chains and all temporal queries.
    for chain in &chains {
        assert_query_matches_oracle(
            &format!("seed={seed} final-current"),
            &kernel,
            &oracle,
            chain,
            None,
            false,
            &item_ids,
        );
        assert_query_matches_oracle(
            &format!("seed={seed} final-hist"),
            &kernel,
            &oracle,
            chain,
            None,
            true,
            &item_ids,
        );
        for &ts in &as_of_samples {
            assert_query_matches_oracle(
                &format!("seed={seed} final-as-of"),
                &kernel,
                &oracle,
                chain,
                Some(ts),
                false,
                &item_ids,
            );
        }
    }
}

fn run_seeds(seeds: &[u64]) {
    let workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4)
        .min(8);
    std::thread::scope(|scope| {
        for worker in 0..workers {
            scope.spawn(move || {
                let mut idx = worker;
                while idx < seeds.len() {
                    run_seed(seeds[idx]);
                    idx += workers;
                }
            });
        }
    });
}

#[test]
fn ver_01_stepwise_m4b_oracle_fast() {
    // 32 deterministic sequences (including regression seeds 12, 27, 52) for fast CI feedback.
    let mut seeds: Vec<u64> = (0..26).collect();
    seeds.extend([27, 52, 127, 142, 145, 221]);
    run_seeds(&seeds);
}

#[test]
fn slow_ver_01_stepwise_m4b_oracle_256_sequences() {
    let seeds: Vec<u64> = (0..256).collect();
    run_seeds(&seeds);
}
