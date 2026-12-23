#![allow(clippy::unwrap_used, clippy::expect_used)]

//! VER-05 Fixture 9 (CUR-01..06): the same WAL store supplies routing, tier evidence,
//! outcome utility, promotion, replay, and both reader packing measurements.

use std::collections::BTreeMap;

use cz_coding::{
    ApplyReservedCurationRequest, CodingHarness, CrossScopePromotionRequest, CurationBatch,
    CurationBatchRequest, CurationInputSet, CurationPrices, CurationReport, GatePolicy,
    GateRequest, OutcomeReviewConfig, OutcomeReviewRequest, RemSynthesisRequest, ReplayRequest,
    SalienceConfig, SimilarItemHint, SurpriseCheckRequest, SurpriseReport, SurpriseSignal,
    coding_kernel_config, default_reasoning_effort, default_run_cap_micros,
    default_tier_token_headroom, parse_curation_proposal, utility_salience_multiplier,
};
use cz_core::{
    AdvanceSurpriseWatermarkRequest, Clock, CurationCursors, CurationTier, CurationUsage,
    EnsureScopeRequest, EpochMs, EventId, HitSource, InboxRequest, IngestRequest, ItemId,
    ItemRecord, ItemStatus, KernelError, LamportTs, ListItemsRequest, ListLinksRequest, MmrMode,
    RequestContext, ReserveCurationRunRequest, ScopeId, SearchHit, SearchRequest, SearchSortOrder,
    SliceRequest, TokenCount, TraceFeedback, TrustTier,
};
use cz_testkit::kernel_fixtures::{
    SimKernel, chain, ctx, ctx_on_channel, ensure_scope, item_request, temp_sim_kernel,
};
use serde_json::{Value, json};

const REPO: &str = "repo:helios";
const MAIN: &str = "ws:main";
const PEER: &str = "ws:peer";
const GLOBAL: &str = "learnings:global";
const LESSON: &str = "Helios pooldrift recovery";
const DIAGNOSIS: &str = "Checkout timed out because stale leases held pool slots. Rotate the lease generation before retrying.";
const CUES: [&str; 2] = ["checkout timeout after migration", "stale pool lease"];
const RULED_OUT: &str = "Increasing the pool size did not release the old leases.";

#[derive(Default)]
struct Aliases(BTreeMap<String, String>);

impl Aliases {
    fn add(&mut self, id: impl ToString, label: &str) {
        let id = id.to_string();
        let prefix = id.split_once('_').unwrap().0;
        let alias = format!("<{prefix}:{label}>");
        assert!(!self.0.values().any(|value| value == &alias));
        assert!(self.0.insert(id, alias).is_none());
    }

    fn redact(&self, value: &Value) -> String {
        let mut text = serde_json::to_string_pretty(value).unwrap();
        for (id, alias) in &self.0 {
            text = text.replace(id, alias);
        }
        let generated_id =
            regex::Regex::new(r"(?:it|ev|tr|an|lk)_[0-7][0-9A-HJKMNP-TV-Z]{25}").unwrap();
        assert!(!generated_id.is_match(&text), "{text}");
        text
    }
}

/// A local scripted caller. Each accepted request goes through the real spend reservation,
/// JSON parser, and atomic application. A denial never consumes a scripted response.
struct ScriptedDreamer<'a> {
    kernel: &'a SimKernel,
    prices: CurationPrices,
    calls: Vec<CurationTier>,
}

impl<'a> ScriptedDreamer<'a> {
    fn new(kernel: &'a SimKernel) -> Self {
        Self {
            kernel,
            prices: CurationPrices::per_million_usd(4.0, 1.0, 20.0).unwrap(),
            calls: Vec::new(),
        }
    }

    fn upper_bound(&self, batch: &CurationBatch) -> Result<CurationUsage, KernelError> {
        let prompt_tokens = u64::from(TokenCount::estimate(&batch.prompt_payload).0);
        let (output, reasoning) = default_tier_token_headroom(batch.tier);
        self.prices
            .upper_bound(prompt_tokens, output, reasoning, false)
    }

    fn run(
        &mut self,
        operator: &RequestContext,
        (batch, input_set): (CurationBatch, CurationInputSet),
        caps: (u64, u64),
        scripted_deltas: impl FnOnce() -> Value,
    ) -> Result<CurationReport, KernelError> {
        let tier = batch.tier;
        let upper_bound = self.upper_bound(&batch)?;
        let run_id = self
            .kernel
            .reserve_curation_run(ReserveCurationRunRequest {
                ctx: operator.clone(),
                scope_id: input_set.scope_chain.primary.clone(),
                tier,
                model_id: "fixture-9-script".to_owned(),
                reasoning_effort: default_reasoning_effort(tier).map(str::to_owned),
                upper_bound,
                per_run_cap_micros: caps.0,
                rolling_24h_cap_micros: caps.1,
            })?;
        self.calls.push(tier);
        let raw = json!({"deltas": scripted_deltas()}).to_string();
        let proposal = parse_curation_proposal(&raw)?;
        let usage = self.prices.usage(
            upper_bound.input_tokens,
            0,
            u64::from(TokenCount::estimate(&raw).0),
            false,
        )?;
        let harness = CodingHarness::with_default_policy(self.kernel)?;
        let result = harness.apply_reserved_curation(ApplyReservedCurationRequest {
            ctx: operator.clone(),
            run_id,
            input_set,
            usage: Some(usage),
            deltas: proposal.deltas,
            policy_candidate: proposal.policy_candidate,
        })?;
        assert_eq!(result.usage.run_count, 1);
        assert!(!result.already_settled);
        assert!(!result.report.rejected_policy);
        assert!(result.report.quarantined_items.is_empty());
        Ok(result.report)
    }
}

fn default_caps(tier: CurationTier) -> (u64, u64) {
    let tier_cap = default_run_cap_micros(tier);
    assert_eq!(
        tier_cap,
        if tier == CurationTier::RemSynthesis {
            2_500_000
        } else {
            500_000
        }
    );
    (tier_cap, 5_000_000)
}

fn ingest(
    kernel: &SimKernel,
    session: &RequestContext,
    kind: &str,
    title: &str,
    body: &str,
    meta: Value,
) -> (EventId, LamportTs) {
    kernel.clock().advance_ms(10);
    let receipt = kernel
        .ingest(vec![IngestRequest {
            scope: session.binding().primary.clone(),
            channel: session.channel().clone(),
            event_time: kernel.clock().now_ms(),
            author: session.author_id().clone(),
            session_id: session.session_id().cloned(),
            bound_session_id: session.session_id().cloned(),
            external_ref: None,
            root_id: None,
            kind: kind.to_owned(),
            entities: String::new(),
            title: title.to_owned(),
            body: body.to_owned(),
            raw: String::new(),
            meta,
            auto_create_scope: false,
            parent_scope: None,
        }])
        .unwrap()
        .remove(0);
    (receipt.event_id.unwrap(), receipt.lamport_ts.unwrap())
}

fn visible(
    kernel: &SimKernel,
    operator: &RequestContext,
    as_of: Option<EpochMs>,
) -> Vec<ItemRecord> {
    kernel
        .list_items(ListItemsRequest {
            ctx: operator.clone(),
            scope_chain: operator.binding().clone(),
            kind: None,
            pinned: None,
            cursor: None,
            limit: 100,
            as_of,
            include_historical: false,
        })
        .unwrap()
        .items
}

fn get_item(kernel: &SimKernel, operator: &RequestContext, id: &ItemId) -> ItemRecord {
    visible(kernel, operator, None)
        .into_iter()
        .find(|item| &item.id == id)
        .unwrap()
}

fn provisional(
    kernel: &SimKernel,
    scope: &str,
    title: &str,
    body: &str,
    source: &EventId,
) -> ItemRecord {
    let writer = ctx_on_channel(Some("sess_prior_curator"), "curator", chain(scope, &[]));
    let item = kernel
        .save_item(cz_core::SaveItemRequest {
            approval: None,
            body: body.to_owned(),
            source_ids: vec![source.to_string()],
            valid_from: Some(kernel.clock().now_ms()),
            ..item_request(&writer, scope, title)
        })
        .unwrap()
        .item;
    assert_eq!(
        (item.trust_tier, item.status),
        (TrustTier::Provisional, ItemStatus::Active)
    );
    item
}

fn inbox(kernel: &SimKernel, scope: &str) -> Vec<ItemRecord> {
    kernel
        .list_quarantined(InboxRequest {
            scope_id: Some(ScopeId::parse(scope).unwrap()),
            limit: 10,
            include_tainted: false,
            approval: None,
        })
        .unwrap()
}

fn batch_request(operator: &RequestContext, tier: CurationTier) -> CurationBatchRequest {
    CurationBatchRequest {
        ctx: operator.clone(),
        scope_chain: operator.binding().clone(),
        tier,
        max_events: 100,
        similar_active_hints: Vec::new(),
    }
}

fn surprise_request(
    operator: &RequestContext,
    since_lamport_ts: LamportTs,
) -> SurpriseCheckRequest {
    SurpriseCheckRequest {
        ctx: operator.clone(),
        scope_chain: operator.binding().clone(),
        since_lamport_ts,
    }
}

fn gate_request(operator: &RequestContext, prompt: &str, turn: &str) -> GateRequest {
    GateRequest {
        ctx: operator.clone(),
        scope_chain: operator.binding().clone(),
        prompt: prompt.to_owned(),
        open_files: Vec::new(),
        active_resources: Vec::new(),
        force_cold_refresh: false,
        turn_id: Some(turn.to_owned()),
        turn_cursor: None,
        external_candidates: Vec::new(),
    }
}

fn search_request(operator: &RequestContext, query: &str) -> SearchRequest {
    SearchRequest {
        ctx: operator.clone(),
        scope_chain: operator.binding().clone(),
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

fn debug_events(kernel: &SimKernel, session: &RequestContext, worktree: &str) -> Vec<EventId> {
    [
        ("test_result", "Checkout regression", "The checkout test failed while the pooldrift migration replayed a retained checkout. The timeout arrived after the worker selected an existing lease. A second worker queued behind that checkout and could not obtain a slot. The trace showed a successful connection greeting, followed by several attempts to reuse the first lease.", "fail"),
        ("user_correction", "Operator correction", "No, use lease generation rotation. The pooldrift failure occurs with both pool sizes. We compared checkout attempts with a clean database and with pre-existing leases from the previous schema. Only the database retaining its existing leases reproduced the wait, so the patch should target lease generation rather than capacity.", ""),
        ("observation", "Lease inspection", "The pooldrift trace identified the old generation on all retained slots. The inspection also found that the waiting worker chose one of those slots before checking whether it belonged to the current migration. Increasing the slot count changed queue depth but kept assigning workers to old leases during replay.", ""),
        ("test_result", "Checkout verified", "The checkout test passed after pooldrift replay rotated the generation before assigning slots. The same retained checkout and the queued worker both obtained current leases. The test recorded the assignment order and checked that the retired generation was absent even when the worker retried after the first wait.", "pass"),
    ].into_iter().map(|(kind, title, body, outcome)| {
        ingest(kernel, session, kind, &format!("{worktree} Helios {title}"), body, json!({"test_status": outcome})).0
    }).collect()
}

struct Dream {
    playbook: ItemRecord,
    sources: Vec<EventId>,
    route: SurpriseReport,
    state: Option<ItemRecord>,
}

fn dream(
    dreamer: &mut ScriptedDreamer<'_>,
    operator: &RequestContext,
    before: Option<&ItemRecord>,
    sources: Vec<EventId>,
) -> Dream {
    let kernel = dreamer.kernel;
    let harness = CodingHarness::with_default_policy(kernel).unwrap();
    let request = surprise_request(operator, LamportTs(0));
    let route = harness.detect_session_surprise(request.clone()).unwrap();
    assert_eq!(route, harness.detect_session_surprise(request).unwrap());
    assert!(route.should_curate);
    assert_eq!(route.recommended_tier, CurationTier::DeepDream);
    assert!(
        route.signals.contains(&SurpriseSignal::FailToPassRecovery),
        "{route:?}"
    );
    assert!(
        route.signals.contains(&SurpriseSignal::UserCorrection),
        "{route:?}"
    );

    let tier = CurationTier::DeepDream;
    let prepared = harness
        .prepare_reserved_curation_batch(CurationBatchRequest {
            similar_active_hints: before
                .iter()
                .map(|item| SimilarItemHint::new(item.id.clone(), 0.92))
                .collect(),
            ..batch_request(operator, tier)
        })
        .unwrap();
    assert_eq!(prepared.1.event_ids, sources);
    assert_eq!(
        Some(&route.newest_lamport_ts),
        prepared.0.events.last().map(|event| &event.lamport_ts)
    );
    assert!(
        prepared
            .0
            .prompt_payload
            .contains("No, use lease generation rotation.")
    );
    if let Some(old) = before {
        assert!(prepared.1.item_ids.contains(&old.id));
        assert!(prepared.0.prompt_payload.contains(old.id.as_str()));
    }
    let valid_from = kernel.clock().now_ms();
    let report = dreamer.run(operator, prepared, default_caps(tier), || {
        let mut deltas = vec![json!({
            "stratum": "procedural", "kind": "playbook", "title": LESSON, "body": DIAGNOSIS,
            "source_ids": sources, "ruled_out_paths": [RULED_OUT], "trigger_cues": CUES,
            "links": [{"rel": "fixes", "dst_id": "entity:lease_generation"}]
        })];
        if let Some(old) = before {
            deltas.push(json!({
                "stratum": "canonical_state", "kind": "fact",
                "title": "Helios pool uses generation rotation", "body": "Pool lease generations rotate before checkout.",
                "source_ids": [&sources[3]], "supersedes_id": old.id, "valid_from": valid_from
            }));
        }
        json!(deltas)
    }).unwrap();
    assert_eq!(
        report.applied_items.len(),
        1 + usize::from(before.is_some())
    );
    assert_eq!(report.added_links, 3);
    let playbook = get_item(kernel, operator, &report.applied_items[0]);
    assert_eq!(playbook.trust_tier, TrustTier::Provisional);
    assert_eq!(
        playbook.source_ids,
        sources.iter().map(ToString::to_string).collect::<Vec<_>>()
    );
    assert!(playbook.body.contains(DIAGNOSIS));
    assert!(playbook.body.contains(RULED_OUT));
    let links = kernel
        .list_links(ListLinksRequest {
            ctx: operator.clone(),
            scope_chain: operator.binding().clone(),
            src_id: Some(playbook.id.to_string()),
            dst_id: None,
            rel: None,
            limit: 10,
            as_of: None,
            include_historical: false,
        })
        .unwrap();
    assert_eq!(links.len(), 3);
    assert!(
        links
            .iter()
            .any(|link| link.rel == "fixes" && link.dst_id == "entity:lease_generation")
    );
    for cue in CUES {
        assert!(playbook.tags.contains(cue));
        assert!(
            links.iter().any(|link| {
                link.rel == "about"
                    && link.dst_id == format!("entity:{}", cue.replace(' ', "_"))
                    && link.meta["trigger_cue"] == cue
            }),
            "{links:?}"
        );
    }
    let state = before.map(|old| {
        let state = get_item(kernel, operator, &report.applied_items[1]);
        assert_eq!(state.supersedes_id.as_ref(), Some(&old.id));
        assert_eq!(state.valid_from, Some(valid_from));
        assert!(!visible(kernel, operator, None).contains(old));
        let historical = visible(kernel, operator, Some(EpochMs(valid_from.0 - 1)));
        assert!(historical.contains(old));
        assert!(!historical.contains(&state));
        let at_change = visible(kernel, operator, Some(valid_from));
        assert!(at_change.contains(&state));
        assert!(!at_change.contains(old));
        state
    });
    let cursor = kernel
        .read_curation_state(&operator.binding().primary)
        .unwrap()
        .unwrap();
    assert_eq!(cursor.last_curated_lamport_ts, route.newest_lamport_ts);
    Dream {
        playbook,
        sources,
        route,
        state,
    }
}

fn record_outcomes(
    kernel: &SimKernel,
    operator: &RequestContext,
    useful: &ItemRecord,
    stale: &ItemRecord,
) -> OutcomeReviewRequest {
    let harness = CodingHarness::with_default_policy(kernel).unwrap();
    for (item, prompt, turn, outcome) in [
        (useful, LESSON, "turn_helped", TraceFeedback::Helped),
        (stale, "bypass shim", "turn_hurt1", TraceFeedback::Hurt),
        (stale, "bypass shim", "turn_hurt2", TraceFeedback::Hurt),
    ] {
        kernel.clock().advance_ms(10);
        let gate = harness
            .run_gate(gate_request(operator, prompt, turn))
            .unwrap();
        assert!(
            gate.gate_fired && gate.emitted_ids.contains(&item.id.to_string()),
            "{gate:?}"
        );
        let trace = gate.trace_id.unwrap();
        let receipt = kernel
            .record_turn_outcome(&trace, item.id.as_str())
            .unwrap();
        assert_eq!(receipt.cited_ids, vec![item.id.to_string()]);
        let feedback = kernel.record_feedback(&trace, outcome).unwrap();
        assert!(feedback.affects_replay);
    }

    let replay = harness
        .replay_traces(ReplayRequest::new(50, GatePolicy::default()))
        .unwrap();
    assert!(replay.passed_non_regression, "{replay:?}");
    assert_eq!(
        (
            replay.helped_retained,
            replay.helped_lost,
            replay.hurt_baseline
        ),
        (3, 0, 2)
    );
    assert!(replay.dropped_cited_trace_ids.is_empty());

    OutcomeReviewRequest {
        ctx: operator.clone(),
        scope_chain: operator.binding().clone(),
        config: OutcomeReviewConfig {
            min_useful_for_pin: 2,
            ..OutcomeReviewConfig::default()
        },
    }
}

fn review_salience(
    kernel: &SimKernel,
    req: OutcomeReviewRequest,
    useful: &ItemRecord,
    stale: &ItemRecord,
) -> Value {
    let harness = CodingHarness::with_default_policy(kernel).unwrap();
    let plan = harness.plan_outcome_reviews(&req).unwrap();
    assert_eq!(
        (plan.pin_candidates.len(), plan.hurt_review_items.len()),
        (1, 1)
    );
    let pin = &plan.pin_candidates[0];
    let hurt = &plan.hurt_review_items[0];
    assert_eq!((&pin.item_id, &hurt.item_id), (&useful.id, &stale.id));
    assert_eq!(
        (
            pin.utility.cited_count,
            pin.utility.helped_count,
            hurt.utility.hurt_count
        ),
        (1, 1, 2)
    );

    let now = kernel.clock().now_ms();
    let multiplier = |utility, time| {
        utility_salience_multiplier(
            utility,
            TrustTier::Provisional,
            time,
            &SalienceConfig::default(),
        )
    };
    let later = EpochMs(now.0 + 30 * 86_400_000);
    assert!(multiplier(&pin.utility, now) > multiplier(&pin.utility, later));
    assert!(multiplier(&pin.utility, later) > multiplier(&hurt.utility, later));
    assert!(pin.salience_multiplier > 1.0 && hurt.salience_multiplier < 1.0);

    let request = SearchRequest {
        include_events: false,
        ..search_request(&req.ctx, "Helios")
    };
    let plain = harness.search(request.clone()).unwrap();
    let disabled = CodingHarness::with_default_policy(kernel)
        .unwrap()
        .with_utility_salience(false)
        .search(request.clone())
        .unwrap();
    assert_eq!(
        serde_json::to_vec(&plain.hits).unwrap(),
        serde_json::to_vec(&disabled.hits).unwrap()
    );
    let salient = CodingHarness::with_default_policy(kernel)
        .unwrap()
        .with_utility_salience(true)
        .search(request)
        .unwrap();
    let score = |hits: &[SearchHit], id: &ItemId| {
        hits.iter().find(|hit| hit.id == id.as_str()).unwrap().score
    };
    assert!(score(&salient.hits, &useful.id) > score(&plain.hits, &useful.id));
    assert!(score(&salient.hits, &stale.id) < score(&plain.hits, &stale.id));

    let report = harness.propose_outcome_reviews(req.clone()).unwrap();
    assert_eq!(report.proposed_pins.len(), 1);
    assert_eq!(report.hurt_review_items, vec![stale.id.clone()]);
    let repeated = harness.propose_outcome_reviews(req).unwrap();
    assert!(repeated.proposed_pins.is_empty());
    assert_eq!(repeated.skipped_duplicates, vec![useful.id.clone()]);
    let pending = inbox(kernel, MAIN);
    assert_eq!(pending.len(), 2);
    let pin_entry = pending
        .iter()
        .find(|item| {
            item.meta.get("proposal_type").and_then(Value::as_str) == Some("pin_candidate")
        })
        .unwrap();
    assert_eq!(pin_entry.id, report.proposed_pins[0]);
    assert_eq!(pin_entry.source_ids, vec![useful.id.to_string()]);
    assert_eq!(pin_entry.supersedes_id.as_ref(), Some(&useful.id));
    assert_eq!(pin_entry.title, useful.title);
    assert_eq!(pin_entry.body, useful.body);
    assert_eq!(pin_entry.status, ItemStatus::Quarantined);
    assert!(!pin_entry.pinned);
    let hurt_entry = pending
        .iter()
        .find(|item| item.meta.get("proposal_type").and_then(Value::as_str) == Some("hurt_review"))
        .unwrap();
    assert_eq!(hurt_entry.id, report.proposed_hurt_reviews[0]);
    assert_eq!(hurt_entry.kind, "warning");
    assert_eq!(hurt_entry.corrects_id.as_ref(), Some(&stale.id));
    assert_eq!(hurt_entry.status, ItemStatus::Quarantined);
    assert!(!hurt_entry.pinned);

    json!({"cited": pin.utility.cited_count, "helped": pin.utility.helped_count,
           "hurt": hurt.utility.hurt_count, "pin_candidate": useful.id, "hurt_review": stale.id,
           "new_pin_proposals": report.proposed_pins.len(), "repeated_pin_proposals": repeated.proposed_pins.len()})
}

fn reader_tokens(hits: &[SearchHit]) -> u32 {
    // CON-04 estimator on the reader payload, including a memory_slice pointer for each
    // cited L2 Event and each raw Event hit. Count bytes before substituting snapshot aliases.
    let mut text = String::new();
    for hit in hits {
        text.push_str(&format!("{}\n{}\n", hit.title, hit.body));
        if hit.source == HitSource::Event {
            text.push_str(&format!("memory_slice({})\n", hit.id));
        }
        for source in hit.source_ids.iter().filter(|id| id.starts_with("ev_")) {
            text.push_str(&format!("memory_slice({source})\n"));
        }
    }
    TokenCount::estimate(&text).0
}

fn packing_sample(
    kernel: &SimKernel,
    operator: &RequestContext,
    sample: &Dream,
    query: &str,
    uncovered: &EventId,
) -> Value {
    let request = search_request(operator, query);
    let plain = CodingHarness::with_default_policy(kernel)
        .unwrap()
        .search(request.clone())
        .unwrap();
    let off = CodingHarness::with_default_policy(kernel)
        .unwrap()
        .with_l1_first_packing(false)
        .search(request.clone())
        .unwrap();
    let on = CodingHarness::with_default_policy(kernel)
        .unwrap()
        .with_l1_first_packing(true)
        .search(request)
        .unwrap();
    assert_eq!(
        serde_json::to_vec(&plain.hits).unwrap(),
        serde_json::to_vec(&off.hits).unwrap()
    );
    assert_eq!(off.total_candidates, on.total_candidates);
    let has = |hits: &[SearchHit], id: &str| hits.iter().any(|hit| hit.id == id);
    assert!(
        has(&on.hits, uncovered.as_str()),
        "uncited Event must survive packing"
    );
    let playbook = on
        .hits
        .iter()
        .find(|hit| hit.id == sample.playbook.id.as_str())
        .unwrap();
    let removed: Vec<_> = off
        .hits
        .iter()
        .filter(|hit| !has(&on.hits, &hit.id))
        .collect();
    assert_eq!(removed.len(), sample.sources.len());
    assert!(
        removed
            .iter()
            .all(|hit| hit.source == HitSource::Event && playbook.source_ids.contains(&hit.id))
    );
    for id in &sample.sources {
        let raw = removed.iter().find(|hit| hit.id == id.as_str()).unwrap();
        let slice = kernel
            .slice_events(SliceRequest {
                ctx: operator.clone(),
                scope_chain: operator.binding().clone(),
                event_id: id.clone(),
                window: 0,
            })
            .unwrap();
        assert_eq!(&slice.center_event_id, id);
        assert_eq!(slice.events.len(), 1);
        assert_eq!(slice.events[0].body, raw.body);
    }
    let before = reader_tokens(&off.hits);
    let after = reader_tokens(&on.hits);
    assert!(before > 0 && after > 0);
    assert!(
        after * 100 <= before * 40,
        "{query}: {before} -> {after} estimated reader tokens"
    );

    json!({
        "scope": operator.binding().primary, "query": query,
        "off_tokens": before, "on_tokens": after, "reduction_percent": (before - after) * 100 / before,
        "off": off.hits.iter().map(|hit| &hit.id).collect::<Vec<_>>(),
        "on": on.hits.iter().map(|hit| &hit.id).collect::<Vec<_>>(),
        "sliced_sources": playbook.source_ids
    })
}

#[test]
fn fixture_9_dreaming_recall_and_budget() {
    let (_dir, kernel) = temp_sim_kernel(coding_kernel_config);
    assert!(!kernel.config().features.idle_curator_enabled);
    ensure_scope(&kernel, REPO, None);
    ensure_scope(&kernel, MAIN, Some(REPO));
    ensure_scope(&kernel, PEER, Some(REPO));
    let unbound = ensure_scope(&kernel, "ws:unbound", Some(REPO));
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: ScopeId::parse(GLOBAL).unwrap(),
            parent_id: None,
            ephemeral: false,
            protected: true,
        })
        .unwrap();

    let repo = ctx(
        Some("sess_repo_operator"),
        chain(REPO, &[MAIN, PEER, GLOBAL]),
    );
    let repo_only = ctx(Some("sess_routine"), chain(REPO, &[]));
    let main = ctx(Some("sess_main"), chain(MAIN, &[]));
    let peer = ctx(Some("sess_peer"), chain(PEER, &[]));
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();
    let mut dreamer = ScriptedDreamer::new(&kernel);
    let mut aliases = Aliases::default();

    let (routine, routine_ts) = ingest(
        &kernel,
        &repo_only,
        "turn",
        "Routine review",
        "Read today's notes and checked formatting.",
        json!({}),
    );
    aliases.add(&routine, "routine");
    let request = surprise_request(&repo_only, LamportTs(0));
    let skip = harness.detect_session_surprise(request.clone()).unwrap();
    assert_eq!(skip, harness.detect_session_surprise(request).unwrap());
    assert!(!skip.should_curate);
    assert_eq!(skip.recommended_tier, CurationTier::Digest);
    assert!(skip.signals.is_empty());
    assert_eq!(skip.newest_lamport_ts, routine_ts);
    kernel
        .advance_surprise_watermark(AdvanceSurpriseWatermarkRequest {
            ctx: repo_only.clone(),
            scope_id: repo_only.binding().primary.clone(),
            expected_cursors: CurationCursors::default(),
            surprise_watermark_ts: skip.newest_lamport_ts,
        })
        .unwrap();
    let skipped = kernel
        .read_curation_state(&repo.binding().primary)
        .unwrap()
        .unwrap();
    assert_eq!(skipped.last_curated_lamport_ts, LamportTs(0));
    assert_eq!(skipped.surprise_watermark_ts, routine_ts);
    assert!(skipped.last_curated_at.is_none());
    assert!(dreamer.calls.is_empty());
    assert_eq!(
        kernel.curation_spend_since(EpochMs(0)).unwrap().run_count,
        0
    );

    let digest = harness
        .prepare_reserved_curation_batch(batch_request(&repo_only, CurationTier::Digest))
        .unwrap();
    assert_eq!(digest.1.event_ids, vec![routine.clone()]);
    assert!(digest.0.prompt_payload.contains("checked formatting"));
    let digested = dreamer.run(&repo_only, digest, default_caps(CurationTier::Digest), || json!([{
        "stratum": "session_digest", "title": "2025-12-06 routine review", "body": "Checked formatting and read project notes.",
        "source_ids": [routine]
    }])).unwrap();
    assert_eq!(digested.applied_items.len(), 1);
    let digest_item = get_item(&kernel, &repo_only, &digested.applied_items[0]);
    aliases.add(&digest_item.id, "digest");
    assert_eq!(digest_item.kind, "session_digest");
    assert_eq!(digest_item.source_ids, vec![routine.to_string()]);
    assert_eq!(
        kernel
            .read_curation_state(&repo_only.binding().primary)
            .unwrap()
            .unwrap()
            .last_curated_lamport_ts,
        routine_ts
    );

    let old = provisional(
        &kernel,
        MAIN,
        "Helios pool kept its generation",
        "The previous configuration retained lease generations across deploys.",
        &routine,
    );
    let stale = provisional(
        &kernel,
        MAIN,
        "Helios stale bypass shim",
        "Bypass the lease fence during rollback.",
        &routine,
    );
    let wrong = provisional(
        &kernel,
        REPO,
        "Helios checkout waits for extra capacity",
        "Pool capacity alone explains every checkout timeout.",
        &routine,
    );
    aliases.add(&old.id, "previous_state");
    aliases.add(&stale.id, "stale_bypass");
    aliases.add(&wrong.id, "wrong_capacity");

    let main_dream = dream(
        &mut dreamer,
        &main,
        Some(&old),
        debug_events(&kernel, &main, "main"),
    );
    let peer_dream = dream(
        &mut dreamer,
        &peer,
        None,
        debug_events(&kernel, &peer, "peer"),
    );
    for (worktree, result) in [("main", &main_dream), ("peer", &peer_dream)] {
        aliases.add(&result.playbook.id, &format!("{worktree}_playbook"));
        for (event, suffix) in result
            .sources
            .iter()
            .zip(["fail", "operator", "inspect", "pass"])
        {
            aliases.add(event, &format!("{worktree}_{suffix}"));
        }
    }
    let state = main_dream.state.as_ref().unwrap();
    aliases.add(&state.id, "rotating_state");
    assert_eq!(state.source_ids, vec![main_dream.sources[3].to_string()]);
    assert!(!visible(&kernel, &main, None).contains(&peer_dream.playbook));

    let mut packing = Vec::new();
    for (operator, sample, worktree) in [(&main, &main_dream, "main"), (&peer, &peer_dream, "peer")]
    {
        let (uncovered, _) = ingest(
            &kernel,
            operator,
            "observation",
            "pooldrift checkpoint",
            "Checkout follow-up remains open.",
            json!({}),
        );
        aliases.add(&uncovered, &format!("{worktree}_uncovered"));
        packing.push(packing_sample(
            &kernel,
            operator,
            sample,
            "pooldrift checkout",
            &uncovered,
        ));
        packing.push(packing_sample(
            &kernel,
            operator,
            sample,
            "Helios pooldrift",
            &uncovered,
        ));
    }

    let feedback_session = ctx(Some("sess_hurt"), chain(MAIN, &[]));
    let review = record_outcomes(&kernel, &feedback_session, &main_dream.playbook, &stale);
    let salience = review_salience(&kernel, review, &main_dream.playbook, &stale);
    let (hurt_event, _) = ingest(
        &kernel,
        &feedback_session,
        "observation",
        "Rollback observation",
        "The stale bypass shim reused a lease from a retired generation.",
        json!({"turn_id": "turn_hurt2"}),
    );
    aliases.add(&hurt_event, "hurt_evidence");
    let hurt_route = harness
        .detect_session_surprise(surprise_request(
            &feedback_session,
            main_dream.route.newest_lamport_ts,
        ))
        .unwrap();
    assert!(
        hurt_route.should_curate && hurt_route.signals.contains(&SurpriseSignal::HurtFeedback),
        "{hurt_route:?}"
    );
    assert_eq!(hurt_route.recommended_tier, CurationTier::PostMortem);
    let post = harness
        .prepare_reserved_curation_batch(batch_request(&feedback_session, CurationTier::PostMortem))
        .unwrap();
    assert!(post.1.event_ids.contains(&hurt_event));
    assert!(post.1.item_ids.contains(&stale.id));
    assert!(post.0.prompt_payload.contains(stale.id.as_str()));
    let post_report = dreamer.run(&feedback_session, post, default_caps(CurationTier::PostMortem), || json!([
        {"stratum": "correction", "kind": "fact", "title": "Keep the lease fence on rollback",
         "body": "The old shim preserved invalid leases. Fence retired generations on rollback.",
         "source_ids": [hurt_event], "corrects_id": stale.id},
        {"stratum": "procedural", "kind": "anti_pattern", "title": "Bypassing the fence reuses invalid leases",
         "body": "Fence retired generations before issuing rollback checkout requests.",
         "source_ids": [hurt_event]}
    ])).unwrap();
    assert_eq!(post_report.applied_items.len(), 2);
    let correction = get_item(&kernel, &main, &post_report.applied_items[0]);
    let guard = get_item(&kernel, &main, &post_report.applied_items[1]);
    aliases.add(&correction.id, "fence_correction");
    aliases.add(&guard.id, "fence_anti_pattern");
    assert_eq!(correction.corrects_id.as_ref(), Some(&stale.id));
    assert_eq!(correction.source_ids, vec![hurt_event.to_string()]);
    assert_eq!(guard.kind, "anti_pattern");
    assert_eq!(guard.source_ids, vec![hurt_event.to_string()]);
    assert!(!visible(&kernel, &main, stale.valid_from).contains(&stale));

    let tainted = ctx(Some("sess_tainted"), chain(REPO, &[]));
    let (pre_taint, _) = ingest(
        &kernel,
        &tainted,
        "observation",
        "Excluded marker before taint",
        "Unverified checkout advice.",
        json!({}),
    );
    let taint = kernel
        .mark_session_tainted(
            tainted.session_id().unwrap(),
            &tainted.binding().primary,
            tainted.author_id(),
            "untrusted input",
        )
        .unwrap();
    assert!(taint.tainted);
    let (post_taint, _) = ingest(
        &kernel,
        &tainted,
        "test_result",
        "Excluded marker after taint",
        "The test failed.",
        json!({}),
    );
    let excluded = harness
        .prepare_curation_batch(batch_request(&repo_only, CurationTier::Digest))
        .unwrap();
    assert!(excluded.events.is_empty());
    assert!(!excluded.prompt_payload.contains("Excluded marker"));
    for id in [pre_taint, post_taint] {
        assert!(!excluded.prompt_payload.contains(id.as_str()));
    }

    let rem_request = RemSynthesisRequest {
        ctx: repo.clone(),
        scope_chain: chain(REPO, &[GLOBAL]),
        include_children: true,
        max_items: 200,
    };
    let children = kernel
        .list_child_scopes(&repo, &repo.binding().primary)
        .unwrap();
    assert_eq!(
        children
            .iter()
            .map(|child| child.id.as_str())
            .collect::<Vec<_>>(),
        vec![MAIN, PEER]
    );
    assert!(!children.iter().any(|child| child.id == unbound));
    let rem = harness
        .prepare_reserved_rem_synthesis_batch(rem_request)
        .unwrap();
    assert!(rem.0.events.is_empty());
    for expected in [
        &digest_item,
        &main_dream.playbook,
        &peer_dream.playbook,
        &wrong,
    ] {
        assert!(rem.1.item_ids.contains(&expected.id));
        assert!(rem.0.prompt_payload.contains(expected.id.as_str()));
    }
    assert!(!rem.0.prompt_payload.contains("Excluded marker"));

    let before_denials = kernel.curation_spend_since(EpochMs(0)).unwrap();
    assert_eq!(before_denials.run_count, 4);
    let rem_cost = dreamer.upper_bound(&rem.0).unwrap().estimated_cost_micros;
    let rolling_cap = rem_cost + before_denials.total_cost_micros - 1;
    assert!(rolling_cap > rem_cost);
    for caps in [(1, 5_000_000), (2_500_000, rolling_cap)] {
        let denied = dreamer.run(&repo, rem.clone(), caps, || json!([]));
        assert!(
            matches!(denied, Err(KernelError::BudgetExceeded(_))),
            "{denied:?}"
        );
        assert_eq!(dreamer.calls.len(), 4);
        assert_eq!(
            kernel.curation_spend_since(EpochMs(0)).unwrap(),
            before_denials
        );
        assert!(visible(&kernel, &repo, None).contains(&wrong));
    }
    let lessons = [&main_dream.playbook.id, &peer_dream.playbook.id];
    let rem_report = dreamer.run(&repo, rem, default_caps(CurationTier::RemSynthesis), || json!([
        {"stratum": "rem_state_merge", "kind": "fact", "title": "Stale leases caused both Helios checkout stalls",
         "body": "Generation rotation fixed both reproductions; increasing pool capacity did not.",
         "source_ids": lessons, "corrects_id": wrong.id},
        {"stratum": "rem_playbook_merge", "kind": "playbook", "title": "Rotate leases before restoring service",
         "body": DIAGNOSIS, "ruled_out_paths": [RULED_OUT], "trigger_cues": CUES, "source_ids": lessons}
    ])).unwrap();
    assert_eq!(rem_report.applied_items.len(), 2);
    let repaired = get_item(&kernel, &repo, &rem_report.applied_items[0]);
    let merged = get_item(&kernel, &repo, &rem_report.applied_items[1]);
    aliases.add(&repaired.id, "rem_correction");
    aliases.add(&merged.id, "rem_merge");
    assert_eq!(repaired.corrects_id.as_ref(), Some(&wrong.id));
    for result in [&repaired, &merged] {
        assert_eq!(result.source_ids, lessons.map(ToString::to_string));
        assert_eq!(result.trust_tier, TrustTier::Provisional);
    }
    assert!(!visible(&kernel, &repo, wrong.valid_from).contains(&wrong));
    assert!(merged.body.contains(RULED_OUT));
    let rem_state = kernel
        .read_curation_state(&repo.binding().primary)
        .unwrap()
        .unwrap();
    assert_eq!(rem_state.last_rem_at, Some(kernel.clock().now_ms()));
    assert_eq!(rem_state.last_curated_lamport_ts, routine_ts);
    assert_eq!(
        dreamer.calls,
        [
            CurationTier::Digest,
            CurationTier::DeepDream,
            CurationTier::DeepDream,
            CurationTier::PostMortem,
            CurationTier::RemSynthesis
        ]
    );

    let promotion = CrossScopePromotionRequest {
        ctx: repo.clone(),
        scope_chain: chain(REPO, &[]),
        include_children: true,
    };
    assert!(
        harness
            .plan_cross_scope_promotions(&CrossScopePromotionRequest {
                ctx: repo_only.clone(),
                ..promotion.clone()
            })
            .unwrap()
            .is_empty()
    );
    let no_global = harness
        .plan_cross_scope_promotions(&CrossScopePromotionRequest {
            ctx: ctx(
                Some("sess_parent_without_global"),
                chain(REPO, &[MAIN, PEER]),
            ),
            ..promotion.clone()
        })
        .unwrap();
    assert_eq!(no_global.len(), 1);
    assert_eq!(no_global[0].target_scope.as_str(), REPO);
    let plan = harness.plan_cross_scope_promotions(&promotion).unwrap();
    assert_eq!(plan.len(), 2);
    for candidate in &plan {
        assert_eq!(
            candidate.child_scopes,
            [
                main.binding().primary.clone(),
                peer.binding().primary.clone()
            ]
        );
        assert_eq!(candidate.source_item_ids, lessons.map(Clone::clone));
        assert_eq!(candidate.origin_roots.len(), 2);
        assert_ne!(candidate.origin_roots[0], candidate.origin_roots[1]);
    }
    let promoted = harness
        .propose_cross_scope_promotions(promotion.clone())
        .unwrap();
    assert_eq!(
        (
            promoted.applied_items.len(),
            promoted.quarantined_items.len()
        ),
        (1, 1)
    );
    let repo_copy = get_item(&kernel, &repo, &promoted.applied_items[0]);
    let global_inbox = inbox(&kernel, GLOBAL);
    assert_eq!(global_inbox.len(), 1);
    let global_copy = &global_inbox[0];
    assert_eq!(global_copy.id, promoted.quarantined_items[0]);
    assert_eq!(global_copy.status, ItemStatus::Quarantined);
    assert!(!global_copy.pinned && !visible(&kernel, &repo, None).contains(global_copy));
    for copy in [&repo_copy, global_copy] {
        assert_eq!(copy.source_ids, lessons.map(ToString::to_string));
        assert!(copy.body.contains(DIAGNOSIS));
    }
    let repeated = harness.propose_cross_scope_promotions(promotion).unwrap();
    assert!(repeated.applied_items.is_empty() && repeated.quarantined_items.is_empty());
    assert_eq!(repeated.skipped_duplicates.len(), 2);
    aliases.add(&repo_copy.id, "repo_promotion");
    aliases.add(&global_copy.id, "global_promotion");

    let spend = kernel.curation_spend_since(EpochMs(0)).unwrap();
    assert_eq!(spend.run_count, 5);
    assert_eq!(spend.total_cached_input_tokens, 0);
    assert!(spend.total_cost_micros > 0 && spend.total_cost_micros < 5_000_000);
    assert!(spend.total_input_tokens > 0 && spend.total_output_tokens > 0);
    insta::assert_snapshot!("dreaming", aliases.redact(&json!({
        "routine": {"signals": skip.signals, "curated_cursor": skipped.last_curated_lamport_ts,
                    "surprise_cursor": skipped.surprise_watermark_ts, "calls": 0, "digest": digest_item.id,
                    "digest_evidence": digest_item.source_ids},
        "deep_dream": [
            {"scope": MAIN, "signals": main_dream.route.signals, "playbook": main_dream.playbook.id,
             "sources": main_dream.playbook.source_ids, "causal_playbook": main_dream.playbook.body,
             "tags": main_dream.playbook.tags, "superseded": old.id, "state": state.id},
            {"scope": PEER, "signals": peer_dream.route.signals, "playbook": peer_dream.playbook.id,
             "sources": peer_dream.playbook.source_ids}
        ],
        "post_mortem": {"signals": hurt_route.signals, "corrected": stale.id, "correction": correction.id,
                        "guard": guard.id, "sources": correction.source_ids},
        "tainted_session_batch_events": excluded.events.len(),
        "rem": {"refuted": wrong.id, "repair": repaired.id, "merge": merged.id, "sources": merged.source_ids},
        "promotion": {"active": repo_copy.id, "quarantined": global_copy.id, "roots": plan[0].origin_roots,
                      "children": plan[0].child_scopes},
        "salience": salience
    })));
    insta::assert_snapshot!("recall_and_budget", aliases.redact(&json!({
        "packing": packing, "calls": dreamer.calls, "ledger": spend,
        "denials": ["per_run", "rolling_24h"], "ledger_rows_before_denials": before_denials.run_count
    })));
}

#[test]
fn promotion_requires_independent_roots_in_distinct_bound_children() {
    let (_dir, kernel) = temp_sim_kernel(coding_kernel_config);
    ensure_scope(&kernel, REPO, None);
    ensure_scope(&kernel, MAIN, Some(REPO));
    ensure_scope(&kernel, PEER, Some(REPO));
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();
    let request = CrossScopePromotionRequest {
        ctx: ctx(Some("sess_parent"), chain(REPO, &[MAIN, PEER])),
        scope_chain: chain(REPO, &[]),
        include_children: true,
    };
    let save = |scope, title, root: &str| {
        let writer = ctx(Some("sess_author"), chain(scope, &[]));
        kernel
            .save_item(cz_core::SaveItemRequest {
                root_id: Some(root.to_owned()),
                ..item_request(&writer, scope, title)
            })
            .unwrap()
            .item
    };
    let shared = save(MAIN, "Shared checkout copy", "shared-origin");
    let copied = save(PEER, "Shared checkout copy", &shared.root_id);
    assert_eq!(shared.root_id, copied.root_id);
    let first = save(MAIN, "Same worktree observation", "first-origin");
    let second = save(MAIN, "Same worktree observation", "second-origin");
    assert_ne!(first.root_id, second.root_id);
    assert!(
        harness
            .plan_cross_scope_promotions(&request)
            .unwrap()
            .is_empty()
    );

    let independent = save(PEER, "Shared checkout copy", "independent-origin");
    let planned = harness.plan_cross_scope_promotions(&request).unwrap();
    assert_eq!(planned.len(), 1);
    assert_eq!(planned[0].title, shared.title);
    assert_eq!(planned[0].origin_roots.len(), 2);
    assert!(planned[0].source_item_ids.contains(&independent.id));

    let extra: Vec<_> = (0..31).map(|index| format!("ws:extra-{index}")).collect();
    let extra_roots: Vec<_> = extra
        .iter()
        .map(|id| ensure_scope(&kernel, id, Some(REPO)))
        .collect();
    let mut chain_limit = chain(REPO, &[MAIN, PEER]);
    chain_limit.extra_roots.extend(extra_roots);
    let ctx = ctx(Some("sess_chain_limit"), chain_limit.clone());
    let result = harness.plan_cross_scope_promotions(&CrossScopePromotionRequest {
        ctx,
        scope_chain: chain_limit,
        include_children: true,
    });
    assert!(
        matches!(result, Err(KernelError::InvalidInput(_))),
        "{result:?}"
    );
}
