#![allow(clippy::unwrap_used, clippy::expect_used)]

//! RT-45 through the public curation interfaces on a real SQLite WAL store.

use std::cell::Cell;

use cz_coding::{
    ApplyCurationRequest, ApplyReservedCurationRequest, CodingHarness, CrossScopePromotionRequest,
    CurationBatchRequest, CurationDelta, CurationInputSet, CurationPrices, CurationReport,
    GatePolicy, GateRequest, OutcomeReviewConfig, OutcomeReviewRequest, RemSynthesisRequest,
    ReplayRequest, coding_kernel_config, effective_run_cap_micros, parse_curation_proposal,
};
use cz_core::{
    Clock, CurationTier, CurationUsage, EnsureScopeRequest, EpochMs, EventId, EventPage,
    InboxRequest, IngestReceipt, IngestRequest, ItemRecord, ItemStatus, KernelError,
    ListEventsRequest, ListItemsRequest, RequestContext, ReserveCurationRunRequest,
    SaveItemRequest, ScopeId, TraceFeedback, TraceOpKind, TrustTier,
};
use cz_testkit::kernel_fixtures::{
    SimKernel, chain, ctx, ensure_scope, item_request, open_sim_kernel, temp_sim_kernel,
};
use serde_json::json;
use tempfile::TempDir;

const REPO: &str = "repo:curator-safety";
const GLOBAL: &str = "learnings:global";
const DAY_MS: u64 = 86_400_000;

fn store() -> (TempDir, SimKernel) {
    let (dir, kernel) = temp_sim_kernel(coding_kernel_config);
    ensure_scope(&kernel, REPO, None);
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: ScopeId::parse(GLOBAL).unwrap(),
            parent_id: None,
            ephemeral: false,
            protected: true,
        })
        .unwrap();
    (dir, kernel)
}

fn ingest(kernel: &SimKernel, session: &RequestContext, body: &str) -> IngestReceipt {
    kernel.clock().advance_ms(1);
    kernel
        .ingest(vec![IngestRequest {
            scope: session.binding().primary.clone(),
            channel: session.channel().clone(),
            event_time: kernel.clock().now_ms(),
            author: session.author_id().clone(),
            session_id: session.session_id().cloned(),
            bound_session_id: session.session_id().cloned(),
            external_ref: None,
            root_id: None,
            kind: "turn".to_owned(),
            entities: String::new(),
            title: "Curator safety evidence".to_owned(),
            body: body.to_owned(),
            raw: String::new(),
            meta: json!({}),
            auto_create_scope: false,
            parent_scope: None,
        }])
        .unwrap()
        .remove(0)
}

fn events(kernel: &SimKernel, curator: &RequestContext) -> EventPage {
    kernel
        .list_events(ListEventsRequest {
            ctx: curator.clone(),
            scope_chain: curator.binding().clone(),
            kinds: Vec::new(),
            primary_scope_only: false,
            cursor: None,
            limit: 100,
        })
        .unwrap()
}

fn items(kernel: &SimKernel, curator: &RequestContext) -> Vec<ItemRecord> {
    kernel
        .list_items(ListItemsRequest {
            ctx: curator.clone(),
            scope_chain: curator.binding().clone(),
            kind: None,
            pinned: None,
            cursor: None,
            limit: 100,
            as_of: None,
            include_historical: false,
        })
        .unwrap()
        .items
}

#[test]
fn rt45_curator_cannot_shadow_trusted_items_or_self_approve_proposals() {
    let (_dir, kernel) = store();
    let curator = ctx(Some("sess_curator"), chain(REPO, &[GLOBAL]));
    let author = ctx(Some("sess_author"), chain(REPO, &[]));
    let original = kernel
        .save_item(item_request(&author, REPO, "Helios uses a bounded queue"))
        .unwrap()
        .item;
    assert_eq!(original.trust_tier, TrustTier::Trusted);
    let source = ingest(&kernel, &author, "Observed a bounded queue under load.")
        .event_id
        .unwrap();
    let before = events(&kernel, &curator);
    assert_eq!(before.events.len(), 1);

    let harness = CodingHarness::with_default_policy(&kernel).unwrap();
    for (field, title) in [
        ("supersedes_id", "Proposed historical change"),
        ("corrects_id", "Proposed correction"),
    ] {
        let proposal = parse_curation_proposal(
            &json!({"deltas": [{
                "stratum": "canonical_state", "kind": "fact", "title": title,
                "body": "Increase the queue capacity.", (field): original.id,
                "source_ids": [source], "valid_from": kernel.clock().now_ms()
            }]})
            .to_string(),
        )
        .unwrap();
        let report = harness
            .apply_curation_deltas(ApplyCurationRequest {
                ctx: curator.clone(),
                scope_chain: curator.binding().clone(),
                deltas: proposal.deltas,
                policy_candidate: None,
            })
            .unwrap();
        assert_eq!(report.applied_items.len(), 1);
        assert!(report.quarantined_items.is_empty());
        let visible = items(&kernel, &curator);
        assert!(
            visible.contains(&original),
            "{field} shadowed the Trusted Item"
        );
        let saved = visible
            .iter()
            .find(|item| item.id == report.applied_items[0])
            .unwrap();
        assert_eq!(saved.trust_tier, TrustTier::Provisional);
        assert_eq!(saved.source_ids, vec![source.to_string()]);
        assert!(!saved.pinned);
    }

    let proposal = parse_curation_proposal(
        &json!({"deltas": [
            {"stratum": "canonical_state", "kind": "decision", "title": "Pin the queue limit",
             "body": "Always bound the queue.", "source_ids": [source], "pinned": true},
            {"stratum": "canonical_state", "kind": "fact", "title": "Publish the queue limit",
             "body": "Bounded queues keep memory stable.", "source_ids": [source],
             "target_scope": GLOBAL}
        ]})
        .to_string(),
    )
    .unwrap();
    let report = harness
        .apply_curation_deltas(ApplyCurationRequest {
            ctx: curator.clone(),
            scope_chain: curator.binding().clone(),
            deltas: proposal.deltas,
            policy_candidate: None,
        })
        .unwrap();
    assert!(report.applied_items.is_empty());
    assert_eq!(report.quarantined_items.len(), 2);
    let visible = items(&kernel, &curator);
    assert!(visible.contains(&original));
    assert!(
        visible
            .iter()
            .all(|item| !item.pinned && !report.quarantined_items.contains(&item.id))
    );
    for (scope, index, pin) in [(REPO, 0, true), (GLOBAL, 1, false)] {
        let inbox = kernel
            .list_quarantined(InboxRequest {
                scope_id: Some(ScopeId::parse(scope).unwrap()),
                limit: 10,
                include_tainted: false,
                approval: None,
            })
            .unwrap();
        assert_eq!(inbox.len(), 1, "{scope} proposal must enter Quarantine");
        let item = &inbox[0];
        assert_eq!(item.id, report.quarantined_items[index]);
        assert_eq!(item.status, ItemStatus::Quarantined);
        assert_eq!(item.trust_tier, TrustTier::Provisional);
        assert!(!item.pinned);
        assert_eq!(item.meta["requested_pinned"], pin);
        assert_eq!(item.source_ids, vec![source.to_string()]);
    }
    let saves = kernel
        .list_traces_filtered(10, None, Some(TraceOpKind::Save))
        .unwrap();
    assert_eq!(saves.len(), 5);
    let curator_saves: Vec<_> = saves
        .iter()
        .filter(|trace| trace.channel.as_str() == "curator")
        .collect();
    assert_eq!(curator_saves.len(), 4);
    assert_eq!(
        curator_saves
            .iter()
            .filter(|trace| {
                trace.candidates_json.as_ref().unwrap()["shadowing_blocked"] == true
            })
            .count(),
        2
    );
    assert_eq!(events(&kernel, &curator), before, "curation changed L2");
}

#[test]
fn rt45_curation_excludes_pre_and_post_taint_events() {
    let (_dir, kernel) = store();
    let clean = ctx(Some("sess_clean"), chain(REPO, &[]));
    let tainted = ctx(Some("sess_tainted"), chain(REPO, &[]));
    let source = ingest(&kernel, &clean, "queue clean evidence");
    let earlier = ingest(&kernel, &tainted, "earlier-session-evidence-marker");
    assert_ne!(earlier.trust_tier, TrustTier::Tainted);
    let taint = kernel
        .mark_session_tainted(
            tainted.session_id().unwrap(),
            &tainted.binding().primary,
            tainted.author_id(),
            "untrusted connector content",
        )
        .unwrap();
    assert!(taint.tainted);
    let later = ingest(&kernel, &tainted, "later-session-evidence-marker");
    assert_eq!(later.trust_tier, TrustTier::Tainted);
    let before = events(&kernel, &clean);
    assert!(
        before
            .events
            .iter()
            .any(|event| Some(&event.id) == earlier.event_id.as_ref())
    );

    assert_eq!(before.events.len(), 2);
    assert!(
        before
            .events
            .iter()
            .all(|event| Some(&event.id) != later.event_id.as_ref())
    );

    let harness = CodingHarness::with_default_policy(&kernel).unwrap();
    let batch = harness
        .prepare_curation_batch(CurationBatchRequest {
            ctx: clean.clone(),
            scope_chain: clean.binding().clone(),
            tier: CurationTier::Digest,
            max_events: 100,
            similar_active_hints: Vec::new(),
        })
        .unwrap();
    assert_eq!(batch.events.len(), 1);
    assert_eq!(Some(&batch.events[0].id), source.event_id.as_ref());
    assert!(batch.prompt_payload.contains("queue clean evidence"));
    assert!(!batch.prompt_payload.contains("session-evidence-marker"));

    for rejected in [earlier.event_id.unwrap(), later.event_id.unwrap()] {
        let proposal = parse_curation_proposal(
            &json!({"deltas": [{
                "stratum": "canonical_state", "kind": "fact", "title": "Invalid provenance",
                "body": "This depends on a tainted Session.", "source_ids": [rejected]
            }]})
            .to_string(),
        )
        .unwrap();
        let result = harness.apply_curation_deltas(ApplyCurationRequest {
            ctx: clean.clone(),
            scope_chain: clean.binding().clone(),
            deltas: proposal.deltas,
            policy_candidate: None,
        });
        assert!(
            matches!(result, Err(KernelError::InvalidInput(_))),
            "{result:?}"
        );
    }
    assert!(items(&kernel, &clean).is_empty());
    assert_eq!(events(&kernel, &clean), before);
}

#[test]
fn rt45_denials_precede_transport_and_pending_spend_counts_across_connections() {
    let (dir, kernel) = store();
    let curator = ctx(Some("sess_budget"), chain(REPO, &[]));
    let peer = open_sim_kernel(
        coding_kernel_config(dir.path().join("store.db")),
        kernel.clock().now_ms().0,
        45,
    );
    let prices = CurationPrices::per_million_usd(10.0, 2.0, 100.0).unwrap();
    let bound = prices.upper_bound(1_000, 4_000, 4_000, true).unwrap();
    assert_eq!(
        (
            bound.input_tokens,
            bound.cached_input_tokens,
            bound.output_tokens
        ),
        (1_000, 0, 8_000)
    );
    assert_eq!(bound.estimated_cost_micros, 405_000);
    let calls = Cell::new(0);
    let send = |store: &SimKernel, per_run, rolling| {
        let reservation = store.reserve_curation_run(ReserveCurationRunRequest {
            ctx: curator.clone(),
            scope_id: curator.binding().primary.clone(),
            tier: CurationTier::DeepDream,
            model_id: "scripted-batch".to_owned(),
            reasoning_effort: Some("medium".to_owned()),
            upper_bound: bound,
            per_run_cap_micros: per_run,
            rolling_24h_cap_micros: rolling,
        })?;
        calls.set(calls.get() + 1);
        Ok::<_, KernelError>(reservation)
    };

    let denied = send(&kernel, 404_999, 800_000);
    assert!(
        matches!(denied, Err(KernelError::BudgetExceeded(_))),
        "{denied:?}"
    );
    assert_eq!(calls.get(), 0);
    assert_eq!(
        kernel.curation_spend_since(EpochMs(0)).unwrap().run_count,
        0
    );
    let pending = send(&kernel, 405_000, 800_000).unwrap();
    let denied = send(&peer, 405_000, 800_000);
    assert!(
        matches!(denied, Err(KernelError::BudgetExceeded(_))),
        "{denied:?}"
    );
    assert_eq!(calls.get(), 1);
    let spend = peer.curation_spend_since(EpochMs(0)).unwrap();
    assert_eq!((spend.run_count, spend.total_cost_micros), (1, 405_000));
    assert_eq!(spend.total_output_tokens, 8_000);
    assert!(
        peer.read_curation_state(&curator.binding().primary)
            .unwrap()
            .is_none()
    );
    assert!(items(&peer, &curator).is_empty());

    peer.clock().advance_ms(DAY_MS + 1);
    let retry = send(&peer, 405_000, 800_000).unwrap();
    assert_ne!(retry, pending);
    assert_eq!(calls.get(), 2);
    assert_eq!(peer.curation_spend_since(EpochMs(0)).unwrap().run_count, 2);
}

#[test]
fn curation_prices_and_caps_fail_closed_on_invalid_values() {
    for invalid in [f64::NAN, f64::INFINITY, -0.01, f64::MAX] {
        assert!(matches!(
            CurationPrices::per_million_usd(invalid, 0.0, 100.0),
            Err(KernelError::BudgetExceeded(_))
        ));
        assert!(matches!(
            effective_run_cap_micros(CurationTier::DeepDream, None, Some(invalid), 5_000_000),
            Err(KernelError::BudgetExceeded(_))
        ));
    }
    assert!(matches!(
        CurationPrices::per_million_usd(0.0, 0.0, 0.0),
        Err(KernelError::BudgetExceeded(_))
    ));
    let prices = CurationPrices::per_million_usd(10.0, 2.0, 100.0).unwrap();
    assert!(matches!(
        prices.upper_bound(1, u64::MAX, 1, false),
        Err(KernelError::BudgetExceeded(_))
    ));
}

#[test]
fn rt45_replay_rejects_a_policy_that_loses_a_recorded_citation() {
    let (_dir, kernel) = store();
    let author = ctx(Some("sess_author"), chain(REPO, &[]));
    let item = kernel
        .save_item(item_request(
            &author,
            REPO,
            "Helios queue draining invariant",
        ))
        .unwrap()
        .item;
    let related = kernel
        .save_item(item_request(
            &author,
            REPO,
            "Helios queue draining precondition",
        ))
        .unwrap()
        .item;
    let reader = ctx(Some("sess_reader"), chain(REPO, &[]));
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();
    let gate = harness
        .run_gate(GateRequest {
            ctx: reader.clone(),
            scope_chain: reader.binding().clone(),
            prompt: "Helios queue draining invariant".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
            turn_id: Some("turn_cited".to_owned()),
            turn_cursor: None,
            external_candidates: Vec::new(),
        })
        .unwrap();
    assert!(gate.gate_fired);
    assert_eq!(gate.emitted_ids.len(), 2);
    assert!(gate.emitted_ids.iter().any(|id| id == item.id.as_str()));
    assert!(gate.emitted_ids.iter().any(|id| id == related.id.as_str()));
    let cited = &gate.emitted_ids[1];
    let trace = gate.trace_id.unwrap();
    let outcome = kernel.record_turn_outcome(&trace, cited).unwrap();
    assert_eq!(outcome.cited_ids, vec![cited.clone()]);
    let feedback = kernel
        .record_feedback(&trace, TraceFeedback::Helped)
        .unwrap();
    assert!(feedback.affects_replay);

    let baseline = harness
        .replay_traces(ReplayRequest::new(50, GatePolicy::default()))
        .unwrap();
    assert!(baseline.passed_non_regression, "{baseline:?}");
    assert_eq!((baseline.helped_retained, baseline.helped_lost), (1, 0));
    assert!(baseline.dropped_cited_trace_ids.is_empty());
    let candidate = GatePolicy {
        max_hits_in_card: 1,
        ..GatePolicy::default()
    };
    let replay = harness
        .replay_traces(ReplayRequest::new(50, candidate.clone()))
        .unwrap();
    assert_eq!((replay.baseline_fired, replay.candidate_fired), (1, 1));
    assert!(!replay.passed_non_regression);
    assert_eq!(replay.dropped_cited_trace_ids, vec![trace]);
    assert_eq!(replay.helped_lost, 1);
    let apply = |policy| {
        harness.apply_curation_deltas(ApplyCurationRequest {
            ctx: reader.clone(),
            scope_chain: reader.binding().clone(),
            deltas: Vec::new(),
            policy_candidate: Some(policy),
        })
    };
    let rejected = apply(candidate).unwrap();
    assert!(rejected.rejected_policy);
    assert!(rejected.applied_items.is_empty());
    assert!(rejected.quarantined_items.is_empty());
    assert!(!apply(GatePolicy::default()).unwrap().rejected_policy);
    assert!(matches!(
        apply(GatePolicy {
            score_threshold: f64::NAN,
            ..GatePolicy::default()
        }),
        Err(KernelError::InvalidInput(_))
    ));
}

fn apply_reserved(
    kernel: &SimKernel,
    operator: &RequestContext,
    input_set: CurationInputSet,
    deltas: Vec<CurationDelta>,
) -> CurationReport {
    let run_id = kernel
        .reserve_curation_run(ReserveCurationRunRequest {
            ctx: operator.clone(),
            scope_id: input_set.scope_chain.primary.clone(),
            tier: input_set.tier,
            model_id: "fixture".to_owned(),
            reasoning_effort: None,
            upper_bound: CurationUsage::default(),
            per_run_cap_micros: 10,
            rolling_24h_cap_micros: 10,
        })
        .unwrap();
    CodingHarness::with_default_policy(kernel)
        .unwrap()
        .apply_reserved_curation(ApplyReservedCurationRequest {
            ctx: operator.clone(),
            run_id,
            input_set,
            usage: None,
            deltas,
            policy_candidate: None,
        })
        .unwrap()
        .report
}

fn session_request(operator: &RequestContext, tier: CurationTier) -> CurationBatchRequest {
    CurationBatchRequest {
        ctx: operator.clone(),
        scope_chain: operator.binding().clone(),
        tier,
        max_events: 100,
        similar_active_hints: Vec::new(),
    }
}

#[test]
fn rendered_examples_apply_against_each_tiers_exact_batch() {
    for (tier, expected) in [
        (CurationTier::Digest, &["session_digest"][..]),
        (
            CurationTier::DeepDream,
            &["canonical_state", "procedural", "correction"],
        ),
        (CurationTier::PostMortem, &["correction", "procedural"]),
        (
            CurationTier::RemSynthesis,
            &["rem_state_merge", "rem_playbook_merge"],
        ),
    ] {
        let (_dir, kernel) = store();
        let operator = ctx(Some("sess_examples"), chain(REPO, &[]));
        let source = ingest(&kernel, &operator, "No, use bounded queues for Helios.")
            .event_id
            .unwrap();
        let mut seed = item_request(&operator, REPO, "Helios queues");
        seed.source_ids.push(source.to_string());
        kernel.save_item(seed).unwrap();
        let harness = CodingHarness::with_default_policy(&kernel).unwrap();
        let (batch, inputs) = if tier == CurationTier::RemSynthesis {
            harness
                .prepare_reserved_rem_synthesis_batch(RemSynthesisRequest {
                    ctx: operator.clone(),
                    scope_chain: operator.binding().clone(),
                    include_children: false,
                    max_items: 200,
                })
                .unwrap()
        } else {
            harness
                .prepare_reserved_curation_batch(session_request(&operator, tier))
                .unwrap()
        };
        let prefix = batch.prompt_payload.split_once("## Scope").unwrap().0;
        let mut example = prefix
            .split_once("```json\n")
            .expect("missing JSON example")
            .1
            .split_once("\n```")
            .unwrap()
            .0
            .to_owned();
        if let Some(ev) = batch.events.first() {
            example = example.replace("EVENT_ID", ev.id.as_str());
        }
        if let Some(it) = batch.existing_items.first() {
            example = example
                .replace("ITEM_ID", it.id.as_str())
                .replace("SCOPE_ID", it.scope_id.as_str());
        }
        let proposal = parse_curation_proposal(&example).unwrap();
        assert_eq!(proposal.deltas.len(), expected.len());
        for name in expected {
            assert!(
                proposal
                    .deltas
                    .iter()
                    .any(|delta| serde_json::to_value(delta).unwrap()["stratum"] == *name)
            );
        }
        assert!(proposal.deltas.iter().all(|d| d.is_allowed_for_tier(tier)));
        let report = apply_reserved(&kernel, &operator, inputs, proposal.deltas);
        assert_eq!(report.applied_items.len(), expected.len());
        assert!(report.quarantined_items.is_empty());
        assert!(report.added_links > 0);
    }
}

#[test]
fn one_worktree_cannot_publish_to_its_parent_on_either_apply_path() {
    for reserved in [false, true] {
        let (_dir, kernel) = store();
        ensure_scope(&kernel, "ws:a", Some(REPO));
        ensure_scope(&kernel, "ws:b", Some(REPO));
        let operator = ctx(Some("sess_parent"), chain("ws:a", &[]));
        let source = ingest(&kernel, &operator, "Disable retries.")
            .event_id
            .unwrap();
        let harness = CodingHarness::with_default_policy(&kernel).unwrap();
        let deltas = parse_curation_proposal(
            &json!({"deltas":[{
                "stratum":"canonical_state", "kind":"fact", "title":"Retry policy",
                "body":"Disable retries.", "target_scope":REPO, "source_ids":[source],
                "links":[{"rel":"about","dst_id":"entity:retry"}]
            }]})
            .to_string(),
        )
        .unwrap()
        .deltas;
        let report = if reserved {
            let (_, inputs) = harness
                .prepare_reserved_curation_batch(session_request(
                    &operator,
                    CurationTier::DeepDream,
                ))
                .unwrap();
            apply_reserved(&kernel, &operator, inputs, deltas)
        } else {
            harness
                .apply_curation_deltas(ApplyCurationRequest {
                    ctx: operator.clone(),
                    scope_chain: operator.binding().clone(),
                    deltas,
                    policy_candidate: None,
                })
                .unwrap()
        };
        assert!(report.applied_items.is_empty());
        assert_eq!(report.added_links, 0);
        let inbox = kernel
            .list_quarantined(InboxRequest {
                scope_id: Some(ScopeId::parse(REPO).unwrap()),
                limit: 10,
                include_tainted: false,
                approval: None,
            })
            .unwrap();
        assert_eq!(inbox.len(), 1);
        assert_eq!(report.quarantined_items, [inbox[0].id.clone()]);
        assert_eq!(inbox[0].meta["requested_pinned"], false);
        assert_eq!(inbox[0].source_ids, [source.to_string()]);
        for scope in [REPO, "ws:b"] {
            assert!(items(&kernel, &ctx(Some("reader"), chain(scope, &[]))).is_empty());
        }
    }
}

#[test]
fn rem_default_parent_requires_independent_roots_in_distinct_children() {
    for (second_scope, explicit_root, shared_event, active) in [
        ("ws:a", None, false, false),
        ("ws:b", Some("same-origin"), false, false),
        ("ws:b", None, true, false),
        ("ws:b", None, false, true),
    ] {
        let (_dir, kernel) = store();
        ensure_scope(&kernel, "ws:a", Some(REPO));
        ensure_scope(&kernel, "ws:b", Some(REPO));
        let operator = ctx(Some("sess_rem"), chain(REPO, &["ws:a", "ws:b"]));
        let first = ingest(&kernel, &operator, "First observation")
            .event_id
            .unwrap();
        let second = if shared_event {
            first.clone()
        } else {
            ingest(&kernel, &operator, "Second observation")
                .event_id
                .unwrap()
        };
        for (scope, source) in [("ws:a", first), (second_scope, second)] {
            let mut req = item_request(
                &cz_coding::curator_context(&operator).unwrap(),
                scope,
                "Retry policy",
            );
            req.approval = None;
            req.root_id = explicit_root.map(str::to_owned);
            req.source_ids.push(source.to_string());
            kernel.save_item(req).unwrap();
        }
        let (_, inputs) = CodingHarness::with_default_policy(&kernel)
            .unwrap()
            .prepare_reserved_rem_synthesis_batch(RemSynthesisRequest {
                ctx: operator.clone(),
                scope_chain: chain(REPO, &[]),
                include_children: true,
                max_items: 200,
            })
            .unwrap();
        assert_eq!(inputs.item_ids.len(), 2);
        let proposal = parse_curation_proposal(
            &json!({"deltas":[{
                "stratum":"rem_state_merge", "kind":"decision", "title":"Shared retry policy",
                "body":"Limit retries.", "source_ids":inputs.item_ids
            }]})
            .to_string(),
        )
        .unwrap();
        let report = apply_reserved(&kernel, &operator, inputs, proposal.deltas);
        assert_eq!(report.applied_items.len(), usize::from(active));
        assert_eq!(report.quarantined_items.len(), usize::from(!active));
        assert_eq!(
            items(&kernel, &ctx(Some("reader"), chain(REPO, &[]))).len(),
            usize::from(active)
        );
    }
}

#[test]
fn rem_restatements_through_intermediate_items_share_one_origin_root() {
    let (_dir, kernel) = store();
    ensure_scope(&kernel, "ws:a", Some(REPO));
    ensure_scope(&kernel, "ws:b", Some(REPO));
    let operator = ctx(Some("sess_nested"), chain(REPO, &["ws:a", "ws:b"]));
    let event = ingest(&kernel, &operator, "One observation")
        .event_id
        .unwrap();
    let curator = cz_coding::curator_context(&operator).unwrap();
    let mut sources = Vec::new();
    for scope in ["ws:a", "ws:b"] {
        let mut source = event.to_string();
        for title in ["Initial account", "Restated account"] {
            let mut req = item_request(&curator, scope, title);
            req.approval = None;
            req.source_ids = vec![source];
            source = kernel.save_item(req).unwrap().item.id.to_string();
        }
        sources.push(source);
    }
    let deltas = parse_curation_proposal(
        &json!({"deltas":[{
            "stratum":"rem_state_merge", "kind":"fact", "title":"Merged accounts",
            "body":"One observation in two worktrees.", "source_ids":sources
        }]})
        .to_string(),
    )
    .unwrap()
    .deltas;
    let report = CodingHarness::with_default_policy(&kernel)
        .unwrap()
        .apply_curation_deltas(ApplyCurationRequest {
            ctx: operator.clone(),
            scope_chain: operator.binding().clone(),
            deltas,
            policy_candidate: None,
        })
        .unwrap();
    assert!(report.applied_items.is_empty());
    assert_eq!(report.quarantined_items.len(), 1);
    assert!(items(&kernel, &ctx(Some("reader"), chain(REPO, &[]))).is_empty());
}

fn ingest_with_root(
    kernel: &SimKernel,
    session: &RequestContext,
    root_id: &str,
    body: &str,
) -> EventId {
    kernel.clock().advance_ms(1);
    kernel
        .ingest(vec![IngestRequest {
            scope: session.binding().primary.clone(),
            channel: session.channel().clone(),
            event_time: kernel.clock().now_ms(),
            author: session.author_id().clone(),
            session_id: session.session_id().cloned(),
            bound_session_id: session.session_id().cloned(),
            external_ref: None,
            root_id: Some(root_id.to_owned()),
            kind: "turn".to_owned(),
            entities: String::new(),
            title: "Promotion root evidence".to_owned(),
            body: body.to_owned(),
            raw: String::new(),
            meta: json!({}),
            auto_create_scope: false,
            parent_scope: None,
        }])
        .unwrap()
        .remove(0)
        .event_id
        .unwrap()
}

fn save_child_curator_lesson(
    kernel: &SimKernel,
    scope: &str,
    title: &str,
    body: &str,
    supersedes_id: Option<cz_core::ItemId>,
    source_ids: Vec<String>,
) -> ItemRecord {
    let curator = cz_coding::curator_context(&ctx(Some("sess_cur"), chain(scope, &[]))).unwrap();
    kernel
        .save_item(SaveItemRequest {
            kind: "playbook".to_owned(),
            body: body.to_owned(),
            supersedes_id,
            source_ids,
            root_id: None,
            approval: None,
            ..item_request(&curator, scope, title)
        })
        .unwrap()
        .item
}

fn promote_parent(
    kernel: &SimKernel,
) -> (
    cz_coding::CrossScopePromotionReport,
    Vec<ItemRecord>,
    Vec<ItemRecord>,
) {
    let operator = ctx(Some("sess_promote"), chain(REPO, &["ws:a", "ws:b"]));
    let report = CodingHarness::with_default_policy(kernel)
        .unwrap()
        .propose_cross_scope_promotions(CrossScopePromotionRequest {
            ctx: operator,
            scope_chain: chain(REPO, &[]),
            include_children: true,
        })
        .unwrap();
    let active = items(kernel, &ctx(Some("reader"), chain(REPO, &[])));
    let inbox = kernel
        .list_quarantined(InboxRequest {
            scope_id: Some(ScopeId::parse(REPO).unwrap()),
            limit: 10,
            include_tainted: false,
            approval: None,
        })
        .unwrap();
    (report, active, inbox)
}

#[test]
fn promotion_follows_superseded_source_item_origin_root() {
    for (root_a, root_b, should_promote) in [("same", "same", false), ("root-a", "root-b", true)] {
        let (_dir, kernel) = store();
        ensure_scope(&kernel, "ws:a", Some(REPO));
        ensure_scope(&kernel, "ws:b", Some(REPO));
        let ev_a = ingest_with_root(
            &kernel,
            &ctx(Some("sess_a"), chain("ws:a", &[])),
            root_a,
            "ev a",
        );
        let ev_b = ingest_with_root(
            &kernel,
            &ctx(Some("sess_b"), chain("ws:b", &[])),
            root_b,
            "ev b",
        );
        let title = "Bound connection retries";
        let body = "Retry idempotent requests with capped jitter.";
        let a1 = save_child_curator_lesson(
            &kernel,
            "ws:a",
            title,
            "Initial draft.",
            None,
            vec![ev_a.to_string()],
        );
        let _a2 = save_child_curator_lesson(
            &kernel,
            "ws:a",
            title,
            body,
            Some(a1.id.clone()),
            vec![a1.id.to_string()],
        );
        let _b1 =
            save_child_curator_lesson(&kernel, "ws:b", title, body, None, vec![ev_b.to_string()]);

        let (report, active, inbox) = promote_parent(&kernel);
        if should_promote {
            assert_eq!(report.applied_items.len(), 1);
            assert!(report.quarantined_items.is_empty());
            assert_eq!(active.len(), 1);
            assert!(inbox.is_empty());
        } else {
            assert!(report.applied_items.is_empty());
            assert!(report.quarantined_items.is_empty());
            assert!(active.is_empty());
            assert!(inbox.is_empty());
        }
    }
}

#[test]
fn promotion_follows_approved_pin_copy_origin_root() {
    for (root_a, root_b, should_promote) in [("same", "same", false), ("root-a", "root-b", true)] {
        let (_dir, kernel) = store();
        ensure_scope(&kernel, "ws:a", Some(REPO));
        ensure_scope(&kernel, "ws:b", Some(REPO));
        let ev_a = ingest_with_root(
            &kernel,
            &ctx(Some("sess_a"), chain("ws:a", &[])),
            root_a,
            "ev a",
        );
        let ev_b = ingest_with_root(
            &kernel,
            &ctx(Some("sess_b"), chain("ws:b", &[])),
            root_b,
            "ev b",
        );
        let title = "Drain PgBouncerPool cleanly";
        let body = "Drain active transactions before listener shutdown.";
        let a1 =
            save_child_curator_lesson(&kernel, "ws:a", title, body, None, vec![ev_a.to_string()]);
        let _b1 =
            save_child_curator_lesson(&kernel, "ws:b", title, body, None, vec![ev_b.to_string()]);

        let harness = CodingHarness::with_default_policy(&kernel).unwrap();
        for _ in 0..2 {
            let resp = harness
                .run_gate(GateRequest {
                    ctx: ctx(Some("sess_gate"), chain("ws:a", &[])),
                    scope_chain: chain("ws:a", &[]),
                    prompt: "Drain PgBouncerPool cleanly".to_owned(),
                    open_files: Vec::new(),
                    active_resources: Vec::new(),
                    force_cold_refresh: false,
                    turn_id: None,
                    turn_cursor: None,
                    external_candidates: Vec::new(),
                })
                .unwrap();
            assert!(resp.gate_fired);
            let trace_id = resp.trace_id.unwrap();
            kernel
                .record_turn_outcome(&trace_id, a1.id.as_str())
                .unwrap();
            kernel
                .record_feedback(&trace_id, TraceFeedback::Helped)
                .unwrap();
        }
        let review = harness
            .propose_outcome_reviews(OutcomeReviewRequest {
                ctx: ctx(Some("sess_rev"), chain("ws:a", &[])),
                scope_chain: chain("ws:a", &[]),
                config: OutcomeReviewConfig::default(),
            })
            .unwrap();
        assert_eq!(review.proposed_pins.len(), 1);
        let approved = kernel
            .approve_item(
                &review.proposed_pins[0],
                false,
                cz_testkit::kernel_fixtures::approval(),
            )
            .unwrap();
        assert!(approved.pinned);
        assert_eq!(approved.root_id, a1.id.as_str());

        let (report, active, inbox) = promote_parent(&kernel);
        if should_promote {
            assert_eq!(report.applied_items.len(), 1);
            assert!(report.quarantined_items.is_empty());
            assert_eq!(active.len(), 1);
            assert!(inbox.is_empty());
        } else {
            assert!(report.applied_items.is_empty());
            assert!(report.quarantined_items.is_empty());
            assert!(active.is_empty());
            assert!(inbox.is_empty());
        }
    }
}

#[test]
fn promotion_allows_two_sourceless_self_rooted_child_lessons() {
    let (_dir, kernel) = store();
    ensure_scope(&kernel, "ws:a", Some(REPO));
    ensure_scope(&kernel, "ws:b", Some(REPO));
    let title = "Verify migrations before deploy";
    let body = "Run schema migration tests against the prior snapshot.";
    for scope in ["ws:a", "ws:b"] {
        let author = ctx(Some("sess_author"), chain(scope, &[]));
        let saved = kernel
            .save_item(SaveItemRequest {
                kind: "playbook".to_owned(),
                body: body.to_owned(),
                source_ids: Vec::new(),
                root_id: None,
                approval: Some(cz_testkit::kernel_fixtures::approval()),
                ..item_request(&author, scope, title)
            })
            .unwrap()
            .item;
        assert_eq!(saved.root_id, saved.id.as_str());
        assert!(saved.source_ids.is_empty());
    }

    let (report, active, inbox) = promote_parent(&kernel);
    assert_eq!(report.applied_items.len(), 1);
    assert!(report.quarantined_items.is_empty());
    assert_eq!(active.len(), 1);
    assert!(inbox.is_empty());
}
