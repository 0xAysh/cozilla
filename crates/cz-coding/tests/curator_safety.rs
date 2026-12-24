#![allow(clippy::unwrap_used, clippy::expect_used)]

//! RT-45 through the public curation interfaces on a real SQLite WAL store.
//!
//! Mutation proof table (each guard mutated in isolation by the corresponding patch in
//! `crates/cz-coding/tests/curator_mutations/`, run via `sh crates/cz-coding/tests/curator_mutations/run.sh`
//! with `-- --exact`, verified RED in `RESULTS.md`; includes both `golden_fixture_9.rs` tests):
//!
//! | # | Test | Guard (file::function) | Mutation that turned it red |
//! | --- | --- | --- | --- |
//! | 01 | `rt45_curator_cannot_shadow_trusted_items_or_self_approve_proposals` | `crates/cz-core/src/sandbox.rs::visible_items_select` | Allow Provisional lineage to shadow Trusted Items |
//! | 02 | `rt45_curator_cannot_shadow_trusted_items_or_self_approve_proposals` | `crates/cz-core/src/items.rs::save_item_in_tx` | Omit Pin review |
//! | 03 | `rt45_curator_cannot_shadow_trusted_items_or_self_approve_proposals` | `crates/cz-core/src/items.rs::save_item_in_tx` | Omit protected Scope review |
//! | 04 | `rt45_curation_excludes_pre_and_post_taint_events` | `crates/cz-core/src/curation.rs::clean_event_slice` | Admit Events from subsequently tainted Sessions |
//! | 05 | `rt45_curation_excludes_pre_and_post_taint_events` | `crates/cz-core/src/sandbox.rs::visible_events_select` | Include Tainted Events in scoped reads |
//! | 06 | `rt45_curation_excludes_pre_and_post_taint_events` | `crates/cz-coding/src/curate/strata.rs::verify_clean_visible_events` | Admit subsequently tainted source at application |
//! | 07 | `rt45_denials_precede_transport_and_pending_spend_counts_across_connections` | `crates/cz-core/src/curation.rs::reserve_curation_run` | Omit per-run ceiling |
//! | 08 | `rt45_denials_precede_transport_and_pending_spend_counts_across_connections` | `crates/cz-core/src/curation.rs::check_rolling_cap` | Omit cumulative spend check |
//! | 09 | `rt45_denials_precede_transport_and_pending_spend_counts_across_connections` | `crates/cz-coding/src/curate/budget.rs::upper_bound` | Drop reasoning headroom |
//! | 10 | `rt45_denials_precede_transport_and_pending_spend_counts_across_connections` | `crates/cz-coding/src/curate/budget.rs::usage` | Charge batch at full price |
//! | 11 | `curation_prices_and_caps_fail_closed_on_invalid_values` | `crates/cz-coding/src/curate/budget.rs::upper_bound` | Wrap output-token overflow |
//! | 12 | `curation_prices_and_caps_fail_closed_on_invalid_values` | `crates/cz-coding/src/curate/budget.rs::budget_micros` | Accept invalid caps as zero |
//! | 13 | `curation_prices_and_caps_fail_closed_on_invalid_values` | `crates/cz-coding/src/curate/budget.rs::per_million_usd` | Allow zero model rates |
//! | 14 | `curation_prices_and_caps_fail_closed_on_invalid_values` | `crates/cz-coding/src/curate/budget.rs::per_million_usd` | Accept nonfinite input price |
//! | 15 | `rt45_replay_rejects_a_policy_that_loses_a_recorded_citation` | `crates/cz-coding/src/replay.rs::replay_traces` | Ignore lost citations |
//! | 16 | `rt45_replay_rejects_a_policy_that_loses_a_recorded_citation` | `crates/cz-coding/src/curate/mod.rs::evaluate_policy_candidate` | Accept failing replay |
//! | 17 | `rendered_examples_apply_against_each_tiers_exact_batch` | `crates/cz-coding/src/curate/strata.rs::tier_static_instructions` | Omit each tier's example deltas |
//! | 18 | `rendered_examples_apply_against_each_tiers_exact_batch` | `crates/cz-core/src/curation.rs::apply_reserved_run` | Omit active Item Links |
//! | 19 | `one_worktree_cannot_publish_to_its_parent_on_either_apply_path` | `crates/cz-coding/src/curate/promote.rs::requires_promotion_review` | Authorize one child |
//! | 20 | `one_worktree_cannot_publish_to_its_parent_on_either_apply_path` | `crates/cz-coding/src/curate/mod.rs::apply_curation_deltas` | Ignore direct promotion review |
//! | 21 | `one_worktree_cannot_publish_to_its_parent_on_either_apply_path` | `crates/cz-core/src/curation.rs::apply_reserved_run` | Ignore reserved promotion review |
//! | 22 | `rem_default_parent_requires_independent_roots_in_distinct_children` | `crates/cz-coding/src/curate/promote.rs::requires_promotion_review` | Authorize one child |
//! | 23 | `rem_default_parent_requires_independent_roots_in_distinct_children` | `crates/cz-coding/src/curate/promote.rs::requires_promotion_review` | Ignore independent Origin Roots |
//! | 24 | `rem_restatements_through_intermediate_items_share_one_origin_root` | `crates/cz-coding/src/curate/promote.rs::requires_promotion_review` | Ignore independent Origin Roots |
//! | 25 | `promotion_follows_superseded_source_item_origin_root` | `crates/cz-core/src/curation.rs::resolve_item` | Count citing Items as independent evidence |
//! | 26 | `promotion_follows_superseded_source_item_origin_root` | `crates/cz-core/src/curation.rs::resolve_item` | Omit superseded ancestors |
//! | 27 | `promotion_follows_approved_pin_copy_origin_root` | `crates/cz-core/src/curation.rs::resolve_item` | Treat approved copy root pointer as terminal |
//! | 28 | `promotion_follows_approved_pin_copy_origin_root` | `crates/cz-core/src/curation.rs::resolve_item` | Omit superseded ancestors |
//! | 29 | `promotion_allows_two_sourceless_self_rooted_child_lessons` | `crates/cz-core/src/curation.rs::resolve_item` | Drop sourceless self roots |
//! | 30 | `supersession_without_valid_from_defaults_to_newest_source_and_preserves_history` | `crates/cz-coding/src/curate/strata.rs::default_supersession_valid_from` | Use earliest source time |
//! | 31 | `supersession_without_valid_from_defaults_to_newest_source_and_preserves_history` | `crates/cz-coding/src/curate/strata.rs::compile_one_delta` | Overwrite explicit validity start |
//! | 32 | `supersession_without_valid_from_defaults_to_newest_source_and_preserves_history` | `crates/cz-coding/src/curate/strata.rs::default_supersession_valid_from` | Discard Item update time fallback |
//! | 33 | `supersession_without_valid_from_defaults_to_newest_source_and_preserves_history` | `crates/cz-coding/src/curate/strata.rs::compile_one_delta` | Date Corrections like Supersessions |
//! | 34 | `supersession_without_valid_from_defaults_to_newest_source_and_preserves_history` | `crates/cz-core/src/sandbox.rs::shadow_term` | Reverse historical Supersession cutoff |
//! | 35 | `assistant_capture_skips_prose_failures_and_keeps_output_and_correction_cues` | `crates/cz-coding/src/curate/surprise.rs::classify_event_outcome` | Recognize narrative `failed` as output |
//! | 36 | `assistant_capture_skips_prose_failures_and_keeps_output_and_correction_cues` | `crates/cz-coding/src/curate/surprise.rs::has_nonzero_failed_counter` | Count narrative failed rows as test counters |
//! | 37 | `assistant_capture_skips_prose_failures_and_keeps_output_and_correction_cues` | `crates/cz-coding/src/curate/surprise.rs::first_sentence_has_assistant_correction` | Treat benign acknowledgement as correction |
//! | 38 | `assistant_capture_skips_prose_failures_and_keeps_output_and_correction_cues` | `crates/cz-coding/src/curate/surprise.rs::evaluate_slice` | Omit fail-to-pass signal |
//! | 39 | `assistant_capture_skips_prose_failures_and_keeps_output_and_correction_cues` | `crates/cz-coding/src/curate/surprise.rs::evaluate_slice` | Omit repeated resource signal |
//! | 40 | `assistant_capture_skips_prose_failures_and_keeps_output_and_correction_cues` | `crates/cz-coding/src/curate/surprise.rs::evaluate_slice` | Omit explicit Correction signal |
//! | 41 | `late_hurt_on_curated_session_triggers_post_mortem_once_and_respects_scope` | `crates/cz-coding/src/curate/surprise.rs::empty_report` | Fire on an empty slice |
//! | 42 | `late_hurt_on_curated_session_triggers_post_mortem_once_and_respects_scope` | `crates/cz-coding/src/curate/surprise.rs::collect_unhandled_late_hurt_targets` | Retry handled hurt |
//! | 43 | `late_hurt_on_curated_session_triggers_post_mortem_once_and_respects_scope` | `crates/cz-coding/src/curate/surprise.rs::collect_unhandled_late_hurt_targets` | Admit foreign late hurt target |
//! | 44 | `late_hurt_on_curated_session_triggers_post_mortem_once_and_respects_scope` | `crates/cz-coding/src/curate/strata.rs::select_overlapping_active_items` | Omit hurt targets from batch priority |
//! | 45 | `forgotten_promotion_is_not_recreated_and_other_lessons_still_promote` | `crates/cz-core/src/items.rs::save_proposal_once` | Omit durable proposal duplicate check |
//! | 46 | `forgotten_pin_and_hurt_proposals_are_not_recreated` | `crates/cz-core/src/items.rs::save_proposal_once` | Omit durable proposal duplicate check |
//! | 47 | `forgotten_pin_and_hurt_proposals_are_not_recreated` | `crates/cz-core/src/items.rs::save_proposal_once` | Ignore saved hurt-review receipts |
//! | 48 | `approved_promotion_is_not_recreated` | `crates/cz-core/src/items.rs::save_proposal_once` | Omit durable proposal duplicate check |
//! | 49 | `late_hurt_survives_failed_post_mortem_and_later_curation` | `crates/cz-core/src/curation.rs::last_applied_post_mortem_at` | Count failed (`cf_`) PostMortems as applied |
//! | 50 | `late_hurt_survives_failed_post_mortem_and_later_curation` | `crates/cz-core/src/curation.rs::settle_curation_run` | Always rename settled reservation to `cr_` |
//! | 51 | `late_hurt_survives_failed_post_mortem_and_later_curation` | `crates/cz-coding/src/curate/surprise.rs::collect_unhandled_late_hurt_targets` | Retry handled hurt |
//! | 52 | `fixture_9_dreaming_recall_and_budget` | `crates/cz-core/src/curation.rs::clean_event_slice` | Admit Events from subsequently tainted Sessions |
//! | 53 | `fixture_9_dreaming_recall_and_budget` | `crates/cz-core/src/curation.rs::reserve_curation_run` | Omit per-run ceiling |
//! | 54 | `fixture_9_dreaming_recall_and_budget` | `crates/cz-core/src/curation.rs::check_rolling_cap` | Omit cumulative spend check |
//! | 55 | `fixture_9_dreaming_recall_and_budget` | `crates/cz-core/src/items.rs::save_proposal_once` | Omit durable proposal duplicate check |
//! | 56 | `fixture_9_dreaming_recall_and_budget` | `crates/cz-core/src/curation.rs::apply_reserved_run` | Omit active Item Links |
//! | 57 | `fixture_9_dreaming_recall_and_budget` | `crates/cz-core/src/sandbox.rs::shadow_term` | Reverse historical Supersession cutoff |
//! | 58 | `fixture_9_dreaming_recall_and_budget` | `crates/cz-core/src/scopes.rs::list_bound_child_scopes` | Enumerate unbound children |
//! | 59 | `fixture_9_dreaming_recall_and_budget` | `crates/cz-core/src/curation.rs::advance_state` | Omit last REM time |
//! | 60 | `fixture_9_dreaming_recall_and_budget` | `crates/cz-coding/src/curate/surprise.rs::evaluate_slice` | Curate routine slices |
//! | 61 | `fixture_9_dreaming_recall_and_budget` | `crates/cz-coding/src/curate/surprise.rs::evaluate_slice` | Omit fail-to-pass signal |
//! | 62 | `fixture_9_dreaming_recall_and_budget` | `crates/cz-coding/src/curate/surprise.rs::evaluate_slice` | Omit explicit Correction signal |
//! | 63 | `fixture_9_dreaming_recall_and_budget` | `crates/cz-coding/src/curate/surprise.rs::evaluate_slice` | Drop Session-matched hurt feedback |
//! | 64 | `fixture_9_dreaming_recall_and_budget` | `crates/cz-coding/src/curate/strata.rs::prepare_session_batch_plan` | Start Digest at skipped watermark |
//! | 65 | `fixture_9_dreaming_recall_and_budget` | `crates/cz-coding/src/curate/strata.rs::compile_one_delta` | Omit ruled-out paths from playbook body |
//! | 66 | `fixture_9_dreaming_recall_and_budget` | `crates/cz-coding/src/curate/strata.rs::compile_one_delta` | Omit trigger cue tags |
//! | 67 | `fixture_9_dreaming_recall_and_budget` | `crates/cz-coding/src/curate/strata.rs::compile_delta_links` | Omit cue Links |
//! | 68 | `fixture_9_dreaming_recall_and_budget` | `crates/cz-coding/src/curate/promote.rs::plan_outcome_reviews_with_items` | Omit hurt review |
//! | 69 | `fixture_9_dreaming_recall_and_budget` | `crates/cz-coding/src/curate/promote.rs::plan_outcome_reviews_with_items` | Omit useful Pin candidate |
//! | 70 | `fixture_9_dreaming_recall_and_budget` | `crates/cz-coding/src/curate/promote.rs::plan_cross_scope_promotions` | Include unbound global target |
//! | 71 | `fixture_9_dreaming_recall_and_budget` | `crates/cz-coding/src/salience.rs::utility_salience_multiplier` | Omit utility boost |
//! | 72 | `fixture_9_dreaming_recall_and_budget` | `crates/cz-coding/src/salience.rs::utility_salience_multiplier` | Omit hurt penalty |
//! | 73 | `fixture_9_dreaming_recall_and_budget` | `crates/cz-coding/src/salience.rs::utility_salience_multiplier` | Disable elapsed-time decay |
//! | 74 | `fixture_9_dreaming_recall_and_budget` | `crates/cz-coding/src/harness.rs::search_with_reranker` | Omit L1-first packing |
//! | 75 | `promotion_requires_independent_roots_in_distinct_bound_children` | `crates/cz-coding/src/curate/promote.rs::plan_cross_scope_promotions` | Change `distinct_children.len() < 2` to `<= 2` |
//! | 76 | `promotion_requires_independent_roots_in_distinct_bound_children` | `crates/cz-coding/src/curate/promote.rs::plan_cross_scope_promotions` | Change `distinct_roots.len() < MIN_PROMOTION_ROOTS` to `<=` |

use std::cell::Cell;

use cz_coding::{
    ApplyCurationRequest, ApplyReservedCurationRequest, CanonicalStateDelta, CanonicalStateKind,
    CodingHarness, CrossScopePromotionRequest, CurationBatchRequest, CurationDelta,
    CurationInputSet, CurationPrices, CurationReport, GatePolicy, GateRequest, OutcomeReviewConfig,
    OutcomeReviewRequest, ProceduralKind, RemPlaybookMergeDelta, RemSynthesisRequest,
    ReplayRequest, SurpriseCheckRequest, SurpriseSignal, coding_kernel_config,
    effective_run_cap_micros, parse_curation_proposal,
};
use cz_core::{
    Clock, CurationTier, CurationUsage, EnsureScopeRequest, EpochMs, EventId, EventPage,
    ForgetMode, InboxRequest, IngestReceipt, IngestRequest, ItemRecord, ItemStatus, KernelError,
    LamportTs, ListEventsRequest, ListItemsRequest, RequestContext, ReserveCurationRunRequest,
    SaveItemRequest, ScopeId, SettleCurationRunRequest, TombstoneTarget, TraceFeedback,
    TraceOpKind, TrustTier,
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

    // Local evidence isolates the protected-Scope rule from cross-Scope promotion review.
    let global = ctx(Some("sess_global_writer"), chain(GLOBAL, &[]));
    let local_source = ingest(&kernel, &global, "Verified the queue limit here.")
        .event_id
        .unwrap();
    let proposal = parse_curation_proposal(
        &json!({"deltas": [{
            "stratum": "canonical_state", "kind": "fact", "title": "Local queue policy",
            "body": "Keep the queue bounded.", "source_ids": [local_source]
        }]})
        .to_string(),
    )
    .unwrap();
    let report = harness
        .apply_curation_deltas(ApplyCurationRequest {
            ctx: global.clone(),
            scope_chain: global.binding().clone(),
            deltas: proposal.deltas,
            policy_candidate: None,
        })
        .unwrap();
    assert!(report.applied_items.is_empty());
    assert_eq!(report.quarantined_items.len(), 1);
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

fn items_as_of(
    kernel: &SimKernel,
    reader: &RequestContext,
    as_of: Option<EpochMs>,
) -> Vec<ItemRecord> {
    kernel
        .list_items(ListItemsRequest {
            ctx: reader.clone(),
            scope_chain: reader.binding().clone(),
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

#[test]
fn supersession_without_valid_from_defaults_to_newest_source_and_preserves_history() {
    let (_dir, kernel) = store();
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();
    let curator = cz_coding::curator_context(&ctx(Some("sess_sup"), chain(REPO, &[]))).unwrap();

    let ev_early = ingest(&kernel, &curator, "Queue limit set to 100 earlier.");
    let ev_early_id = ev_early.event_id.unwrap();
    let ev_early_ts = kernel.clock().now_ms();

    let old_prov = kernel
        .save_item(SaveItemRequest {
            kind: "fact".to_owned(),
            title: "Queue capacity".to_owned(),
            body: "Queue limit is 100 jobs.".to_owned(),
            source_ids: vec![ev_early_id.to_string()],
            valid_from: Some(EpochMs(ev_early_ts.0.saturating_sub(100))),
            approval: None,
            ..item_request(&curator, REPO, "Queue capacity")
        })
        .unwrap()
        .item;

    kernel.clock().advance_ms(500);
    let ev_new = ingest(&kernel, &curator, "Queue limit raised to 500 jobs.");
    let ev_new_id = ev_new.event_id.unwrap();
    let ev_new_ts = kernel.clock().now_ms();
    assert!(ev_new_ts.0 > ev_early_ts.0);

    // valid_to at or before the defaulted valid_from must fail closed without writing anything.
    for bad_to in [ev_new_ts, EpochMs(ev_new_ts.0 - 1)] {
        let err = harness.apply_curation_deltas(ApplyCurationRequest {
            ctx: curator.clone(),
            scope_chain: curator.binding().clone(),
            deltas: vec![CurationDelta::CanonicalState(CanonicalStateDelta {
                kind: CanonicalStateKind::Fact,
                title: "Queue capacity rejected".to_owned(),
                body: "Invalid window end.".to_owned(),
                tags: String::new(),
                source_ids: vec![ev_early_id.to_string(), ev_new_id.to_string()],
                supersedes_id: Some(old_prov.id.clone()),
                corrects_id: None,
                relies_on: Vec::new(),
                valid_from: None,
                valid_to: Some(bad_to),
                links: Vec::new(),
                pinned: false,
                target_scope: None,
            })],
            policy_candidate: None,
        });
        assert!(matches!(err, Err(KernelError::InvalidInput(_))), "{err:?}");
    }
    assert_eq!(items_as_of(&kernel, &curator, None), vec![old_prov.clone()]);

    // Superseding without valid_from defaults to newest cited Event time and preserves as_of history.
    let sup = harness
        .apply_curation_deltas(ApplyCurationRequest {
            ctx: curator.clone(),
            scope_chain: curator.binding().clone(),
            deltas: vec![CurationDelta::CanonicalState(CanonicalStateDelta {
                kind: CanonicalStateKind::Fact,
                title: "Queue capacity updated".to_owned(),
                body: "Queue limit is 500 jobs.".to_owned(),
                tags: String::new(),
                source_ids: vec![ev_early_id.to_string(), ev_new_id.to_string()],
                supersedes_id: Some(old_prov.id.clone()),
                corrects_id: None,
                relies_on: Vec::new(),
                valid_from: None,
                valid_to: None,
                links: Vec::new(),
                pinned: false,
                target_scope: None,
            })],
            policy_candidate: None,
        })
        .unwrap();
    let new_id = &sup.applied_items[0];

    let current = items_as_of(&kernel, &curator, None);
    assert_eq!(current.len(), 1);
    assert_eq!(&current[0].id, new_id);
    assert_eq!(current[0].valid_from, Some(ev_new_ts));

    let at_new = items_as_of(&kernel, &curator, Some(ev_new_ts));
    assert_eq!(at_new.len(), 1);
    assert_eq!(&at_new[0].id, new_id);

    let before_new = items_as_of(&kernel, &curator, Some(EpochMs(ev_new_ts.0 - 1)));
    assert_eq!(before_new.len(), 1);
    assert_eq!(before_new[0].id, old_prov.id);

    // Explicit valid_from is kept as given.
    let explicit_ts = EpochMs(ev_new_ts.0 + 1_000);
    let exp = harness
        .apply_curation_deltas(ApplyCurationRequest {
            ctx: curator.clone(),
            scope_chain: curator.binding().clone(),
            deltas: vec![CurationDelta::CanonicalState(CanonicalStateDelta {
                kind: CanonicalStateKind::Fact,
                title: "Queue capacity explicit".to_owned(),
                body: "Queue limit is 800 jobs.".to_owned(),
                tags: String::new(),
                source_ids: vec![ev_new_id.to_string()],
                supersedes_id: Some(new_id.clone()),
                corrects_id: None,
                relies_on: Vec::new(),
                valid_from: Some(explicit_ts),
                valid_to: None,
                links: Vec::new(),
                pinned: false,
                target_scope: None,
            })],
            policy_candidate: None,
        })
        .unwrap();
    let exp_id = &exp.applied_items[0];
    let exp_cur = items_as_of(&kernel, &curator, None);
    assert_eq!(exp_cur.len(), 1);
    assert_eq!(&exp_cur[0].id, exp_id);
    assert_eq!(exp_cur[0].valid_from, Some(explicit_ts));

    // REM playbook merge citing Items defaults valid_from to newest (valid_from or updated_at).
    kernel.clock().advance_ms(200);
    let src_with_vf = kernel
        .save_item(SaveItemRequest {
            kind: "playbook".to_owned(),
            title: "Playbook A".to_owned(),
            body: "Drain queue before reload.".to_owned(),
            source_ids: vec![ev_early_id.to_string()],
            valid_from: Some(EpochMs(ev_early_ts.0 + 10)),
            approval: None,
            ..item_request(&curator, REPO, "Playbook A")
        })
        .unwrap()
        .item;
    kernel.clock().advance_ms(300);
    let src_no_vf = kernel
        .save_item(SaveItemRequest {
            kind: "playbook".to_owned(),
            title: "Playbook B".to_owned(),
            body: "Wait for active jobs before reload.".to_owned(),
            source_ids: vec![ev_new_id.to_string()],
            valid_from: None,
            approval: None,
            ..item_request(&curator, REPO, "Playbook B")
        })
        .unwrap()
        .item;
    let rem_default_ts = src_no_vf.updated_at;
    assert!(rem_default_ts.0 > src_with_vf.valid_from.unwrap().0);

    let rem_sup = harness
        .apply_curation_deltas(ApplyCurationRequest {
            ctx: curator.clone(),
            scope_chain: curator.binding().clone(),
            deltas: vec![CurationDelta::RemPlaybookMerge(RemPlaybookMergeDelta {
                kind: ProceduralKind::Playbook,
                title: "Merged reload playbook".to_owned(),
                body: "Drain queue and wait for active jobs before reload.".to_owned(),
                ruled_out_paths: Vec::new(),
                trigger_cues: Vec::new(),
                tags: String::new(),
                source_ids: vec![src_with_vf.id.to_string(), src_no_vf.id.to_string()],
                supersedes_id: Some(src_with_vf.id.clone()),
                corrects_id: None,
                relies_on: Vec::new(),
                valid_from: None,
                valid_to: None,
                links: Vec::new(),
                pinned: false,
                target_scope: None,
            })],
            policy_candidate: None,
        })
        .unwrap();
    let merged_id = &rem_sup.applied_items[0];
    let merged_now = items_as_of(&kernel, &curator, None);
    let merged = merged_now.iter().find(|it| &it.id == merged_id).unwrap();
    assert_eq!(merged.valid_from, Some(rem_default_ts));
    assert!(!merged_now.iter().any(|it| it.id == src_with_vf.id));

    let merged_before = items_as_of(&kernel, &curator, Some(EpochMs(rem_default_ts.0 - 1)));
    assert!(merged_before.iter().any(|it| it.id == src_with_vf.id));
    assert!(!merged_before.iter().any(|it| &it.id == merged_id));

    // Correction without valid_from keeps it empty and shadows at every as_of.
    let corr = harness
        .apply_curation_deltas(ApplyCurationRequest {
            ctx: curator.clone(),
            scope_chain: curator.binding().clone(),
            deltas: vec![CurationDelta::CanonicalState(CanonicalStateDelta {
                kind: CanonicalStateKind::Fact,
                title: "Queue limit corrected".to_owned(),
                body: "Queue limit was actually 50 jobs.".to_owned(),
                tags: String::new(),
                source_ids: vec![ev_new_id.to_string()],
                supersedes_id: None,
                corrects_id: Some(exp_id.clone()),
                relies_on: Vec::new(),
                valid_from: None,
                valid_to: None,
                links: Vec::new(),
                pinned: false,
                target_scope: None,
            })],
            policy_candidate: None,
        })
        .unwrap();
    let corr_id = &corr.applied_items[0];
    let corr_now = items_as_of(&kernel, &curator, None);
    let corr_item = corr_now.iter().find(|it| &it.id == corr_id).unwrap();
    assert_eq!(corr_item.valid_from, None);
    assert!(!corr_now.iter().any(|it| &it.id == exp_id));

    let corr_early = items_as_of(&kernel, &curator, Some(EpochMs(1)));
    assert!(corr_early.iter().any(|it| &it.id == corr_id));
    assert!(!corr_early.iter().any(|it| &it.id == exp_id));
}

fn ingest_assistant_turn(
    kernel: &SimKernel,
    session: &RequestContext,
    title: &str,
    body: &str,
    entities: &str,
    extra_meta: serde_json::Value,
) {
    kernel.clock().advance_ms(10);
    let mut meta = json!({"capture": "assistant"});
    if let (Some(base), Some(extra)) = (meta.as_object_mut(), extra_meta.as_object()) {
        for (k, v) in extra {
            base.insert(k.clone(), v.clone());
        }
    }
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
            entities: entities.to_owned(),
            title: title.to_owned(),
            body: body.to_owned(),
            raw: String::new(),
            meta,
            auto_create_scope: false,
            parent_scope: None,
        }])
        .unwrap();
}

#[test]
fn assistant_capture_skips_prose_failures_and_keeps_output_and_correction_cues() {
    let detect = |kernel: &SimKernel| {
        let operator = ctx(Some("sess_detect"), chain(REPO, &[]));
        CodingHarness::with_default_policy(kernel)
            .unwrap()
            .detect_session_surprise(SurpriseCheckRequest {
                ctx: operator.clone(),
                scope_chain: operator.binding().clone(),
                since_lamport_ts: LamportTs::ZERO,
            })
            .unwrap()
    };

    // 1. Prose mentioning "failed" followed by "test result: ok" skips.
    {
        let (_dir, kernel) = store();
        let sess = ctx(Some("sess_prose_rec"), chain(REPO, &[]));
        ingest_assistant_turn(
            &kernel,
            &sess,
            "summary",
            "Added a retry for failed uploads",
            "",
            json!({}),
        );
        ingest_assistant_turn(&kernel, &sess, "summary", "test result: ok", "", json!({}));
        let rep = detect(&kernel);
        assert!(!rep.should_curate, "{rep:?}");
        assert!(rep.signals.is_empty(), "{rep:?}");
    }

    // 2. Three turns on one resource about failed-rows report and failed counter skip.
    {
        let (_dir, kernel) = store();
        let sess = ctx(Some("sess_prose_loop"), chain(REPO, &[]));
        for body in [
            "Built the failed-rows report view in src/report.rs",
            "Exported the failed counter metric in src/report.rs",
            "Formatted the failed-rows report summary in src/report.rs",
        ] {
            ingest_assistant_turn(&kernel, &sess, "summary", body, "src/report.rs", json!({}));
        }
        let rep = detect(&kernel);
        assert!(!rep.should_curate, "{rep:?}");
        assert!(rep.signals.is_empty(), "{rep:?}");
    }

    // 3. Three turns about handling topic error phrases and "3 failed rows" skip.
    {
        let (_dir, kernel) = store();
        let sess = ctx(Some("sess_topics"), chain(REPO, &[]));
        for body in [
            "Documented handling connection refused in the client.",
            "Documented handling syntax error in the parser.",
            "Documented handling 3 failed rows in the importer.",
        ] {
            ingest_assistant_turn(&kernel, &sess, "summary", body, "", json!({}));
        }
        let rep = detect(&kernel);
        assert!(!rep.should_curate, "{rep:?}");
        assert!(rep.signals.is_empty(), "{rep:?}");
    }

    // A numeric counter in prose followed by a real pass is still routine.
    {
        let (_dir, kernel) = store();
        let sess = ctx(Some("sess_counter"), chain(REPO, &[]));
        ingest_assistant_turn(
            &kernel,
            &sess,
            "summary",
            "Documented 3 failed rows.",
            "",
            json!({}),
        );
        ingest_assistant_turn(
            &kernel,
            &sess,
            "cargo test",
            "test result: ok",
            "",
            json!({}),
        );
        assert!(!detect(&kernel).should_curate);
    }

    // 4. Real output fail -> pass gives DeepDream.
    {
        let (_dir, kernel) = store();
        let sess = ctx(Some("sess_real_rec"), chain(REPO, &[]));
        ingest_assistant_turn(
            &kernel,
            &sess,
            "cargo test",
            "test result: FAILED. 1 passed; 2 failed",
            "",
            json!({}),
        );
        ingest_assistant_turn(
            &kernel,
            &sess,
            "cargo test",
            "test result: ok",
            "",
            json!({}),
        );
        let rep = detect(&kernel);
        assert!(rep.should_curate, "{rep:?}");
        assert_eq!(rep.recommended_tier, CurationTier::DeepDream);
        assert!(rep.signals.contains(&SurpriseSignal::FailToPassRecovery));
    }

    // 5. Three real failures without pass give PostMortem both with and without exit_code.
    for meta in [json!({}), json!({"exit_code": 101})] {
        let (_dir, kernel) = store();
        let sess = ctx(Some("sess_real_loop"), chain(REPO, &[]));
        for _ in 0..3 {
            ingest_assistant_turn(
                &kernel,
                &sess,
                "cargo test",
                "test result: FAILED. 1 passed; 2 failed",
                "",
                meta.clone(),
            );
        }
        let rep = detect(&kernel);
        assert!(rep.should_curate, "meta={meta}: {rep:?}");
        assert_eq!(rep.recommended_tier, CurationTier::PostMortem);
        assert!(rep.signals.contains(&SurpriseSignal::RepeatedResourceError));
    }

    // 6. Assistant first-sentence acknowledgement + commitment + course change gives UserCorrection;
    //    benign agreement does not.
    for body in [
        "You're right, I will use the workspace defaults and not pin versions.",
        "You\u{2019}re right, I\u{2019}ll use cargo instead.",
    ] {
        let (_dir, kernel) = store();
        let sess = ctx(Some("sess_ack_pos"), chain(REPO, &[]));
        ingest_assistant_turn(&kernel, &sess, "summary", body, "", json!({}));
        let rep = detect(&kernel);
        assert!(rep.should_curate, "body={body}: {rep:?}");
        assert_eq!(rep.recommended_tier, CurationTier::DeepDream);
        assert!(rep.signals.contains(&SurpriseSignal::UserCorrection));
    }
    {
        let (_dir, kernel) = store();
        let sess = ctx(Some("sess_ack_neg"), chain(REPO, &[]));
        ingest_assistant_turn(
            &kernel,
            &sess,
            "summary",
            "You're right, the tests pass now.",
            "",
            json!({}),
        );
        let rep = detect(&kernel);
        assert!(!rep.should_curate, "{rep:?}");
        assert!(rep.signals.is_empty(), "{rep:?}");
    }
}

#[test]
fn late_hurt_on_curated_session_triggers_post_mortem_once_and_respects_scope() {
    for initial_tier in [CurationTier::Digest, CurationTier::DeepDream] {
        let (_dir, kernel) = store();
        let harness = CodingHarness::with_default_policy(&kernel).unwrap();
        let operator = ctx(Some("sess_late_cur"), chain(REPO, &[]));
        let author = ctx(Some("sess_author"), chain(REPO, &[]));

        let target = kernel
            .save_item(item_request(
                &author,
                REPO,
                "AmberLeaseFence setting invariant",
            ))
            .unwrap()
            .item;

        kernel.clock().advance_ms(10);
        let gate = harness
            .run_gate(GateRequest {
                ctx: ctx(Some("sess_work"), chain(REPO, &[])),
                scope_chain: chain(REPO, &[]),
                prompt: "What is the AmberLeaseFence setting invariant?".to_owned(),
                open_files: Vec::new(),
                active_resources: Vec::new(),
                force_cold_refresh: false,
                turn_id: Some("turn-1".to_owned()),
                turn_cursor: None,
                external_candidates: Vec::new(),
            })
            .unwrap();
        assert!(gate.gate_fired);
        let trace_id = gate.trace_id.unwrap();

        let ev1 = ingest(
            &kernel,
            &ctx(Some("sess_work"), chain(REPO, &[])),
            "Applied initial AmberLeaseFence change.",
        );
        let ev1_ts = ev1.lamport_ts.unwrap();

        kernel.clock().advance_ms(100);
        let (_, initial_inputs) = harness
            .prepare_reserved_curation_batch(session_request(&operator, initial_tier))
            .unwrap();
        apply_reserved(&kernel, &operator, initial_inputs, Vec::new());

        // Mark trace hurt after the Session was already curated.
        kernel
            .record_feedback(&trace_id, TraceFeedback::Hurt)
            .unwrap();

        // With no newer Event after last_curated_lamport_ts, nothing fires.
        // CUR-01 lets the curator read only Events strictly after last_curated_lamport_ts,
        // so a late hurt stays pending and fires with the next new Event; this reading was
        // chosen in run decision D14.
        let no_new = harness
            .detect_session_surprise(SurpriseCheckRequest {
                ctx: operator.clone(),
                scope_chain: operator.binding().clone(),
                since_lamport_ts: ev1_ts,
            })
            .unwrap();
        assert!(!no_new.should_curate, "{initial_tier:?}: {no_new:?}");
        assert!(no_new.signals.is_empty());

        // A lexical match competes with the hurt target for first place in this batch.
        kernel
            .save_item(item_request(
                &author,
                REPO,
                "Ran formatting check on README.",
            ))
            .unwrap();

        // After one unrelated routine Event arrives, detection fires twice identically.
        kernel.clock().advance_ms(100);
        let ev2 = ingest(
            &kernel,
            &ctx(Some("sess_later"), chain(REPO, &[])),
            "Ran formatting check on README.",
        )
        .event_id
        .unwrap();
        let rep1 = harness
            .detect_session_surprise(SurpriseCheckRequest {
                ctx: operator.clone(),
                scope_chain: operator.binding().clone(),
                since_lamport_ts: ev1_ts,
            })
            .unwrap();
        let rep2 = harness
            .detect_session_surprise(SurpriseCheckRequest {
                ctx: operator.clone(),
                scope_chain: operator.binding().clone(),
                since_lamport_ts: ev1_ts,
            })
            .unwrap();
        assert_eq!(rep1, rep2);
        assert!(rep1.should_curate, "{initial_tier:?}: {rep1:?}");
        assert_eq!(rep1.recommended_tier, CurationTier::PostMortem);
        assert_eq!(rep1.signals, vec![SurpriseSignal::HurtFeedback]);

        // PostMortem batch holds only Events after last_curated_lamport_ts and puts target first.
        let (pm_batch, pm_inputs) = harness
            .prepare_reserved_curation_batch(session_request(&operator, CurationTier::PostMortem))
            .unwrap();
        assert_eq!(
            pm_batch
                .events
                .iter()
                .map(|ev| ev.id.clone())
                .collect::<Vec<_>>(),
            vec![ev2]
        );
        assert_eq!(pm_batch.existing_items[0].id, target.id);
        assert!(pm_batch.prompt_payload.contains(target.id.as_str()));

        // A cost-only PostMortem settlement leaves the trigger active.
        kernel.clock().advance_ms(100);
        let curator = cz_coding::curator_context(&operator).unwrap();
        let failed_run = kernel
            .reserve_curation_run(ReserveCurationRunRequest {
                ctx: curator.clone(),
                scope_id: operator.binding().primary.clone(),
                tier: CurationTier::PostMortem,
                model_id: "fixture".to_owned(),
                reasoning_effort: None,
                upper_bound: CurationUsage::default(),
                per_run_cap_micros: 10,
                rolling_24h_cap_micros: 10,
            })
            .unwrap();
        kernel
            .settle_curation_run(SettleCurationRunRequest {
                ctx: curator,
                run_id: failed_run,
                usage: Some(CurationUsage::default()),
                application: None,
            })
            .unwrap();
        let after_cost_only = harness
            .detect_session_surprise(SurpriseCheckRequest {
                ctx: operator.clone(),
                scope_chain: operator.binding().clone(),
                since_lamport_ts: ev1_ts,
            })
            .unwrap();
        assert!(
            after_cost_only.should_curate,
            "{initial_tier:?}: {after_cost_only:?}"
        );
        assert_eq!(after_cost_only.recommended_tier, CurationTier::PostMortem);
        assert_eq!(after_cost_only.signals, vec![SurpriseSignal::HurtFeedback]);

        // Applying that PostMortem with no deltas marks the late hurt handled.
        kernel.clock().advance_ms(100);
        apply_reserved(&kernel, &operator, pm_inputs, Vec::new());

        kernel.clock().advance_ms(100);
        ingest(
            &kernel,
            &ctx(Some("sess_after_pm"), chain(REPO, &[])),
            "Ran another routine status check.",
        );
        let after_applied = harness
            .detect_session_surprise(SurpriseCheckRequest {
                ctx: operator.clone(),
                scope_chain: operator.binding().clone(),
                since_lamport_ts: rep1.newest_lamport_ts,
            })
            .unwrap();
        assert!(
            !after_applied.should_curate,
            "{initial_tier:?}: {after_applied:?}"
        );
        assert!(after_applied.signals.is_empty());
    }

    // A late hurt whose only target is outside the primary Scope does not fire.
    let (_dir, kernel) = store();
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();
    let operator = ctx(Some("sess_ext_op"), chain(REPO, &[GLOBAL]));
    let global_author = ctx(Some("sess_global"), chain(GLOBAL, &[]));
    kernel
        .save_item(item_request(
            &global_author,
            GLOBAL,
            "CobaltGlobalGuard setting",
        ))
        .unwrap();

    kernel.clock().advance_ms(10);
    let gate = harness
        .run_gate(GateRequest {
            ctx: ctx(Some("sess_ext_work"), chain(REPO, &[GLOBAL])),
            scope_chain: chain(REPO, &[GLOBAL]),
            prompt: "What is the CobaltGlobalGuard setting?".to_owned(),
            open_files: Vec::new(),
            active_resources: Vec::new(),
            force_cold_refresh: false,
            turn_id: Some("turn-ext".to_owned()),
            turn_cursor: None,
            external_candidates: Vec::new(),
        })
        .unwrap();
    assert!(gate.gate_fired);
    let trace_id = gate.trace_id.unwrap();
    let ev1_ts = ingest(
        &kernel,
        &ctx(Some("sess_ext_work"), chain(REPO, &[GLOBAL])),
        "Checked global guard.",
    )
    .lamport_ts
    .unwrap();
    kernel.clock().advance_ms(100);
    let (_, initial_inputs) = harness
        .prepare_reserved_curation_batch(CurationBatchRequest {
            ctx: operator.clone(),
            scope_chain: chain(REPO, &[GLOBAL]),
            tier: CurationTier::Digest,
            max_events: 100,
            similar_active_hints: Vec::new(),
        })
        .unwrap();
    apply_reserved(&kernel, &operator, initial_inputs, Vec::new());
    kernel
        .record_feedback(&trace_id, TraceFeedback::Hurt)
        .unwrap();

    kernel.clock().advance_ms(100);
    ingest(
        &kernel,
        &ctx(Some("sess_ext_later"), chain(REPO, &[GLOBAL])),
        "Routine follow-up check.",
    );
    let ext_rep = harness
        .detect_session_surprise(SurpriseCheckRequest {
            ctx: operator,
            scope_chain: chain(REPO, &[GLOBAL]),
            since_lamport_ts: ev1_ts,
        })
        .unwrap();
    assert!(!ext_rep.should_curate, "{ext_rep:?}");
    assert!(ext_rep.signals.is_empty());
}

fn seed_child_lesson(
    kernel: &SimKernel,
    scope: &str,
    title: &str,
    body: &str,
    root_id: &str,
) -> ItemRecord {
    let author = ctx(Some("sess_seed"), chain(scope, &[]));
    kernel
        .save_item(SaveItemRequest {
            kind: "playbook".to_owned(),
            body: body.to_owned(),
            root_id: Some(root_id.to_owned()),
            approval: Some(cz_testkit::kernel_fixtures::approval()),
            ..item_request(&author, scope, title)
        })
        .unwrap()
        .item
}

#[test]
fn forgotten_promotion_is_not_recreated_and_other_lessons_still_promote() {
    let (_dir, kernel) = store();
    ensure_scope(&kernel, "ws:a", Some(REPO));
    ensure_scope(&kernel, "ws:b", Some(REPO));

    let rejected_title = "Rejected shared retry lesson";
    let rejected_body = "Use a single fixed backoff interval.";
    seed_child_lesson(&kernel, "ws:a", rejected_title, rejected_body, "root-r-a");
    seed_child_lesson(&kernel, "ws:b", rejected_title, rejected_body, "root-r-b");

    let (first, active, inbox) = promote_parent(&kernel);
    assert_eq!(first.applied_items.len(), 1);
    assert!(first.quarantined_items.is_empty());
    assert!(first.skipped_duplicates.is_empty());
    assert_eq!(active.len(), 1);
    assert!(inbox.is_empty());
    let promoted_id = first.applied_items[0].clone();

    kernel
        .forget(
            TombstoneTarget::Item(promoted_id),
            ForgetMode::Hide,
            "operator rejected promotion",
            cz_testkit::kernel_fixtures::approval(),
        )
        .unwrap();

    for round in 1..=3 {
        let (rep, active_after, inbox_after) = promote_parent(&kernel);
        assert!(
            rep.applied_items.is_empty(),
            "round {round} recreated active promotion"
        );
        assert!(
            rep.quarantined_items.is_empty(),
            "round {round} recreated quarantined promotion"
        );
        assert_eq!(rep.skipped_duplicates.len(), 1);
        assert!(active_after.is_empty(), "round {round}: {active_after:?}");
        assert!(inbox_after.is_empty(), "round {round}: {inbox_after:?}");
    }

    // A different lesson in the same Scope still promotes once.
    let other_title = "Accepted shared pool lesson";
    let other_body = "Close idle pooled connections before shutdown.";
    seed_child_lesson(&kernel, "ws:a", other_title, other_body, "root-o-a");
    seed_child_lesson(&kernel, "ws:b", other_title, other_body, "root-o-b");

    let (next, active_next, inbox_next) = promote_parent(&kernel);
    assert_eq!(next.applied_items.len(), 1);
    assert!(next.quarantined_items.is_empty());
    assert_eq!(next.skipped_duplicates.len(), 1);
    assert_eq!(active_next.len(), 1);
    assert_eq!(active_next[0].title, other_title);
    assert!(inbox_next.is_empty());

    let (repeat, active_repeat, inbox_repeat) = promote_parent(&kernel);
    assert!(repeat.applied_items.is_empty());
    assert!(repeat.quarantined_items.is_empty());
    assert_eq!(repeat.skipped_duplicates.len(), 2);
    assert_eq!(active_repeat.len(), 1);
    assert!(inbox_repeat.is_empty());
}

#[test]
fn forgotten_pin_and_hurt_proposals_are_not_recreated() {
    let (_dir, kernel) = store();
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();

    // Seed a useful Trusted Item (eligible for pin proposal).
    let author = ctx(Some("sess_author"), chain(REPO, &[]));
    let useful = kernel
        .save_item(SaveItemRequest {
            kind: "playbook".to_owned(),
            title: "HeliosPinToken draining rule".to_owned(),
            body: "Drain in-flight requests before terminating workers.".to_owned(),
            tags: "helios drain".to_owned(),
            root_id: Some("root-pin-target".to_owned()),
            approval: Some(cz_testkit::kernel_fixtures::approval()),
            ..item_request(&author, REPO, "HeliosPinToken draining rule")
        })
        .unwrap()
        .item;

    // Seed a Provisional Item (eligible for hurt review warning).
    let curator =
        cz_coding::curator_context(&ctx(Some("sess_seed_cur"), chain(REPO, &[]))).unwrap();
    let hurt_target = kernel
        .save_item(SaveItemRequest {
            kind: "playbook".to_owned(),
            title: "HeliosHurtToken retry rule".to_owned(),
            body: "Retry non-idempotent writes without delay.".to_owned(),
            tags: "helios retry".to_owned(),
            root_id: Some("root-hurt-target".to_owned()),
            approval: None,
            ..item_request(&curator, REPO, "HeliosHurtToken retry rule")
        })
        .unwrap()
        .item;
    assert_eq!(hurt_target.trust_tier, TrustTier::Provisional);

    for _ in 0..2 {
        let g = harness
            .run_gate(GateRequest {
                ctx: ctx(Some("sess_gate_pin"), chain(REPO, &[])),
                scope_chain: chain(REPO, &[]),
                prompt: "HeliosPinToken draining rule".to_owned(),
                open_files: Vec::new(),
                active_resources: Vec::new(),
                force_cold_refresh: false,
                turn_id: None,
                turn_cursor: None,
                external_candidates: Vec::new(),
            })
            .unwrap();
        assert!(g.gate_fired);
        let trace_id = g.trace_id.unwrap();
        kernel
            .record_turn_outcome(&trace_id, useful.id.as_str())
            .unwrap();
        kernel
            .record_feedback(&trace_id, TraceFeedback::Helped)
            .unwrap();

        let h = harness
            .run_gate(GateRequest {
                ctx: ctx(Some("sess_gate_hurt"), chain(REPO, &[])),
                scope_chain: chain(REPO, &[]),
                prompt: "HeliosHurtToken retry rule".to_owned(),
                open_files: Vec::new(),
                active_resources: Vec::new(),
                force_cold_refresh: false,
                turn_id: None,
                turn_cursor: None,
                external_candidates: Vec::new(),
            })
            .unwrap();
        assert!(h.gate_fired);
        let trace_id = h.trace_id.unwrap();
        kernel
            .record_turn_outcome(&trace_id, hurt_target.id.as_str())
            .unwrap();
        kernel
            .record_feedback(&trace_id, TraceFeedback::Hurt)
            .unwrap();
    }

    let req = OutcomeReviewRequest {
        ctx: ctx(Some("sess_review"), chain(REPO, &[])),
        scope_chain: chain(REPO, &[]),
        config: OutcomeReviewConfig::default(),
    };
    let rep1 = harness.propose_outcome_reviews(req.clone()).unwrap();
    assert_eq!(rep1.proposed_pins.len(), 1);
    assert_eq!(rep1.proposed_hurt_reviews.len(), 1);
    assert!(rep1.skipped_duplicates.is_empty());

    // Forget both inbox proposals with Hide.
    for id in [&rep1.proposed_pins[0], &rep1.proposed_hurt_reviews[0]] {
        kernel
            .forget(
                TombstoneTarget::Item(id.clone()),
                ForgetMode::Hide,
                "operator rejected inbox proposal",
                cz_testkit::kernel_fixtures::approval(),
            )
            .unwrap();
    }

    for round in 1..=3 {
        let rep = harness.propose_outcome_reviews(req.clone()).unwrap();
        assert!(rep.proposed_pins.is_empty(), "round {round}: {rep:?}");
        assert!(
            rep.proposed_hurt_reviews.is_empty(),
            "round {round}: {rep:?}"
        );
        assert_eq!(rep.skipped_duplicates, vec![useful.id.clone()]);
        let inbox = kernel
            .list_quarantined(InboxRequest {
                scope_id: Some(ScopeId::parse(REPO).unwrap()),
                include_tainted: false,
                limit: 20,
                approval: None,
            })
            .unwrap();
        assert!(inbox.is_empty(), "round {round}: {inbox:?}");
    }
}

#[test]
fn approved_promotion_is_not_recreated() {
    let (_dir, kernel) = store();
    ensure_scope(&kernel, "ws:a", Some(REPO));
    ensure_scope(&kernel, "ws:b", Some(REPO));

    seed_child_lesson(
        &kernel,
        "ws:a",
        "Global lease timeout rule",
        "Renew lease before half the TTL expires.",
        "root-g-a",
    );
    seed_child_lesson(
        &kernel,
        "ws:b",
        "Global lease timeout rule",
        "Renew lease before half the TTL expires.",
        "root-g-b",
    );

    let harness = CodingHarness::with_default_policy(&kernel).unwrap();
    let req = CrossScopePromotionRequest {
        ctx: ctx(
            Some("sess_prom_app"),
            chain(REPO, &["ws:a", "ws:b", GLOBAL]),
        ),
        scope_chain: chain(REPO, &[]),
        include_children: true,
    };
    let first = harness.propose_cross_scope_promotions(req.clone()).unwrap();
    assert_eq!(first.applied_items.len(), 1);
    assert_eq!(first.quarantined_items.len(), 1);
    let global_proposal = first.quarantined_items[0].clone();

    let approved = kernel
        .approve_item(
            &global_proposal,
            false,
            cz_testkit::kernel_fixtures::approval(),
        )
        .unwrap();
    assert_eq!(approved.status, ItemStatus::Active);
    assert_eq!(approved.scope_id.as_str(), GLOBAL);

    let second = harness.propose_cross_scope_promotions(req).unwrap();
    assert!(second.applied_items.is_empty());
    assert!(second.quarantined_items.is_empty());
    assert_eq!(second.skipped_duplicates.len(), 2);

    let global_inbox = kernel
        .list_quarantined(InboxRequest {
            scope_id: Some(ScopeId::parse(GLOBAL).unwrap()),
            include_tainted: false,
            limit: 10,
            approval: None,
        })
        .unwrap();
    assert!(global_inbox.is_empty());
    let global_items = items(&kernel, &ctx(Some("reader"), chain(GLOBAL, &[])));
    assert_eq!(global_items.len(), 1);
    assert_eq!(global_items[0].id, global_proposal);
}

#[test]
fn late_hurt_survives_failed_post_mortem_and_later_curation() {
    for tier in [CurationTier::Digest, CurationTier::DeepDream] {
        for reject_application in [false, true] {
            let (_dir, kernel) = store();
            let harness = CodingHarness::with_default_policy(&kernel).unwrap();
            let worker = ctx(Some("sess_work"), chain(REPO, &[]));
            let operator = ctx(Some("sess_curate"), chain(REPO, &[]));
            kernel
                .save_item(item_request(
                    &worker,
                    REPO,
                    "AmberLeaseFence setting invariant",
                ))
                .unwrap();
            let gate = harness
                .run_gate(GateRequest {
                    ctx: worker.clone(),
                    scope_chain: worker.binding().clone(),
                    prompt: "What is the AmberLeaseFence setting invariant?".into(),
                    open_files: vec![],
                    active_resources: vec![],
                    force_cold_refresh: false,
                    turn_id: Some("turn-1".into()),
                    turn_cursor: None,
                    external_candidates: vec![],
                })
                .unwrap();
            assert!(gate.gate_fired);
            let apply = |tier| {
                let (_, inputs) = harness
                    .prepare_reserved_curation_batch(session_request(&operator, tier))
                    .unwrap();
                apply_reserved(&kernel, &operator, inputs, vec![]);
            };
            let detect = || {
                let state = kernel
                    .read_curation_state(&operator.binding().primary)
                    .unwrap()
                    .unwrap();
                harness
                    .detect_session_surprise(SurpriseCheckRequest {
                        ctx: operator.clone(),
                        scope_chain: operator.binding().clone(),
                        since_lamport_ts: state.last_curated_lamport_ts,
                    })
                    .unwrap()
            };
            ingest(&kernel, &worker, "Checked the current setting.");
            kernel.clock().advance_ms(10);
            apply(CurationTier::Digest);
            kernel
                .record_feedback(&gate.trace_id.unwrap(), TraceFeedback::Hurt)
                .unwrap();
            ingest(&kernel, &worker, "Ran formatting check.");
            assert_eq!(detect().signals, [SurpriseSignal::HurtFeedback]);
            kernel.clock().advance_ms(10);
            let run_id = kernel
                .reserve_curation_run(ReserveCurationRunRequest {
                    ctx: operator.clone(),
                    scope_id: operator.binding().primary.clone(),
                    tier: CurationTier::PostMortem,
                    model_id: "fixture".into(),
                    reasoning_effort: None,
                    upper_bound: CurationUsage::default(),
                    per_run_cap_micros: 10,
                    rolling_24h_cap_micros: 10,
                })
                .unwrap();
            // The initial Digest advanced the cursors, so a plan using the original cursors is stale.
            let application = reject_application.then(|| cz_core::CurationApplication {
                scope_chain: operator.binding().clone(),
                expected_cursors: Default::default(),
                since_lamport_ts: LamportTs::ZERO,
                event_ids: vec![],
                item_ids: vec![],
                saves: vec![],
            });
            let settled = kernel
                .settle_curation_run(SettleCurationRunRequest {
                    ctx: operator.clone(),
                    run_id,
                    usage: None,
                    application,
                })
                .unwrap();
            assert!(matches!(
                (settled, reject_application),
                (cz_core::CurationSettlement::CostOnly(_), false)
                    | (cz_core::CurationSettlement::Rejected { .. }, true)
            ));
            kernel.clock().advance_ms(10);
            apply(tier);
            ingest(&kernel, &worker, "Checked README formatting.");
            let retry = detect();
            assert_eq!(
                retry.signals,
                [SurpriseSignal::HurtFeedback],
                "{tier:?}, rejected={reject_application}"
            );
            assert!(retry.should_curate);
            assert_eq!(retry.recommended_tier, CurationTier::PostMortem);
            kernel.clock().advance_ms(10);
            apply(CurationTier::PostMortem);
            ingest(&kernel, &worker, "Checked status again.");
            assert!(!detect().should_curate);
        }
    }
}
