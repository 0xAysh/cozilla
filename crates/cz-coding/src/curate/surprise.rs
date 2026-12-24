//! Deterministic `$0` Tier-0 surprise detector, tier router, and ordered session-slice selector
//! (`CON-06`, `CON-06a`, `CUR-01`, `CUR-04`, `D10`, `D11`, `D13`).
//!
//! Operates strictly over `cz-core`'s typed read interfaces (`list_curation_events`, `list_items`,
//! `get_turn`, `list_traces`, `read_curation_state`) with zero LLM calls, zero SQLite access, and
//! zero side effects during inspection.

use std::collections::{BTreeMap, BTreeSet};

use cz_core::{
    Clock, CurationEventsRequest, CurationTier, Entropy, EpochMs, EventRecord, ItemCursor, ItemId,
    ItemRecord, Kernel, KernelError, LamportTs, ListItemsRequest, RequestContext,
    ScopeChainRequest, SessionId, TraceFeedback, TraceRecord, WorkspaceFs, tokenize_identifiers,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::MAX_SESSION_EVENTS;

/// Minimum surprise score required for automatic Tier-2 curation (`CUR-04`).
const SURPRISE_THRESHOLD: f64 = 0.50;
/// Maximum tail window inspected for unclosed failure arcs at a 100-Event page boundary.
/// Bounded to a quarter of the page so every full routine page advances by `>= 75%`.
const SPLIT_ARC_MAX_TAIL: usize = 25;
/// Pre-turn Gate trace lead allowance (5 minutes) before a slice's first Event when `since > 0`.
const HURT_PRE_TURN_LEAD_MS: i64 = 5 * 60 * 1_000;
/// Maximum recent primary-Scope traces inspected for `Hurt` feedback (`D11`).
const HURT_TRACE_SCAN_LIMIT: usize = 200;
/// Minimum distinct novel explicit entities to trigger entity-volume novelty without a decision cue.
const MIN_NOVEL_ENTITY_BURST: usize = 6;

/// Deterministic `$0` surprise cue detected in an untainted session slice (`CON-06a`, `CUR-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurpriseSignal {
    /// Test, build, or command failure followed by a passing recovery in the slice.
    FailToPassRecovery,
    /// Explicit human/operator correction cue redirecting an agent decision or approach.
    UserCorrection,
    /// Repeated errors or failing edits looping on the same resource without recovery.
    RepeatedResourceError,
    /// Explicit `TraceFeedback::Hurt` recorded against recalled memory for this slice.
    HurtFeedback,
    /// Architectural/design decision or burst of unseen entities not covered by active Items.
    NovelDecision,
}

/// Request for `CodingHarness::detect_session_surprise` (`CON-06a`, `CUR-04`).
#[derive(Clone, Debug)]
pub struct SurpriseCheckRequest {
    /// Transport-bound caller identity.
    pub ctx: RequestContext,
    /// Scope chain to inspect (must narrow `ctx.binding()`).
    pub scope_chain: ScopeChainRequest,
    /// Exclusive Lamport watermark: only untainted primary-Scope Events strictly above this count.
    pub since_lamport_ts: LamportTs,
}

/// Result of `CodingHarness::detect_session_surprise` (`CON-06a`, `CUR-04`, `D13`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SurpriseReport {
    /// True when the slice cleared the Tier-0 surprise bar and warrants Tier-2 curation.
    pub should_curate: bool,
    /// Recommended tier (`DeepDream`, `PostMortem`, or `Digest` for routine slices; never `RemSynthesis` per `D13`).
    pub recommended_tier: CurationTier,
    /// Deterministic score in `[0.0, 1.0]`.
    pub score: f64,
    /// Ordered, deduplicated surprise cues observed in the slice.
    pub signals: Vec<SurpriseSignal>,
    /// Highest untainted Event `lamport_ts` in the selected slice (or `since_lamport_ts` when empty).
    pub newest_lamport_ts: LamportTs,
}

/// Skipped-but-uncurated Lamport window `(last_curated_lamport_ts, upper_lamport_ts]` checked
/// strictly for late `Hurt` feedback (`D10`, `D11`, `CUR-04`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct SkippedHurtWindow {
    pub last_curated_lamport_ts: LamportTs,
    pub upper_lamport_ts: LamportTs,
}

/// Selection policy shared by `detect_session_surprise`, `prepare_curation_batch`, and reserved runs.
#[derive(Clone, Copy, Debug)]
pub(crate) enum SliceSelectionMode {
    /// Tier-1 Digest: oldest `<= limit` clean Events strictly after `since_lamport_ts` (`D10`).
    Digest { since_lamport_ts: LamportTs },
    /// Tier-0 / Tier-2 scan: skip routine prefix slices (protecting split arcs) to find the first
    /// triggering slice, optionally falling back to the oldest routine slice when forced.
    SurpriseScan {
        since_lamport_ts: LamportTs,
        fallback_curated_ts: Option<LamportTs>,
        last_curated_at: Option<EpochMs>,
        allow_routine_fallback: bool,
        skipped_hurt_window: Option<SkippedHurtWindow>,
    },
}

/// Output of the shared ordered session-slice selector.
#[derive(Clone, Debug)]
pub(crate) struct SelectedSessionSlice {
    /// Exclusive lower bound immediately preceding `events`.
    pub since_lamport_ts: LamportTs,
    /// Clean untainted Events in ascending `lamport_ts` order (`<= MAX_SESSION_EVENTS`).
    pub events: Vec<EventRecord>,
    /// Visible target `ItemRecord`s matched from `Hurt` traces for this slice (`D11`).
    pub hurt_targets: Vec<ItemRecord>,
    /// Subset of `hurt_targets` IDs originating from unhandled late `Hurt` traces created before
    /// `last_curated_at`.
    pub late_hurt_target_ids: Vec<ItemId>,
    /// Deterministic Tier-0 report for this slice.
    pub report: SurpriseReport,
    /// Routine prefix watermark skipped at `$0` before `since_lamport_ts`, if any (`D10`).
    pub skipped_routine_watermark: Option<LamportTs>,
}

/// Execute `CodingHarness::detect_session_surprise` (`CON-06`, `CUR-04`).
pub(crate) fn detect_session_surprise<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    req: SurpriseCheckRequest,
) -> Result<SurpriseReport, KernelError> {
    kernel.resolve_scope_chain(&req.ctx, &req.scope_chain)?;
    let state = kernel.read_curation_state(&req.scope_chain.primary)?;
    let last_curated_lamport_ts = state
        .as_ref()
        .map_or(LamportTs::ZERO, |s| s.last_curated_lamport_ts);
    let surprise_watermark_ts = state
        .as_ref()
        .map_or(LamportTs::ZERO, |s| s.surprise_watermark_ts);
    let last_curated_at = state.as_ref().and_then(|s| {
        (s.last_curated_lamport_ts <= req.since_lamport_ts)
            .then_some(s.last_curated_at)
            .flatten()
    });
    let skipped_upper = surprise_watermark_ts.min(req.since_lamport_ts);
    let skipped_hurt_window =
        (skipped_upper > last_curated_lamport_ts).then_some(SkippedHurtWindow {
            last_curated_lamport_ts,
            upper_lamport_ts: skipped_upper,
        });
    let selected = select_session_slice(
        kernel,
        &req.ctx,
        &req.scope_chain,
        SliceSelectionMode::SurpriseScan {
            since_lamport_ts: req.since_lamport_ts,
            fallback_curated_ts: None,
            last_curated_at,
            allow_routine_fallback: false,
            skipped_hurt_window,
        },
        MAX_SESSION_EVENTS,
    )?;
    Ok(selected.report)
}

/// Shared ordered session-slice selector (`CUR-01`, `CUR-04`, `D10`, `D11`).
pub(crate) fn select_session_slice<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
    mode: SliceSelectionMode,
    max_events: usize,
) -> Result<SelectedSessionSlice, KernelError> {
    if max_events == 0 {
        return Err(KernelError::InvalidInput(
            "curation max_events must be >= 1".to_owned(),
        ));
    }
    let limit = max_events.min(MAX_SESSION_EVENTS);
    kernel.resolve_scope_chain(ctx, scope_chain)?;

    match mode {
        SliceSelectionMode::Digest { since_lamport_ts } => {
            let events = kernel.list_curation_events(CurationEventsRequest {
                ctx: ctx.clone(),
                scope_chain: scope_chain.clone(),
                since_lamport_ts,
                limit,
            })?;
            let newest = events.last().map_or(since_lamport_ts, |ev| ev.lamport_ts);
            Ok(SelectedSessionSlice {
                since_lamport_ts,
                events,
                hurt_targets: Vec::new(),
                late_hurt_target_ids: Vec::new(),
                report: SurpriseReport {
                    should_curate: false,
                    recommended_tier: CurationTier::Digest,
                    score: 0.0,
                    signals: Vec::new(),
                    newest_lamport_ts: newest,
                },
                skipped_routine_watermark: None,
            })
        }
        SliceSelectionMode::SurpriseScan {
            since_lamport_ts,
            fallback_curated_ts,
            last_curated_at,
            allow_routine_fallback,
            skipped_hurt_window,
        } => {
            let visible_items = collect_all_visible_items(kernel, ctx, scope_chain)?;
            let known_item_tokens = build_known_item_tokens(&visible_items);
            let hurt_traces = load_primary_hurt_traces(kernel, scope_chain)?;
            let last_applied_pm_at = if last_curated_at.is_some() {
                kernel.last_applied_post_mortem_at(&scope_chain.primary)?
            } else {
                None
            };
            let late_hurt_targets = collect_unhandled_late_hurt_targets(
                scope_chain,
                &visible_items,
                &hurt_traces,
                last_curated_at,
                last_applied_pm_at,
            );
            let mut skipped_window_had_events = false;

            if let Some(window) = skipped_hurt_window
                && let Some(hurt_slice) = scan_skipped_hurt_slice(
                    kernel,
                    ctx,
                    scope_chain,
                    window,
                    last_curated_at,
                    &visible_items,
                    &hurt_traces,
                    &late_hurt_targets,
                    limit,
                    &mut skipped_window_had_events,
                )?
            {
                return Ok(hurt_slice);
            }

            let first_page = kernel.list_curation_events(CurationEventsRequest {
                ctx: ctx.clone(),
                scope_chain: scope_chain.clone(),
                since_lamport_ts,
                limit,
            })?;

            if first_page.is_empty() {
                if allow_routine_fallback
                    && let Some(curated_ts) = fallback_curated_ts
                    && curated_ts < since_lamport_ts
                {
                    let fallback_events = kernel.list_curation_events(CurationEventsRequest {
                        ctx: ctx.clone(),
                        scope_chain: scope_chain.clone(),
                        since_lamport_ts: curated_ts,
                        limit,
                    })?;
                    if !fallback_events.is_empty() {
                        let fallback_late = if skipped_hurt_window.is_some() {
                            late_hurt_targets.as_slice()
                        } else {
                            &[]
                        };
                        let eval = evaluate_slice(
                            kernel,
                            scope_chain,
                            &fallback_events,
                            &visible_items,
                            &known_item_tokens,
                            &hurt_traces,
                            fallback_late,
                            HurtWindow {
                                since_lamport_ts: curated_ts,
                                last_curated_at,
                                prev_slice_max_ms: None,
                                next_slice_min_ms: None,
                            },
                        )?;
                        return Ok(SelectedSessionSlice {
                            since_lamport_ts: curated_ts,
                            events: fallback_events,
                            hurt_targets: eval.hurt_targets,
                            late_hurt_target_ids: eval.late_hurt_target_ids,
                            report: eval.report,
                            skipped_routine_watermark: None,
                        });
                    }
                }
                return Ok(SelectedSessionSlice {
                    since_lamport_ts,
                    events: Vec::new(),
                    hurt_targets: Vec::new(),
                    late_hurt_target_ids: Vec::new(),
                    report: empty_report(since_lamport_ts),
                    skipped_routine_watermark: None,
                });
            }

            let mut cursor = since_lamport_ts;
            let mut page = first_page;
            let mut prev_slice_max_ms: Option<i64> = None;
            let mut first_routine: Option<(LamportTs, Vec<EventRecord>, SliceEvaluation)> = None;
            let mut last_seen_ts;
            let mut last_routine_eval;
            let mut check_late_hurt = fallback_curated_ts.is_none_or(|c| c == since_lamport_ts)
                && if skipped_hurt_window.is_none() {
                    state_is_at_curated(
                        kernel,
                        &scope_chain.primary,
                        since_lamport_ts,
                        last_curated_at,
                    )?
                } else {
                    !skipped_window_had_events
                };

            loop {
                let page_last_ts = page.last().map_or(cursor, |e| e.lamport_ts);
                let next_peek = if page.len() == limit {
                    kernel
                        .list_curation_events(CurationEventsRequest {
                            ctx: ctx.clone(),
                            scope_chain: scope_chain.clone(),
                            since_lamport_ts: page_last_ts,
                            limit: 1,
                        })?
                        .into_iter()
                        .next()
                } else {
                    None
                };
                let next_slice_min_ms = next_peek
                    .as_ref()
                    .map(|ev| ev.event_time.0.min(ev.ingested_at.0));

                let slice_late_hurt = if check_late_hurt {
                    late_hurt_targets.as_slice()
                } else {
                    &[]
                };
                check_late_hurt = false;

                let eval = evaluate_slice(
                    kernel,
                    scope_chain,
                    &page,
                    &visible_items,
                    &known_item_tokens,
                    &hurt_traces,
                    slice_late_hurt,
                    HurtWindow {
                        since_lamport_ts: cursor,
                        last_curated_at,
                        prev_slice_max_ms,
                        next_slice_min_ms,
                    },
                )?;

                if eval.report.should_curate {
                    let skipped = (cursor > since_lamport_ts).then_some(cursor);
                    return Ok(SelectedSessionSlice {
                        since_lamport_ts: cursor,
                        events: page,
                        hurt_targets: eval.hurt_targets,
                        late_hurt_target_ids: eval.late_hurt_target_ids,
                        report: eval.report,
                        skipped_routine_watermark: skipped,
                    });
                }

                last_seen_ts = page_last_ts;
                if first_routine.is_none() {
                    first_routine = Some((cursor, page.clone(), eval.clone()));
                }
                last_routine_eval = eval;

                if next_peek.is_none() {
                    break;
                }

                // Full routine page with more Events ahead: protect any unclosed failure/error arc
                // near the tail so a split `fail -> pass` or resource loop stays together in the
                // next slice while guaranteeing forward progress of at least `>= 75%` of the page.
                let advance_end_idx = routine_prefix_end_index(&page);
                let prefix_slice = &page[..advance_end_idx];
                prev_slice_max_ms = prefix_slice
                    .iter()
                    .map(|ev| ev.event_time.0.max(ev.ingested_at.0))
                    .max()
                    .or(prev_slice_max_ms);
                let next_cursor = page[advance_end_idx - 1].lamport_ts;
                if next_cursor <= cursor {
                    break;
                }
                cursor = next_cursor;
                page = kernel.list_curation_events(CurationEventsRequest {
                    ctx: ctx.clone(),
                    scope_chain: scope_chain.clone(),
                    since_lamport_ts: cursor,
                    limit,
                })?;
                if page.is_empty() {
                    break;
                }
            }

            if allow_routine_fallback
                && let Some((first_since, first_events, first_eval)) = first_routine
            {
                return Ok(SelectedSessionSlice {
                    since_lamport_ts: first_since,
                    events: first_events,
                    hurt_targets: first_eval.hurt_targets,
                    late_hurt_target_ids: first_eval.late_hurt_target_ids,
                    report: first_eval.report,
                    skipped_routine_watermark: None,
                });
            }

            let mut final_report = last_routine_eval.report;
            final_report.newest_lamport_ts = last_seen_ts;
            Ok(SelectedSessionSlice {
                since_lamport_ts,
                events: Vec::new(),
                hurt_targets: Vec::new(),
                late_hurt_target_ids: Vec::new(),
                report: final_report,
                skipped_routine_watermark: (last_seen_ts > since_lamport_ts)
                    .then_some(last_seen_ts),
            })
        }
    }
}

fn state_is_at_curated<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    scope_id: &cz_core::ScopeId,
    since_lamport_ts: LamportTs,
    last_curated_at: Option<EpochMs>,
) -> Result<bool, KernelError> {
    if last_curated_at.is_none() {
        return Ok(false);
    }
    Ok(kernel
        .read_curation_state(scope_id)?
        .is_some_and(|s| s.last_curated_lamport_ts == since_lamport_ts))
}

/// Collect visible primary-Scope target `ItemRecord`s referenced by unhandled late `Hurt` traces
/// created strictly before `last_curated_at` when no settled `PostMortem` is as late as the trace
/// (`CUR-02`, `CUR-04`, `D11`).
fn collect_unhandled_late_hurt_targets(
    scope_chain: &ScopeChainRequest,
    visible_items: &BTreeMap<ItemId, ItemRecord>,
    hurt_traces: &[TraceRecord],
    last_curated_at: Option<EpochMs>,
    last_applied_post_mortem_at: Option<EpochMs>,
) -> Vec<ItemRecord> {
    let Some(curated_at) = last_curated_at else {
        return Vec::new();
    };
    let mut target_ids = BTreeSet::new();
    for trace in hurt_traces {
        if trace.created_at.0 >= curated_at.0 {
            continue;
        }
        if last_applied_post_mortem_at.is_some_and(|pm_at| trace.created_at.0 <= pm_at.0) {
            continue;
        }
        for item_id in extract_trace_item_ids(trace) {
            if let Some(item) = visible_items.get(&item_id)
                && item.scope_id == scope_chain.primary
                && item.updated_at.0 <= trace.created_at.0
            {
                target_ids.insert(item_id);
            }
        }
    }
    target_ids
        .into_iter()
        .filter_map(|id| visible_items.get(&id).cloned())
        .collect()
}

fn prepend_late_hurt_targets(
    late_targets: &[ItemRecord],
    matched_targets: Vec<ItemRecord>,
) -> (Vec<ItemRecord>, Vec<ItemId>) {
    let mut seen = BTreeSet::new();
    let mut targets = Vec::with_capacity(late_targets.len() + matched_targets.len());
    let mut late_ids = Vec::with_capacity(late_targets.len());
    for item in late_targets {
        if seen.insert(item.id.clone()) {
            late_ids.push(item.id.clone());
            targets.push(item.clone());
        }
    }
    for item in matched_targets {
        if seen.insert(item.id.clone()) {
            targets.push(item);
        }
    }
    (targets, late_ids)
}

/// Scan previously skipped but still uncurated Events `(last_curated_lamport_ts, upper_lamport_ts]`
/// strictly for `Hurt` feedback matches under `D11` rules before considering newer Events (`D10`).
///
/// Already-curated Events (`lamport_ts <= last_curated_lamport_ts`) are never placed back into a
/// batch (`CUR-01`). Unhandled late `Hurt` traces created before `last_curated_at` (with no
/// applied `PostMortem` as late as the trace) are surfaced via the `D11` primary-Scope fallback on
/// the first slice after `last_curated_lamport_ts`.
#[allow(clippy::too_many_arguments)]
fn scan_skipped_hurt_slice<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
    window: SkippedHurtWindow,
    last_curated_at: Option<EpochMs>,
    visible_items: &BTreeMap<ItemId, ItemRecord>,
    hurt_traces: &[TraceRecord],
    late_hurt_targets: &[ItemRecord],
    limit: usize,
    saw_events: &mut bool,
) -> Result<Option<SelectedSessionSlice>, KernelError> {
    if hurt_traces.is_empty() || window.upper_lamport_ts <= window.last_curated_lamport_ts {
        return Ok(None);
    }

    let mut cursor = window.last_curated_lamport_ts;
    let mut prev_slice_max_ms: Option<i64> = None;
    let mut check_late_hurt = true;

    loop {
        let mut page = kernel.list_curation_events(CurationEventsRequest {
            ctx: ctx.clone(),
            scope_chain: scope_chain.clone(),
            since_lamport_ts: cursor,
            limit,
        })?;
        page.retain(|ev| ev.lamport_ts <= window.upper_lamport_ts);
        if page.is_empty() {
            return Ok(None);
        }
        *saw_events = true;

        let page_last_ts = page.last().map_or(cursor, |ev| ev.lamport_ts);
        let next_slice_min_ms = if page_last_ts < window.upper_lamport_ts && page.len() == limit {
            kernel
                .list_curation_events(CurationEventsRequest {
                    ctx: ctx.clone(),
                    scope_chain: scope_chain.clone(),
                    since_lamport_ts: page_last_ts,
                    limit: 1,
                })?
                .into_iter()
                .find(|ev| ev.lamport_ts <= window.upper_lamport_ts)
                .map(|ev| ev.event_time.0.min(ev.ingested_at.0))
        } else {
            None
        };

        let (matched_fired, matched_targets) = match_hurt_feedback(
            kernel,
            scope_chain,
            &page,
            visible_items,
            hurt_traces,
            HurtWindow {
                since_lamport_ts: cursor,
                last_curated_at,
                prev_slice_max_ms,
                next_slice_min_ms,
            },
        )?;
        let slice_late = if check_late_hurt {
            late_hurt_targets
        } else {
            &[]
        };
        check_late_hurt = false;
        let hurt_fired = matched_fired || !slice_late.is_empty();

        if hurt_fired {
            let (hurt_targets, late_hurt_target_ids) =
                prepend_late_hurt_targets(slice_late, matched_targets);
            let mut signals = BTreeSet::new();
            signals.insert(SurpriseSignal::HurtFeedback);
            let score = compute_surprise_score(page.len(), 0, &signals);
            return Ok(Some(SelectedSessionSlice {
                since_lamport_ts: cursor,
                events: page,
                hurt_targets,
                late_hurt_target_ids,
                report: SurpriseReport {
                    should_curate: true,
                    recommended_tier: CurationTier::PostMortem,
                    score,
                    signals: vec![SurpriseSignal::HurtFeedback],
                    newest_lamport_ts: page_last_ts,
                },
                skipped_routine_watermark: None,
            }));
        }

        if next_slice_min_ms.is_none() || page_last_ts <= cursor {
            return Ok(None);
        }
        prev_slice_max_ms = page
            .iter()
            .map(|ev| ev.event_time.0.max(ev.ingested_at.0))
            .max()
            .or(prev_slice_max_ms);
        cursor = page_last_ts;
    }
}

fn empty_report(since: LamportTs) -> SurpriseReport {
    SurpriseReport {
        should_curate: false,
        recommended_tier: CurationTier::Digest,
        score: 0.0,
        signals: Vec::new(),
        newest_lamport_ts: since,
    }
}

#[derive(Clone, Debug)]
struct SliceEvaluation {
    report: SurpriseReport,
    hurt_targets: Vec<ItemRecord>,
    late_hurt_target_ids: Vec<ItemId>,
}

#[derive(Clone, Copy, Debug)]
struct HurtWindow {
    since_lamport_ts: LamportTs,
    last_curated_at: Option<EpochMs>,
    prev_slice_max_ms: Option<i64>,
    next_slice_min_ms: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EventOutcome {
    Fail,
    Pass,
    Neutral,
}

/// Choose the exclusive 1-based end index (`1..=page.len()`) of the safe routine prefix on a full
/// routine page when more Events follow. If an unclosed failure/error sits in the tail window,
/// stop immediately before it so the next slice keeps both sides of the split arc.
fn routine_prefix_end_index(page: &[EventRecord]) -> usize {
    if page.len() <= 1 {
        return page.len();
    }
    let tail_window = SPLIT_ARC_MAX_TAIL.min(page.len() - 1);
    let min_idx = page.len() - tail_window;
    let mut open_fail_start: Option<usize> = None;
    for (offset, ev) in page[min_idx..].iter().enumerate() {
        let idx = min_idx + offset;
        match classify_event_outcome(ev) {
            EventOutcome::Fail => {
                if open_fail_start.is_none() {
                    open_fail_start = Some(idx);
                }
            }
            EventOutcome::Pass => {
                open_fail_start = None;
            }
            EventOutcome::Neutral => {}
        }
    }
    open_fail_start.unwrap_or(page.len()).max(1)
}

#[allow(clippy::too_many_arguments)]
fn evaluate_slice<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    scope_chain: &ScopeChainRequest,
    events: &[EventRecord],
    visible_items: &BTreeMap<ItemId, ItemRecord>,
    known_item_tokens: &BTreeSet<String>,
    hurt_traces: &[TraceRecord],
    late_hurt_targets: &[ItemRecord],
    hurt_window: HurtWindow,
) -> Result<SliceEvaluation, KernelError> {
    let Some(last_ev) = events.last() else {
        return Ok(SliceEvaluation {
            report: empty_report(hurt_window.since_lamport_ts),
            hurt_targets: Vec::new(),
            late_hurt_target_ids: Vec::new(),
        });
    };

    let mut signals = BTreeSet::new();
    let mut seen_unrecovered_fail = false;
    let mut recovered_any = false;
    let mut consecutive_unrecovered_fails = 0usize;

    // Resource tracking: `(error_count, edit_count, unrecovered_since_last_error)`
    let mut resource_stats: BTreeMap<String, (usize, usize, bool)> = BTreeMap::new();
    let mut has_conflict_event = false;

    let mut novel_explicit_entities = BTreeSet::new();
    let mut has_novel_decision_event = false;

    for ev in events {
        let outcome = classify_event_outcome(ev);
        let resources = extract_event_resources(ev);
        let is_edit = is_edit_event(ev);

        if matches!(
            ev.kind.as_str(),
            "conflict" | "conflict_escalation" | "ping_pong"
        ) || contains_phrase_ci(&ev.body, "[conflict escalation]")
            || contains_phrase_ci(&ev.title, "conflict escalation")
        {
            has_conflict_event = true;
        }

        match outcome {
            EventOutcome::Fail => {
                seen_unrecovered_fail = true;
                consecutive_unrecovered_fails += 1;
                for res in &resources {
                    let entry = resource_stats.entry(res.clone()).or_insert((0, 0, false));
                    entry.0 += 1;
                    entry.2 = true;
                }
            }
            EventOutcome::Pass => {
                if seen_unrecovered_fail {
                    recovered_any = true;
                    seen_unrecovered_fail = false;
                }
                consecutive_unrecovered_fails = 0;
                for (_, _, unrecovered) in resource_stats.values_mut() {
                    *unrecovered = false;
                }
            }
            EventOutcome::Neutral => {
                if is_edit {
                    for res in &resources {
                        let entry = resource_stats.entry(res.clone()).or_insert((0, 0, false));
                        entry.1 += 1;
                    }
                }
            }
        }

        if has_user_correction_cue(ev) {
            signals.insert(SurpriseSignal::UserCorrection);
        }

        let explicit_novel_for_ev = collect_novel_explicit_entities(ev, known_item_tokens);
        if is_decision_event(ev) && has_unseen_decision_substance(ev, known_item_tokens) {
            has_novel_decision_event = true;
        }
        novel_explicit_entities.extend(explicit_novel_for_ev);
    }

    if recovered_any {
        signals.insert(SurpriseSignal::FailToPassRecovery);
    }

    let has_resource_loop = has_conflict_event
        || consecutive_unrecovered_fails >= 3
        || resource_stats
            .values()
            .any(|&(errors, edits, unrecovered)| {
                unrecovered && (errors >= 3 || (errors >= 2 && errors + edits >= 4))
            });
    if has_resource_loop {
        signals.insert(SurpriseSignal::RepeatedResourceError);
    }

    if has_novel_decision_event || novel_explicit_entities.len() >= MIN_NOVEL_ENTITY_BURST {
        signals.insert(SurpriseSignal::NovelDecision);
    }

    let (matched_hurt_fired, matched_hurt_targets) = match_hurt_feedback(
        kernel,
        scope_chain,
        events,
        visible_items,
        hurt_traces,
        hurt_window,
    )?;
    let (hurt_targets, late_hurt_target_ids) =
        prepend_late_hurt_targets(late_hurt_targets, matched_hurt_targets);
    if matched_hurt_fired || !late_hurt_target_ids.is_empty() {
        signals.insert(SurpriseSignal::HurtFeedback);
    }

    let should_curate = !signals.is_empty();
    let score = compute_surprise_score(events.len(), novel_explicit_entities.len(), &signals);
    let recommended_tier = if !should_curate {
        CurationTier::Digest
    } else if signals.contains(&SurpriseSignal::HurtFeedback)
        || signals.contains(&SurpriseSignal::RepeatedResourceError)
    {
        CurationTier::PostMortem
    } else {
        CurationTier::DeepDream
    };

    Ok(SliceEvaluation {
        report: SurpriseReport {
            should_curate,
            recommended_tier,
            score,
            signals: signals.into_iter().collect(),
            newest_lamport_ts: last_ev.lamport_ts,
        },
        hurt_targets,
        late_hurt_target_ids,
    })
}

fn compute_surprise_score(
    event_count: usize,
    novel_entity_count: usize,
    signals: &BTreeSet<SurpriseSignal>,
) -> f64 {
    if signals.is_empty() {
        let activity = (0.04 * (event_count.min(5) as f64)).min(0.20);
        let novelty = (0.03 * (novel_entity_count.min(5) as f64)).min(0.15);
        return (activity + novelty).min(SURPRISE_THRESHOLD - 0.05);
    }
    let mut raw: f64 = 0.0;
    for sig in signals {
        raw += match sig {
            SurpriseSignal::HurtFeedback => 0.85,
            SurpriseSignal::RepeatedResourceError => 0.80,
            SurpriseSignal::FailToPassRecovery => 0.75,
            SurpriseSignal::UserCorrection => 0.70,
            SurpriseSignal::NovelDecision => 0.55,
        };
    }
    raw.clamp(SURPRISE_THRESHOLD, 1.0)
}

/// Match `TraceFeedback::Hurt` traces to this slice via `session_turns` when possible, or else
/// strictly through visible, time-relevant target `Items` in `scope_chain.primary` (`D11`).
fn match_hurt_feedback<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    scope_chain: &ScopeChainRequest,
    events: &[EventRecord],
    visible_items: &BTreeMap<ItemId, ItemRecord>,
    hurt_traces: &[TraceRecord],
    window: HurtWindow,
) -> Result<(bool, Vec<ItemRecord>), KernelError> {
    if hurt_traces.is_empty() || events.is_empty() {
        return Ok((false, Vec::new()));
    }

    let slice_min_ms = events
        .iter()
        .map(|ev| ev.event_time.0.min(ev.ingested_at.0))
        .min()
        .unwrap_or(0);
    let slice_max_ms = events
        .iter()
        .map(|ev| ev.event_time.0.max(ev.ingested_at.0))
        .max()
        .unwrap_or(0);

    // Collect `TraceId`s matched via `session_turns` for clean Sessions appearing in `events`.
    let mut exact_turn_traces = BTreeSet::new();
    let mut session_latest_traces = BTreeSet::new();
    let mut queried_turn_keys = BTreeSet::new();
    let mut queried_sessions = BTreeSet::new();

    for ev in events {
        let Some(sid) = ev.session_id.as_ref() else {
            continue;
        };
        if let Some(turn_id) = extract_event_turn_id(ev, sid)
            && queried_turn_keys.insert((sid.as_str().to_owned(), turn_id.clone()))
            && let Some(turn) = kernel.get_turn(sid, Some(&turn_id))?
        {
            exact_turn_traces.extend(turn.trace_ids);
        }
        if queried_sessions.insert(sid.as_str().to_owned())
            && let Some(turn) = kernel.get_turn(sid, None)?
        {
            session_latest_traces.extend(turn.trace_ids);
        }
    }

    let is_time_relevant = |trace_ms: i64| -> bool {
        if let Some(curated_at) = window.last_curated_at
            && trace_ms < curated_at.0
        {
            return false;
        }
        if let Some(prev_max) = window.prev_slice_max_ms {
            if trace_ms <= prev_max {
                return false;
            }
        } else if window.since_lamport_ts.0 > 0
            && window.last_curated_at.is_none()
            && trace_ms < slice_min_ms.saturating_sub(HURT_PRE_TURN_LEAD_MS)
        {
            return false;
        }
        if let Some(next_min) = window.next_slice_min_ms
            && trace_ms >= next_min
            && trace_ms > slice_max_ms
        {
            return false;
        }
        true
    };

    let mut fired = false;
    let mut target_ids = BTreeSet::new();

    for trace in hurt_traces {
        let candidate_items = extract_trace_item_ids(trace);
        if exact_turn_traces.contains(&trace.trace_id)
            || (session_latest_traces.contains(&trace.trace_id)
                && is_time_relevant(trace.created_at.0))
        {
            fired = true;
            for item_id in candidate_items {
                if visible_items.contains_key(&item_id) {
                    target_ids.insert(item_id);
                }
            }
        } else if is_time_relevant(trace.created_at.0) {
            // D11 fallback ("Otherwise only visible, time-relevant targets in the primary Scope count"):
            let cutoff_ms = slice_max_ms.max(trace.created_at.0);
            let mut matched_primary_target = false;
            for item_id in candidate_items {
                if let Some(item) = visible_items.get(&item_id)
                    && item.scope_id == scope_chain.primary
                    && item.updated_at.0 <= cutoff_ms
                {
                    target_ids.insert(item_id);
                    matched_primary_target = true;
                }
            }
            if matched_primary_target {
                fired = true;
            }
        }
    }

    let targets = target_ids
        .into_iter()
        .filter_map(|id| visible_items.get(&id).cloned())
        .collect();
    Ok((fired, targets))
}

fn extract_trace_item_ids(trace: &TraceRecord) -> Vec<ItemId> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw in trace.cited_ids.iter().chain(trace.emitted_ids.iter()) {
        if raw.starts_with("it_")
            && let Ok(id) = ItemId::parse(raw.as_str())
            && seen.insert(id.clone())
        {
            out.push(id);
        }
    }
    out
}

fn extract_event_turn_id(ev: &EventRecord, sid: &SessionId) -> Option<String> {
    if let Some(tid) = ev
        .meta
        .get("turn_id")
        .or_else(|| ev.meta.get("prompt_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(tid.to_owned());
    }
    let ext = ev.external_ref.as_deref()?;
    if let Some(rest) = ext.strip_prefix("hook:stop-v2:") {
        let (len_str, after_len) = rest.split_once(':')?;
        let sid_len: usize = len_str.parse().ok()?;
        let sid_part = after_len.get(..sid_len)?;
        let turn_id = after_len.get(sid_len..)?.strip_prefix(':')?;
        if sid_part == sid.as_str() && !turn_id.is_empty() {
            return Some(turn_id.to_owned());
        }
    }
    if let Some(turn_id) = ext.strip_prefix("hook:stop:")
        && !turn_id.is_empty()
    {
        return Some(turn_id.to_owned());
    }
    None
}

fn load_primary_hurt_traces<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    scope_chain: &ScopeChainRequest,
) -> Result<Vec<TraceRecord>, KernelError> {
    let traces = kernel.list_traces(HURT_TRACE_SCAN_LIMIT, Some(&scope_chain.primary))?;
    Ok(traces
        .into_iter()
        .filter(|tr| tr.feedback == Some(TraceFeedback::Hurt))
        .collect())
}

pub(crate) fn collect_all_visible_items<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    ctx: &RequestContext,
    scope_chain: &ScopeChainRequest,
) -> Result<BTreeMap<ItemId, ItemRecord>, KernelError> {
    let mut map = BTreeMap::new();
    let mut cursor: Option<ItemCursor> = None;
    loop {
        let page = kernel.list_items(ListItemsRequest {
            ctx: ctx.clone(),
            scope_chain: scope_chain.clone(),
            kind: None,
            pinned: None,
            limit: 500,
            cursor,
            as_of: None,
            include_historical: false,
        })?;
        for item in page.items {
            map.insert(item.id.clone(), item);
        }
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    Ok(map)
}

fn build_known_item_tokens(items: &BTreeMap<ItemId, ItemRecord>) -> BTreeSet<String> {
    let mut tokens = BTreeSet::new();
    for item in items.values() {
        for field in [&item.title, &item.body, &item.tags] {
            for tok in tokenize_identifiers(field) {
                let lower = tok.to_lowercase();
                if lower.len() >= 3 {
                    tokens.insert(lower);
                }
            }
        }
    }
    tokens
}

fn classify_event_outcome(ev: &EventRecord) -> EventOutcome {
    // 1. Structured metadata takes precedence when present.
    if let Some(code) = ev.meta.get("exit_code").and_then(Value::as_i64) {
        if code != 0 {
            return EventOutcome::Fail;
        }
        if is_verification_event(ev) {
            return EventOutcome::Pass;
        }
    }
    for key in ["passed", "success", "ok"] {
        if let Some(flag) = ev.meta.get(key).and_then(Value::as_bool) {
            return if flag {
                EventOutcome::Pass
            } else {
                EventOutcome::Fail
            };
        }
    }
    for key in ["status", "outcome", "test_status", "result"] {
        if let Some(raw) = ev.meta.get(key).and_then(Value::as_str) {
            let norm = raw.trim().to_ascii_lowercase();
            if matches!(
                norm.as_str(),
                "fail"
                    | "failed"
                    | "failure"
                    | "error"
                    | "errored"
                    | "panic"
                    | "panicked"
                    | "broken"
                    | "timeout"
            ) {
                return EventOutcome::Fail;
            }
            if matches!(
                norm.as_str(),
                "pass" | "passed" | "ok" | "success" | "succeeded" | "green" | "fixed" | "resolved"
            ) {
                return EventOutcome::Pass;
            }
        }
    }

    // 2. Explicit Event kinds.
    let kind = ev.kind.trim().to_ascii_lowercase();
    if matches!(
        kind.as_str(),
        "error" | "failure" | "test_fail" | "test_failure" | "build_failure" | "incident"
    ) {
        return EventOutcome::Fail;
    }
    if matches!(kind.as_str(), "test_pass" | "build_pass" | "resolution") {
        return EventOutcome::Pass;
    }

    // 3. Deterministic text cues across title, body, and raw, guarding against `"0 failed"` / `"no errors"`.
    let is_assistant_capture = ev.meta.get("capture").and_then(Value::as_str) == Some("assistant");
    let combined = format!("{}\n{}\n{}", ev.title, ev.body, ev.raw).to_ascii_lowercase();
    let scrubbed = strip_zero_failure_phrases(&combined);

    let has_strong_pass = [
        "test result: ok",
        "all tests pass",
        "all tests passed",
        "tests pass",
        "tests passed",
        "test passed",
        "tests: pass",
        "build succeeded",
        "build passed",
        "checks pass",
        "checks passed",
        "check-fast passed",
        "compilation succeeded",
        "fix verified",
    ]
    .iter()
    .any(|p| scrubbed.contains(p));

    const OUTPUT_FAIL_PHRASES: &[&str] = &[
        "test result: failed",
        "tests failed",
        "test failed",
        "tests are failing",
        "still failing",
        "build failed",
        "compilation failed",
        "failed to compile",
        "assertion failed",
        "assertion `left == right` failed",
        "panicked at",
        "error[e",
        "traceback (most recent call last)",
        "exit code 1",
        "exit code 2",
        "exited with code 1",
        "status: fail",
        "tests: fail",
    ];
    const NON_ASSISTANT_FAIL_PHRASES: &[&str] = &[
        "connection refused",
        "deadlock",
        "syntax error",
        "type error",
        "segmentation fault",
        "failing test",
        "compile error",
        "command failed",
        "fatal error",
        "check failed",
    ];

    let has_strong_fail = OUTPUT_FAIL_PHRASES.iter().any(|p| scrubbed.contains(p))
        || has_test_line_failed(&scrubbed)
        || has_nonzero_failed_counter(&scrubbed)
        || (!is_assistant_capture
            && (NON_ASSISTANT_FAIL_PHRASES
                .iter()
                .any(|p| scrubbed.contains(p))
                || has_error_prefix_line(&scrubbed)));

    if has_strong_fail && !has_strong_pass {
        EventOutcome::Fail
    } else if has_strong_pass && !has_strong_fail {
        EventOutcome::Pass
    } else if has_strong_pass && has_strong_fail {
        // When both appear in one event, order in text decides (e.g. "failed earlier ... test result: ok").
        let last_pass = [
            "test result: ok",
            "all tests pass",
            "tests passed",
            "test passed",
            "build succeeded",
            "fix verified",
        ]
        .iter()
        .filter_map(|p| scrubbed.rfind(p))
        .max();
        let last_fail = [
            "test result: failed",
            "tests failed",
            "test failed",
            "build failed",
            "assertion failed",
            "panicked at",
            "error[e",
        ]
        .iter()
        .filter_map(|p| scrubbed.rfind(p))
        .max();
        match (last_pass, last_fail) {
            (Some(p), Some(f)) if p > f => EventOutcome::Pass,
            (Some(_), None) => EventOutcome::Pass,
            _ => EventOutcome::Fail,
        }
    } else {
        EventOutcome::Neutral
    }
}

fn strip_zero_failure_phrases(lower: &str) -> String {
    let mut s = lower.to_owned();
    for benign in [
        "0 failed",
        "0 failures",
        "0 errors",
        "0 error",
        "no error",
        "no errors",
        "no failure",
        "no failures",
        "without error",
        "without errors",
        "zero errors",
        "zero failures",
        "error handling",
        "error_handling",
        "kernelerror",
        "embederror",
    ] {
        s = s.replace(benign, " ");
    }
    s
}

fn has_test_line_failed(lower: &str) -> bool {
    lower
        .lines()
        .any(|line| line.trim_end().ends_with("... failed"))
}

fn has_error_prefix_line(lower: &str) -> bool {
    lower
        .lines()
        .any(|line| line.trim_start().starts_with("error:"))
}

fn is_test_summary_line(line: &str) -> bool {
    if line.contains("test result") {
        return true;
    }
    let tokens: Vec<&str> = line.split_whitespace().collect();
    tokens.windows(2).any(|w| {
        let count = w[0].trim_matches(|c: char| !c.is_ascii_digit());
        !count.is_empty()
            && count.chars().all(|c| c.is_ascii_digit())
            && matches!(
                w[1].trim_matches(|c: char| !c.is_ascii_alphabetic()),
                "passed" | "pass"
            )
    })
}

fn has_nonzero_failed_counter(lower: &str) -> bool {
    lower.lines().any(|line| {
        if !is_test_summary_line(line) {
            return false;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        tokens.windows(2).any(|w| {
            let count = w[0].trim_matches(|c: char| !c.is_ascii_digit());
            !count.is_empty()
                && count.chars().all(|c| c.is_ascii_digit())
                && count.chars().any(|c| c != '0')
                && matches!(
                    w[1].trim_matches(|c: char| !c.is_ascii_alphabetic()),
                    "failed" | "failures" | "errors"
                )
        })
    })
}

fn is_verification_event(ev: &EventRecord) -> bool {
    let kind = ev.kind.to_ascii_lowercase();
    if matches!(kind.as_str(), "outcome" | "test" | "check" | "build") {
        return true;
    }
    let hay = format!("{} {}", ev.title, ev.body).to_ascii_lowercase();
    [
        "test", "cargo", "pytest", "jest", "vitest", "build", "check",
    ]
    .iter()
    .any(|kw| hay.contains(kw))
}

fn is_edit_event(ev: &EventRecord) -> bool {
    matches!(
        ev.kind.as_str(),
        "file_change" | "diff" | "edit" | "write" | "patch"
    )
}

fn extract_event_resources(ev: &EventRecord) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if let Some(arr) = ev.meta.get("resources").and_then(Value::as_array) {
        for val in arr {
            if let Some(raw) = val.as_str()
                && let Some(norm) = normalize_resource_token(raw)
            {
                out.insert(norm);
            }
        }
    }
    for raw in ev.entities.split(|c: char| c.is_whitespace() || c == ',') {
        if let Some(norm) = normalize_resource_token(raw) {
            out.insert(norm);
        }
    }
    if out.is_empty() {
        for field in [&ev.title, &ev.body] {
            for raw in field.split_whitespace() {
                let trimmed = raw.trim_matches(|c: char| {
                    matches!(c, '"' | '\'' | '`' | '(' | ')' | ',' | ';' | ':')
                });
                if looks_like_code_path(trimmed)
                    && let Some(norm) = normalize_resource_token(trimmed)
                {
                    out.insert(norm);
                }
            }
        }
    }
    out
}

fn normalize_resource_token(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches(|c: char| matches!(c, '"' | '\'' | '`' | ',' | ';'));
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed
        .strip_prefix("file:")
        .unwrap_or(trimmed)
        .trim_start_matches("./")
        .replace('\\', "/");
    if stripped.len() < 2 {
        return None;
    }
    Some(stripped.to_ascii_lowercase())
}

fn looks_like_code_path(token: &str) -> bool {
    if token.starts_with("file:") {
        return token.len() > 5;
    }
    let Some((_, ext)) = token.rsplit_once('.') else {
        return false;
    };
    (token.contains('/') || token.len() >= 4)
        && matches!(
            ext.to_ascii_lowercase().as_str(),
            "rs" | "ts"
                | "tsx"
                | "js"
                | "jsx"
                | "py"
                | "go"
                | "sql"
                | "toml"
                | "json"
                | "yaml"
                | "yml"
                | "md"
                | "sh"
                | "c"
                | "h"
                | "cpp"
        )
}

fn has_user_correction_cue(ev: &EventRecord) -> bool {
    let kind = ev.kind.trim().to_ascii_lowercase();
    if matches!(kind.as_str(), "correction" | "user_correction")
        || ev.meta.get("correction").and_then(Value::as_bool) == Some(true)
    {
        return true;
    }
    let hay = format!("{}\n{}", ev.title, ev.body).to_ascii_lowercase();
    if ev.meta.get("capture").and_then(Value::as_str) == Some("assistant") {
        // Hook and catch-up turns store assistant text under `meta.capture = "assistant"`.
        // Ignore general phrases there so routine summaries cannot trigger paid DeepDream;
        // accept only explicit acknowledgements of a user correction or `user:`-attributed lines.
        const ASSISTANT_ACK_PHRASES: &[&str] = &[
            "you corrected",
            "you told me not to",
            "you asked me not to",
            "per your correction",
            "as you corrected",
            "thanks for the correction",
        ];
        if ASSISTANT_ACK_PHRASES.iter().any(|p| hay.contains(p)) {
            return true;
        }
        if first_sentence_has_assistant_correction(&ev.body)
            || first_sentence_has_assistant_correction(&ev.title)
        {
            return true;
        }
        return hay.lines().any(|line| {
            let trimmed = line.trim().trim_start_matches(['-', '*', '>']).trim();
            trimmed
                .strip_prefix("user:")
                .is_some_and(|rest| text_has_correction_cue(rest.trim()))
        });
    }
    text_has_correction_cue(&hay)
}

fn first_sentence_has_assistant_correction(text: &str) -> bool {
    let normalized = text.replace('\u{2019}', "'").to_ascii_lowercase();
    let trimmed = normalized.trim_start();
    if trimmed.is_empty() {
        return false;
    }
    let sentence_end = trimmed
        .char_indices()
        .find(|&(idx, ch)| {
            ch == '\n'
                || (matches!(ch, '.' | '!' | '?')
                    && trimmed[idx + ch.len_utf8()..]
                        .chars()
                        .next()
                        .is_none_or(char::is_whitespace))
        })
        .map_or(trimmed.len(), |(idx, _)| idx);
    let first = &trimmed[..sentence_end];

    let starts_with_ack = ["you're right", "you are right", "you're absolutely right"]
        .iter()
        .any(|prefix| {
            first.strip_prefix(prefix).is_some_and(|rest| {
                rest.chars()
                    .next()
                    .is_none_or(|c| !c.is_ascii_alphanumeric())
            })
        });
    if !starts_with_ack {
        return false;
    }

    let has_commitment = ["i will", "i'll", "i should"]
        .iter()
        .any(|p| contains_phrase_with_leading_boundary(first, p));
    let has_course_change = ["not ", "instead", "rather than", "stop "]
        .iter()
        .any(|p| contains_phrase_with_leading_boundary(first, p));
    has_commitment && has_course_change
}

fn contains_phrase_with_leading_boundary(hay: &str, needle: &str) -> bool {
    let mut start = 0;
    while let Some(rel) = hay[start..].find(needle) {
        let pos = start + rel;
        let left_ok = hay[..pos]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_alphanumeric());
        if left_ok {
            return true;
        }
        start = pos + needle.len();
    }
    false
}

fn text_has_correction_cue(hay: &str) -> bool {
    const PHRASES: &[&str] = &[
        "no, use ",
        "no, don't",
        "no, do not",
        "no, never",
        "no, instead",
        "no — use",
        "no - use",
        "don't use ",
        "do not use ",
        "never use ",
        "never enable ",
        "never add ",
        "don't touch ",
        "do not modify ",
        "stop using ",
        "stop doing ",
        "actually, we ",
        "actually we ",
        "actually, use ",
        "actually use ",
        "we switched to ",
        "we switched from ",
        "we migrated to ",
        "we moved from ",
        "that's wrong",
        "that is wrong",
        "wrong approach",
        "wrong file",
        "wrong scope",
        "correction:",
    ];
    if PHRASES.iter().any(|p| hay.contains(p)) {
        return true;
    }
    if hay.contains("instead of ")
        && ["use ", "prefer ", "switch to ", "keep "]
            .iter()
            .any(|verb| hay.contains(verb))
    {
        return true;
    }
    for line in hay.lines() {
        let trimmed = line
            .trim()
            .trim_start_matches(['-', '*', '>'])
            .trim()
            .trim_start_matches("user:")
            .trim();
        for prefix in ["don't ", "do not ", "never "] {
            if let Some(rest) = trimmed.strip_prefix(prefix) {
                let first_word = rest.split_whitespace().next().unwrap_or("");
                if matches!(
                    first_word,
                    "use"
                        | "call"
                        | "import"
                        | "mutate"
                        | "write"
                        | "pass"
                        | "retry"
                        | "mock"
                        | "commit"
                        | "run"
                        | "add"
                        | "put"
                        | "store"
                        | "enable"
                        | "set"
                        | "edit"
                        | "modify"
                ) {
                    return true;
                }
            }
        }
    }
    false
}

fn is_decision_event(ev: &EventRecord) -> bool {
    let kind = ev.kind.trim().to_ascii_lowercase();
    if matches!(
        kind.as_str(),
        "decision" | "architecture" | "adr" | "contract" | "design" | "migration" | "invariant"
    ) {
        return true;
    }
    let hay = format!("{}\n{}", ev.title, ev.body).to_ascii_lowercase();
    [
        "architectural decision",
        "design decision",
        "decided to ",
        "we decided ",
        "decision:",
        "trade-off:",
        "invariant:",
        "we chose ",
    ]
    .iter()
    .any(|cue| hay.contains(cue))
}

fn has_unseen_decision_substance(ev: &EventRecord, known_item_tokens: &BTreeSet<String>) -> bool {
    for field in [&ev.entities, &ev.title, &ev.body] {
        for tok in tokenize_identifiers(field) {
            let lower = tok.to_lowercase();
            if lower.len() >= 4
                && !is_generic_prose_word(&lower)
                && !known_item_tokens.contains(&lower)
            {
                return true;
            }
        }
    }
    false
}

fn collect_novel_explicit_entities(
    ev: &EventRecord,
    known_item_tokens: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut novel = BTreeSet::new();
    for field in [&ev.title, &ev.body] {
        for raw in field.split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '"' | '\'' | '`'
                )
        }) {
            let trimmed = raw.trim_matches(|c: char| matches!(c, '.' | ':' | '-' | '_'));
            if is_code_or_domain_entity(trimmed) {
                for tok in tokenize_identifiers(trimmed) {
                    let lower = tok.to_lowercase();
                    if lower.len() >= 3
                        && !is_generic_prose_word(&lower)
                        && !known_item_tokens.contains(&lower)
                    {
                        novel.insert(trimmed.to_ascii_lowercase());
                        break;
                    }
                }
            }
        }
    }
    novel
}

/// True when `token` is a structured code compound (`src/a.rs`, `snake_case`, `CamelCase`,
/// identifier with digits like `XChaCha20`) or multi-uppercase acronym (`JWT`, `AEAD`) rather than
/// ordinary lowercase English prose (`ING-04` enriches `ev.entities` with prose words, so novelty
/// inspects original `title`/`body` structure).
fn is_code_or_domain_entity(token: &str) -> bool {
    if token.len() < 3 || !token.chars().any(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    // Acronym: >= 3 chars, all ASCII alphanumeric, >= 2 uppercase letters.
    let upper_count = token.chars().filter(|c| c.is_ascii_uppercase()).count();
    if upper_count >= 2 && token.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return true;
    }
    // CamelCase / PascalCase internal lower -> upper transition (`PgBouncer`, `verifySession`).
    let bytes = token.as_bytes();
    if bytes
        .windows(2)
        .any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())
    {
        return true;
    }
    // Code path or snake_case / scoped symbol (`src/pool.rs`, `curation_state`, `cz::Kernel`).
    if token.contains(['/', '_', ':'])
        && token
            .split(['/', '_', ':', '.'])
            .filter(|part| !part.is_empty())
            .count()
            >= 2
    {
        return true;
    }
    looks_like_code_path(token)
}

fn is_generic_prose_word(lower: &str) -> bool {
    matches!(
        lower,
        "this"
            | "that"
            | "with"
            | "from"
            | "into"
            | "when"
            | "then"
            | "than"
            | "also"
            | "only"
            | "some"
            | "more"
            | "most"
            | "have"
            | "been"
            | "were"
            | "will"
            | "should"
            | "would"
            | "could"
            | "turn"
            | "agent"
            | "session"
            | "decided"
            | "decision"
            | "chose"
            | "adopt"
            | "using"
            | "used"
            | "file"
            | "code"
            | "test"
            | "tests"
    )
}

fn contains_phrase_ci(text: &str, needle_lower: &str) -> bool {
    text.to_ascii_lowercase().contains(needle_lower)
}
