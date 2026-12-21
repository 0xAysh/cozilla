//! Trace recording, deterministic `$0` citation tracking, feedback, and retention (`TRC-01`, `TRC-02`, `TRC-04`).

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::Deserialize;
use serde_json::Value;

use crate::error::KernelError;
use crate::sandbox::WriterVisibility;
use crate::scopes::resolve_and_validate_narrowing;
use crate::seams::{Clock, Entropy};
use crate::sessions::append_session_turn_trace_in_tx;
use crate::tombstones::filter_tombstoned_ids_in_tx;
use crate::types::{
    ChannelName, EpochMs, EventId, FeedbackReceipt, ItemId, LatencySummary, OpTracePayload,
    QueryTracePayload, RecordOpTraceRequest, ResumeTracePayload, ScopeId, SearchTraceCandidate,
    SearchTracePayload, SessionId, SliceTracePayload, TraceCitationEntry, TraceFeedback, TraceId,
    TraceOpKind, TraceRecord, TraceStats, TurnOutcomeReceipt,
};
use crate::utility::{
    reconcile_feedback_targets_in_tx, record_cited_delta_in_tx, record_feedback_delta_in_tx,
};

const MS_PER_DAY: i64 = 86_400_000;
const MAX_RESUME_EMITTED_IDS: usize = 64;
const MAX_VERIFY_TRACE_ITEMS: usize = 50;

pub(crate) struct NewTrace<'a> {
    pub scope_id: &'a ScopeId,
    pub channel: &'a ChannelName,
    pub model_id: &'a str,
    pub op_kind: TraceOpKind,
    pub latency_ms: f64,
    pub zone1_hash: Option<&'a str>,
    pub gate_fired: bool,
    pub injected_tokens: u32,
    pub emitted_ids: &'a [String],
    pub candidates_json: Option<String>,
}

/// Typed read-operation candidate payload committed by `commit_read_trace`.
pub(crate) enum ReadTracePayload {
    Search {
        total_candidates: usize,
        candidates: Vec<SearchTraceCandidate>,
    },
    Slice {
        candidates: Vec<TraceCitationEntry>,
    },
    /// `query_sql` metadata only (`SBX-04`): never SQL text, row contents, or row IDs.
    Query {
        row_count: usize,
        truncated: bool,
    },
}

/// Parameters for committing a scoped read trace (`search`, `slice_events`, or `query_sql`).
pub(crate) struct CommitReadTraceParams<'a> {
    pub scope_id: &'a ScopeId,
    pub channel: &'a ChannelName,
    pub model_id: &'a str,
    pub session_id: Option<&'a SessionId>,
    pub emitted_ids: Vec<String>,
    pub payload: ReadTracePayload,
    pub start_us: u64,
}

/// Revalidate emitted/candidate IDs against `tombstones`, insert the read trace, register it
/// on the active `session_turns` row when `session_id.is_some()`, and commit.
/// Returns `(trace_id, tombstoned_ids)` so callers keep response hits/events consistent with the trace.
pub(crate) fn commit_read_trace(
    conn: &mut Connection,
    params: CommitReadTraceParams<'_>,
    clock: &dyn Clock,
    entropy: &dyn Entropy,
) -> Result<(TraceId, BTreeSet<String>), KernelError> {
    let now_ms = clock.now_ms();
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

    // Check only candidate `id`s (NEVER `root_id`) so hiding an origin Event/Item does not
    // strip citation tokens from still-visible descendants sharing that `root_id`.
    let (op_kind, check_ids) = match &params.payload {
        ReadTracePayload::Search { candidates, .. } => {
            let mut ids: Vec<String> = candidates.iter().map(|c| c.id.clone()).collect();
            ids.extend(params.emitted_ids.iter().cloned());
            (TraceOpKind::Search, ids)
        }
        ReadTracePayload::Slice { candidates } => {
            let mut ids: Vec<String> = candidates.iter().map(|c| c.id.clone()).collect();
            ids.extend(params.emitted_ids.iter().cloned());
            (TraceOpKind::Slice, ids)
        }
        ReadTracePayload::Query { .. } => (TraceOpKind::Query, params.emitted_ids.clone()),
    };

    let tombstoned = filter_tombstoned_ids_in_tx(&tx, &check_ids)?;
    let live_emitted: Vec<String> = params
        .emitted_ids
        .into_iter()
        .filter(|id| !tombstoned.contains(id))
        .collect();

    let candidates_json = match params.payload {
        ReadTracePayload::Search {
            total_candidates,
            candidates,
        } => {
            let live_candidates: Vec<SearchTraceCandidate> = candidates
                .into_iter()
                .filter(|c| !tombstoned.contains(&c.id))
                .collect();
            serde_json::to_string(&SearchTracePayload {
                total_candidates: total_candidates.saturating_sub(tombstoned.len()),
                candidates: live_candidates,
            })?
        }
        ReadTracePayload::Slice { candidates } => {
            let live_candidates: Vec<TraceCitationEntry> = candidates
                .into_iter()
                .filter(|c| !tombstoned.contains(&c.id))
                .collect();
            serde_json::to_string(&SliceTracePayload {
                candidates: live_candidates,
            })?
        }
        ReadTracePayload::Query {
            row_count,
            truncated,
        } => serde_json::to_string(&QueryTracePayload {
            row_count,
            truncated,
        })?,
    };

    let elapsed_ms = clock.monotonic_us().saturating_sub(params.start_us) as f64 / 1000.0;
    let trace_id = insert_trace(
        &tx,
        NewTrace {
            scope_id: params.scope_id,
            channel: params.channel,
            model_id: params.model_id,
            op_kind,
            latency_ms: elapsed_ms,
            zone1_hash: None,
            gate_fired: false,
            injected_tokens: 0,
            emitted_ids: &live_emitted,
            candidates_json: Some(candidates_json),
        },
        clock,
        entropy,
    )?;

    if let Some(sid) = params.session_id {
        append_session_turn_trace_in_tx(&tx, sid, &trace_id, now_ms)?;
    }

    tx.commit()?;
    Ok((trace_id, tombstoned))
}

/// Record a vertical operation trace for `TraceOpKind::Resume` or `TraceOpKind::Verify` (`CON-06`, `TRC-01`).
///
/// Validates `scope_chain` narrowing against `ctx.binding()` inside `BEGIN IMMEDIATE`, then
/// revalidates every `Resume` emitted ID through the scoped visibility SQL (`Conflict` if any is no
/// longer visible, so `cz-coding` re-plans from fresh reads), strips concurrently tombstoned IDs
/// from a `Verify` payload, and registers the trace on the active `session_turns` row when bound.
pub(crate) fn record_op_trace(
    conn: &mut Connection,
    req: RecordOpTraceRequest,
    default_model_id: &str,
    retention_days: u32,
    clock: &dyn Clock,
    entropy: &dyn Entropy,
) -> Result<TraceId, KernelError> {
    if !req.latency_ms.is_finite() || req.latency_ms < 0.0 {
        return Err(KernelError::InvalidInput(
            "record_op_trace latency_ms must be finite and >= 0.0".to_owned(),
        ));
    }

    let model_id: String = match req.model_id {
        Some(m) => {
            let trimmed = m.trim();
            if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
                return Err(KernelError::InvalidInput(
                    "record_op_trace model_id must be 1..=128 non-control characters".to_owned(),
                ));
            }
            trimmed.to_owned()
        }
        None => default_model_id.to_owned(),
    };

    match &req.payload {
        OpTracePayload::Resume(p) => {
            if p.emitted_ids.len() > MAX_RESUME_EMITTED_IDS {
                return Err(KernelError::InvalidInput(format!(
                    "resume trace accepts at most {MAX_RESUME_EMITTED_IDS} emitted_ids"
                )));
            }
            if p.emitted_ids.iter().any(|id| {
                EventId::parse(id.as_str()).is_err() && ItemId::parse(id.as_str()).is_err()
            }) {
                return Err(KernelError::InvalidInput(
                    "resume trace emitted_ids must be Event or Item IDs".to_owned(),
                ));
            }
        }
        OpTracePayload::Verify(p) => {
            if p.item_ids.len() > MAX_VERIFY_TRACE_ITEMS
                || p.statuses.len() > MAX_VERIFY_TRACE_ITEMS
            {
                return Err(KernelError::InvalidInput(format!(
                    "verify trace accepts at most {MAX_VERIFY_TRACE_ITEMS} items"
                )));
            }
        }
    }

    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let now_ms = clock.now_ms();
    let resolved = resolve_and_validate_narrowing(&tx, &req.scope_chain, req.ctx.binding())?;

    let op_kind = req.payload.op_kind();
    let (emitted_ids, injected_tokens, candidates_json) = match req.payload {
        OpTracePayload::Resume(p) => {
            revalidate_resume_ids(&tx, &resolved, &p, now_ms)?;
            let json = serde_json::to_string(&p)?;
            (p.emitted_ids, p.token_count, json)
        }
        OpTracePayload::Verify(mut p) => {
            let mut check_ids: Vec<String> =
                p.item_ids.iter().map(|id| id.as_str().to_owned()).collect();
            check_ids.extend(p.statuses.keys().map(|id| id.as_str().to_owned()));
            let tombstoned = filter_tombstoned_ids_in_tx(&tx, &check_ids)?;
            p.item_ids.retain(|id| !tombstoned.contains(id.as_str()));
            p.statuses.retain(|id, _| !tombstoned.contains(id.as_str()));
            let json = serde_json::to_string(&p)?;
            (Vec::new(), 0, json)
        }
    };

    let trace_id = insert_trace(
        &tx,
        NewTrace {
            scope_id: &req.scope_chain.primary,
            channel: req.ctx.channel(),
            model_id: &model_id,
            op_kind,
            latency_ms: req.latency_ms,
            zone1_hash: None,
            gate_fired: false,
            injected_tokens,
            emitted_ids: &emitted_ids,
            candidates_json: Some(candidates_json),
        },
        clock,
        entropy,
    )?;

    if let Some(sid) = req.ctx.session_id() {
        append_session_turn_trace_in_tx(&tx, sid, &trace_id, now_ms)?;
    }

    tx.commit()?;
    purge_expired_traces(conn, retention_days, now_ms)?;
    Ok(trace_id)
}

/// Every emitted Resume ID (and the checkpoint) must still be visible through `resolved` via the
/// same SQL source as the scoped read views (`CON-06a`, `ENG-04`); otherwise `Conflict`.
fn revalidate_resume_ids(
    tx: &Transaction<'_>,
    resolved: &[(ScopeId, usize)],
    payload: &ResumeTracePayload,
    now_ms: EpochMs,
) -> Result<(), KernelError> {
    let mut vis = WriterVisibility::bind(tx, resolved, now_ms)?;
    let ids = payload
        .emitted_ids
        .iter()
        .map(String::as_str)
        .chain(payload.checkpoint_id.iter().map(ItemId::as_str));
    for id in ids {
        let visible = if id.starts_with("ev_") {
            vis.event(id)?.is_some()
        } else {
            vis.item(id)?.is_some()
        };
        if !visible {
            return Err(KernelError::Conflict(format!(
                "resume emitted id '{id}' is no longer visible; re-plan from fresh reads"
            )));
        }
    }
    vis.release()
}

/// Persist a Trace row inside the caller's active transaction (`TRC-01`).
/// Call `purge_expired_traces` on the writer connection after commit to enforce `TRC-04` under `secure_delete = ON`.
pub(crate) fn insert_trace(
    conn: &Connection,
    trace: NewTrace<'_>,
    clock: &dyn Clock,
    entropy: &dyn Entropy,
) -> Result<TraceId, KernelError> {
    let now_ms = clock.now_ms();
    let trace_id = TraceId::generate(clock, entropy);
    let emitted_json = serde_json::to_string(trace.emitted_ids)?;

    conn.execute(
        "INSERT INTO traces(
           trace_id, scope_id, channel, model_id, op_kind, latency_ms, zone1_hash,
           gate_fired, injected_tokens, emitted_ids_json, cited, cited_ids_json,
           candidates_json, feedback, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, NULL, ?11, NULL, ?12)",
        params![
            trace_id.as_str(),
            trace.scope_id.as_str(),
            trace.channel.as_str(),
            trace.model_id,
            trace.op_kind.as_str(),
            trace.latency_ms,
            trace.zone1_hash,
            i64::from(trace.gate_fired),
            i64::from(trace.injected_tokens),
            emitted_json,
            trace.candidates_json,
            now_ms.0
        ],
    )?;

    Ok(trace_id)
}

/// Lazily purge expired traces (`TRC-04`) under `PRAGMA secure_delete = ON` so deleted trace
/// bytes do not linger on disk in freed SQLite pages (`ADR-0007`).
pub(crate) fn purge_expired_traces(
    conn: &mut Connection,
    retention_days: u32,
    now_ms: EpochMs,
) -> Result<usize, KernelError> {
    if retention_days == 0 {
        return Ok(0);
    }
    let cutoff = now_ms
        .0
        .saturating_sub(i64::from(retention_days).saturating_mul(MS_PER_DAY));
    let has_expired: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM traces WHERE created_at < ?1 LIMIT 1",
            params![cutoff],
            |r| r.get(0),
        )
        .optional()?;
    if has_expired.is_none() {
        return Ok(0);
    }
    conn.execute_batch("PRAGMA secure_delete = ON;")?;
    let del_res = (|| -> Result<usize, KernelError> {
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let n = tx.execute("DELETE FROM traces WHERE created_at < ?1", params![cutoff])?;
        tx.commit()?;
        Ok(n)
    })();
    let _ = conn.execute_batch("PRAGMA secure_delete = OFF;");
    del_res
}

/// List recent traces (`CON-06`, `CON-11`).
pub(crate) fn list_traces(
    conn: &Connection,
    limit: usize,
    scope_id: Option<&ScopeId>,
) -> Result<Vec<TraceRecord>, KernelError> {
    list_traces_filtered(conn, limit, scope_id, None)
}

/// List recent traces filtered by optional `scope_id` and `op_kind` (`US-24`).
pub(crate) fn list_traces_filtered(
    conn: &Connection,
    limit: usize,
    scope_id: Option<&ScopeId>,
    op_kind: Option<TraceOpKind>,
) -> Result<Vec<TraceRecord>, KernelError> {
    let lim = i64::try_from(if limit == 0 { 50 } else { limit }).unwrap_or(50);
    let mut stmt = conn.prepare(
        "SELECT trace_id, scope_id, channel, model_id, op_kind, latency_ms, zone1_hash,
                gate_fired, injected_tokens, emitted_ids_json, cited, cited_ids_json,
                candidates_json, feedback, created_at
         FROM traces
         WHERE (?1 IS NULL OR scope_id = ?1)
           AND (?2 IS NULL OR op_kind = ?2)
         ORDER BY created_at DESC, trace_id DESC
         LIMIT ?3",
    )?;
    let rows = stmt.query_map(
        params![
            scope_id.map(ScopeId::as_str),
            op_kind.map(TraceOpKind::as_str),
            lim
        ],
        row_to_trace,
    )?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r??);
    }
    Ok(out)
}

/// Fetch one trace by exact `TraceId` (`US-24`).
pub(crate) fn get_trace(conn: &Connection, trace_id: &TraceId) -> Result<TraceRecord, KernelError> {
    let row = conn
        .query_row(
            "SELECT trace_id, scope_id, channel, model_id, op_kind, latency_ms, zone1_hash,
                    gate_fired, injected_tokens, emitted_ids_json, cited, cited_ids_json,
                    candidates_json, feedback, created_at
             FROM traces
             WHERE trace_id = ?1",
            params![trace_id.as_str()],
            row_to_trace,
        )
        .optional()?;
    match row {
        Some(res) => res,
        None => Err(KernelError::TraceNotFound(trace_id.to_string())),
    }
}

/// Compute aggregate observability telemetry over the last `last_n` matching traces (`US-23`, `US-24`).
pub(crate) fn compute_trace_stats(
    conn: &Connection,
    last_n: usize,
    scope_id: Option<&ScopeId>,
    op_kind: Option<TraceOpKind>,
) -> Result<TraceStats, KernelError> {
    let traces = list_traces_filtered(
        conn,
        if last_n == 0 { 200 } else { last_n },
        scope_id,
        op_kind,
    )?;
    let mut stats = TraceStats {
        total_traces: traces.len(),
        ..TraceStats::default()
    };

    let mut latencies_by_op: BTreeMap<String, Vec<f64>> = BTreeMap::new();

    for tr in &traces {
        let op_str = tr.op_kind.as_str();
        *stats.counts_by_op.entry(op_str.to_owned()).or_insert(0) += 1;
        *stats
            .counts_by_model
            .entry(tr.model_id.clone())
            .or_insert(0) += 1;
        *stats
            .counts_by_channel
            .entry(tr.channel.as_str().to_owned())
            .or_insert(0) += 1;
        latencies_by_op
            .entry(op_str.to_owned())
            .or_default()
            .push(tr.latency_ms);

        match tr.feedback {
            Some(TraceFeedback::Helped) => stats.feedback_helped += 1,
            Some(TraceFeedback::Hurt) => stats.feedback_hurt += 1,
            None => {}
        }

        if tr.op_kind == TraceOpKind::Gate {
            stats.gate_total += 1;
            if tr.gate_fired {
                stats.gate_fired += 1;
                stats.total_injected_tokens += u64::from(tr.injected_tokens);
            }
            if let Some(cited) = tr.cited {
                stats.gate_turns_with_outcome += 1;
                if tr.gate_fired {
                    stats.gate_fired_with_outcome += 1;
                    if cited {
                        stats.gate_fired_cited += 1;
                    }
                }
            }
            if let Some(payload) = tr.gate_payload() {
                if let Some(reason) = payload.decision_reason {
                    *stats
                        .gate_decision_counts
                        .entry(reason.label().to_owned())
                        .or_insert(0) += 1;
                }
                match payload.zone1_recompiled {
                    Some(false) => stats.zone1_warm_turns += 1,
                    Some(true) => stats.zone1_recompiled_turns += 1,
                    None => {}
                }
                if payload.zone1_critical_invalidation == Some(true) {
                    stats.zone1_critical_invalidations += 1;
                }
            }
        }
    }

    stats.gate_silence_rate = if stats.gate_total == 0 {
        None
    } else {
        Some((stats.gate_total - stats.gate_fired) as f64 / stats.gate_total as f64)
    };

    stats.avg_injected_tokens_when_fired = if stats.gate_fired == 0 {
        None
    } else {
        Some(stats.total_injected_tokens as f64 / stats.gate_fired as f64)
    };

    stats.gate_citation_rate = if stats.gate_fired_with_outcome == 0 {
        None
    } else {
        Some(stats.gate_fired_cited as f64 / stats.gate_fired_with_outcome as f64)
    };

    let z1_total = stats.zone1_warm_turns + stats.zone1_recompiled_turns;
    stats.zone1_warm_rate = if z1_total == 0 {
        None
    } else {
        Some(stats.zone1_warm_turns as f64 / z1_total as f64)
    };

    for (op, mut samples) in latencies_by_op {
        let summary = summarize_latencies(&mut samples);
        if op == TraceOpKind::Gate.as_str() {
            stats.gate_latency = summary.clone();
        }
        stats.latency_by_op.insert(op, summary);
    }

    Ok(stats)
}

fn summarize_latencies(samples: &mut [f64]) -> LatencySummary {
    if samples.is_empty() {
        return LatencySummary::default();
    }
    samples.sort_by(f64::total_cmp);
    let count = samples.len();
    let sum: f64 = samples.iter().copied().sum();
    let pct = |p: f64| -> f64 {
        if count == 1 {
            return samples[0];
        }
        let pos = p.clamp(0.0, 1.0) * (count - 1) as f64;
        let lo = (pos.floor() as usize).min(count - 1);
        let hi = (pos.ceil() as usize).min(count - 1);
        let frac = pos - lo as f64;
        samples[lo] + frac * (samples[hi] - samples[lo])
    };
    LatencySummary {
        count,
        avg_ms: sum / count as f64,
        p50_ms: pct(0.50),
        p95_ms: pct(0.95),
        p99_ms: pct(0.99),
        max_ms: samples[count - 1],
    }
}

#[derive(Deserialize)]
struct CandidatesEnvelope {
    #[serde(default)]
    candidates: Vec<TraceCitationEntry>,
}

/// Deterministic `$0` citation detection inside an active `BEGIN IMMEDIATE` transaction (`TRC-02`).
pub(crate) fn record_turn_outcome_in_tx(
    tx: &Transaction<'_>,
    trace_id: &TraceId,
    assistant_text: &str,
    now_ms: EpochMs,
) -> Result<TurnOutcomeReceipt, KernelError> {
    type OutcomeRow = (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let row: Option<OutcomeRow> = tx
        .query_row(
            "SELECT emitted_ids_json, candidates_json, cited_ids_json, feedback FROM traces
             WHERE trace_id = ?1",
            params![trace_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;

    let Some((emitted_raw, candidates_raw, previous_cited_raw, feedback_raw)) = row else {
        return Err(KernelError::TraceNotFound(trace_id.to_string()));
    };
    let existing_feedback = feedback_raw
        .as_deref()
        .map(TraceFeedback::parse_db)
        .transpose()?;
    let previous_cited: Vec<String> = previous_cited_raw
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();

    let emitted_ids: Vec<String> = emitted_raw
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();

    let mut token_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Some(cand_str) = candidates_raw
        && let Ok(env) = serde_json::from_str::<CandidatesEnvelope>(&cand_str)
    {
        for entry in env.candidates {
            token_map.insert(entry.id, entry.citation_tokens);
        }
    }

    let text_lower = assistant_text.to_lowercase();
    let mut cited_ids = Vec::new();

    for id in &emitted_ids {
        let id_matched =
            assistant_text.contains(id.as_str()) || text_lower.contains(&id.to_lowercase());
        let token_matched = token_map.get(id).is_some_and(|toks| {
            toks.iter()
                .any(|tok| tok.len() >= 4 && text_lower.contains(&tok.to_lowercase()))
        });
        if id_matched || token_matched {
            cited_ids.push(id.clone());
        }
    }

    let cited = !cited_ids.is_empty();
    let cited_ids_json = serde_json::to_string(&cited_ids)?;

    tx.execute(
        "UPDATE traces SET cited = ?2, cited_ids_json = ?3 WHERE trace_id = ?1",
        params![trace_id.as_str(), i64::from(cited), cited_ids_json],
    )?;
    // TRC-02b: only newly cited Items count, so re-evaluating one Trace never double-counts.
    record_cited_delta_in_tx(tx, &previous_cited, &cited_ids, now_ms)?;
    if let Some(fb) = existing_feedback {
        let prev_targets = if previous_cited.is_empty() {
            &emitted_ids
        } else {
            &previous_cited
        };
        let next_targets = if cited_ids.is_empty() {
            &emitted_ids
        } else {
            &cited_ids
        };
        reconcile_feedback_targets_in_tx(tx, prev_targets, next_targets, fb, now_ms)?;
    }

    Ok(TurnOutcomeReceipt {
        trace_id: trace_id.clone(),
        cited,
        cited_ids,
    })
}

/// Deterministic `$0` citation detection inside `cz-core` (`TRC-02`).
/// Runs inside a single `BEGIN IMMEDIATE` transaction so it can never race with `ForgetMode::Purge`
/// and resurrect scrubbed `cited_ids_json` (`ADR-0007`).
pub(crate) fn record_turn_outcome(
    conn: &mut Connection,
    trace_id: &TraceId,
    assistant_text: &str,
    now_ms: EpochMs,
) -> Result<TurnOutcomeReceipt, KernelError> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let receipt = record_turn_outcome_in_tx(&tx, trace_id, assistant_text, now_ms)?;
    tx.commit()?;
    Ok(receipt)
}

/// Record explicit `helped` or `hurt` feedback on a trace (`TRC-03`) and move the trace's
/// `item_utility` credit to the new verdict in the same `BEGIN IMMEDIATE` (`TRC-02b`).
pub(crate) fn record_feedback(
    conn: &mut Connection,
    trace_id: &TraceId,
    feedback: TraceFeedback,
    now_ms: EpochMs,
) -> Result<FeedbackReceipt, KernelError> {
    type FeedbackRow = (String, Option<String>, Option<String>, Option<String>);
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let row: Option<FeedbackRow> = tx
        .query_row(
            "SELECT op_kind, feedback, emitted_ids_json, cited_ids_json FROM traces
             WHERE trace_id = ?1",
            params![trace_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((op_kind_raw, previous_raw, emitted_raw, cited_raw)) = row else {
        return Err(KernelError::TraceNotFound(trace_id.to_string()));
    };
    tx.execute(
        "UPDATE traces SET feedback = ?2 WHERE trace_id = ?1",
        params![trace_id.as_str(), feedback.as_str()],
    )?;
    let previous = previous_raw
        .as_deref()
        .map(TraceFeedback::parse_db)
        .transpose()?;
    let decode = |raw: Option<String>| -> Vec<String> {
        raw.as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default()
    };
    let cited = decode(cited_raw);
    let targets = if cited.is_empty() {
        decode(emitted_raw)
    } else {
        cited
    };
    record_feedback_delta_in_tx(&tx, &targets, previous, feedback, now_ms)?;
    tx.commit()?;
    let op_kind = TraceOpKind::parse(&op_kind_raw)?;
    let affects_replay = op_kind == TraceOpKind::Gate;
    Ok(FeedbackReceipt {
        trace_id: trace_id.clone(),
        op_kind,
        feedback,
        affects_replay,
    })
}

/// Backfill `traces.model_id` from `"unknown"` inside an active `BEGIN IMMEDIATE` transaction.
pub(crate) fn update_trace_model_if_unknown_in_tx(
    tx: &Transaction<'_>,
    trace_id: &TraceId,
    model_id: &str,
) -> Result<bool, KernelError> {
    let trimmed = model_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.chars().any(char::is_control)
        || trimmed == "unknown"
    {
        return Err(KernelError::InvalidInput(
            "model_id must be 1..=128 printable chars and not 'unknown'".to_owned(),
        ));
    }
    let exists: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM traces WHERE trace_id = ?1",
            params![trace_id.as_str()],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_none() {
        return Err(KernelError::TraceNotFound(trace_id.to_string()));
    }
    let updated = tx.execute(
        "UPDATE traces SET model_id = ?2 WHERE trace_id = ?1 AND model_id = 'unknown'",
        params![trace_id.as_str(), trimmed],
    )?;
    Ok(updated > 0)
}

/// Backfill `traces.model_id` when a trace was recorded with `"unknown"` and the turn later
/// observed the actual harness model (e.g. from Claude Code's Stop payload or transcript).
pub(crate) fn update_trace_model_if_unknown(
    conn: &mut Connection,
    trace_id: &TraceId,
    model_id: &str,
) -> Result<bool, KernelError> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let updated = update_trace_model_if_unknown_in_tx(&tx, trace_id, model_id)?;
    tx.commit()?;
    Ok(updated)
}

pub(crate) fn row_to_trace(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<TraceRecord, KernelError>> {
    let trace_id_raw: String = row.get(0)?;
    let scope_raw: String = row.get(1)?;
    let channel_raw: String = row.get(2)?;
    let model_id: String = row.get(3)?;
    let op_kind: String = row.get(4)?;
    let latency_ms: f64 = row.get(5)?;
    let zone1_hash: Option<String> = row.get(6)?;
    let gate_fired_i: i64 = row.get(7)?;
    let injected_tokens_i: i64 = row.get(8)?;
    let emitted_raw: Option<String> = row.get(9)?;
    let cited_opt: Option<i64> = row.get(10)?;
    let cited_ids_raw: Option<String> = row.get(11)?;
    let candidates_raw: Option<String> = row.get(12)?;
    let feedback_raw: Option<String> = row.get(13)?;
    let created_at: i64 = row.get(14)?;

    Ok((|| {
        let emitted_ids: Vec<String> = emitted_raw
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?
            .unwrap_or_default();
        let cited_ids: Vec<String> = cited_ids_raw
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?
            .unwrap_or_default();
        let candidates_json: Option<Value> = candidates_raw
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?;
        let feedback = feedback_raw
            .as_deref()
            .map(TraceFeedback::parse_db)
            .transpose()?;

        Ok(TraceRecord {
            trace_id: TraceId::parse(trace_id_raw)?,
            scope_id: ScopeId::parse(scope_raw)?,
            channel: ChannelName::parse(channel_raw)?,
            model_id,
            op_kind: TraceOpKind::parse(&op_kind)?,
            latency_ms,
            zone1_hash,
            gate_fired: gate_fired_i != 0,
            injected_tokens: u32::try_from(injected_tokens_i.max(0)).unwrap_or(0),
            emitted_ids,
            cited: cited_opt.map(|v| v != 0),
            cited_ids,
            candidates_json,
            feedback,
            created_at: EpochMs(created_at),
        })
    })())
}
