//! Centralized per-session runtime state (`session_state`) and active turn trace ledger (`session_turns`, Sidecar 5).

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::Value;

use crate::error::KernelError;
use crate::ingest::{AuditEvent, append_audit_event_in_tx};
use crate::sandbox::{SandboxedReadHandle, TrustedSql};
use crate::sanitize::redact_secrets_str;
use crate::seams::{Clock, Entropy};
use crate::traces::{record_turn_outcome_in_tx, update_trace_model_if_unknown_in_tx};
use crate::types::{
    AuthorId, EpochMs, FinalizeTurnReceipt, FinalizeTurnRequest, HumanApproval, ItemId, LamportTs,
    PruneReport, RequestContext, ResourceKey, ScopeId, SessionId, SessionState, SessionTurn,
    Sha256Hex, TraceId, TurnOutcomeReceipt,
};
use crate::verify_invariant;

const MAX_WATCHED_RESOURCES: usize = 256;
const MAX_TURN_TRACES: usize = 256;
const MAX_CURSOR_JSON_BYTES: usize = 4096;
const MAX_RETAINED_FINALIZED_TURNS: i64 = 32;

/// Snapshot of Zone 1 warm-cache metadata stored on `session_state` (`ZON-02`).
pub(crate) struct WarmZone1Row {
    pub zone1_hash: Option<String>,
    pub pins_json: String,
    pub scope_chain_hash: Option<String>,
    pub last_turn_at: Option<i64>,
    pub zone1_compiled_at: Option<i64>,
}

/// Staged `session_state` update committed atomically after Zone 1 compilation (`ZON-02`).
pub(crate) struct Zone1WriteUpdate {
    pub session_id: SessionId,
    pub primary_scope: ScopeId,
    pub author_id: String,
    pub zone1_hash: Sha256Hex,
    pub pins_json: String,
    pub scope_chain_hash: Sha256Hex,
    pub expected_prev_compiled_at: Option<i64>,
    pub now_ms: EpochMs,
}

// ============================================================================
// session_state (Sidecar 3)
// ============================================================================

/// Monotonically mark a session tainted inside an active write transaction (`TNT-02`).
pub(crate) fn mark_session_tainted_in_tx(
    tx: &Transaction<'_>,
    session_id: &SessionId,
    scope_id: &ScopeId,
    author_id: &AuthorId,
    reason: &str,
    now_ms: EpochMs,
) -> Result<(), KernelError> {
    if reason.trim().is_empty() {
        return Err(KernelError::InvalidInput(
            "taint reason must not be empty".to_owned(),
        ));
    }
    let (reason, _) = redact_secrets_str(reason)?;
    tx.execute(
        "INSERT INTO session_state(
           session_id, scope_id, author_id, tainted, taint_reason, tainted_at, updated_at
         ) VALUES (?1, ?2, ?3, 1, ?4, ?5, ?5)
         ON CONFLICT(session_id) DO UPDATE SET
           tainted = 1,
           taint_reason = COALESCE(session_state.taint_reason, excluded.taint_reason),
           tainted_at = COALESCE(session_state.tainted_at, excluded.tainted_at),
           updated_at = excluded.updated_at",
        params![
            session_id.as_str(),
            scope_id.as_str(),
            author_id.as_str(),
            reason,
            now_ms.0
        ],
    )?;
    Ok(())
}

/// Check whether `session_id` is currently marked tainted inside an active write transaction (`ING-06`, `TNT-05`).
pub(crate) fn is_session_tainted_in_tx(
    tx: &Transaction<'_>,
    session_id: &SessionId,
) -> Result<bool, KernelError> {
    let tainted: Option<i64> = tx
        .query_row(
            "SELECT tainted FROM session_state WHERE session_id = ?1",
            params![session_id.as_str()],
            |r| r.get(0),
        )
        .optional()?;
    Ok(tainted == Some(1))
}

/// Read the full `SessionState` row for `session_id`.
pub(crate) fn read_session_state(
    conn: &Connection,
    session_id: &SessionId,
) -> Result<SessionState, KernelError> {
    let row = conn
        .query_row(
            "SELECT session_id, scope_id, author_id, tainted, taint_reason, tainted_at,
                    last_watch_lamport_ts, watched_resources_json, zone1_hash,
                    zone1_compiled_at, zone1_pinned_ids_json, scope_chain_hash,
                    last_turn_at, updated_at
             FROM session_state WHERE session_id = ?1",
            params![session_id.as_str()],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, Option<i64>>(9)?,
                    r.get::<_, String>(10)?,
                    r.get::<_, Option<String>>(11)?,
                    r.get::<_, Option<i64>>(12)?,
                    r.get::<_, i64>(13)?,
                ))
            },
        )
        .optional()?;

    let Some((
        sid,
        scope_raw,
        author_raw,
        tainted_i,
        taint_reason,
        tainted_at,
        watch_ts,
        watched_json,
        zone1_hash_raw,
        zone1_compiled_at,
        zone1_pins_json,
        chain_hash_raw,
        last_turn_at,
        updated_at,
    )) = row
    else {
        return Err(KernelError::InvalidInput(format!(
            "session '{}' not found",
            session_id
        )));
    };

    let watched_strs: Vec<String> = serde_json::from_str(&watched_json)?;
    let mut watched_resources = Vec::with_capacity(watched_strs.len());
    for s in watched_strs {
        watched_resources.push(ResourceKey::parse(s)?);
    }

    let pin_strs: Vec<String> = serde_json::from_str(&zone1_pins_json)?;
    let mut zone1_pinned_ids = Vec::with_capacity(pin_strs.len());
    for s in pin_strs {
        zone1_pinned_ids.push(ItemId::parse(s)?);
    }

    Ok(SessionState {
        session_id: SessionId::parse_stored(sid)?,
        scope_id: ScopeId::parse(scope_raw)?,
        author_id: AuthorId::parse_stored(author_raw)?,
        tainted: tainted_i != 0,
        taint_reason,
        tainted_at: tainted_at.map(EpochMs),
        last_watch_lamport_ts: LamportTs(u64::try_from(watch_ts.max(0)).unwrap_or(0)),
        watched_resources,
        zone1_hash: zone1_hash_raw.map(Sha256Hex::parse).transpose()?,
        zone1_compiled_at: zone1_compiled_at.map(EpochMs),
        zone1_pinned_ids,
        scope_chain_hash: chain_hash_raw.map(Sha256Hex::parse).transpose()?,
        last_turn_at: last_turn_at.map(EpochMs),
        updated_at: EpochMs(updated_at),
    })
}

/// Clear session taint under explicit `HumanApproval` and append `taint_cleared` audit Event (`TNT-02`).
pub(crate) fn clear_session_taint_in_tx(
    tx: &Transaction<'_>,
    session_id: &SessionId,
    approval: &HumanApproval,
    clock: &dyn Clock,
    entropy: &dyn Entropy,
) -> Result<SessionState, KernelError> {
    let now_ms = clock.now_ms();
    let current = read_session_state(tx, session_id)?;
    tx.execute(
        "UPDATE session_state
         SET tainted = 0, taint_reason = NULL, tainted_at = NULL, updated_at = ?2
         WHERE session_id = ?1",
        params![session_id.as_str(), now_ms.0],
    )?;

    let audit_body = format!("Cleared session taint ({})", approval.reason());
    let audit_meta = serde_json::json!({
        "session_id": session_id.as_str(),
        "reason": approval.reason(),
    })
    .to_string();
    append_audit_event_in_tx(
        tx,
        AuditEvent {
            scope_id: current.scope_id.as_str(),
            author_id: approval.approver(),
            session_id: Some(session_id),
            external_ref: None,
            kind: "taint_cleared",
            entities: session_id.as_str(),
            title: "taint_cleared",
            body: &audit_body,
            meta_json: &audit_meta,
        },
        now_ms,
        clock,
        entropy,
    )?;

    let updated = read_session_state(tx, session_id)?;
    verify_invariant!(!updated.tainted, "clear_session_taint must clear tainted");
    Ok(updated)
}

/// Record watched resources for a session (deduplicated, capped at 256; `WCH-02`).
pub(crate) fn record_watched_resources_in_tx(
    tx: &Transaction<'_>,
    session_id: &SessionId,
    scope_id: &ScopeId,
    author_id: &AuthorId,
    resources: &[ResourceKey],
    now_ms: EpochMs,
) -> Result<SessionState, KernelError> {
    let existing_json: Option<String> = tx
        .query_row(
            "SELECT watched_resources_json FROM session_state WHERE session_id = ?1",
            params![session_id.as_str()],
            |r| r.get(0),
        )
        .optional()?;

    let mut list: Vec<String> = existing_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();

    for rk in resources {
        let s = rk.as_str();
        if let Some(pos) = list.iter().position(|existing| existing == s) {
            list.remove(pos);
        }
        list.push(s.to_owned());
    }
    if list.len() > MAX_WATCHED_RESOURCES {
        let drain_count = list.len() - MAX_WATCHED_RESOURCES;
        list.drain(0..drain_count);
    }

    let json_str = serde_json::to_string(&list)?;
    tx.execute(
        "INSERT INTO session_state(
           session_id, scope_id, author_id, watched_resources_json, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(session_id) DO UPDATE SET
           watched_resources_json = excluded.watched_resources_json,
           updated_at = excluded.updated_at",
        params![
            session_id.as_str(),
            scope_id.as_str(),
            author_id.as_str(),
            json_str,
            now_ms.0
        ],
    )?;
    read_session_state(tx, session_id)
}

/// Read warm Zone 1 cache metadata for `session_id` on a read-only WAL handle (`ZON-02`).
pub(crate) fn read_warm_zone1(
    handle: &SandboxedReadHandle,
    session_id: &SessionId,
) -> Result<Option<WarmZone1Row>, KernelError> {
    let mut stmt = handle.prepare_trusted(TrustedSql(
        "SELECT zone1_hash, zone1_pinned_ids_json, scope_chain_hash, last_turn_at, zone1_compiled_at
         FROM session_state WHERE session_id = ?1",
    ))?;
    let row = stmt
        .query_row(params![session_id.as_str()], |r| {
            Ok(WarmZone1Row {
                zone1_hash: r.get(0)?,
                pins_json: r.get(1)?,
                scope_chain_hash: r.get(2)?,
                last_turn_at: r.get(3)?,
                zone1_compiled_at: r.get(4)?,
            })
        })
        .optional()?;
    Ok(row)
}

/// Apply a staged Zone 1 `session_state` update inside an active `BEGIN IMMEDIATE` transaction (`ZON-02`).
/// Guards against lost updates by skipping overwrite if a concurrent writer already committed a newer
/// compilation (`zone1_compiled_at > expected_prev_compiled_at` and `zone1_compiled_at > update.now_ms`).
pub(crate) fn apply_zone1_update_in_tx(
    tx: &Transaction<'_>,
    update: &Zone1WriteUpdate,
) -> Result<(), KernelError> {
    let current_compiled_at: Option<Option<i64>> = tx
        .query_row(
            "SELECT zone1_compiled_at FROM session_state WHERE session_id = ?1",
            params![update.session_id.as_str()],
            |r| r.get(0),
        )
        .optional()?;

    if let Some(Some(existing_ts)) = current_compiled_at {
        let changed_since_read = Some(existing_ts) != update.expected_prev_compiled_at;
        if changed_since_read && existing_ts > update.now_ms.0 {
            return Ok(());
        }
    }

    tx.execute(
        "INSERT INTO session_state(
           session_id, scope_id, author_id, zone1_hash, zone1_compiled_at,
           zone1_pinned_ids_json, scope_chain_hash, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?5)
         ON CONFLICT(session_id) DO UPDATE SET
           scope_id = excluded.scope_id,
           zone1_hash = excluded.zone1_hash,
           zone1_compiled_at = excluded.zone1_compiled_at,
           zone1_pinned_ids_json = excluded.zone1_pinned_ids_json,
           scope_chain_hash = excluded.scope_chain_hash,
           updated_at = MAX(session_state.updated_at, excluded.updated_at)",
        params![
            update.session_id.as_str(),
            update.primary_scope.as_str(),
            update.author_id,
            update.zone1_hash.as_str(),
            update.now_ms.0,
            update.pins_json,
            update.scope_chain_hash.as_str(),
        ],
    )?;
    Ok(())
}

/// Update `session_state.last_turn_at` inside an active `BEGIN IMMEDIATE` transaction (`ZON-02`).
pub(crate) fn touch_last_turn_at_in_tx(
    tx: &Transaction<'_>,
    ctx: &RequestContext,
    primary_scope: &ScopeId,
    now_ms: EpochMs,
) -> Result<(), KernelError> {
    let Some(sid) = ctx.session_id() else {
        return Ok(());
    };
    tx.execute(
        "INSERT INTO session_state(session_id, scope_id, author_id, last_turn_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?4)
         ON CONFLICT(session_id) DO UPDATE SET
           last_turn_at = MAX(COALESCE(session_state.last_turn_at, 0), excluded.last_turn_at),
           updated_at = MAX(session_state.updated_at, excluded.updated_at)",
        params![
            sid.as_str(),
            primary_scope.as_str(),
            ctx.author_id().as_str(),
            now_ms.0
        ],
    )?;
    Ok(())
}

/// Human-approved deletion of old `session_state` rows and matching/orphan `session_turns` rows (`STO-07`).
pub(crate) fn prune_sessions_in_tx(
    tx: &Transaction<'_>,
    older_than_ms: EpochMs,
    include_tainted: bool,
    _approval: &HumanApproval,
) -> Result<PruneReport, KernelError> {
    let report = if include_tainted {
        tx.execute(
            "DELETE FROM session_turns
             WHERE session_id IN (SELECT session_id FROM session_state WHERE updated_at < ?1)",
            params![older_than_ms.0],
        )?;
        let pruned = tx.execute(
            "DELETE FROM session_state WHERE updated_at < ?1",
            params![older_than_ms.0],
        )?;
        PruneReport {
            pruned_sessions: pruned,
            skipped_tainted: 0,
        }
    } else {
        let skipped_tainted: i64 = tx.query_row(
            "SELECT COUNT(*) FROM session_state WHERE updated_at < ?1 AND tainted = 1",
            params![older_than_ms.0],
            |row| row.get(0),
        )?;
        tx.execute(
            "DELETE FROM session_turns
             WHERE session_id IN (
               SELECT session_id FROM session_state WHERE updated_at < ?1 AND tainted = 0
             )",
            params![older_than_ms.0],
        )?;
        let pruned = tx.execute(
            "DELETE FROM session_state WHERE updated_at < ?1 AND tainted = 0",
            params![older_than_ms.0],
        )?;
        PruneReport {
            pruned_sessions: pruned,
            skipped_tainted: usize::try_from(skipped_tainted).unwrap_or(0),
        }
    };

    // Also clean stale orphan `session_turns` rows that have no `session_state` row.
    tx.execute(
        "DELETE FROM session_turns
         WHERE updated_at < ?1
           AND session_id NOT IN (SELECT session_id FROM session_state)",
        params![older_than_ms.0],
    )?;

    Ok(report)
}

// ============================================================================
// session_turns (Sidecar 5)
// ============================================================================

/// Validate an opaque turn identifier (`1..=128` printable non-control bytes).
pub(crate) fn validate_turn_id(turn_id: &str) -> Result<(), KernelError> {
    if turn_id.trim().is_empty()
        || turn_id.len() > 128
        || turn_id.chars().any(|c| c == '\0' || c.is_control())
    {
        return Err(KernelError::InvalidInput(
            "turn_id must be 1..=128 non-control bytes".to_owned(),
        ));
    }
    Ok(())
}

/// Validate and serialize an opaque harness cursor JSON object (`<= 4096` bytes).
pub(crate) fn validate_turn_cursor(cursor: &Value) -> Result<String, KernelError> {
    if !cursor.is_object() {
        return Err(KernelError::InvalidInput(
            "turn cursor must be a JSON object".to_owned(),
        ));
    }
    let serialized = serde_json::to_string(cursor)?;
    if serialized.len() > MAX_CURSOR_JSON_BYTES {
        return Err(KernelError::PayloadTooLarge(format!(
            "turn cursor exceeds {MAX_CURSOR_JSON_BYTES} bytes"
        )));
    }
    Ok(serialized)
}

fn prune_old_finalized_turns_in_tx(
    tx: &Transaction<'_>,
    session_id: &SessionId,
) -> Result<(), KernelError> {
    tx.execute(
        "DELETE FROM session_turns
         WHERE session_id = ?1
           AND finalized = 1
           AND turn_id NOT IN (
             SELECT turn_id FROM session_turns
             WHERE session_id = ?1 AND finalized = 1
             ORDER BY updated_at DESC, rowid DESC
             LIMIT ?2
           )",
        params![session_id.as_str(), MAX_RETAINED_FINALIZED_TURNS],
    )?;
    Ok(())
}

/// Start an unfinalized turn ledger row keyed by `(session_id, turn_id)` inside an active write tx (`CON-02`).
/// Does NOT clobber other unfinalized turns for the same session.
pub(crate) fn start_session_turn_in_tx(
    tx: &Transaction<'_>,
    session_id: &SessionId,
    turn_id: &str,
    initial_trace_id: &TraceId,
    cursor_json: Option<&str>,
    now_ms: EpochMs,
) -> Result<(), KernelError> {
    validate_turn_id(turn_id)?;
    let traces_json = serde_json::to_string(&[initial_trace_id.as_str()])?;
    tx.execute(
        "INSERT INTO session_turns(
           session_id, turn_id, trace_ids_json, cursor_json, finalized, created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, 0, ?5, ?5)
         ON CONFLICT(session_id, turn_id) DO UPDATE SET
           trace_ids_json = excluded.trace_ids_json,
           cursor_json = excluded.cursor_json,
           finalized = 0,
           updated_at = excluded.updated_at",
        params![
            session_id.as_str(),
            turn_id,
            traces_json,
            cursor_json,
            now_ms.0
        ],
    )?;
    prune_old_finalized_turns_in_tx(tx, session_id)?;
    Ok(())
}

/// Append a mid-turn read trace ID to the session's newest unfinalized turn
/// (deduped, capped at 256 preserving index 0 + newest 255).
/// Starts a fresh unfinalized turn if none is currently active.
pub(crate) fn append_session_turn_trace_in_tx(
    tx: &Transaction<'_>,
    session_id: &SessionId,
    trace_id: &TraceId,
    now_ms: EpochMs,
) -> Result<(), KernelError> {
    let existing: Option<(String, String)> = tx
        .query_row(
            "SELECT turn_id, trace_ids_json
             FROM session_turns
             WHERE session_id = ?1 AND finalized = 0
             ORDER BY created_at DESC, rowid DESC
             LIMIT 1",
            params![session_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;

    let Some((turn_id, traces_raw)) = existing else {
        let turn_id = format!("turn_{}", trace_id.as_str());
        return start_session_turn_in_tx(tx, session_id, &turn_id, trace_id, None, now_ms);
    };

    let mut trace_ids: Vec<String> = serde_json::from_str(&traces_raw).unwrap_or_default();
    let tid_str = trace_id.as_str();
    if !trace_ids.iter().any(|existing_id| existing_id == tid_str) {
        trace_ids.push(tid_str.to_owned());
        if trace_ids.len() > MAX_TURN_TRACES {
            // Preserve index 0 (initial Gate/turn anchor trace) + newest 255 traces.
            let drop_count = trace_ids.len() - MAX_TURN_TRACES;
            trace_ids.drain(1..=drop_count);
        }
    }

    let updated_json = serde_json::to_string(&trace_ids)?;
    tx.execute(
        "UPDATE session_turns
         SET trace_ids_json = ?3, updated_at = ?4
         WHERE session_id = ?1 AND turn_id = ?2",
        params![session_id.as_str(), turn_id, updated_json, now_ms.0],
    )?;
    Ok(())
}

/// Read a turn row by `(session_id, turn_id)` when `turn_id` is `Some`, or the newest unfinalized
/// turn (falling back to the newest finalized turn) when `turn_id` is `None`.
pub(crate) fn read_turn(
    conn: &Connection,
    session_id: &SessionId,
    turn_id: Option<&str>,
) -> Result<Option<SessionTurn>, KernelError> {
    let row: Option<(String, String, String, Option<String>, i64, i64)> = match turn_id {
        Some(tid) => {
            validate_turn_id(tid)?;
            conn.query_row(
                "SELECT session_id, turn_id, trace_ids_json, cursor_json, finalized, updated_at
                 FROM session_turns
                 WHERE session_id = ?1 AND turn_id = ?2",
                params![session_id.as_str(), tid],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?
        }
        None => {
            let active = conn
                .query_row(
                    "SELECT session_id, turn_id, trace_ids_json, cursor_json, finalized, updated_at
                     FROM session_turns
                     WHERE session_id = ?1 AND finalized = 0
                     ORDER BY created_at DESC, rowid DESC
                     LIMIT 1",
                    params![session_id.as_str()],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                        ))
                    },
                )
                .optional()?;
            if active.is_some() {
                active
            } else {
                conn.query_row(
                    "SELECT session_id, turn_id, trace_ids_json, cursor_json, finalized, updated_at
                     FROM session_turns
                     WHERE session_id = ?1
                     ORDER BY created_at DESC, rowid DESC
                     LIMIT 1",
                    params![session_id.as_str()],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                        ))
                    },
                )
                .optional()?
            }
        }
    };

    let Some((sid, turn_id, traces_raw, cursor_raw, finalized_i, updated_at)) = row else {
        return Ok(None);
    };

    let raw_ids: Vec<String> = serde_json::from_str(&traces_raw)?;
    let mut trace_ids = Vec::with_capacity(raw_ids.len());
    for raw in raw_ids {
        trace_ids.push(TraceId::parse(raw)?);
    }

    let cursor: Option<Value> = cursor_raw
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?;

    Ok(Some(SessionTurn {
        session_id: SessionId::parse_stored(sid)?,
        turn_id,
        trace_ids,
        cursor,
        finalized: finalized_i != 0,
        updated_at: EpochMs(updated_at),
    }))
}

/// Atomically consume a session's target turn (keyed by `(session_id, turn_id)` when supplied,
/// else newest unfinalized turn), backfill `model_id`, and run citation checks.
pub(crate) fn finalize_turn_in_tx(
    tx: &Transaction<'_>,
    req: &FinalizeTurnRequest,
    now_ms: EpochMs,
) -> Result<FinalizeTurnReceipt, KernelError> {
    let validated_model: Option<String> = match req.observed_model.as_deref() {
        None => None,
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed == "unknown" {
                None
            } else if trimmed.is_empty()
                || trimmed.len() > 128
                || trimmed.chars().any(char::is_control)
            {
                return Err(KernelError::InvalidInput(
                    "observed_model must be 1..=128 printable chars".to_owned(),
                ));
            } else {
                Some(trimmed.to_owned())
            }
        }
    };

    let row: Option<(String, String, Option<String>, i64)> = match req.turn_id.as_deref() {
        Some(tid) => {
            validate_turn_id(tid)?;
            tx.query_row(
                "SELECT turn_id, trace_ids_json, cursor_json, finalized
                 FROM session_turns
                 WHERE session_id = ?1 AND turn_id = ?2",
                params![req.session_id.as_str(), tid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?
        }
        None => tx
            .query_row(
                "SELECT turn_id, trace_ids_json, cursor_json, finalized
                 FROM session_turns
                 WHERE session_id = ?1 AND finalized = 0
                 ORDER BY created_at DESC, rowid DESC
                 LIMIT 1",
                params![req.session_id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?,
    };

    let Some((turn_id, traces_raw, cursor_raw, finalized)) = row else {
        return Ok(FinalizeTurnReceipt {
            finalized: false,
            turn_id: None,
            cursor: None,
            evaluated_trace_ids: Vec::new(),
            model_updated_count: 0,
            cited: None,
            outcomes: Vec::new(),
        });
    };

    if finalized != 0 {
        return Ok(FinalizeTurnReceipt {
            finalized: false,
            turn_id: None,
            cursor: None,
            evaluated_trace_ids: Vec::new(),
            model_updated_count: 0,
            cited: None,
            outcomes: Vec::new(),
        });
    }

    let raw_ids: Vec<String> = serde_json::from_str(&traces_raw).unwrap_or_default();
    let cursor: Option<Value> = cursor_raw
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok());

    let mut evaluated_trace_ids: Vec<TraceId> = Vec::new();
    let mut model_updated_count = 0usize;
    let mut any_cited: Option<bool> = None;
    let mut outcomes: Vec<TurnOutcomeReceipt> = Vec::new();
    let has_assistant_text = !req.assistant_text.trim().is_empty();

    for raw_id in raw_ids {
        let Ok(tid) = TraceId::parse(raw_id) else {
            continue;
        };
        if let Some(ref model) = validated_model {
            match update_trace_model_if_unknown_in_tx(tx, &tid, model) {
                Ok(true) => model_updated_count += 1,
                Ok(false) | Err(KernelError::TraceNotFound(_)) => {}
                Err(err) => return Err(err),
            }
        }
        if has_assistant_text {
            match record_turn_outcome_in_tx(tx, &tid, &req.assistant_text) {
                Ok(receipt) => {
                    any_cited = Some(any_cited.unwrap_or(false) || receipt.cited);
                    evaluated_trace_ids.push(tid);
                    outcomes.push(receipt);
                }
                Err(KernelError::TraceNotFound(_)) => {}
                Err(err) => return Err(err),
            }
        }
    }

    tx.execute(
        "UPDATE session_turns
         SET finalized = 1, trace_ids_json = '[]', cursor_json = NULL, updated_at = ?3
         WHERE session_id = ?1 AND turn_id = ?2",
        params![req.session_id.as_str(), turn_id, now_ms.0],
    )?;
    prune_old_finalized_turns_in_tx(tx, &req.session_id)?;

    Ok(FinalizeTurnReceipt {
        finalized: true,
        turn_id: Some(turn_id),
        cursor,
        evaluated_trace_ids,
        model_updated_count,
        cited: any_cited,
        outcomes,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    fn in_memory_turns_conn() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE session_turns (
               session_id      TEXT NOT NULL CHECK (length(session_id) BETWEEN 1 AND 128),
               turn_id         TEXT NOT NULL CHECK (length(turn_id) BETWEEN 1 AND 128),
               trace_ids_json  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(trace_ids_json)),
               cursor_json     TEXT CHECK (cursor_json IS NULL OR json_valid(cursor_json)),
               finalized       INTEGER NOT NULL DEFAULT 0 CHECK (finalized IN (0, 1)),
               created_at      INTEGER NOT NULL,
               updated_at      INTEGER NOT NULL,
               PRIMARY KEY (session_id, turn_id)
             );",
        )
        .unwrap();
        conn
    }

    fn mk_trace_id(n: u32) -> TraceId {
        TraceId::parse(format!("tr_01J00000000000000000{:06}", n)).unwrap()
    }

    #[test]
    fn append_session_turn_trace_dedups_and_caps_at_256_preserving_index_0() {
        let mut conn = in_memory_turns_conn();
        let sid = SessionId::parse("sess_cap").unwrap();
        let t0 = mk_trace_id(0);
        let t1 = mk_trace_id(1);

        {
            let tx = conn.transaction().unwrap();
            start_session_turn_in_tx(&tx, &sid, "turn_0", &t0, None, EpochMs(100)).unwrap();
            // Duplicate t0 and duplicate t1 must not create duplicate entries.
            append_session_turn_trace_in_tx(&tx, &sid, &t0, EpochMs(101)).unwrap();
            append_session_turn_trace_in_tx(&tx, &sid, &t1, EpochMs(102)).unwrap();
            append_session_turn_trace_in_tx(&tx, &sid, &t1, EpochMs(103)).unwrap();
            tx.commit().unwrap();
        }
        let active = read_turn(&conn, &sid, None).unwrap().unwrap();
        assert!(!active.finalized);
        assert_eq!(active.trace_ids, vec![t0.clone(), t1]);

        // Append up to 260 distinct traces (t2..=t260): cap at 256 preserving t0 + newest 255 (t6..=t260).
        {
            let tx = conn.transaction().unwrap();
            for i in 2..=260 {
                let tid = mk_trace_id(i);
                append_session_turn_trace_in_tx(&tx, &sid, &tid, EpochMs(200 + i64::from(i)))
                    .unwrap();
            }
            tx.commit().unwrap();
        }
        let capped = read_turn(&conn, &sid, None).unwrap().unwrap();
        assert_eq!(capped.trace_ids.len(), MAX_TURN_TRACES);
        assert_eq!(capped.trace_ids[0], t0);
        assert_eq!(capped.trace_ids[1], mk_trace_id(6));
        assert_eq!(capped.trace_ids[255], mk_trace_id(260));
    }

    #[test]
    fn apply_zone1_update_in_tx_prevents_stale_lost_update() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!("schema.sql")).unwrap();
        let scope = ScopeId::parse("repo:z1race").unwrap();
        let author = AuthorId::parse("alice:human").unwrap();
        let sid = SessionId::parse("sess_z1race").unwrap();
        conn.execute(
            "INSERT INTO scopes(id, parent_id, ephemeral, protected, created_at) VALUES (?1, NULL, 0, 0, 100)",
            params![scope.as_str()],
        )
        .unwrap();

        let h1 = Sha256Hex::parse("1".repeat(64)).unwrap();
        let h2 = Sha256Hex::parse("2".repeat(64)).unwrap();
        let h_stale = Sha256Hex::parse("3".repeat(64)).unwrap();
        let chain_h = Sha256Hex::parse("a".repeat(64)).unwrap();

        // 1. Initial compile (expected_prev_compiled_at = None -> succeeds).
        {
            let tx = conn.transaction().unwrap();
            apply_zone1_update_in_tx(
                &tx,
                &Zone1WriteUpdate {
                    session_id: sid.clone(),
                    primary_scope: scope.clone(),
                    author_id: author.as_str().to_owned(),
                    zone1_hash: h1.clone(),
                    pins_json: "[]".to_owned(),
                    scope_chain_hash: chain_h.clone(),
                    expected_prev_compiled_at: None,
                    now_ms: EpochMs(1_000),
                },
            )
            .unwrap();
            tx.commit().unwrap();
        }

        // 2. Concurrent newer compile advancing from 1_000 -> 2_000 succeeds.
        {
            let tx = conn.transaction().unwrap();
            apply_zone1_update_in_tx(
                &tx,
                &Zone1WriteUpdate {
                    session_id: sid.clone(),
                    primary_scope: scope.clone(),
                    author_id: author.as_str().to_owned(),
                    zone1_hash: h2.clone(),
                    pins_json: "[]".to_owned(),
                    scope_chain_hash: chain_h.clone(),
                    expected_prev_compiled_at: Some(1_000),
                    now_ms: EpochMs(2_000),
                },
            )
            .unwrap();
            tx.commit().unwrap();
        }

        // 3. Stale writer that read compiled_at = 1_000 and tries to commit at 1_500 must NOT clobber h2!
        {
            let tx = conn.transaction().unwrap();
            apply_zone1_update_in_tx(
                &tx,
                &Zone1WriteUpdate {
                    session_id: sid.clone(),
                    primary_scope: scope.clone(),
                    author_id: author.as_str().to_owned(),
                    zone1_hash: h_stale,
                    pins_json: "[]".to_owned(),
                    scope_chain_hash: chain_h,
                    expected_prev_compiled_at: Some(1_000),
                    now_ms: EpochMs(1_500),
                },
            )
            .unwrap();
            tx.commit().unwrap();
        }

        let state = read_session_state(&conn, &sid).unwrap();
        assert_eq!(state.zone1_hash, Some(h2));
        assert_eq!(state.zone1_compiled_at, Some(EpochMs(2_000)));
    }
}
