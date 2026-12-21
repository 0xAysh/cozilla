//! Tombstone erasure (`ForgetMode::Hide`) and physical byte scrub (`ForgetMode::Purge`, `STO-09`, ADR-0007).

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, params};

use crate::change_log;
use crate::error::KernelError;
use crate::ingest::{AuditEvent, append_audit_event_in_tx};
use crate::sanitize::redact_secrets_str;
use crate::seams::{Clock, Entropy};
use crate::types::{
    ChangeOp, ChangeTargetKind, ForgetMode, ForgetTargetPreview, GateCandidatesPayload,
    HumanApproval, ItemStatus, QueryTracePayload, ResumeTracePayload, ScopeId, SearchTracePayload,
    SliceTracePayload, TombstoneRecord, TombstoneTarget, TraceOpKind, TrustTier,
    VerifyTracePayload,
};

/// Inspect an erasure target before Human Approval without revealing hidden content (`CLI-02`).
pub(crate) fn inspect_forget_target(
    conn: &Connection,
    target: &TombstoneTarget,
) -> Result<ForgetTargetPreview, KernelError> {
    match target {
        TombstoneTarget::Event(event_id) => {
            let row: Option<(String, String, String, String, bool)> = conn
                .query_row(
                    "SELECT e.scope_id,
                            CASE WHEN t.target_id IS NULL AND e.trust_tier != 'tainted' THEN e.kind ELSE '[withheld]' END,
                            CASE WHEN t.target_id IS NULL AND e.trust_tier != 'tainted' THEN e.title ELSE '[withheld]' END,
                            e.trust_tier, (t.target_id IS NOT NULL)
                     FROM events e
                     LEFT JOIN tombstones t ON t.target_id = e.id
                     WHERE e.id = ?1",
                    params![event_id.as_str()],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?;
            let Some((scope_raw, kind, title, trust_raw, already_tombstoned)) = row else {
                return Err(KernelError::EventNotFound(event_id.to_string()));
            };
            Ok(ForgetTargetPreview {
                target_id: target.clone(),
                scope_id: ScopeId::parse(scope_raw)?,
                kind,
                title,
                status: None,
                pinned: None,
                trust_tier: TrustTier::parse_db(&trust_raw)?,
                already_tombstoned,
            })
        }
        TombstoneTarget::Item(item_id) => {
            let row: Option<(String, String, String, String, i64, String, bool)> = conn
                .query_row(
                    "SELECT i.scope_id,
                            CASE WHEN t.target_id IS NULL AND i.trust_tier != 'tainted' AND i.status = 'active' THEN i.kind ELSE '[withheld]' END,
                            CASE WHEN t.target_id IS NULL AND i.trust_tier != 'tainted' AND i.status = 'active' THEN i.title ELSE '[withheld]' END,
                            i.status, i.pinned, i.trust_tier,
                            (t.target_id IS NOT NULL)
                     FROM items i
                     LEFT JOIN tombstones t ON t.target_id = i.id
                     WHERE i.id = ?1",
                    params![item_id.as_str()],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                        ))
                    },
                )
                .optional()?;
            let Some((scope_raw, kind, title, status_raw, pinned_i, trust_raw, already_tombstoned)) =
                row
            else {
                return Err(KernelError::ItemNotFound(item_id.to_string()));
            };
            Ok(ForgetTargetPreview {
                target_id: target.clone(),
                scope_id: ScopeId::parse(scope_raw)?,
                kind,
                title,
                status: Some(ItemStatus::parse_db(&status_raw)?),
                pinned: Some(pinned_i != 0),
                trust_tier: TrustTier::parse_db(&trust_raw)?,
                already_tombstoned,
            })
        }
        TombstoneTarget::Link(link_id) => {
            // `kind` previews the relation and `title` the edge, withheld once hidden or tainted.
            let row: Option<(String, String, String, String, bool)> = conn
                .query_row(
                    "SELECT l.scope_id,
                            CASE WHEN t.target_id IS NULL AND l.trust_tier != 'tainted' THEN l.rel ELSE '[withheld]' END,
                            CASE WHEN t.target_id IS NULL AND l.trust_tier != 'tainted'
                                 THEN l.src_id || ' -> ' || l.dst_id ELSE '[withheld]' END,
                            l.trust_tier, (t.target_id IS NOT NULL)
                     FROM links l
                     LEFT JOIN tombstones t ON t.target_id = l.id
                     WHERE l.id = ?1",
                    params![link_id.as_str()],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?;
            let Some((scope_raw, kind, title, trust_raw, already_tombstoned)) = row else {
                return Err(KernelError::LinkNotFound(link_id.to_string()));
            };
            Ok(ForgetTargetPreview {
                target_id: target.clone(),
                scope_id: ScopeId::parse(scope_raw)?,
                kind,
                title,
                status: None,
                pinned: None,
                trust_tier: TrustTier::parse_db(&trust_raw)?,
                already_tombstoned,
            })
        }
    }
}

/// Execute `Kernel::forget` for `Hide` or `Purge` (`STO-09`, ADR-0007).
pub(crate) fn forget_target(
    conn: &mut Connection,
    target: &TombstoneTarget,
    mode: ForgetMode,
    reason: &str,
    approval: &HumanApproval,
    clock: &dyn Clock,
    entropy: &dyn Entropy,
) -> Result<TombstoneRecord, KernelError> {
    if reason.trim().is_empty() {
        return Err(KernelError::InvalidInput(
            "forget reason must not be empty".to_owned(),
        ));
    }

    let (reason, _) = redact_secrets_str(reason)?;
    // Must be applied outside any transaction so freed SQLite pages are zeroed on purge.
    // Always restore `secure_delete = OFF` on EVERY exit path (including EventNotFound/ItemNotFound/Busy).
    if mode == ForgetMode::Purge {
        conn.execute_batch("PRAGMA secure_delete = ON;")?;
    }
    let result = forget_target_inner(conn, target, mode, &reason, approval, clock, entropy);
    if mode == ForgetMode::Purge {
        let _ = conn.execute_batch("PRAGMA secure_delete = OFF;");
    }
    result
}

fn forget_target_inner(
    conn: &mut Connection,
    target: &TombstoneTarget,
    mode: ForgetMode,
    reason: &str,
    approval: &HumanApproval,
    clock: &dyn Clock,
    entropy: &dyn Entropy,
) -> Result<TombstoneRecord, KernelError> {
    let now_ms = clock.now_ms();
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

    let (target_kind, target_scope_id, tombstones_inserted) = match target {
        TombstoneTarget::Event(event_id) => {
            let row: Option<(i64, String, String, String, String, String)> = tx
                .query_row(
                    "SELECT rowid, scope_id, entities, title, body, raw FROM events WHERE id = ?1",
                    params![event_id.as_str()],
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

            let Some((rowid, scope_id, old_entities, old_title, old_body, old_raw)) = row else {
                return Err(KernelError::EventNotFound(event_id.to_string()));
            };

            let inserted = tx.execute(
                "INSERT INTO tombstones(target_id, deleted_at, reason) VALUES (?1, ?2, ?3)
                 ON CONFLICT(target_id) DO NOTHING",
                params![event_id.as_str(), now_ms.0, reason],
            )?;

            if mode == ForgetMode::Purge {
                // Remove old terms from external-content events_fts, then re-register empty rowid so
                // external-content integrity-check (`rank = 1`) stays 100% synchronized with zero tokens.
                tx.execute(
                    "INSERT INTO events_fts(events_fts, rowid, id, entities, title, body, raw)
                     VALUES ('delete', ?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        rowid,
                        event_id.as_str(),
                        old_entities,
                        old_title,
                        old_body,
                        old_raw
                    ],
                )?;
                tx.execute(
                    "UPDATE events
                     SET entities = '', title = '', body = '', raw = '', meta_json = '{}'
                     WHERE id = ?1",
                    params![event_id.as_str()],
                )?;
                tx.execute(
                    "INSERT INTO events_fts(rowid, id, entities, title, body, raw)
                     VALUES (?1, ?2, '', '', '', '')",
                    params![rowid, event_id.as_str()],
                )?;
                tx.execute(
                    "DELETE FROM event_resources WHERE event_id = ?1",
                    params![event_id.as_str()],
                )?;
                delete_incident_links(&tx, event_id.as_str())?;
                tx.execute("INSERT INTO events_fts(events_fts) VALUES('optimize')", [])?;
            }

            (Some(ChangeTargetKind::Event), scope_id, inserted)
        }
        TombstoneTarget::Item(item_id) => {
            let row: Option<(String, String)> = tx
                .query_row(
                    "SELECT scope_id, status FROM items WHERE id = ?1",
                    params![item_id.as_str()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;

            let Some((scope_id, status)) = row else {
                return Err(KernelError::ItemNotFound(item_id.to_string()));
            };

            let inserted = tx.execute(
                "INSERT INTO tombstones(target_id, deleted_at, reason) VALUES (?1, ?2, ?3)
                 ON CONFLICT(target_id) DO NOTHING",
                params![item_id.as_str(), now_ms.0, reason],
            )?;

            // Delete anchors (ON DELETE CASCADE removes anchor_cache).
            tx.execute(
                "DELETE FROM anchors WHERE item_id = ?1",
                params![item_id.as_str()],
            )?;

            // Active items become 'retired'; quarantined items MUST remain 'quarantined' (OPEN-04 / STO-09).
            let new_status = if status == "active" {
                "retired"
            } else {
                status.as_str()
            };

            if mode == ForgetMode::Purge {
                // Title uses "-" (length 1 >= 1 satisfies CHECK, indexes 0 FTS5 tokens, contains 0 user payload).
                // trg_items_au automatically removes old payload terms from items_fts and inserts zero tokens.
                tx.execute(
                    "UPDATE items
                     SET status = ?2, pinned = 0, title = '-', body = '', tags = '',
                         source_ids = '[]', meta_json = '{}', updated_at = ?3
                     WHERE id = ?1",
                    params![item_id.as_str(), new_status, now_ms.0],
                )?;
                // The purged row stays for lineage, so `ON DELETE CASCADE` never fires (`STO-09`).
                tx.execute(
                    "DELETE FROM item_utility WHERE item_id = ?1",
                    params![item_id.as_str()],
                )?;
                delete_incident_links(&tx, item_id.as_str())?;
                tx.execute("INSERT INTO items_fts(items_fts) VALUES('optimize')", [])?;
            } else {
                tx.execute(
                    "UPDATE items SET status = ?2, pinned = 0, updated_at = ?3 WHERE id = ?1",
                    params![item_id.as_str(), new_status, now_ms.0],
                )?;
            }

            (Some(ChangeTargetKind::Item), scope_id, inserted)
        }
        TombstoneTarget::Link(link_id) => {
            let scope: Option<String> = tx
                .query_row(
                    "SELECT scope_id FROM links WHERE id = ?1",
                    params![link_id.as_str()],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(scope_id) = scope else {
                return Err(KernelError::LinkNotFound(link_id.to_string()));
            };
            let inserted = tx.execute(
                "INSERT INTO tombstones(target_id, deleted_at, reason) VALUES (?1, ?2, ?3)
                 ON CONFLICT(target_id) DO NOTHING",
                params![link_id.as_str(), now_ms.0, reason],
            )?;
            if mode == ForgetMode::Purge {
                // Scrub the edge in place (keeping `id` / `scope_id`, like Events and Items) so a
                // purge retried after a busy checkpoint still finds its target.
                tx.execute(
                    "UPDATE links SET src_id = '', rel = '-', dst_id = '', weight = 1.0,
                                      meta_json = '{}'
                     WHERE id = ?1",
                    params![link_id.as_str()],
                )?;
            }
            // Links enter a durable delta cursor only with `link_change_log` (`v8`, `M5b`).
            (None, scope_id, inserted)
        }
    };

    let change_op = match mode {
        ForgetMode::Hide if tombstones_inserted == 0 => None,
        ForgetMode::Hide => Some(ChangeOp::Tombstone),
        ForgetMode::Purge => Some(ChangeOp::Purge),
    };
    if let (Some(op), Some(target_kind)) = (change_op, target_kind) {
        change_log::append(
            &tx,
            target_kind,
            target.as_str(),
            &target_scope_id,
            op,
            now_ms,
        )?;
    }

    let audit_id = if mode == ForgetMode::Purge {
        // Scrub any trace rows referencing the purged target_id so leaked citation_tokens do not linger (ADR-0007).
        scrub_purged_target_from_traces(&tx, target.as_str())?;

        // Idempotent external_ref prevents duplicating the `purged` audit Event if a busy WAL
        // checkpoint forces the operator to retry Purge.
        let purge_ext_ref = format!("audit:purge:{}", target.as_str());
        let ev_id = append_audit_event_in_tx(
            &tx,
            AuditEvent {
                scope_id: &target_scope_id,
                author_id: approval.approver(),
                session_id: None,
                external_ref: Some(&purge_ext_ref),
                kind: "purged",
                entities: "",
                title: "purged",
                body: "",
                meta_json: "{}",
            },
            now_ms,
            clock,
            entropy,
        )?;
        Some(ev_id)
    } else {
        None
    };

    let deleted_at: i64 = tx.query_row(
        "SELECT deleted_at FROM tombstones WHERE target_id = ?1",
        params![target.as_str()],
        |r| r.get(0),
    )?;
    let stored_reason: String = tx.query_row(
        "SELECT reason FROM tombstones WHERE target_id = ?1",
        params![target.as_str()],
        |r| r.get(0),
    )?;

    tx.commit()?;

    if mode == ForgetMode::Purge {
        // Verify WAL TRUNCATE checkpoint succeeded (busy == 0) so prior payload bytes are removed from WAL (ADR-0007).
        let (busy, _log, _checkpointed) =
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })?;
        if busy != 0 {
            return Err(KernelError::Busy(
                "wal_checkpoint(TRUNCATE) blocked by an active reader during purge; retry once readers close"
                    .to_owned(),
            ));
        }
    }

    Ok(TombstoneRecord {
        target_id: target.clone(),
        mode,
        deleted_at: crate::types::EpochMs(deleted_at),
        reason: stored_reason,
        purge_audit_event_id: audit_id,
    })
}

/// `STO-09` / `STO-12`: physically delete every edge whose `src_id` or `dst_id` is a purged target.
fn delete_incident_links(
    tx: &rusqlite::Transaction<'_>,
    target_id: &str,
) -> Result<(), KernelError> {
    tx.execute(
        "DELETE FROM links WHERE src_id = ?1 OR dst_id = ?1",
        params![target_id],
    )?;
    Ok(())
}

/// Return the subset of `ids` that already have a row in `tombstones` inside the active write transaction.
/// Used before inserting read/gate traces so an in-flight read can never resurrect purged or hidden IDs/tokens.
pub(crate) fn filter_tombstoned_ids_in_tx(
    tx: &rusqlite::Transaction<'_>,
    ids: &[String],
) -> Result<BTreeSet<String>, KernelError> {
    let mut tombstoned = BTreeSet::new();
    if ids.is_empty() {
        return Ok(tombstoned);
    }
    let mut stmt = tx.prepare("SELECT 1 FROM tombstones WHERE target_id = ?1 LIMIT 1")?;
    for id in ids {
        if stmt
            .query_row(params![id.as_str()], |r| r.get::<_, i64>(0))
            .optional()?
            .is_some()
        {
            tombstoned.insert(id.clone());
        }
    }
    Ok(tombstoned)
}

struct TraceScrubRow {
    trace_id: String,
    op_kind: String,
    emitted_raw: Option<String>,
    cited_opt: Option<i64>,
    cited_raw: Option<String>,
    cand_raw: Option<String>,
    feedback_raw: Option<String>,
}

fn scrub_purged_target_from_traces(
    tx: &rusqlite::Transaction<'_>,
    target_id: &str,
) -> Result<(), KernelError> {
    let like_pat = format!("%{target_id}%");
    let matching: Vec<TraceScrubRow> = {
        let mut stmt = tx.prepare(
            "SELECT trace_id, op_kind, emitted_ids_json, cited, cited_ids_json, candidates_json, feedback
             FROM traces
             WHERE emitted_ids_json LIKE ?1
                OR cited_ids_json LIKE ?1
                OR candidates_json LIKE ?1",
        )?;
        let rows = stmt.query_map(params![like_pat], |r| {
            Ok(TraceScrubRow {
                trace_id: r.get(0)?,
                op_kind: r.get(1)?,
                emitted_raw: r.get(2)?,
                cited_opt: r.get(3)?,
                cited_raw: r.get(4)?,
                cand_raw: r.get(5)?,
                feedback_raw: r.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out
    };

    let mut removed_set = BTreeSet::new();
    removed_set.insert(target_id.to_owned());

    for TraceScrubRow {
        trace_id,
        op_kind,
        emitted_raw,
        cited_opt,
        cited_raw,
        cand_raw,
        feedback_raw,
    } in matching
    {
        // An undecodable list may still hold `target_id`; scrub it to NULL rather than keep it.
        let new_emitted: Option<String> = emitted_raw
            .as_deref()
            .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok())
            .map(|ids| {
                ids.into_iter()
                    .filter(|id| id != target_id)
                    .collect::<Vec<_>>()
            })
            .map(|ids| serde_json::to_string(&ids))
            .transpose()?;

        // Remove purged ID from cited_ids_json; if erasure removed the sole cited evidence, clear
        // `cited = NULL` and `feedback = NULL` so a verdict given strictly for the purged cited
        // Item can never be misattributed to remaining uncited emitted Items (`TRC-02b`).
        let (new_cited_flag, new_cited_json, clear_feedback): (Option<i64>, Option<String>, bool) =
            match cited_raw.as_deref() {
                Some(raw) => {
                    if let Ok(ids) = serde_json::from_str::<Vec<String>>(raw) {
                        let had_target = ids.iter().any(|id| id == target_id);
                        let remaining: Vec<String> =
                            ids.into_iter().filter(|id| id != target_id).collect();
                        if had_target && remaining.is_empty() {
                            (None, None, true)
                        } else {
                            let flag = if !remaining.is_empty() {
                                Some(1)
                            } else {
                                cited_opt
                            };
                            (flag, Some(serde_json::to_string(&remaining)?), false)
                        }
                    } else {
                        (None, None, true)
                    }
                }
                None => (cited_opt, None, false),
            };
        let new_feedback = if clear_feedback { None } else { feedback_raw };

        let new_cand: Option<String> = match cand_raw.as_deref() {
            Some(s) => scrub_candidates_json(&op_kind, s, target_id, &removed_set)?,
            None => None,
        };

        tx.execute(
            "UPDATE traces
             SET emitted_ids_json = ?2,
                 cited = ?3,
                 cited_ids_json = ?4,
                 candidates_json = ?5,
                 feedback = ?6
             WHERE trace_id = ?1",
            params![
                trace_id,
                new_emitted,
                new_cited_flag,
                new_cited_json,
                new_cand,
                new_feedback
            ],
        )?;
    }
    Ok(())
}

fn scrub_candidates_json(
    op_kind: &str,
    raw: &str,
    target_id: &str,
    removed_set: &BTreeSet<String>,
) -> Result<Option<String>, KernelError> {
    match TraceOpKind::parse(op_kind).ok() {
        Some(TraceOpKind::Gate) => {
            if let Ok(mut payload) = serde_json::from_str::<GateCandidatesPayload>(raw) {
                payload.compact_removing_ids(removed_set, true);
                let out = serde_json::to_string(&payload)?;
                if out.contains(target_id) {
                    Ok(None)
                } else {
                    Ok(Some(out))
                }
            } else {
                Ok(None)
            }
        }
        Some(TraceOpKind::Search) => {
            if let Ok(mut payload) = serde_json::from_str::<SearchTracePayload>(raw) {
                payload
                    .candidates
                    .retain(|c| c.id != target_id && c.root_id != target_id);
                let out = serde_json::to_string(&payload)?;
                if out.contains(target_id) {
                    Ok(None)
                } else {
                    Ok(Some(out))
                }
            } else {
                scrub_legacy_candidates_json(raw, target_id)
            }
        }
        Some(TraceOpKind::Slice) => {
            if let Ok(mut payload) = serde_json::from_str::<SliceTracePayload>(raw) {
                payload
                    .candidates
                    .retain(|c| c.id != target_id && c.root_id != target_id);
                let out = serde_json::to_string(&payload)?;
                if out.contains(target_id) {
                    Ok(None)
                } else {
                    Ok(Some(out))
                }
            } else {
                scrub_legacy_candidates_json(raw, target_id)
            }
        }
        Some(TraceOpKind::Resume) => {
            if let Ok(mut payload) = serde_json::from_str::<ResumeTracePayload>(raw) {
                if payload
                    .checkpoint_id
                    .as_ref()
                    .is_some_and(|id| id.as_str() == target_id)
                {
                    payload.checkpoint_id = None;
                }
                payload.emitted_ids.retain(|id| id != target_id);
                let out = serde_json::to_string(&payload)?;
                if out.contains(target_id) {
                    Ok(None)
                } else {
                    Ok(Some(out))
                }
            } else {
                scrub_legacy_candidates_json(raw, target_id)
            }
        }
        Some(TraceOpKind::Verify) => {
            if let Ok(mut payload) = serde_json::from_str::<VerifyTracePayload>(raw) {
                payload.item_ids.retain(|id| id.as_str() != target_id);
                payload.statuses.retain(|id, _| id.as_str() != target_id);
                let out = serde_json::to_string(&payload)?;
                if out.contains(target_id) {
                    Ok(None)
                } else {
                    Ok(Some(out))
                }
            } else {
                scrub_legacy_candidates_json(raw, target_id)
            }
        }
        Some(TraceOpKind::Save) => Ok(None),
        // Metadata-only `{row_count, truncated}`: no IDs to strip; anything else is dropped.
        Some(TraceOpKind::Query) => match serde_json::from_str::<QueryTracePayload>(raw) {
            Ok(payload) => Ok(Some(serde_json::to_string(&payload)?)),
            Err(_) => Ok(None),
        },
        _ => scrub_legacy_candidates_json(raw, target_id),
    }
}

fn scrub_legacy_candidates_json(raw: &str, target_id: &str) -> Result<Option<String>, KernelError> {
    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Ok(None);
    };
    let Some(arr) = val
        .get_mut("candidates")
        .and_then(serde_json::Value::as_array_mut)
    else {
        return Ok(None);
    };
    arr.retain(|entry| {
        entry.get("id").and_then(serde_json::Value::as_str) != Some(target_id)
            && entry.get("root_id").and_then(serde_json::Value::as_str) != Some(target_id)
    });
    let serialized = serde_json::to_string(&val)?;
    if serialized.contains(target_id) {
        Ok(None)
    } else {
        Ok(Some(serialized))
    }
}
