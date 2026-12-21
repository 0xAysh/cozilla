//! Scoped diff report (`Kernel::diff`, `CON-06`, `CON-11`).

use rusqlite::params;
use serde_json::Value;

use crate::error::KernelError;
use crate::sandbox::{SandboxedReadHandle, TrustedSql};
use crate::types::{
    AuthorId, ChannelName, DiffReport, EpochMs, EventId, EventRecord, ForgetMode, ItemId,
    ItemRecord, ItemStatus, LamportTs, ScopeId, SessionId, TombstoneRecord, TombstoneTarget,
    TrustTier,
};
use crate::verify_invariant;

/// Shared 17-column projection for `scoped_events` reads (`diff.rs` + `slice.rs`).
macro_rules! scoped_events_sql {
    ($tail:expr) => {
        concat!(
            "SELECT id, scope_id, lamport_ts, root_id, author_id, session_id, channel, \
                    external_ref, trust_tier, kind, entities, title, body, raw, meta_json, \
                    event_time, ingested_at \
             FROM scoped_events ",
            $tail
        )
    };
}
pub(crate) use scoped_events_sql;

/// Read all visible items, events, and tombstones changed at or after `since_ms` (`CON-06`).
pub(crate) fn compute_diff(
    handle: &SandboxedReadHandle,
    since_ms: EpochMs,
) -> Result<DiffReport, KernelError> {
    let mut items = Vec::new();
    {
        let mut stmt = handle.prepare_trusted(TrustedSql(
            "SELECT id, scope_id, kind, pinned, status, trust_tier, root_id,
                    title, body, tags, supersedes_id, corrects_id, source_ids,
                    meta_json, updated_at, valid_from, valid_to
             FROM scoped_items
             WHERE updated_at >= ?1
             ORDER BY scope_depth ASC, updated_at DESC, id ASC",
        ))?;
        let rows = stmt.query_map(params![since_ms.0], row_to_item_record)?;
        for row in rows {
            let item = row??;
            verify_invariant!(
                item.trust_tier != TrustTier::Tainted
                    && item.status == crate::types::ItemStatus::Active,
                "diff must never emit tainted or non-active items"
            );
            items.push(item);
        }
    }

    let mut events = Vec::new();
    {
        let mut stmt = handle.prepare_trusted(TrustedSql(scoped_events_sql!(
            "WHERE ingested_at >= ?1 ORDER BY lamport_ts ASC"
        )))?;
        let rows = stmt.query_map(params![since_ms.0], row_to_event_record)?;
        for row in rows {
            let ev = row??;
            verify_invariant!(
                ev.trust_tier != TrustTier::Tainted,
                "diff must never emit tainted events"
            );
            events.push(ev);
        }
    }

    let mut tombstones = Vec::new();
    {
        let mut stmt = handle.prepare_trusted(TrustedSql(
            "SELECT t.target_id, t.deleted_at, t.reason
             FROM tombstones t
             WHERE t.deleted_at >= ?1
               AND (
                 EXISTS (SELECT 1 FROM items i JOIN _ctx_scopes s ON s.scope_id = i.scope_id WHERE i.id = t.target_id)
                 OR EXISTS (SELECT 1 FROM events e JOIN _ctx_scopes s ON s.scope_id = e.scope_id WHERE e.id = t.target_id)
               )
             ORDER BY t.deleted_at DESC, t.target_id ASC",
        ))?;
        let rows = stmt.query_map(params![since_ms.0], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (target_id, deleted_at, reason) = row?;
            tombstones.push(TombstoneRecord {
                target_id: TombstoneTarget::parse(&target_id)?,
                mode: ForgetMode::Hide,
                deleted_at: EpochMs(deleted_at),
                reason,
                purge_audit_event_id: None,
            });
        }
    }

    Ok(DiffReport {
        since_ms,
        items,
        events,
        tombstones,
    })
}

pub(crate) fn row_to_event_record(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<EventRecord, KernelError>> {
    let id_raw: String = row.get(0)?;
    let scope_raw: String = row.get(1)?;
    let lamport_i: i64 = row.get(2)?;
    let root_id: String = row.get(3)?;
    let author_raw: String = row.get(4)?;
    let session_raw: Option<String> = row.get(5)?;
    let channel_raw: String = row.get(6)?;
    let external_ref: Option<String> = row.get(7)?;
    let trust_raw: String = row.get(8)?;
    let kind: String = row.get(9)?;
    let entities: String = row.get(10)?;
    let title: String = row.get(11)?;
    let body: String = row.get(12)?;
    let raw: String = row.get(13)?;
    let meta_raw: String = row.get(14)?;
    let event_time: i64 = row.get(15)?;
    let ingested_at: i64 = row.get(16)?;

    Ok((|| {
        // Undecodable stored meta degrades to `null` rather than failing the whole read (`CON-13`).
        let meta: Value = serde_json::from_str(&meta_raw).unwrap_or(Value::Null);
        let lamport = LamportTs::new_event(u64::try_from(lamport_i).unwrap_or(0))?;
        Ok(EventRecord {
            id: EventId::parse(id_raw)?,
            scope_id: ScopeId::parse(scope_raw)?,
            lamport_ts: lamport,
            root_id,
            author_id: AuthorId::parse_stored(author_raw)?,
            session_id: session_raw.map(SessionId::parse_stored).transpose()?,
            channel: ChannelName::parse(channel_raw)?,
            external_ref,
            trust_tier: TrustTier::parse_db(&trust_raw)?,
            kind,
            entities,
            title,
            body,
            raw,
            meta,
            event_time: EpochMs(event_time),
            ingested_at: EpochMs(ingested_at),
        })
    })())
}

/// Decode one `items` row projected as `id, scope_id, kind, pinned, status, trust_tier, root_id,
/// title, body, tags, supersedes_id, corrects_id, source_ids, meta_json, updated_at, valid_from,
/// valid_to` (columns `0..=16`). Undecodable `meta_json` (e.g. deeper than serde_json's recursion limit,
/// written by a store older than the ingress depth bound) degrades to `Value::Null` rather than
/// failing the read: one bad row must not make a whole scope's Zone 1 uncompilable. Callers that
/// rewrite `meta` (`approve_item`) normalize a non-object back to `{}`.
pub(crate) fn row_to_item_record(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<ItemRecord, KernelError>> {
    let id_raw: String = row.get(0)?;
    let scope_raw: String = row.get(1)?;
    let kind: String = row.get(2)?;
    let pinned_int: i64 = row.get(3)?;
    let status_raw: String = row.get(4)?;
    let trust_raw: String = row.get(5)?;
    let root_id: String = row.get(6)?;
    let title: String = row.get(7)?;
    let body: String = row.get(8)?;
    let tags: String = row.get(9)?;
    let supersedes_raw: Option<String> = row.get(10)?;
    let corrects_raw: Option<String> = row.get(11)?;
    let source_ids_raw: String = row.get(12)?;
    let meta_raw: String = row.get(13)?;
    let updated_at: i64 = row.get(14)?;
    let valid_from: Option<i64> = row.get(15)?;
    let valid_to: Option<i64> = row.get(16)?;

    Ok((|| {
        let source_ids: Vec<String> = serde_json::from_str(&source_ids_raw)?;
        let meta: Value = serde_json::from_str(&meta_raw).unwrap_or(Value::Null);
        Ok(ItemRecord {
            id: ItemId::parse(id_raw)?,
            scope_id: ScopeId::parse(scope_raw)?,
            kind,
            pinned: pinned_int != 0,
            status: ItemStatus::parse_db(&status_raw)?,
            trust_tier: TrustTier::parse_db(&trust_raw)?,
            root_id,
            title,
            body,
            tags,
            supersedes_id: supersedes_raw.map(ItemId::parse).transpose()?,
            corrects_id: corrects_raw.map(ItemId::parse).transpose()?,
            source_ids,
            meta,
            updated_at: EpochMs(updated_at),
            valid_from: valid_from.map(EpochMs),
            valid_to: valid_to.map(EpochMs),
        })
    })())
}
