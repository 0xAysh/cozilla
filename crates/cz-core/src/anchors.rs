//! Ground-truth `Anchor` validation, scoped listing, and per-worktree cache ops (`CON-06`, `ANC-01`, `RT-37`).

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::types::Value as SqlValue;
use rusqlite::{Connection, params, params_from_iter};
use serde_json::Value;

use crate::error::KernelError;
use crate::sandbox::{SandboxedReadHandle, TrustedSql};
use crate::sanitize::ensure_meta_depth;
use crate::types::{
    AnchorCacheEntry, AnchorCacheWrite, AnchorId, AnchorInput, AnchorRecord, AnchorStatus, EpochMs,
    ItemId, Sha256Hex, WorkspaceRoot,
};

/// Maximum number of anchors allowed on a single Item (`CON-13`, `ANC-01`).
pub const MAX_ANCHORS_PER_ITEM: usize = 16;
const ANCHOR_VERIFIER_MAX_BYTES: usize = 64;
const ANCHOR_REF_JSON_MAX_BYTES: usize = 4 * 1024;
const MAX_LIST_ANCHORS_ITEM_IDS: usize = 500;
const MAX_ANCHOR_CACHE_BATCH: usize = 1_000;
/// Bind parameters per `IN (...)` batch; `SandboxedReadHandle` caps `SQLITE_LIMIT_VARIABLE_NUMBER` at 64.
const IN_CHUNK: usize = 60;

const SQL_ANCHORS_BY_ITEM_IDS: &str = "\
SELECT i.id, a.id, a.verifier, a.ref_json, a.fingerprint, a.created_at \
FROM scoped_items i \
LEFT JOIN anchors a ON a.item_id = i.id \
WHERE i.id IN (\
  ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,\
  ?21,?22,?23,?24,?25,?26,?27,?28,?29,?30,?31,?32,?33,?34,?35,?36,?37,?38,?39,?40,\
  ?41,?42,?43,?44,?45,?46,?47,?48,?49,?50,?51,?52,?53,?54,?55,?56,?57,?58,?59,?60\
) \
ORDER BY a.created_at ASC, a.id ASC";

/// Cache rows are returned only for anchors whose owning Item is visible in `scoped_items` (`INV-04`).
const SQL_ANCHOR_CACHE_BY_IDS: &str = "\
SELECT c.anchor_id, c.workspace_root, c.status, c.cached_mtime_ms, c.cached_size, \
  c.shifted_ref_json, c.checked_at \
FROM anchor_cache c \
JOIN anchors a ON a.id = c.anchor_id \
JOIN scoped_items i ON i.id = a.item_id \
WHERE c.workspace_root = ?1 \
  AND c.anchor_id IN (\
    ?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,\
    ?22,?23,?24,?25,?26,?27,?28,?29,?30,?31,?32,?33,?34,?35,?36,?37,?38,?39,?40,?41,\
    ?42,?43,?44,?45,?46,?47,?48,?49,?50,?51,?52,?53,?54,?55,?56,?57,?58,?59,?60,?61\
  )";

/// Pre-validated anchor ready for atomic insertion inside `save_item`'s transaction.
pub(crate) struct ValidatedAnchor<'a> {
    pub verifier: &'a str,
    pub ref_json: String,
    pub fingerprint: &'a str,
}

fn validate_ref_object(val: &Value, label: &str) -> Result<String, KernelError> {
    if !val.is_object() {
        return Err(KernelError::InvalidInput(format!(
            "{label} must be a JSON object"
        )));
    }
    ensure_meta_depth(val, label)?;
    let serialized = serde_json::to_string(val)?;
    if serialized.len() > ANCHOR_REF_JSON_MAX_BYTES {
        return Err(KernelError::InvalidInput(format!(
            "{label} exceeds {ANCHOR_REF_JSON_MAX_BYTES} bytes"
        )));
    }
    Ok(serialized)
}

/// Validate all `AnchorInput`s for `save_item` (`ANC-01`, `TNT-03`, `RT-37`).
pub(crate) fn validate_anchor_inputs(
    anchors: &[AnchorInput],
) -> Result<Vec<ValidatedAnchor<'_>>, KernelError> {
    if anchors.len() > MAX_ANCHORS_PER_ITEM {
        return Err(KernelError::InvalidInput(format!(
            "item anchors exceeds {MAX_ANCHORS_PER_ITEM} entries, got {}",
            anchors.len()
        )));
    }
    let mut out = Vec::with_capacity(anchors.len());
    for anchor in anchors {
        if anchor.verifier.is_empty()
            || anchor.verifier.len() > ANCHOR_VERIFIER_MAX_BYTES
            || !anchor
                .verifier
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(KernelError::InvalidInput(format!(
                "anchor verifier must be 1..={ANCHOR_VERIFIER_MAX_BYTES} ASCII [a-z0-9_]: '{}'",
                anchor.verifier
            )));
        }
        let ref_json = validate_ref_object(&anchor.ref_json, "anchor ref_json")?;
        let fingerprint = anchor.fingerprint.as_ref().map_or("", Sha256Hex::as_str);
        out.push(ValidatedAnchor {
            verifier: &anchor.verifier,
            ref_json,
            fingerprint,
        });
    }
    Ok(out)
}

/// Validate `list_anchors_for_items` input count before opening the read handle.
pub(crate) fn validate_list_anchors_count(len: usize) -> Result<(), KernelError> {
    if len > MAX_LIST_ANCHORS_ITEM_IDS {
        return Err(KernelError::InvalidInput(format!(
            "list_anchors_for_items accepts at most {MAX_LIST_ANCHORS_ITEM_IDS} item ids, got {len}"
        )));
    }
    Ok(())
}

/// List persisted anchors for the visible subset of `item_ids` on an already-scoped `SandboxedReadHandle`.
///
/// Every visible Item gets an entry (empty for unanchored Items); invisible and nonexistent IDs are
/// omitted identically.
pub(crate) fn list_anchors_for_items(
    handle: &SandboxedReadHandle,
    item_ids: &[ItemId],
) -> Result<BTreeMap<ItemId, Vec<AnchorRecord>>, KernelError> {
    if item_ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let unique: Vec<&ItemId> = item_ids
        .iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let mut grouped: BTreeMap<ItemId, Vec<AnchorRecord>> = BTreeMap::new();
    handle.read_snapshot(|| {
        for chunk in unique.chunks(IN_CHUNK) {
            let mut stmt = handle.prepare_trusted(TrustedSql(SQL_ANCHORS_BY_ITEM_IDS))?;
            let binds: Vec<SqlValue> = (0..IN_CHUNK)
                .map(|slot| {
                    chunk
                        .get(slot)
                        .map_or(SqlValue::Null, |id| SqlValue::Text(id.as_str().to_owned()))
                })
                .collect();
            let rows = stmt.query_map(params_from_iter(binds.iter()), row_to_anchor_record)?;
            for row in rows {
                let (item_id, rec) = row??;
                let anchors = grouped.entry(item_id).or_default();
                if let Some(rec) = rec {
                    anchors.push(rec);
                }
            }
        }
        Ok(())
    })?;

    Ok(grouped)
}

/// Validate `read_anchor_cache` input count.
pub(crate) fn validate_cache_read_count(len: usize) -> Result<(), KernelError> {
    if len > MAX_ANCHOR_CACHE_BATCH {
        return Err(KernelError::InvalidInput(format!(
            "read_anchor_cache accepts at most {MAX_ANCHOR_CACHE_BATCH} anchor ids, got {len}"
        )));
    }
    Ok(())
}

/// Read cached freshness entries for `anchor_ids` in `root` on an already-scoped `SandboxedReadHandle`,
/// omitting rows whose owning Item is invisible to the caller.
pub(crate) fn read_anchor_cache(
    handle: &SandboxedReadHandle,
    anchor_ids: &[AnchorId],
    root: &WorkspaceRoot,
) -> Result<BTreeMap<AnchorId, AnchorCacheEntry>, KernelError> {
    if anchor_ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let unique: Vec<&AnchorId> = anchor_ids
        .iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let mut out: BTreeMap<AnchorId, AnchorCacheEntry> = BTreeMap::new();
    handle.read_snapshot(|| {
        for chunk in unique.chunks(IN_CHUNK) {
            let mut stmt = handle.prepare_trusted(TrustedSql(SQL_ANCHOR_CACHE_BY_IDS))?;
            let mut binds: Vec<SqlValue> = Vec::with_capacity(1 + IN_CHUNK);
            binds.push(SqlValue::Text(root.as_str().to_owned()));
            for slot in 0..IN_CHUNK {
                binds.push(
                    chunk
                        .get(slot)
                        .map_or(SqlValue::Null, |id| SqlValue::Text(id.as_str().to_owned())),
                );
            }
            let rows = stmt.query_map(params_from_iter(binds.iter()), row_to_cache_entry)?;
            for row in rows {
                let entry = row??;
                out.insert(entry.anchor_id.clone(), entry);
            }
        }
        Ok(())
    })?;

    Ok(out)
}

pub(crate) struct ValidatedCacheWrite<'a> {
    anchor_id: &'a str,
    workspace_root: &'a str,
    status: &'static str,
    cached_mtime_ms: Option<i64>,
    cached_size: Option<i64>,
    shifted_ref_json: Option<String>,
    checked_at: i64,
}

/// Validate cache write entries before taking the SQLite writer lock.
pub(crate) fn upsert_anchor_cache_validate(
    entries: &[AnchorCacheWrite],
) -> Result<Vec<ValidatedCacheWrite<'_>>, KernelError> {
    if entries.len() > MAX_ANCHOR_CACHE_BATCH {
        return Err(KernelError::InvalidInput(format!(
            "upsert_anchor_cache accepts at most {MAX_ANCHOR_CACHE_BATCH} entries, got {}",
            entries.len()
        )));
    }
    let mut validated = Vec::with_capacity(entries.len());
    for entry in entries {
        let cached_size = match entry.cached_size {
            Some(sz) => Some(i64::try_from(sz).map_err(|_| {
                KernelError::InvalidInput("anchor_cache cached_size exceeds i64::MAX".to_owned())
            })?),
            None => None,
        };
        let shifted_ref_json = match &entry.shifted_ref_json {
            Some(val) => Some(validate_ref_object(val, "anchor shifted_ref_json")?),
            None => None,
        };
        validated.push(ValidatedCacheWrite {
            anchor_id: entry.anchor_id.as_str(),
            workspace_root: entry.workspace_root.as_str(),
            status: entry.status.as_str(),
            cached_mtime_ms: entry.cached_mtime_ms.map(|m| m.0),
            cached_size,
            shifted_ref_json,
            checked_at: entry.checked_at.0,
        });
    }
    Ok(validated)
}

/// Atomically upsert validated per-worktree anchor cache entries, silently skipping purged anchors.
pub(crate) fn upsert_anchor_cache_in_conn(
    conn: &mut Connection,
    entries: &[ValidatedCacheWrite<'_>],
) -> Result<(), KernelError> {
    if entries.is_empty() {
        return Ok(());
    }
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO anchor_cache(
               anchor_id, workspace_root, status, cached_mtime_ms, cached_size,
               shifted_ref_json, checked_at
             )
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7
             WHERE EXISTS (SELECT 1 FROM anchors WHERE id = ?1)
             ON CONFLICT(anchor_id, workspace_root) DO UPDATE SET
               status = excluded.status,
               cached_mtime_ms = excluded.cached_mtime_ms,
               cached_size = excluded.cached_size,
               shifted_ref_json = excluded.shifted_ref_json,
               checked_at = excluded.checked_at",
        )?;
        for entry in entries {
            stmt.execute(params![
                entry.anchor_id,
                entry.workspace_root,
                entry.status,
                entry.cached_mtime_ms,
                entry.cached_size,
                entry.shifted_ref_json.as_deref(),
                entry.checked_at,
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}

/// Map one `scoped_items LEFT JOIN anchors` row to `(item_id, anchor)`; `anchor` is `None` for
/// an unanchored Item.
fn row_to_anchor_record(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<(ItemId, Option<AnchorRecord>), KernelError>> {
    let item_id_raw: String = row.get(0)?;
    let id_raw: Option<String> = row.get(1)?;
    let verifier: Option<String> = row.get(2)?;
    let ref_json_raw: Option<String> = row.get(3)?;
    let fp_raw: Option<String> = row.get(4)?;
    let created_at: Option<i64> = row.get(5)?;

    Ok((|| {
        let item_id = ItemId::parse(item_id_raw)?;
        let (Some(id_raw), Some(verifier), Some(ref_json_raw), Some(fp_raw), Some(created_at)) =
            (id_raw, verifier, ref_json_raw, fp_raw, created_at)
        else {
            return Ok((item_id, None));
        };
        let fingerprint = if fp_raw.is_empty() {
            None
        } else {
            Some(Sha256Hex::parse(fp_raw)?)
        };
        let record = AnchorRecord {
            id: AnchorId::parse(id_raw)?,
            item_id: item_id.clone(),
            verifier,
            ref_json: serde_json::from_str(&ref_json_raw)?,
            fingerprint,
            created_at: EpochMs(created_at),
        };
        Ok((item_id, Some(record)))
    })())
}

fn row_to_cache_entry(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<AnchorCacheEntry, KernelError>> {
    let anchor_id_raw: String = row.get(0)?;
    let ws_raw: String = row.get(1)?;
    let status_raw: String = row.get(2)?;
    let cached_mtime_ms: Option<i64> = row.get(3)?;
    let cached_size_raw: Option<i64> = row.get(4)?;
    let shifted_raw: Option<String> = row.get(5)?;
    let checked_at: i64 = row.get(6)?;

    Ok((|| {
        let cached_size = match cached_size_raw {
            Some(v) => Some(u64::try_from(v).map_err(|_| {
                KernelError::Storage(format!("negative anchor_cache cached_size: {v}"))
            })?),
            None => None,
        };
        let shifted_ref_json = shifted_raw
            .as_deref()
            .map(serde_json::from_str::<Value>)
            .transpose()?;
        Ok(AnchorCacheEntry {
            anchor_id: AnchorId::parse(anchor_id_raw)?,
            workspace_root: WorkspaceRoot::parse(ws_raw)?,
            status: AnchorStatus::parse_db(&status_raw)?,
            cached_mtime_ms: cached_mtime_ms.map(EpochMs),
            cached_size,
            shifted_ref_json,
            checked_at: EpochMs(checked_at),
        })
    })())
}
