//! Durable mutation cursor for local sidecars (`STO-10`).

use std::collections::BTreeSet;

use rusqlite::{Transaction, params};

use crate::Kernel;
use crate::error::KernelError;
use crate::sandbox::{ItemTemporalFilter, SandboxedReadHandle, TrustedSql};
use crate::seams::{Clock, Entropy, WorkspaceFs};
use crate::types::{
    ChangeLogEntry, ChangeOp, ChangeTargetKind, EpochMs, EventId, IndexableRecord, ItemId, ScopeId,
};

const MAX_CHANGE_BATCH: usize = 500;
const INDEX_READ_CHUNK: usize = 60;

// The bound JSON array supplies ordered IDs with one SQLite variable per chunk.
const SQL_INDEX_RECORDS: &str = "WITH requested AS (SELECT key, value FROM json_each(?1))
     SELECT e.id, 'event', e.scope_id, e.kind,
            e.title || char(10) || e.body || char(10) || e.entities, e.event_time, r.key AS position
     FROM requested r JOIN events e ON e.id = r.value
     WHERE e.trust_tier != 'tainted'
       AND NOT EXISTS (SELECT 1 FROM tombstones WHERE target_id = e.id)
     UNION ALL
     SELECT i.id, 'item', i.scope_id, i.kind,
            i.title || char(10) || i.body || char(10) || i.tags, i.updated_at, r.key AS position
     FROM requested r JOIN items i ON i.id = r.value
     WHERE i.trust_tier != 'tainted' AND i.status = 'active'
       AND NOT EXISTS (SELECT 1 FROM tombstones WHERE target_id = i.id)
     ORDER BY position ASC";

impl ChangeTargetKind {
    fn as_sql(self) -> &'static str {
        match self {
            Self::Event => "event",
            Self::Item => "item",
        }
    }

    fn parse_db(value: &str) -> Result<Self, KernelError> {
        match value {
            "event" => Ok(Self::Event),
            "item" => Ok(Self::Item),
            _ => Err(KernelError::Storage(
                "invalid change_log.target_kind".to_owned(),
            )),
        }
    }
}

impl ChangeOp {
    fn as_sql(self) -> &'static str {
        match self {
            Self::Upsert => "upsert",
            Self::Tombstone => "tombstone",
            Self::Purge => "purge",
            Self::Quarantine => "quarantine",
            Self::Retire => "retire",
        }
    }

    fn parse_db(value: &str) -> Result<Self, KernelError> {
        match value {
            "upsert" => Ok(Self::Upsert),
            "tombstone" => Ok(Self::Tombstone),
            "purge" => Ok(Self::Purge),
            "quarantine" => Ok(Self::Quarantine),
            "retire" => Ok(Self::Retire),
            _ => Err(KernelError::Storage("invalid change_log.op".to_owned())),
        }
    }
}

pub(crate) fn append(
    tx: &Transaction<'_>,
    target_kind: ChangeTargetKind,
    target_id: &str,
    scope_id: &str,
    op: ChangeOp,
    now_ms: EpochMs,
) -> Result<(), KernelError> {
    tx.execute(
        "INSERT INTO change_log(target_kind, target_id, scope_id, op, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            target_kind.as_sql(),
            target_id,
            scope_id,
            op.as_sql(),
            now_ms.0
        ],
    )?;
    Ok(())
}

impl<C: Clock, F: WorkspaceFs, E: Entropy> Kernel<C, F, E> {
    /// Read a metadata-only cursor page on a read-only connection.
    ///
    /// Returns at most `limit` changes in ascending sequence order, strictly after `after_seq`.
    /// Limits outside `1..=500` return `KernelError::InvalidInput`. This Scope-agnostic
    /// interface is for local sidecars.
    pub fn read_change_log(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<ChangeLogEntry>, KernelError> {
        if !(1..=MAX_CHANGE_BATCH).contains(&limit) {
            return Err(KernelError::InvalidInput(format!(
                "read_change_log limit must be 1..={MAX_CHANGE_BATCH}, got {limit}"
            )));
        }
        let Ok(after_seq) = i64::try_from(after_seq) else {
            // SQLite cannot store sequence numbers beyond its signed integer range.
            return Ok(Vec::new());
        };

        let handle = self.open_sidecar_read()?;
        let mut stmt = handle.prepare_trusted(TrustedSql(
            "SELECT seq, target_kind, target_id, scope_id, op, updated_at
             FROM change_log WHERE seq > ?1 ORDER BY seq ASC LIMIT ?2",
        ))?;
        let mut rows = stmt.query(params![after_seq, limit as i64])?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next()? {
            entries.push(ChangeLogEntry {
                seq: u64::try_from(row.get::<_, i64>(0)?)
                    .map_err(|_| KernelError::Storage("invalid change_log.seq".to_owned()))?,
                target_kind: ChangeTargetKind::parse_db(&row.get::<_, String>(1)?)?,
                target_id: row.get(2)?,
                scope_id: parse_scope(row.get(3)?, "change_log")?,
                op: ChangeOp::parse_db(&row.get::<_, String>(4)?)?,
                updated_at: EpochMs(row.get(5)?),
            });
        }
        Ok(entries)
    }

    /// Fetch whole, untainted records for the local sidecar in one read snapshot.
    ///
    /// Accepts at most 500 IDs, returning eligible records in deduplicated input order.
    /// Malformed, absent, tainted, tombstoned, and inactive records are all omitted.
    /// This Scope-agnostic interface is for indexing. Any candidate the sidecar returns
    /// to search must still pass query-time Scope and visibility revalidation through
    /// the active `SandboxedReadHandle`.
    pub fn read_untainted_index_records(
        &self,
        ids: &[String],
    ) -> Result<Vec<IndexableRecord>, KernelError> {
        if ids.len() > MAX_CHANGE_BATCH {
            return Err(KernelError::InvalidInput(format!(
                "read_untainted_index_records accepts at most {MAX_CHANGE_BATCH} IDs, got {}",
                ids.len()
            )));
        }

        let mut seen = BTreeSet::new();
        let ordered: Vec<_> = ids
            .iter()
            .map(String::as_str)
            .filter(|&id| EventId::parse(id).is_ok() || ItemId::parse(id).is_ok())
            .filter(|&id| seen.insert(id))
            .collect();
        if ordered.is_empty() {
            return Ok(Vec::new());
        }

        let handle = self.open_sidecar_read()?;
        handle.read_snapshot(|| {
            let mut stmt = handle.prepare_trusted(TrustedSql(SQL_INDEX_RECORDS))?;
            let mut records = Vec::new();
            for chunk in ordered.chunks(INDEX_READ_CHUNK) {
                let mut rows = stmt.query([serde_json::to_string(chunk)?])?;
                while let Some(row) = rows.next()? {
                    records.push(IndexableRecord {
                        id: row.get(0)?,
                        target_kind: ChangeTargetKind::parse_db(&row.get::<_, String>(1)?)?,
                        scope_id: parse_scope(row.get(2)?, "index record")?,
                        kind: row.get(3)?,
                        text: row.get(4)?,
                        updated_at: EpochMs(row.get(5)?),
                    });
                }
            }
            Ok(records)
        })
    }

    /// Highest committed `change_log.seq`, or `0` for an empty log, on a read-only connection
    /// (`STO-10`). Sidecars compare it with their watermark to detect pending changes.
    ///
    /// # Errors
    ///
    /// Storage errors only.
    pub fn latest_change_seq(&self) -> Result<u64, KernelError> {
        let handle = self.open_sidecar_read()?;
        let mut stmt =
            handle.prepare_trusted(TrustedSql("SELECT COALESCE(MAX(seq), 0) FROM change_log"))?;
        let seq: i64 = stmt.query_row([], |r| r.get(0))?;
        u64::try_from(seq).map_err(|_| KernelError::Storage("invalid change_log.seq".to_owned()))
    }

    fn open_sidecar_read(&self) -> Result<SandboxedReadHandle, KernelError> {
        // These fixed sidecar queries are Scope-agnostic. Empty TEMP views provide no scoped reads,
        // so the temporal filter of the (empty) Item view is immaterial.
        SandboxedReadHandle::open(
            &self.config().db_path,
            &[],
            ItemTemporalFilter::IncludeHistorical,
            self.config().busy_timeout_ms,
            self.entropy(),
        )
    }
}

fn parse_scope(raw: String, table: &str) -> Result<ScopeId, KernelError> {
    ScopeId::parse(raw).map_err(|_| KernelError::Storage(format!("invalid {table}.scope_id")))
}
