//! Durable sidecar cursor and whole-record indexing contracts (`STO-10`, `SRC-05`).

use serde::{Deserialize, Serialize};

use super::{EpochMs, ScopeId};

/// Kind of record addressed by the sidecar cursor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeTargetKind {
    /// An L2 Event.
    Event,
    /// An L0 or L1 Item.
    Item,
}

/// Operation recorded by the sidecar cursor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeOp {
    /// The sidecar can fetch and index the current record if eligible.
    Upsert,
    /// The record was hidden by a Tombstone.
    Tombstone,
    /// The record's payload was purged.
    Purge,
    /// The Item was quarantined.
    Quarantine,
    /// The Item was retired.
    Retire,
}

/// Metadata for one committed change, ordered by its durable sequence number.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeLogEntry {
    /// Monotonic sequence number used for cursor paging.
    pub seq: u64,
    /// Kind of record addressed by this change.
    pub target_kind: ChangeTargetKind,
    /// Event or Item identifier.
    pub target_id: String,
    /// Scope of the changed record.
    pub scope_id: ScopeId,
    /// Operation applied to the record.
    pub op: ChangeOp,
    /// Kernel clock time at the mutation or migration, in epoch milliseconds.
    pub updated_at: EpochMs,
}

/// One whole Event or Item eligible for the local sidecar index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexableRecord {
    /// Event or Item identifier.
    pub id: String,
    /// Kind of record addressed by this identifier.
    pub target_kind: ChangeTargetKind,
    /// Scope of the record.
    pub scope_id: ScopeId,
    /// The stored Event or Item kind.
    pub kind: String,
    /// Title, body, and Item tags or Event entities, separated by newlines.
    pub text: String,
    /// The Item's update time or the Event's event time, in epoch milliseconds.
    pub updated_at: EpochMs,
}
