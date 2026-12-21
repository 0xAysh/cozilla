//! Stored-record shapes and read models returned by the Kernel.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::context::{ForgetMode, TombstoneTarget, TrustTier};
use super::ids::{
    AnchorId, AuthorId, ChannelName, EpochMs, EventId, ItemId, LamportTs, ResourceKey, ScopeId,
    SessionId, Sha256Hex, TraceId, WorkspaceRoot,
};
use crate::error::KernelError;

/// Item lifecycle status (`OPEN-03`: freshness is read-time only, never stored here).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemStatus {
    /// Active and eligible for scoped reads.
    Active,
    /// Held out of every agent read pending human review.
    Quarantined,
    /// Retired (e.g., forgotten active item or echo copy retired by quarantine).
    Retired,
}

impl ItemStatus {
    /// SQLite text representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Quarantined => "quarantined",
            Self::Retired => "retired",
        }
    }

    /// Parse from SQLite text representation.
    pub fn parse_db(s: &str) -> Result<Self, KernelError> {
        match s {
            "active" => Ok(Self::Active),
            "quarantined" => Ok(Self::Quarantined),
            "retired" => Ok(Self::Retired),
            other => Err(KernelError::Storage(format!(
                "unknown item status: {other}"
            ))),
        }
    }
}

/// Read-time per-worktree Anchor freshness status (`OPEN-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnchorStatus {
    /// Matches live ground truth on disk.
    Current,
    /// File exists but anchored lines/section changed.
    Drifted,
    /// Referenced file no longer exists on disk.
    Missing,
    /// Could not verify (secret path, oversized, invalid path, unknown verifier, or no workspace root).
    Unknown,
}

impl AnchorStatus {
    /// SQLite text representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Drifted => "drifted",
            Self::Missing => "missing",
            Self::Unknown => "unknown",
        }
    }

    /// Parse from SQLite text representation.
    pub(crate) fn parse_db(s: &str) -> Result<Self, KernelError> {
        match s {
            "current" => Ok(Self::Current),
            "drifted" => Ok(Self::Drifted),
            "missing" => Ok(Self::Missing),
            "unknown" => Ok(Self::Unknown),
            other => Err(KernelError::Storage(format!(
                "unknown anchor status: {other}"
            ))),
        }
    }
}

/// Persisted ground-truth `Anchor` record (`CON-02`, `ANC-01`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorRecord {
    /// Anchor identifier (`an_<ULID>`).
    pub id: AnchorId,
    /// Owning Item identifier.
    pub item_id: ItemId,
    /// Verifier name (`1..=64` ASCII `[a-z0-9_]`).
    pub verifier: String,
    /// Verifier reference JSON object (`<= 4 KiB` serialized).
    pub ref_json: Value,
    /// Optional 64-char lowercase SHA-256 hex digest (`None` when unhashed, e.g. `file_exists`).
    pub fingerprint: Option<Sha256Hex>,
    /// Creation timestamp in epoch ms.
    pub created_at: EpochMs,
}

/// Persisted per-worktree `Anchor` freshness cache entry (`CON-02`, `ANC-03`, `OPEN-03`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorCacheEntry {
    /// Cached Anchor identifier.
    pub anchor_id: AnchorId,
    /// Canonical worktree root this cache entry applies to.
    pub workspace_root: WorkspaceRoot,
    /// Last verified freshness status.
    pub status: AnchorStatus,
    /// File modification time observed at verification (`None` if missing or unstatable).
    pub cached_mtime_ms: Option<EpochMs>,
    /// File size in bytes observed at verification (`None` if missing or unstatable).
    pub cached_size: Option<u64>,
    /// Relocated verifier reference JSON object when line-shift relocation succeeded.
    pub shifted_ref_json: Option<Value>,
    /// Timestamp when verification completed.
    pub checked_at: EpochMs,
}

/// Persisted Scope metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeRecord {
    /// Scope identifier.
    pub id: ScopeId,
    /// Parent Scope identifier, if any.
    pub parent_id: Option<ScopeId>,
    /// Ephemeral flag.
    pub ephemeral: bool,
    /// Protected flag.
    pub protected: bool,
    /// Creation time in epoch ms.
    pub created_at: EpochMs,
}

/// Persisted L0/L1 `Item` record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemRecord {
    /// Item identifier.
    pub id: ItemId,
    /// Owning scope.
    pub scope_id: ScopeId,
    /// Open string item kind.
    pub kind: String,
    /// True if pinned in L0.
    pub pinned: bool,
    /// Lifecycle status.
    pub status: ItemStatus,
    /// Provenance trust tier.
    pub trust_tier: TrustTier,
    /// Origin Root identifier.
    pub root_id: String,
    /// Sanitized title.
    pub title: String,
    /// Sanitized body.
    pub body: String,
    /// Sanitized tags.
    pub tags: String,
    /// Superseded predecessor, if any.
    pub supersedes_id: Option<ItemId>,
    /// Corrected predecessor, if any.
    pub corrects_id: Option<ItemId>,
    /// Provenance source IDs.
    pub source_ids: Vec<String>,
    /// Metadata JSON object.
    pub meta: Value,
    /// Last update timestamp in epoch ms.
    pub updated_at: EpochMs,
    /// Inclusive start of the Bi-Temporal validity window (`STO-11`); omitted from JSON when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<EpochMs>,
    /// Exclusive end of the Bi-Temporal validity window (`STO-11`); omitted from JSON when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_to: Option<EpochMs>,
}

/// Near-duplicate active item surfaced by `save_item` (`TNT-04`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SimilarItemHit {
    /// Matching active item ID.
    pub item_id: ItemId,
    /// Owning scope.
    pub scope_id: ScopeId,
    /// Item kind.
    pub kind: String,
    /// Item title.
    pub title: String,
}

/// Persisted Tombstone record (`STO-09`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TombstoneRecord {
    /// Tombstoned `EventId` or `ItemId`.
    pub target_id: TombstoneTarget,
    /// Erasure mode applied.
    pub mode: ForgetMode,
    /// Deletion timestamp.
    pub deleted_at: EpochMs,
    /// Reason string.
    pub reason: String,
    /// Audit `EventId` emitted when `mode == ForgetMode::Purge`.
    pub purge_audit_event_id: Option<EventId>,
}

/// Read-only preview of a forget target for `CLI-02` dry-run inspection (`mem forget <id>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgetTargetPreview {
    /// Target `EventId` or `ItemId`.
    pub target_id: TombstoneTarget,
    /// Scope owning the target record.
    pub scope_id: ScopeId,
    /// Record kind, withheld for hidden records.
    pub kind: String,
    /// Record title, withheld for hidden records.
    pub title: String,
    /// Lifecycle status (`Some` for items, `None` for events).
    pub status: Option<ItemStatus>,
    /// Pin state (`Some` for items, `None` for events).
    pub pinned: Option<bool>,
    /// Trust tier (`trusted`, `provisional`, `tainted`).
    pub trust_tier: TrustTier,
    /// Whether a tombstone already exists for this target.
    pub already_tombstoned: bool,
}

/// Persisted L2 Event record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventRecord {
    /// Event identifier.
    pub id: EventId,
    /// Owning scope.
    pub scope_id: ScopeId,
    /// Strictly increasing Lamport sequence number.
    pub lamport_ts: LamportTs,
    /// Origin Root identifier.
    pub root_id: String,
    /// Author ID.
    pub author_id: AuthorId,
    /// Session ID, if bound.
    pub session_id: Option<SessionId>,
    /// Channel name.
    pub channel: ChannelName,
    /// External idempotency reference, if any.
    pub external_ref: Option<String>,
    /// Derived trust tier.
    pub trust_tier: TrustTier,
    /// Event kind.
    pub kind: String,
    /// Entities slot.
    pub entities: String,
    /// Title slot.
    pub title: String,
    /// Body slot.
    pub body: String,
    /// Raw slot.
    pub raw: String,
    /// Metadata JSON object.
    pub meta: Value,
    /// Event occurrence time.
    pub event_time: EpochMs,
    /// Kernel ingestion time.
    pub ingested_at: EpochMs,
}

/// Durable per-session runtime state (`CON-02`, `TNT-02`, `ZON-02`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionState {
    /// Session identifier.
    pub session_id: SessionId,
    /// Primary scope associated with the session.
    pub scope_id: ScopeId,
    /// Author associated with the session.
    pub author_id: AuthorId,
    /// Monotonic session taint watermark.
    pub tainted: bool,
    /// Reason taint was set, if any.
    pub taint_reason: Option<String>,
    /// Timestamp taint was set, if any.
    pub tainted_at: Option<EpochMs>,
    /// Last watchlist cursor lamport timestamp.
    pub last_watch_lamport_ts: LamportTs,
    /// Watched resources (up to 256).
    pub watched_resources: Vec<ResourceKey>,
    /// Full SHA-256 hex of compiled Zone 1 TOC.
    pub zone1_hash: Option<Sha256Hex>,
    /// Timestamp when Zone 1 was last compiled.
    pub zone1_compiled_at: Option<EpochMs>,
    /// Exact pinned item IDs rendered in the current Zone 1 TOC (`ZON-02`).
    pub zone1_pinned_ids: Vec<ItemId>,
    /// SHA-256 hex of the resolved scope chain for the current Zone 1 (`ZON-02`).
    pub scope_chain_hash: Option<Sha256Hex>,
    /// Timestamp of the last `run_gate` turn (`ZON-02`).
    pub last_turn_at: Option<EpochMs>,
    /// Last update timestamp.
    pub updated_at: EpochMs,
}

/// Per-session turn trace ledger entry (`CON-02`, Sidecar 5 `session_turns`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTurn {
    /// Session identifier.
    pub session_id: SessionId,
    /// Opaque turn identifier.
    pub turn_id: String,
    /// Ordered deduplicated trace IDs recorded during this turn (Gate + mid-turn reads).
    pub trace_ids: Vec<TraceId>,
    /// Optional opaque harness cursor metadata (e.g. transcript path + byte offset).
    pub cursor: Option<Value>,
    /// Whether this turn has already been finalized.
    pub finalized: bool,
    /// Last update timestamp in epoch ms.
    pub updated_at: EpochMs,
}
