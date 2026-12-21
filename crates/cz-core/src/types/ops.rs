//! Core request, receipt, and report types for Kernel operations.

use super::context::{HumanApproval, RequestContext, ScopeChainRequest, TrustTier};
use super::ids::{
    AnchorId, AuthorId, ChannelName, EpochMs, EventId, ItemId, LamportTs, ScopeId, SessionId,
    Sha256Hex, TraceId, WorkspaceRoot,
};
use super::records::{AnchorStatus, EventRecord, ItemRecord, SimilarItemHit, TombstoneRecord};
use super::trace::{OpTracePayload, TraceFeedback, TraceOpKind};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Request to create or verify an existing Scope (`STO-05`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnsureScopeRequest {
    /// Scope identifier.
    pub id: ScopeId,
    /// Optional parent Scope identifier.
    pub parent_id: Option<ScopeId>,
    /// Whether this scope is disposable ephemeral scratch.
    pub ephemeral: bool,
    /// Whether `rule`/`principle` saves on this scope require `HumanApproval`.
    pub protected: bool,
}

/// Report returned by `Kernel::gc_ephemeral_scopes` (`STO-07`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcReport {
    /// Ephemeral scopes processed.
    pub scopes_collected: Vec<ScopeId>,
    /// Events tombstoned by GC.
    pub tombstoned_events: usize,
    /// Items tombstoned by GC.
    pub tombstoned_items: usize,
}

/// Report returned by `Kernel::prune_sessions` (`STO-07`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneReport {
    /// Number of `session_state` rows deleted.
    pub pruned_sessions: usize,
    /// Number of tainted sessions skipped because `include_tainted == false`.
    pub skipped_tainted: usize,
}

/// Single event ingest request (`ING-01`..`ING-06`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IngestRequest {
    /// Target scope.
    pub scope: ScopeId,
    /// Optional parent scope used when auto-creating a missing scope.
    pub parent_scope: Option<ScopeId>,
    /// Auto-create scope if missing (default `true` for CLI/HTTP ingest).
    pub auto_create_scope: bool,
    /// Channel name (drives deterministic `TrustTier`).
    pub channel: ChannelName,
    /// Event occurrence time in epoch ms.
    pub event_time: EpochMs,
    /// Author ID.
    pub author: AuthorId,
    /// Optional session ID (must match transport-bound session if both present).
    pub session_id: Option<SessionId>,
    /// Optional transport-bound session ID enforced by edge adapters.
    pub bound_session_id: Option<SessionId>,
    /// Optional idempotency key unique within `(scope, external_ref)`.
    pub external_ref: Option<String>,
    /// Explicit entities slot (FTS weight 5.0).
    pub entities: String,
    /// Title slot (FTS weight 3.0).
    pub title: String,
    /// Body slot (FTS weight 2.0).
    pub body: String,
    /// Raw payload slot (FTS weight 0.5).
    pub raw: String,
    /// Open string event kind (default `"turn"`).
    pub kind: String,
    /// Optional Origin Root identifier.
    pub root_id: Option<String>,
    /// Structured JSON metadata object.
    pub meta: Value,
}

/// Receipt returned per `IngestRequest` (`ING-01`..`ING-06`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestReceipt {
    /// Persisted or deduplicated Event ID (`None` if `skipped_echo_only`).
    pub event_id: Option<EventId>,
    /// Assigned Lamport timestamp (`None` if deduplicated or skipped).
    pub lamport_ts: Option<LamportTs>,
    /// True if `external_ref` matched an existing row.
    pub deduplicated: bool,
    /// True if the deduplicated existing row is tombstoned.
    pub tombstoned: bool,
    /// True if `external_ref` matched an existing row with different sanitized content.
    pub content_mismatch: bool,
    /// True if echo stripping left no non-empty text.
    pub skipped_echo_only: bool,
    /// Number of secret matches redacted.
    pub redaction_count: usize,
    /// Number of invalid `meta.resources` entries dropped.
    pub dropped_invalid_resources: usize,
    /// Derived trust tier applied by the kernel.
    pub trust_tier: TrustTier,
}

/// Optional ground-truth anchor specification supplied with `SaveItemRequest`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorInput {
    /// Open-string verifier name (e.g., `file_exists`, `code_span`, `markdown_section`).
    pub verifier: String,
    /// JSON reference object for the verifier.
    pub ref_json: Value,
    /// Optional precomputed SHA-256 hex digest.
    pub fingerprint: Option<Sha256Hex>,
}

/// Write entry for `Kernel::upsert_anchor_cache` (`CON-06`, `ANC-04`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorCacheWrite {
    /// Anchor identifier (silently skipped if purged concurrently).
    pub anchor_id: AnchorId,
    /// Canonical worktree root this cache entry applies to.
    pub workspace_root: WorkspaceRoot,
    /// Verified freshness status.
    pub status: AnchorStatus,
    /// File modification time observed at verification, if any.
    pub cached_mtime_ms: Option<EpochMs>,
    /// File size in bytes observed at verification, if any.
    pub cached_size: Option<u64>,
    /// Relocated verifier reference JSON object when line-shift relocation succeeded.
    pub shifted_ref_json: Option<Value>,
    /// Timestamp when verification completed.
    pub checked_at: EpochMs,
}

/// Request to save a curated L0/L1 `Item` (`TNT-03`..`TNT-06`).
#[derive(Clone, Debug)]
pub struct SaveItemRequest {
    /// Transport-bound caller identity.
    pub ctx: RequestContext,
    /// Target scope (must lie within `ctx.binding`).
    pub scope: ScopeId,
    /// Caller-defined Item kind.
    pub kind: String,
    /// Concise title (non-empty after sanitization).
    pub title: String,
    /// Item body text.
    pub body: String,
    /// Space/comma-separated tags.
    pub tags: String,
    /// Whether the caller requested a Pin in L0.
    pub pinned: bool,
    /// Optional Item superseded by this Item.
    pub supersedes_id: Option<ItemId>,
    /// Optional erroneous Item corrected by this Item.
    pub corrects_id: Option<ItemId>,
    /// Supporting L2 Event IDs (or provenance references).
    pub source_ids: Vec<String>,
    /// Item IDs this Item semantically depends on (`TNT-06`).
    pub relies_on: Vec<ItemId>,
    /// Optional explicit `Origin Root` (defaults to the newly generated `ItemId`).
    pub root_id: Option<String>,
    /// Optional initial anchors.
    pub anchors: Vec<AnchorInput>,
    /// Extra JSON metadata object.
    pub meta: Value,
    /// Explicit local human approval token (never constructible by `cz-mcp`).
    pub approval: Option<HumanApproval>,
    /// Inclusive start of the Item's Bi-Temporal validity window (`STO-11`); `None` = unbounded.
    pub valid_from: Option<EpochMs>,
    /// Exclusive end of the validity window (`STO-11`); must be `> valid_from` when both are set.
    pub valid_to: Option<EpochMs>,
}

/// Receipt returned by `Kernel::save_item`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SaveItemReceipt {
    /// Persisted Item record.
    pub item: ItemRecord,
    /// Near-duplicate active items in the caller's scope chain (`TNT-04`).
    pub similar_active: Vec<SimilarItemHit>,
    /// Visibility-filtered dependent item IDs discovered on `corrects_id` (`TNT-06`).
    pub dependent_item_ids: Vec<ItemId>,
    /// True if quarantined because the session or channel was tainted (`TNT-05` Case A).
    pub quarantined_by_taint: bool,
    /// True if quarantined awaiting human approval (`TNT-05` Case B).
    pub requires_human_approval: bool,
    /// True if `supersedes_id`/`corrects_id` target has higher trust and cannot be shadowed (`TNT-03`).
    pub shadowing_blocked: bool,
}

/// Report returned by `Kernel::quarantine_item` (`TNT-07`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineReport {
    /// Target item quarantined.
    pub target_id: ItemId,
    /// Echo copies sharing `root_id` set to `retired`.
    pub retired_copies: Vec<ItemId>,
    /// Relying dependents transitively quarantined.
    pub quarantined_dependents: Vec<ItemId>,
    /// Evidence siblings sharing `source_ids` flagged for review (not quarantined).
    pub flagged_for_review: Vec<ItemId>,
}

/// Query for `Kernel::list_quarantined` (`TNT-07`).
#[derive(Clone, Debug, Default)]
pub struct InboxRequest {
    /// Optional scope filter.
    pub scope_id: Option<ScopeId>,
    /// Maximum number of quarantined items to return (`0` defaults to `50`).
    pub limit: usize,
    /// When `true`, also include `trust_tier = 'tainted'` quarantined items (requires `approval`).
    pub include_tainted: bool,
    /// Required when `include_tainted == true` (`TNT-02`, `CLI-02`).
    pub approval: Option<HumanApproval>,
}

/// Whether a search/gate hit originated from an L0/L1 Item or L2 Event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HitSource {
    /// Curated L0/L1 Item.
    Item,
    /// Raw L2 Event.
    Event,
}

/// Scoped FTS5 + MMR search request (`CON-08`, `SRC-01`..`SRC-04`).
#[derive(Clone, Debug)]
pub struct SearchRequest {
    /// Transport-bound caller identity.
    pub ctx: RequestContext,
    /// Scope chain to search (must narrow `ctx.binding`).
    pub scope_chain: ScopeChainRequest,
    /// User/agent search query.
    pub query: String,
    /// Optional `kind` filter.
    pub kind: Option<String>,
    /// Max hits to return (`1..=25`, default `8`).
    pub limit: usize,
    /// Include L2 Events in results.
    pub include_events: bool,
    /// Include L0/L1 Items in results.
    pub include_items: bool,
    /// Verify anchors on top candidates (active in `VS-02+`).
    pub verify_anchors: bool,
    /// Compact output flag.
    pub compact: bool,
    /// Optional out-of-core semantic candidates fused by RRF after scoped revalidation (`SRC-05`,
    /// `RT-43`; at most 64; empty = lexical-only search).
    pub external_candidates: Vec<ExternalCandidate>,
    /// Inclusive lower time bound on `Event.event_time` / `Item.updated_at`, pushed into scoped SQL
    /// before `LIMIT` (`SRC-07`); `None` = unbounded.
    pub since: Option<EpochMs>,
    /// Inclusive upper time bound on `Event.event_time` / `Item.updated_at` (`SRC-07`).
    pub until: Option<EpochMs>,
    /// Result ordering (`SRC-07`); `Relevance` is the default score order.
    pub sort_by: SearchSortOrder,
    /// Query-adaptive Jaccard diversity suppression mode (`SRC-07`).
    pub mmr_mode: MmrMode,
    /// Bi-Temporal read time (`STO-11`): only Items whose `[valid_from, valid_to)` covers `as_of`,
    /// shadowed only by Corrections or by Supersessions already valid at `as_of`. `None` = now.
    pub as_of: Option<EpochMs>,
    /// With `as_of = None`, also return Items whose validity window already closed
    /// (`valid_to <= now`) (`STO-11`). Ignored when `as_of` is set.
    pub include_historical: bool,
    /// Merge up to `24` 1-hop `scoped_links` neighbors of the top `8` hits into the candidate pool
    /// (`SRC-08a`); `true` for ordinary searches.
    pub expand_links: bool,
}

/// Ordering of `Kernel::search` hits (`SRC-07`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchSortOrder {
    /// `(score DESC, scope_depth ASC, id ASC)`.
    #[default]
    Relevance,
    /// `(timestamp_ms ASC, id ASC)` over the selected hits.
    Chronological,
}

/// Jaccard diversity-suppression policy for `Kernel::search` (`SRC-07`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MmrMode {
    /// Skip diversity when `sort_by` is chronological or the query carries an aggregation cue.
    #[default]
    Auto,
    /// Always diversify.
    On,
    /// Never diversify.
    Off,
}

/// One whole-record nearest-neighbour hint from an out-of-core vector sidecar (`SRC-05`, `RT-43`).
///
/// Untrusted input: `cz-core` re-reads every `id` through the per-request `SandboxedReadHandle` and
/// silently drops anything the caller cannot see, so a hint never leaks a row or its existence.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExternalCandidate {
    /// `EventId` or `ItemId` string; unparseable or invisible IDs are dropped, never an error.
    pub id: String,
    /// 1-based sidecar rank (`>= 1`; lower is nearer).
    pub rank: u32,
    /// Cosine-style similarity, finite and in `0.0..=1.0`.
    pub similarity: f64,
}

/// Scored candidate returned by `Kernel::search`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SearchHit {
    /// `ItemId` or `EventId` string.
    pub id: String,
    /// Whether this hit is an Item or Event.
    pub source: HitSource,
    /// Owning scope.
    pub scope_id: ScopeId,
    /// Depth in the resolved scope chain (`0` = primary).
    pub scope_depth: usize,
    /// Trust tier (`trusted` or `provisional`; never `tainted`).
    pub trust_tier: TrustTier,
    /// Origin Root identifier.
    pub root_id: String,
    /// Open string kind.
    pub kind: String,
    /// True if this is a pinned Item.
    pub pinned: bool,
    /// Title text.
    pub title: String,
    /// Body text (compact or full).
    pub body: String,
    /// Supporting source IDs (for Items).
    pub source_ids: Vec<String>,
    /// Timestamp (`updated_at` for Item, `event_time` for Event).
    pub timestamp_ms: EpochMs,
    /// Final positive-is-better score (`SRC-03`).
    pub score: f64,
    /// Raw negative SQLite FTS5 `bm25()` value.
    pub raw_bm25: f64,
    /// Saturating normalized BM25 in `[0.0, 1.0)`.
    pub bm25_norm: f64,
    /// Cold-start / exact-entity boost.
    pub entity_boost: f64,
    /// Scope proximity bonus.
    pub scope_bonus: f64,
    /// Source & kind bonus.
    pub kind_bonus: f64,
    /// Trust multiplier (`1.00` or `0.85`).
    pub trust_mult: f64,
    /// Anchor freshness multiplier (`1.00` when unanchored).
    pub anchor_mult: f64,
    /// True if exact code token or all raw terms matched haystack.
    pub has_exact_entity_hit: bool,
    /// Number of distinct `root_id`s sharing normalized title.
    pub independent_roots: usize,
    /// Optional read-time anchor freshness status (`VS-02+`).
    pub anchor_status: Option<AnchorStatus>,
    /// Optional staleness badge (e.g. `[STALE · MISSING]`).
    pub stale_badge: Option<String>,
}

/// Response from `Kernel::search`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SearchResponse {
    /// Ranked, deduplicated, MMR-diversified hits.
    pub hits: Vec<SearchHit>,
    /// Total candidate count prior to final `limit` truncation.
    pub total_candidates: usize,
    /// Recorded Trace ID.
    pub trace_id: TraceId,
    /// True when a `RecallReranker` rescored the candidate pool (`SRC-08b`). Serialized only when
    /// `true`, so reranker-free responses keep their pre-`M4b` wire bytes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reranked: bool,
}

/// Request for `Kernel::slice_events` (`CON-08`).
#[derive(Clone, Debug)]
pub struct SliceRequest {
    /// Transport-bound caller identity.
    pub ctx: RequestContext,
    /// Scope chain (must narrow `ctx.binding`).
    pub scope_chain: ScopeChainRequest,
    /// Center Event ID.
    pub event_id: EventId,
    /// Number of events before and after center (`0..=20`, default `6`).
    pub window: usize,
}

/// Response from `Kernel::slice_events`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SliceResponse {
    /// Center Event ID.
    pub center_event_id: EventId,
    /// Ordered causal slice of Events in scope.
    pub events: Vec<EventRecord>,
    /// Recorded Trace ID.
    pub trace_id: TraceId,
}

/// Request for `Kernel::query_sql`: caller-supplied read-only SQL (`VS-06`, `SBX-02`..`SBX-04`).
#[derive(Clone, Debug)]
pub struct QuerySqlRequest {
    /// Transport-bound caller identity.
    pub ctx: RequestContext,
    /// Scope chain (must narrow `ctx.binding`).
    pub scope_chain: ScopeChainRequest,
    /// One read-only SQL statement over `scoped_events` / `scoped_items` / `scoped_links`
    /// (`1..=16_384` UTF-8 bytes).
    pub sql: String,
    /// Bi-Temporal read time applied to `scoped_items` (`STO-11`); `None` = current truth.
    pub as_of: Option<EpochMs>,
}

/// Response from `Kernel::query_sql` (`CON-08` `memory_query`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QuerySqlResponse {
    /// Result column names in statement order.
    pub columns: Vec<String>,
    /// Result rows (`<= 50`; serialized as a JSON array `<= 16_384` UTF-8 bytes).
    pub rows: Vec<Vec<Value>>,
    /// Number of rows returned (`rows.len()`).
    pub row_count: usize,
    /// Whether rows were dropped by the row or byte cap (`SBX-04`).
    pub truncated: bool,
    /// Kernel-side elapsed time in milliseconds.
    pub elapsed_ms: f64,
    /// Recorded `TraceOpKind::Query` Trace ID.
    pub trace_id: TraceId,
}

/// Report returned by `Kernel::diff` (`CON-11`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffReport {
    /// Cutoff timestamp.
    pub since_ms: EpochMs,
    /// Visible items updated at or after `since_ms`.
    pub items: Vec<ItemRecord>,
    /// Visible events ingested at or after `since_ms`.
    pub events: Vec<EventRecord>,
    /// Tombstones recorded at or after `since_ms` for targets in scope.
    pub tombstones: Vec<TombstoneRecord>,
}

/// Report returned by `Kernel::doctor` (`STO-04`, `CON-11`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    /// True if all integrity checks passed.
    pub ok: bool,
    /// Active SQLite journal mode (must be `wal`).
    pub journal_mode: String,
    /// Active SQLite `user_version`.
    pub user_version: i64,
    /// `PRAGMA quick_check` result (`ok` when healthy).
    pub quick_check: String,
    /// Count of `PRAGMA foreign_key_check` violations (`0` when healthy).
    pub foreign_key_violations: usize,
    /// `events_fts` integrity check passed.
    pub events_fts_ok: bool,
    /// `items_fts` integrity check passed.
    pub items_fts_ok: bool,
    /// Scoped read-view self-test passed.
    pub view_self_test_ok: bool,
    /// Diagnostic messages if any check failed.
    pub errors: Vec<String>,
}

/// Receipt returned by `Kernel::record_turn_outcome` (`TRC-02`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnOutcomeReceipt {
    /// Trace updated.
    pub trace_id: TraceId,
    /// True if at least one emitted ID was cited.
    pub cited: bool,
    /// Matched emitted IDs.
    pub cited_ids: Vec<String>,
}

/// Receipt returned by `Kernel::record_feedback` (`TRC-03`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedbackReceipt {
    /// Trace updated.
    pub trace_id: TraceId,
    /// Operation kind of the updated trace (`gate`, `search`, `save`, ...).
    pub op_kind: TraceOpKind,
    /// Recorded operator feedback.
    pub feedback: TraceFeedback,
    /// True when `op_kind == TraceOpKind::Gate` (only Gate traces are evaluated by `mem replay`).
    pub affects_replay: bool,
}

/// Request for `Kernel::finalize_turn` (`CON-02`, `TRC-02`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizeTurnRequest {
    /// Active session whose turn should be consumed.
    pub session_id: SessionId,
    /// Optional exact turn identifier to finalize (prevents late Stops from finalizing a newer turn).
    /// When `None`, finalizes the newest unfinalized turn for `session_id`.
    #[serde(default)]
    pub turn_id: Option<String>,
    /// Assistant response text used for deterministic `$0` citation matching (`TRC-02`).
    pub assistant_text: String,
    /// Optional model ID observed at turn completion (backfills `"unknown"` traces; `"unknown"` treated as `None`).
    pub observed_model: Option<String>,
}

/// Receipt returned by `Kernel::finalize_turn` (`CON-02`, `TRC-02`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizeTurnReceipt {
    /// True if an unfinalized turn was consumed; false on idempotent repeat or no active turn.
    pub finalized: bool,
    /// Consumed turn identifier, if a turn was finalized.
    pub turn_id: Option<String>,
    /// Optional harness cursor stored on the consumed turn.
    pub cursor: Option<Value>,
    /// Trace IDs evaluated for citation outcomes during finalization.
    pub evaluated_trace_ids: Vec<TraceId>,
    /// Number of traces whose `model_id` was backfilled from `"unknown"`.
    pub model_updated_count: usize,
    /// True if any evaluated trace had at least one cited emitted ID (`None` if none evaluated).
    pub cited: Option<bool>,
    /// Per-trace citation outcome receipts.
    pub outcomes: Vec<TurnOutcomeReceipt>,
}

/// Request for `Kernel::record_op_trace` (`CON-06`, `TRC-01`).
///
/// The trace's `TraceOpKind` (`Resume` or `Verify`) is derived from `payload`.
#[derive(Clone, Debug)]
pub struct RecordOpTraceRequest {
    /// Transport-bound caller identity.
    pub ctx: RequestContext,
    /// Scope Chain the operation read through (must narrow `ctx.binding()`); its primary scope
    /// owns the trace and a `Resume` payload's emitted IDs are revalidated against it.
    pub scope_chain: ScopeChainRequest,
    /// Measured operation latency in milliseconds (must be finite and `>= 0.0`).
    pub latency_ms: f64,
    /// Optional model ID override (defaults to `KernelConfig::default_model_id` when `None`).
    pub model_id: Option<String>,
    /// Typed operation payload (determines the trace `op_kind`).
    pub payload: OpTracePayload,
}
