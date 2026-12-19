//! Typed Zone 1 inspection, trace-free recall retrieval, and atomic recall/Zone 1 commit contracts
//! consumed by the coding vertical (`CON-06`, `PRV-04`, `RT-36`, `RT-40`).

use std::collections::BTreeSet;

use serde_json::Value;

use super::{
    EpochMs, ExternalCandidate, GateCandidatesPayload, ItemId, RequestContext, ScopeChainRequest,
    ScopeId, SearchHit, Sha256Hex, TokenCount, TraceId,
};

/// Snapshot of a Session's previously compiled Zone 1 cache metadata (`ZON-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WarmZone1State {
    /// Previously compiled Zone 1 SHA-256 hex digest.
    pub zone1_hash: Sha256Hex,
    /// Previously rendered pinned Item IDs that are still visible with `pinned = 1` to the caller
    /// (unparseable stored IDs are dropped, as in v3; IDs outside the caller's chain or since
    /// forgotten are omitted and reported via `Zone1Status::any_rendered_pin_missing`).
    pub pinned_ids: Vec<ItemId>,
    /// Full scope-chain SHA-256 digest when Zone 1 was last compiled (`None` if absent or invalid).
    pub scope_chain_hash: Option<Sha256Hex>,
    /// Timestamp of the last Gate turn (basis for the cold-cache TTL).
    pub last_turn_at: Option<EpochMs>,
    /// Timestamp when Zone 1 was last compiled.
    pub zone1_compiled_at: Option<EpochMs>,
}

/// Read-only Zone 1 warm-cache inspection result (`ZON-02`, `RT-26`, `RT-29`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Zone1Status {
    /// Resolved scope chain in depth order (`0` = primary).
    pub resolved_scopes: Vec<(ScopeId, usize)>,
    /// Deterministic SHA-256 of `resolved_scopes`.
    pub scope_chain_hash: Sha256Hex,
    /// `session_state.zone1_compiled_at` observed for `ctx.session_id()` (even without a warm hash);
    /// pass it back as `Zone1CommitUpdate::expected_prev_compiled_at` for the v3 lost-update guard.
    pub observed_zone1_compiled_at: Option<EpochMs>,
    /// Warm Zone 1 state when the Session has a stored `zone1_hash`.
    pub warm: Option<WarmZone1State>,
    /// True if any stored rendered Pin ID is no longer visible with `pinned = 1` to the caller.
    pub any_rendered_pin_missing: bool,
}

/// Scored recall candidate (pre-MMR, zero trace write).
#[derive(Clone, Debug)]
pub struct RecallCandidate {
    /// Ranked hit (`body` compacted to 280 bytes when requested; `source_ids` visibility-filtered).
    pub hit: SearchHit,
    /// Lowercased lexical word set over the UNCOMPACTED `title + body` (`SRC-04` Jaccard parity).
    pub word_set: BTreeSet<String>,
    /// Distinctive citation tokens over the UNCOMPACTED text (`TRC-02` parity).
    pub citation_tokens: Vec<String>,
}

/// Request for trace-free scoped candidate retrieval (`CON-06`, `GAT-02`).
#[derive(Clone, Debug)]
pub struct RecallCandidatesRequest {
    /// Transport-bound caller identity.
    pub ctx: RequestContext,
    /// Scope chain to query (must narrow `ctx.binding`).
    pub scope_chain: ScopeChainRequest,
    /// Combined prompt + hint query string.
    pub query: String,
    /// Optional exact `kind` filter.
    pub kind: Option<String>,
    /// Include L2 Events.
    pub include_events: bool,
    /// Include L0/L1 Items.
    pub include_items: bool,
    /// Compact `hit.body` to `<= 280` bytes.
    pub compact: bool,
    /// Exclude Events authored in `ctx.session_id()` (never an arbitrary `SessionId`).
    pub exclude_caller_session_events: bool,
    /// Exclude `pinned = 1` Items in SQL before `LIMIT`.
    pub exclude_pinned_items: bool,
    /// Maximum candidates returned (`1..=50`).
    pub limit: usize,
    /// Optional out-of-core semantic candidates fused by RRF after scoped revalidation (`SRC-05`,
    /// `RT-43`; at most 64; empty = lexical-only retrieval).
    pub external_candidates: Vec<ExternalCandidate>,
}

/// Response from `Kernel::retrieve_recall_candidates`.
#[derive(Clone, Debug)]
pub struct RecallCandidatesResponse {
    /// Resolved scope chain in depth order (`0` = primary).
    pub resolved_scopes: Vec<(ScopeId, usize)>,
    /// Top scored, Origin-Root-deduplicated candidates in rank order, capped at `limit`.
    pub candidates: Vec<RecallCandidate>,
}

/// Staged Zone 1 `session_state` update persisted by `commit_zone1` / `commit_recall` (`ZON-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Zone1CommitUpdate {
    /// SHA-256 hex digest of the freshly compiled Zone 1 TOC.
    pub zone1_hash: Sha256Hex,
    /// Exact pinned Item IDs rendered under `Hard Invariants` (revalidated visible with `pinned = 1`).
    pub pinned_ids: Vec<ItemId>,
    /// Full resolved scope-chain SHA-256 digest.
    pub scope_chain_hash: Sha256Hex,
    /// Compilation timestamp (from `kernel.clock().now_ms()`).
    pub compiled_at: EpochMs,
    /// `Zone1Status::observed_zone1_compiled_at` (v3 lost-update guard: a newer concurrent compile wins).
    pub expected_prev_compiled_at: Option<EpochMs>,
}

/// Request for standalone atomic Zone 1 persistence.
#[derive(Clone, Debug)]
pub struct CommitZone1Request {
    /// Transport-bound caller identity (must carry a `SessionId`).
    pub ctx: RequestContext,
    /// Scope chain compiled (must narrow `ctx.binding`).
    pub scope_chain: ScopeChainRequest,
    /// Freshly compiled Zone 1 state to persist.
    pub update: Zone1CommitUpdate,
}

/// Atomic commit request for one Gate turn (`CON-06`, `PRV-04`, `RT-36`).
///
/// Carries no SQL, no caller-supplied authority, and no preformatted Recall Card.
#[derive(Clone, Debug)]
pub struct CommitRecallRequest {
    /// Transport-bound caller identity.
    pub ctx: RequestContext,
    /// Scope chain evaluated (must narrow `ctx.binding`).
    pub scope_chain: ScopeChainRequest,
    /// Zone 1 state update when Zone 1 recompiled on this turn (requires a `SessionId`).
    pub zone1_update: Option<Zone1CommitUpdate>,
    /// Every Zone 1 Pin ID currently rendered (warm or freshly compiled).
    pub rendered_pin_ids: Vec<ItemId>,
    /// Active Zone 1 hash recorded on the Gate Trace row.
    pub zone1_hash: Sha256Hex,
    /// Stored `traces.candidates_json` payload; its candidates are the revalidated universe.
    pub candidates_payload: GateCandidatesPayload,
    /// Ordered subset of payload candidate IDs chosen for Zone 2 emission.
    pub emitted_ids: Vec<String>,
    /// Provenance `source_ids` the rendered card references (`ev_*` / `it_*`).
    pub referenced_source_ids: Vec<String>,
    /// Candidate and referenced Events must not belong to `ctx.session_id()`.
    pub exclude_caller_session_events: bool,
    /// Candidate Items must have `pinned = 0`.
    pub exclude_pinned_items: bool,
    /// Whether the Gate fired (`== !emitted_ids.is_empty()`).
    pub gate_fired: bool,
    /// Estimated Recall Card tokens (`0` when silent).
    pub injected_tokens: TokenCount,
    /// Optional caller turn identifier (defaults to `turn_<trace_id>`).
    pub turn_id: Option<String>,
    /// Optional opaque harness cursor JSON object (`<= 4096` bytes).
    pub turn_cursor: Option<Value>,
    /// `kernel.clock().monotonic_us()` at turn start (drives `traces.latency_ms`).
    pub start_us: u64,
}

/// Receipt returned by `Kernel::commit_recall`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitRecallReceipt {
    /// Persisted Gate `TraceId`.
    pub trace_id: TraceId,
    /// Turn identifier recorded in `session_turns` (`Some` iff `ctx.session_id()` is `Some`).
    pub turn_id: Option<String>,
    /// Kernel-validated emitted IDs in emission order; render ONLY these.
    pub emitted_ids: Vec<String>,
}
