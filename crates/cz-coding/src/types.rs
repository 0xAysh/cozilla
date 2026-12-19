//! Coding-vertical request/response types for the Gate, Zone 1, and offline replay (`GAT-01`..`GAT-03`,
//! `ZON-01`, `ZON-02`, `TRC-03`).
//!
//! Field names, order, and serde shape are identical to the v3 `cz-core` types they replace, so
//! stored JSON, CLI output, and the PV2-A parity golden stay byte-identical.

use cz_core::{
    AnchorId, AnchorStatus, AuthorId, EpochMs, EventId, ExternalCandidate, ItemId, KernelError,
    RequestContext, ResourceKey, ScopeChainRequest, Sha256Hex, TokenCount, TraceId,
    WorkspaceSnapshot,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Replayable Gate decision policy parameters (`GAT-01`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GatePolicy {
    /// Minimum top candidate score to fire proactive recall.
    pub score_threshold: f64,
    /// Minimum score margin over top unrelated candidate.
    pub margin_threshold: f64,
    /// Lexical MMR relevance vs diversity trade-off (`0.0..=1.0`).
    pub mmr_lambda: f64,
    /// Target token budget for a Gate recall card (hard runtime cap 250).
    pub max_card_tokens: u32,
    /// Maximum recall lines packed into one Gate card.
    pub max_hits_in_card: usize,
    /// Window in seconds for collision / ping-pong checks.
    pub conflict_window_sec: u64,
    /// Minimum distinct authors for conflict escalation.
    pub conflict_min_authors: usize,
    /// Minimum author alternations (`A->B->A->B`) for conflict escalation.
    pub conflict_min_alternations: usize,
    /// Idle TTL in seconds before Zone 1 is considered cold-cache.
    pub cold_cache_ttl_sec: u64,
}

impl Default for GatePolicy {
    fn default() -> Self {
        Self {
            score_threshold: 0.52,
            margin_threshold: 0.06,
            mmr_lambda: 0.70,
            max_card_tokens: 180,
            max_hits_in_card: 3,
            conflict_window_sec: 1800,
            conflict_min_authors: 2,
            conflict_min_alternations: 3,
            cold_cache_ttl_sec: 300,
        }
    }
}

impl GatePolicy {
    /// Validate that all floating-point policy knobs are finite and within valid ranges (`GAT-01`, `TRC-03`).
    pub fn validate(&self) -> Result<(), KernelError> {
        if !self.score_threshold.is_finite() || self.score_threshold < 0.0 {
            return Err(KernelError::InvalidInput(format!(
                "gate score_threshold must be finite and >= 0.0, got {}",
                self.score_threshold
            )));
        }
        if !self.margin_threshold.is_finite() || self.margin_threshold < 0.0 {
            return Err(KernelError::InvalidInput(format!(
                "gate margin_threshold must be finite and >= 0.0, got {}",
                self.margin_threshold
            )));
        }
        if !self.mmr_lambda.is_finite() || !(0.0..=1.0).contains(&self.mmr_lambda) {
            return Err(KernelError::InvalidInput(format!(
                "gate mmr_lambda must be finite and in 0.0..=1.0, got {}",
                self.mmr_lambda
            )));
        }
        Ok(())
    }
}

/// Request to compile or check Zone 1 `L0 TOC` (`ZON-01`, `ZON-02`).
#[derive(Clone, Debug)]
pub struct Zone1Request {
    /// Transport-bound caller identity.
    pub ctx: RequestContext,
    /// Scope chain to compile (must narrow `ctx.binding`).
    pub scope_chain: ScopeChainRequest,
    /// Force recompile even if the KV cache is warm.
    pub force_cold_refresh: bool,
}

/// Overflow warning when pinned Items exceed Zone 1's 680-token pin budget (`ZON-01`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverflowWarning {
    /// Pinned Item IDs omitted to stay within `<= 800` tokens.
    pub omitted_pinned_ids: Vec<ItemId>,
    /// Pinned Item IDs ranked by lowest historical citation count in `traces`.
    pub suggested_unpin_ids: Vec<ItemId>,
}

/// Compiled Zone 1 `L0 TOC` packet (`ZON-01`, `ZON-02`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Zone1Packet {
    /// Rendered `<!-- MEM L0 TOC ... -->` Markdown (empty when `recompiled == false` unless freshly compiled).
    pub toc_markdown: String,
    /// Deterministic estimated token count (`<= 800`).
    pub token_count: TokenCount,
    /// Full 64-char SHA-256 hex of `toc_markdown`.
    pub zone1_hash: Sha256Hex,
    /// Exact pinned Item IDs included in `Hard Invariants`.
    pub pinned_ids: Vec<ItemId>,
    /// True if Zone 1 was recompiled on this call; false when KV cache stayed warm.
    pub recompiled: bool,
    /// True if a rendered Pin disappeared or became missing, forcing immediate recompile.
    pub critical_invalidation: bool,
    /// Overflow metadata when pins exceeded the 680-token pin cap.
    pub overflow_warning: Option<OverflowWarning>,
}

/// Request for `CodingHarness::run_gate` (`GAT-02`).
#[derive(Clone, Debug)]
pub struct GateRequest {
    /// Transport-bound caller identity.
    pub ctx: RequestContext,
    /// Scope chain to query (must narrow `ctx.binding`).
    pub scope_chain: ScopeChainRequest,
    /// Current user prompt text.
    pub prompt: String,
    /// Currently open file paths (hints + collision checks).
    pub open_files: Vec<String>,
    /// Active resource keys.
    pub active_resources: Vec<ResourceKey>,
    /// Force Zone 1 cold-cache refresh (e.g. post-compaction).
    pub force_cold_refresh: bool,
    /// Optional caller-supplied turn identifier (`1..=128` printable bytes); defaults to `turn_<trace_id>`.
    pub turn_id: Option<String>,
    /// Optional opaque harness cursor JSON object (`<= 4096` bytes), stored atomically with the turn ledger.
    pub turn_cursor: Option<Value>,
    /// Optional `cz-embed` nearest-neighbour hints passed straight to
    /// `Kernel::retrieve_recall_candidates` (`SRC-05`, `GAT-02`; revalidated and fused in `cz-core`).
    pub external_candidates: Vec<ExternalCandidate>,
}

/// Response from `CodingHarness::run_gate` (`GAT-02`, `GAT-03`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateResponse {
    /// Present only when Zone 1 was recompiled (`ZON-02`).
    pub zone1: Option<Zone1Packet>,
    /// Present only when `gate_fired == true` (`<mem-recall op="gate" ...>`).
    pub zone2_xml: Option<String>,
    /// Ordered IDs emitted inside `zone2_xml`.
    pub emitted_ids: Vec<String>,
    /// Estimated tokens in `zone2_xml` (`0` when silent).
    pub injected_tokens: TokenCount,
    /// Whether the Gate emitted a Zone 2 Recall Card.
    pub gate_fired: bool,
    /// Recorded Trace ID (`None` if writer lock was busy past the short Gate commit budget).
    pub trace_id: Option<TraceId>,
    /// Turn identifier recorded in `session_turns` when `ctx.session_id` is bound and commit succeeded.
    pub turn_id: Option<String>,
}

/// Request for offline `CodingHarness::replay_traces` (`TRC-03`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReplayRequest {
    /// Number of most recent `gate` traces to replay (default 50).
    pub last_n: usize,
    /// Candidate `GatePolicy` to evaluate offline.
    pub candidate_policy: GatePolicy,
    /// Maximum allowed helped losses (default `0`).
    pub max_allowed_helped_loss: usize,
    /// Maximum allowed silence-rate drop (default `0.02`).
    pub max_silence_drop: f64,
    /// Maximum allowed positive token delta (default `0`).
    pub max_token_delta: i64,
}

impl ReplayRequest {
    /// Construct a replay request with `TRC-03` default non-regression bounds.
    pub fn new(last_n: usize, candidate_policy: GatePolicy) -> Self {
        Self {
            last_n,
            candidate_policy,
            max_allowed_helped_loss: 0,
            max_silence_drop: 0.02,
            max_token_delta: 0,
        }
    }

    /// Validate policy knobs and replay tolerances (rejects `NaN`, `inf`, and out-of-range floats).
    pub fn validate(&self) -> Result<(), KernelError> {
        self.candidate_policy.validate()?;
        if !self.max_silence_drop.is_finite() || !(0.0..=1.0).contains(&self.max_silence_drop) {
            return Err(KernelError::InvalidInput(format!(
                "replay max_silence_drop must be finite and in 0.0..=1.0, got {}",
                self.max_silence_drop
            )));
        }
        Ok(())
    }
}

/// Offline non-regression replay report (`TRC-03`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ReplayReport {
    /// Total gate traces evaluated.
    pub total_traces: usize,
    /// Number of traces fired in baseline.
    pub baseline_fired: usize,
    /// Number of traces fired under candidate policy.
    pub candidate_fired: usize,
    /// Fraction of silent turns in baseline.
    pub silence_rate_baseline: f64,
    /// Fraction of silent turns under candidate policy.
    pub silence_rate_candidate: f64,
    /// Trace IDs that newly fired under candidate policy.
    pub newly_fired_ids: Vec<TraceId>,
    /// Trace IDs that became silent under candidate policy.
    pub newly_silenced_ids: Vec<TraceId>,
    /// Trace IDs where at least one cited ID was dropped from `replayed_emitted_ids`.
    pub dropped_cited_trace_ids: Vec<TraceId>,
    /// Helped/cited traces fully retained.
    pub helped_retained: usize,
    /// Helped/cited traces newly silenced OR missing any cited ID.
    pub helped_lost: usize,
    /// Hurt traces silenced under candidate policy.
    pub hurt_eliminated: usize,
    /// Hurt traces that still fire under candidate policy.
    pub hurt_retained: usize,
    /// Hurt traces that fired in baseline.
    pub hurt_baseline: usize,
    /// Sum of `(candidate_tokens - baseline_tokens)` across replayed traces.
    pub token_delta_total: i64,
    /// Number of gate traces that could not be evaluated due to missing/malformed candidate payloads.
    #[serde(default)]
    pub unevaluable_traces: usize,
    /// Number of gate traces excluded from replay because `ForgetMode::Purge` removed candidate evidence.
    #[serde(default)]
    pub erasure_excluded_traces: usize,
    /// True only when at least one trace was evaluated, zero traces are unevaluable, and all four `TRC-03` conditions pass.
    pub passed_non_regression: bool,
}

/// Request for `CodingHarness::verify_items` (`CON-06`, `CON-08`, `ANC-01`).
#[derive(Clone, Debug)]
pub struct VerifyRequest {
    /// Transport-bound caller identity (including optional per-worktree `workspace_root`).
    pub ctx: RequestContext,
    /// Scope chain to verify against (must narrow `ctx.binding`).
    pub scope_chain: ScopeChainRequest,
    /// Item IDs to verify (`1..=50`; empty or `> 50` returns `ERR_INVALID_INPUT`).
    pub item_ids: Vec<ItemId>,
}

/// Per-anchor verification result returned by `CodingHarness::verify_items` (`CON-06`, `ANC-03`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorVerification {
    /// Persisted Anchor identifier (`an_<ULID>`).
    pub anchor_id: AnchorId,
    /// Verifier name (e.g. `file_exists`, `code_span`, `markdown_section`).
    pub verifier: String,
    /// Verified per-worktree freshness status.
    pub status: AnchorStatus,
    /// Relocated reference JSON (`{"path","start_line","end_line"}`) when `code_span` shifted.
    pub shifted_to: Option<Value>,
}

/// Aggregated per-item verification result returned by `CodingHarness::verify_items` (`CON-06`, `ANC-04`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemVerificationResult {
    /// Verified Item identifier.
    pub item_id: ItemId,
    /// Worst-wins status across all anchors (`None` when the Item has no anchors).
    pub status: Option<AnchorStatus>,
    /// Individual anchor verification results in persisted order `(created_at ASC, id ASC)`.
    pub anchors: Vec<AnchorVerification>,
}

/// Response from `CodingHarness::verify_items` (`CON-06`, `CON-08`, `TRC-01`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VerifyResponse {
    /// Visible verified items in deduplicated request order (invisible/nonexistent omitted).
    pub results: Vec<ItemVerificationResult>,
    /// Measured verification latency in milliseconds.
    pub elapsed_ms: f64,
    /// Recorded `verify` trace identifier.
    pub trace_id: TraceId,
}

/// Request for `CodingHarness::resume` (`CON-06`, `CON-08`, `RES-01`).
#[derive(Clone, Debug)]
pub struct ResumeRequest {
    /// Transport-bound caller identity (including optional per-worktree `workspace_root`).
    pub ctx: RequestContext,
    /// Scope chain to compile resume context from (must narrow `ctx.binding`).
    pub scope_chain: ScopeChainRequest,
    /// Optional caller-supplied workspace reality snapshot (`[WORKSPACE (reported)]`).
    pub workspace_snapshot: Option<WorkspaceSnapshot>,
}

/// Provenance of the workspace snapshot embedded in a `ResumeResponse` (`RES-01`, `RES-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceSource {
    /// Caller-supplied snapshot (`[WORKSPACE (reported)]`).
    Reported,
    /// Live workspace metadata read via `kernel.fs().workspace_snapshot` (`[WORKSPACE (live)]`).
    Live,
}

/// Compact curated Item summary returned in `ResumeResponse` (`CON-06`, `CON-08`, `RES-01`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemSummary {
    /// Curated Item identifier (`it_<ULID>`).
    pub id: ItemId,
    /// Item kind (`checkpoint`, `anti_pattern`, `warning`, etc.).
    pub kind: String,
    /// Item title.
    pub title: String,
    /// Item body (truncated with `...[cut by kernel]` when `> 320` tokens, or withheld on `Missing` anchors).
    pub body: String,
    /// Author from `ItemRecord.meta["author_id"]`, absent on older Items without a valid ID.
    pub author_id: Option<AuthorId>,
    /// Last update timestamp in epoch milliseconds.
    pub updated_at: EpochMs,
    /// Verified per-worktree anchor freshness status (`None` when unanchored).
    pub anchor_status: Option<AnchorStatus>,
}

/// L2 Event drill-down pointer returned in `ResumeResponse` (`CON-06`, `CON-08`, `RES-01`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventPointer {
    /// Event identifier (`ev_<ULID>`) for on-demand `memory_slice`.
    pub event_id: EventId,
    /// Event kind (`diff`, `file_change`, `outcome`, `turn`, etc.).
    pub kind: String,
    /// Compact display title for the Event.
    pub title: String,
    /// Author who recorded the Event.
    pub author_id: AuthorId,
    /// Event occurrence timestamp in epoch milliseconds.
    pub event_time: EpochMs,
    /// True when the Event captured only a user prompt with no assistant reply (`RES-01`).
    pub prompt_only: bool,
}

/// Response from `CodingHarness::resume` (`CON-06`, `CON-08`, `RES-01`..`RES-03`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeResponse {
    /// Canonical `<mem-recall op="resume" ...>` Zone-2 packet (`<= 650` tokens).
    pub packet_xml: String,
    /// Deterministic estimated token count of `packet_xml` (`<= 650`).
    pub token_count: TokenCount,
    /// Latest visible primary-scope Checkpoint (`None` when no primary-scope checkpoint exists).
    pub checkpoint: Option<ItemSummary>,
    /// Emitted non-`Missing` anti-patterns and warnings across the scope chain (up to 3).
    pub anti_patterns: Vec<ItemSummary>,
    /// Workspace reality snapshot included in the packet, if available.
    pub workspace: Option<WorkspaceSnapshot>,
    /// Source of `workspace` (`Reported` vs `Live`), or `None` when `workspace` is `None`.
    pub workspace_source: Option<WorkspaceSource>,
    /// Emitted L2 Event drill-down pointers for on-demand `memory_slice`.
    pub l2_pointers: Vec<EventPointer>,
    /// Recorded `resume` trace identifier.
    pub trace_id: TraceId,
}
