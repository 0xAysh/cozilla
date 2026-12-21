//! Stored v3 Trace payloads, decisions and statistics used by erasure and observability.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use super::context::TrustTier;
use super::ids::{ChannelName, EpochMs, ItemId, ScopeId, TraceId};
use super::ops::HitSource;
use super::records::{AnchorStatus, ItemStatus};
use crate::error::KernelError;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Candidate summary stored inside `traces.candidates_json` for offline `mem replay` (`TRC-01`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TraceCandidateSummary {
    /// `ItemId` or `EventId`.
    pub id: String,
    /// Item or Event.
    pub source: HitSource,
    /// Final score.
    pub score: f64,
    /// Raw BM25.
    pub raw_bm25: f64,
    /// Normalized BM25.
    pub bm25_norm: f64,
    /// Entity boost.
    pub entity_boost: f64,
    /// Scope bonus.
    pub scope_bonus: f64,
    /// Kind bonus.
    pub kind_bonus: f64,
    /// Trust multiplier.
    pub trust_mult: f64,
    /// Anchor multiplier.
    pub anchor_mult: f64,
    /// Scope depth.
    pub scope_depth: usize,
    /// Anchor freshness status, if any.
    pub anchor_status: Option<AnchorStatus>,
    /// Whether an exact entity hit occurred.
    pub has_exact_entity_hit: bool,
    /// Estimated token cost of rendering this hit as one card line.
    pub token_cost: u32,
    /// Exact UTF-8 byte length of the rendered card line (including trailing newline) for exact `mem replay` token parity.
    #[serde(default)]
    pub byte_cost: Option<u32>,
    /// Origin Root identifier.
    pub root_id: String,
    /// Distinctive tokens/paths for deterministic citation matching (`TRC-02`).
    pub citation_tokens: Vec<String>,
    /// True if item was pinned (skipped in Zone 2 unless drifted).
    #[serde(default)]
    pub pinned: bool,
}

/// Human- and machine-readable reason why a `run_gate` turn fired or stayed silent (`US-24`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum GateDecisionReason {
    /// `policy.max_hits_in_card == 0` disabled recall emission.
    DisabledByPolicy,
    /// Query produced zero eligible candidates.
    NoCandidates,
    /// Top candidate fell below `policy.score_threshold`.
    BelowThreshold {
        /// Top candidate score.
        top_score: f64,
        /// Active score threshold.
        threshold: f64,
    },
    /// Top candidate cleared threshold but did not beat the top unrelated candidate by `margin_threshold`.
    MarginTooSmall {
        /// Top candidate score.
        top_score: f64,
        /// Highest unrelated candidate score (`Jaccard < 0.30`).
        second_unrelated_score: f64,
        /// Observed margin `top_score - second_unrelated_score`.
        margin: f64,
        /// Required margin threshold.
        margin_threshold: f64,
    },
    /// Firing rule passed, but no candidate line fit inside `policy.max_card_tokens`.
    TokenBudgetExceeded {
        /// Active card token cap.
        max_card_tokens: u32,
    },
    /// Fired via exact code-entity match above threshold.
    FiredExactEntity {
        /// Top candidate score.
        top_score: f64,
        /// Active score threshold.
        threshold: f64,
    },
    /// Fired as the sole candidate or with no unrelated competing candidate.
    FiredUncontested {
        /// Top candidate score.
        top_score: f64,
        /// Active score threshold.
        threshold: f64,
    },
    /// Fired by clearing both threshold and margin over the top unrelated candidate.
    FiredMarginCleared {
        /// Top candidate score.
        top_score: f64,
        /// Highest unrelated candidate score (`Jaccard < 0.30`).
        second_unrelated_score: f64,
        /// Observed margin.
        margin: f64,
        /// Required margin threshold.
        margin_threshold: f64,
    },
}

impl GateDecisionReason {
    /// True if every `f64` carried by this reason is finite.
    pub(crate) fn has_finite_floats(&self) -> bool {
        match self {
            Self::DisabledByPolicy | Self::NoCandidates | Self::TokenBudgetExceeded { .. } => true,
            Self::BelowThreshold {
                top_score,
                threshold,
            }
            | Self::FiredExactEntity {
                top_score,
                threshold,
            }
            | Self::FiredUncontested {
                top_score,
                threshold,
            } => top_score.is_finite() && threshold.is_finite(),
            Self::MarginTooSmall {
                top_score,
                second_unrelated_score,
                margin,
                margin_threshold,
            }
            | Self::FiredMarginCleared {
                top_score,
                second_unrelated_score,
                margin,
                margin_threshold,
            } => [top_score, second_unrelated_score, margin, margin_threshold]
                .iter()
                .all(|f| f.is_finite()),
        }
    }

    /// Stable snake_case label for telemetry aggregation (`TraceStats.gate_decision_counts`).
    pub const fn label(&self) -> &'static str {
        match self {
            Self::DisabledByPolicy => "disabled_by_policy",
            Self::NoCandidates => "no_candidates",
            Self::BelowThreshold { .. } => "below_threshold",
            Self::MarginTooSmall { .. } => "margin_too_small",
            Self::TokenBudgetExceeded { .. } => "token_budget_exceeded",
            Self::FiredExactEntity { .. } => "fired_exact_entity",
            Self::FiredUncontested { .. } => "fired_uncontested",
            Self::FiredMarginCleared { .. } => "fired_margin_cleared",
        }
    }

    /// Compact human-readable summary including key score/margin figures.
    pub fn short_summary(&self) -> String {
        match self {
            Self::DisabledByPolicy => "disabled_by_policy".to_owned(),
            Self::NoCandidates => "no_candidates".to_owned(),
            Self::BelowThreshold {
                top_score,
                threshold,
            } => format!("below_threshold({top_score:.3}<{threshold:.2})"),
            Self::MarginTooSmall {
                margin,
                margin_threshold,
                ..
            } => format!("margin_too_small({margin:.3}<{margin_threshold:.2})"),
            Self::TokenBudgetExceeded { max_card_tokens } => {
                format!("token_budget_exceeded(cap={max_card_tokens})")
            }
            Self::FiredExactEntity { top_score, .. } => {
                format!("fired_exact_entity({top_score:.3})")
            }
            Self::FiredUncontested { top_score, .. } => {
                format!("fired_uncontested({top_score:.3})")
            }
            Self::FiredMarginCleared {
                top_score, margin, ..
            } => format!("fired_margin_cleared({top_score:.3},+{margin:.3})"),
        }
    }
}

/// Closed set of kernel operation kinds recorded in `traces.op_kind` (`CON-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceOpKind {
    /// Pre-turn Gate evaluation (`run_gate`).
    Gate,
    /// Resume Packet compilation (`resume`).
    Resume,
    /// Scoped FTS5 + MMR search (`search`).
    Search,
    /// Sandboxed read-only SQL query (`query_sql`, `M4a` `VS-06`).
    Query,
    /// Scoped causal Event slice (`slice_events`).
    Slice,
    /// Curated Item save (`save_item`).
    Save,
    /// Anchor freshness verification (`verify_items`).
    Verify,
    /// Advisory Claim operation (`claim_resource`).
    Claim,
}

impl TraceOpKind {
    /// All canonical wire names for `TraceOpKind`.
    pub const ALL_NAMES: &'static [&'static str] = &[
        "gate", "resume", "search", "query", "slice", "save", "verify", "claim",
    ];

    /// Canonical wire and SQLite string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gate => "gate",
            Self::Resume => "resume",
            Self::Search => "search",
            Self::Query => "query",
            Self::Slice => "slice",
            Self::Save => "save",
            Self::Verify => "verify",
            Self::Claim => "claim",
        }
    }

    /// Parse a wire string into a `TraceOpKind`.
    pub fn parse(s: &str) -> Result<Self, KernelError> {
        match s.trim() {
            "gate" => Ok(Self::Gate),
            "resume" => Ok(Self::Resume),
            "search" => Ok(Self::Search),
            "query" => Ok(Self::Query),
            "slice" => Ok(Self::Slice),
            "save" => Ok(Self::Save),
            "verify" => Ok(Self::Verify),
            "claim" => Ok(Self::Claim),
            other => Err(KernelError::InvalidInput(format!(
                "invalid trace op_kind '{other}'; expected one of: {}",
                Self::ALL_NAMES.join(", ")
            ))),
        }
    }
}

impl fmt::Display for TraceOpKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Minimal candidate citation entry stored in slice traces and parsed by citation matching (`TRC-02`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TraceCitationEntry {
    /// `ItemId` or `EventId`.
    pub id: String,
    /// Origin Root identifier.
    #[serde(default)]
    pub root_id: String,
    /// Distinctive tokens/paths for deterministic citation matching (`TRC-02`).
    #[serde(default)]
    pub citation_tokens: Vec<String>,
}

/// Candidate entry stored inside `traces.candidates_json` for a `search` trace (`TRC-01`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct SearchTraceCandidate {
    /// `ItemId` or `EventId`.
    pub id: String,
    /// Origin Root identifier.
    pub root_id: String,
    /// Item or Event.
    pub source: HitSource,
    /// Final score.
    pub score: f64,
    /// Normalized BM25.
    pub bm25_norm: f64,
    /// Entity boost.
    pub entity_boost: f64,
    /// Scope proximity bonus.
    pub scope_bonus: f64,
    /// Kind bonus.
    pub kind_bonus: f64,
    /// Trust multiplier.
    pub trust_mult: f64,
    /// Scope depth.
    pub scope_depth: usize,
    /// Whether an exact entity hit occurred.
    pub has_exact_entity_hit: bool,
    /// Distinctive tokens/paths for deterministic citation matching (`TRC-02`).
    pub citation_tokens: Vec<String>,
}

/// Stored `candidates_json` payload for a `search` trace (`TRC-01`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct SearchTracePayload {
    /// Total candidate count prior to final `limit` truncation.
    pub total_candidates: usize,
    /// Selected candidates with score breakdown and citation tokens.
    pub candidates: Vec<SearchTraceCandidate>,
}

/// Stored `candidates_json` payload for a `slice` trace (`TRC-01`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SliceTracePayload {
    /// Sliced event citation entries.
    pub candidates: Vec<TraceCitationEntry>,
}

/// Stored `candidates_json` payload for a `query` trace (`TRC-01`, `SBX-04`).
///
/// Metadata only: never the caller SQL or returned row contents, so purged or secret values cannot
/// persist in `traces` through a `query_sql` call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct QueryTracePayload {
    /// Rows returned to the caller.
    pub row_count: usize,
    /// Whether the row or byte cap dropped rows.
    pub truncated: bool,
}

/// Closed classification of Item kinds stored in `save` traces (never leaks free-form caller `kind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SaveKindClass {
    /// `rule` item.
    Rule,
    /// `principle` item.
    Principle,
    /// `decision` item.
    Decision,
    /// Anti-pattern Item.
    AntiPattern,
    /// `fact` item.
    Fact,
    /// `procedure` item.
    Procedure,
    /// `preference` item.
    Preference,
    /// Any other free-form kind.
    Other,
}

impl SaveKindClass {
    /// Classify a caller-supplied item kind into the closed telemetry set.
    pub(crate) fn classify(kind: &str) -> Self {
        // Use the stored snake_case vocabulary as the only allowlist for telemetry.
        let value = serde::de::value::StrDeserializer::<serde::de::value::Error>::new(kind);
        Self::deserialize(value).unwrap_or(Self::Other)
    }
}

/// Stored `candidates_json` payload for a `save` trace (`TRC-01`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SaveTracePayload {
    /// Closed classification of the saved item's kind.
    pub kind_class: SaveKindClass,
    /// Resulting item lifecycle status.
    pub status: ItemStatus,
    /// Resulting item trust tier.
    pub trust_tier: TrustTier,
    /// Whether the saved item is pinned.
    pub pinned: bool,
    /// True if quarantined due to session or channel taint.
    pub quarantined_by_taint: bool,
    /// True if quarantined awaiting human approval.
    pub requires_human_approval: bool,
    /// True if lineage shadowing was blocked.
    pub shadowing_blocked: bool,
    /// Number of near-duplicate active items surfaced.
    pub similar_active_count: usize,
}

/// Stored `candidates_json` payload for a `resume` trace (`TRC-01`, `RES-01`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeTracePayload {
    /// Checkpoint Item ID included in the Resume Packet, if any.
    pub checkpoint_id: Option<ItemId>,
    /// Emitted Item and Event IDs surfaced in the Resume Packet.
    pub emitted_ids: Vec<String>,
    /// Estimated token count of the compiled Resume Packet.
    pub token_count: u32,
    /// True when a workspace snapshot (reported or live) was included.
    pub has_workspace_snapshot: bool,
}

/// Stored `candidates_json` payload for a `verify` trace (`TRC-01`, `ANC-01`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyTracePayload {
    /// Verified Item IDs in request order.
    pub item_ids: Vec<ItemId>,
    /// Worst-wins aggregated freshness status per verified Item ID.
    pub statuses: BTreeMap<ItemId, AnchorStatus>,
}

/// Typed operation payload for `Kernel::record_op_trace` (`CON-06`, `TRC-01`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OpTracePayload {
    /// Telemetry payload for a `resume` operation (`RES-01`).
    Resume(ResumeTracePayload),
    /// Telemetry payload for a `verify` operation (`ANC-01`).
    Verify(VerifyTracePayload),
}

impl OpTracePayload {
    /// Trace operation kind implied by this payload.
    pub(crate) fn op_kind(&self) -> TraceOpKind {
        match self {
            Self::Resume(_) => TraceOpKind::Resume,
            Self::Verify(_) => TraceOpKind::Verify,
        }
    }
}

/// Stored `candidates_json` payload for a `gate` trace (`TRC-01`, `US-24`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GateCandidatesPayload {
    /// Top <= 10 scored candidates.
    pub candidates: Vec<TraceCandidateSummary>,
    /// Upper-triangular pairwise lexical Jaccard matrix (`n*(n-1)/2` floats).
    pub pairwise_jaccard: Vec<f64>,
    /// Wrapper overhead in tokens for the Recall Card.
    #[serde(default)]
    pub card_overhead_tokens: u32,
    /// Exact UTF-8 byte length of the wrapper XML overhead for exact `mem replay` token parity.
    #[serde(default)]
    pub card_overhead_bytes: Option<u32>,
    /// Structured explanation of why the Gate fired or stayed silent (`US-24`).
    #[serde(default)]
    pub decision_reason: Option<GateDecisionReason>,
    /// Candidate ID that triggered the Gate firing rule (even if token budget later dropped it).
    #[serde(default)]
    pub trigger_candidate_id: Option<String>,
    /// Whether Zone 1 was recompiled on this turn (`false` = kernel reused compiled Zone 1 output).
    #[serde(default)]
    pub zone1_recompiled: Option<bool>,
    /// Whether a pull-verified Pin disappearance forced immediate Zone 1 invalidation.
    #[serde(default)]
    pub zone1_critical_invalidation: Option<bool>,
    /// True if `ForgetMode::Purge` removed one or more candidates from this trace (`mem replay` excludes it).
    #[serde(default)]
    pub erasure_affected: bool,
}

impl GateCandidatesPayload {
    /// Expected number of upper-triangular pairs (`n * (n - 1) / 2`) for `n` candidates.
    pub const fn expected_pair_count(n: usize) -> usize {
        n.saturating_mul(n.saturating_sub(1)) / 2
    }

    /// True if `pairwise_jaccard` has the exact upper-triangular length for `candidates.len()`.
    pub(crate) fn has_valid_pairwise_matrix(&self) -> bool {
        self.pairwise_jaccard.len() == Self::expected_pair_count(self.candidates.len())
    }

    /// True if every float the payload serializes is finite. JSON has no NaN/Infinity, so a
    /// non-finite value would be stored as `null` and make `TraceRecord::gate_payload()` unreadable.
    pub(crate) fn has_finite_floats(&self) -> bool {
        self.pairwise_jaccard.iter().all(|f| f.is_finite())
            && self.candidates.iter().all(|c| {
                [
                    c.score,
                    c.raw_bm25,
                    c.bm25_norm,
                    c.entity_boost,
                    c.scope_bonus,
                    c.kind_bonus,
                    c.trust_mult,
                    c.anchor_mult,
                ]
                .iter()
                .all(|f| f.is_finite())
            })
            && self
                .decision_reason
                .as_ref()
                .is_none_or(GateDecisionReason::has_finite_floats)
    }

    /// Look up pairwise Jaccard similarity between candidate indices `i` and `j`.
    /// Returns `1.0` on the diagonal, symmetric `(a, b)` for off-diagonal, and `0.0` out of bounds.
    pub fn pairwise_jaccard_at(&self, i: usize, j: usize) -> f64 {
        if i == j {
            return 1.0;
        }
        let (a, b) = if i < j { (i, j) } else { (j, i) };
        let n = self.candidates.len();
        if b >= n {
            return 0.0;
        }
        let offset = a * (2 * n - a - 1) / 2 + (b - a - 1);
        self.pairwise_jaccard.get(offset).copied().unwrap_or(0.0)
    }

    /// Remove any candidates whose `id` (and optionally `root_id` during physical purge) is in `removed_ids`,
    /// compacting the upper-triangular `pairwise_jaccard` matrix so its shape remains exact (`m*(m-1)/2`)
    /// and marking `erasure_affected = true`.
    pub(crate) fn compact_removing_ids(
        &mut self,
        removed_ids: &BTreeSet<String>,
        match_root_id: bool,
    ) -> bool {
        let n = self.candidates.len();
        let keep_indices: Vec<usize> = self
            .candidates
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                !removed_ids.contains(&c.id)
                    && (!match_root_id || !removed_ids.contains(&c.root_id))
            })
            .map(|(idx, _)| idx)
            .collect();

        if keep_indices.len() == n {
            if let Some(ref trig) = self.trigger_candidate_id
                && removed_ids.contains(trig)
            {
                self.trigger_candidate_id = None;
                self.erasure_affected = true;
                return true;
            }
            return false;
        }

        let matrix_valid = self.has_valid_pairwise_matrix();
        let mut new_matrix = Vec::with_capacity(Self::expected_pair_count(keep_indices.len()));
        if matrix_valid {
            for (pos_a, &orig_a) in keep_indices.iter().enumerate() {
                for &orig_b in keep_indices.iter().skip(pos_a + 1) {
                    new_matrix.push(self.pairwise_jaccard_at(orig_a, orig_b));
                }
            }
        }

        let new_candidates = keep_indices
            .into_iter()
            .map(|idx| self.candidates[idx].clone())
            .collect();

        self.candidates = new_candidates;
        self.pairwise_jaccard = new_matrix;
        if let Some(ref trig) = self.trigger_candidate_id
            && removed_ids.contains(trig)
        {
            self.trigger_candidate_id = None;
        }
        self.erasure_affected = true;
        true
    }
}

/// Latency percentile summary in milliseconds.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct LatencySummary {
    /// Sample count.
    pub count: usize,
    /// Mean latency in ms.
    pub avg_ms: f64,
    /// 50th percentile latency in ms.
    pub p50_ms: f64,
    /// 95th percentile latency in ms.
    pub p95_ms: f64,
    /// 99th percentile latency in ms.
    pub p99_ms: f64,
    /// Max observed latency in ms.
    pub max_ms: f64,
}

/// Aggregate observability summary for dogfooding telemetry (`US-23`, `US-24`, `TRC-01`..`TRC-03`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TraceStats {
    /// Total traces inspected across all operations.
    pub total_traces: usize,
    /// Count of traces grouped by `op_kind` (`gate`, `search`, `slice`, `save`, ...).
    pub counts_by_op: BTreeMap<String, usize>,
    /// Count of traces grouped by `model_id`.
    pub counts_by_model: BTreeMap<String, usize>,
    /// Count of traces grouped by `channel`.
    pub counts_by_channel: BTreeMap<String, usize>,
    /// Total `gate` traces inspected.
    pub gate_total: usize,
    /// Number of `gate` turns that emitted a Zone 2 Recall Card.
    pub gate_fired: usize,
    /// Fraction of `gate` turns that stayed silent (`1.0 - fired / total`; `None` when `gate_total == 0`).
    pub gate_silence_rate: Option<f64>,
    /// Count of Gate decision outcomes (e.g. `below_threshold`, `fired_exact_entity`, ...).
    pub gate_decision_counts: BTreeMap<String, usize>,
    /// Mean injected tokens across fired Gate cards (`None` when `gate_fired == 0`).
    pub avg_injected_tokens_when_fired: Option<f64>,
    /// Total injected tokens across all Gate turns.
    pub total_injected_tokens: u64,
    /// Gate turns with a recorded `cited` outcome (`Some(true)` or `Some(false)`).
    pub gate_turns_with_outcome: usize,
    /// Fired Gate turns with a recorded `cited` outcome (denominator of `gate_citation_rate`).
    pub gate_fired_with_outcome: usize,
    /// Fired Gate turns where at least one emitted ID was cited.
    pub gate_fired_cited: usize,
    /// Citation rate among fired Gate turns that have a recorded turn outcome.
    pub gate_citation_rate: Option<f64>,
    /// Explicit `helped` feedback count.
    pub feedback_helped: usize,
    /// Explicit `hurt` feedback count.
    pub feedback_hurt: usize,
    /// Gate turns where Zone 1 stayed warm (`zone1_recompiled == Some(false)`).
    pub zone1_warm_turns: usize,
    /// Gate turns where Zone 1 recompiled (`zone1_recompiled == Some(true)`).
    pub zone1_recompiled_turns: usize,
    /// Gate turns where pull-verified Pin invalidation triggered Zone 1 recompile.
    pub zone1_critical_invalidations: usize,
    /// Fraction of Gate turns with Zone 1 telemetry that stayed warm (`> 0.90` target).
    pub zone1_warm_rate: Option<f64>,
    /// Latency percentiles specifically for `gate` turns.
    pub gate_latency: LatencySummary,
    /// Latency percentiles grouped by `op_kind`.
    pub latency_by_op: BTreeMap<String, LatencySummary>,
}

/// Explicit operator feedback on a Trace (`TRC-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceFeedback {
    /// The recalled memory helped the turn.
    Helped,
    /// The recalled memory hurt or distracted the turn.
    Hurt,
}

impl TraceFeedback {
    /// SQLite text representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Helped => "helped",
            Self::Hurt => "hurt",
        }
    }

    /// Parse from SQLite text representation.
    pub fn parse_db(s: &str) -> Result<Self, KernelError> {
        match s {
            "helped" => Ok(Self::Helped),
            "hurt" => Ok(Self::Hurt),
            other => Err(KernelError::Storage(format!(
                "unknown trace feedback: {other}"
            ))),
        }
    }
}

/// Persisted Trace record (`CON-02`, `TRC-01`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TraceRecord {
    /// Trace identifier.
    pub trace_id: TraceId,
    /// Primary scope of the operation.
    pub scope_id: ScopeId,
    /// Channel name.
    pub channel: ChannelName,
    /// Model ID label.
    pub model_id: String,
    /// Operation kind (`gate`, `search`, `slice`, `resume`, etc.).
    pub op_kind: TraceOpKind,
    /// Measured wall-clock latency in milliseconds.
    pub latency_ms: f64,
    /// Active Zone 1 hash, if any.
    pub zone1_hash: Option<String>,
    /// Whether the Gate fired.
    pub gate_fired: bool,
    /// Estimated tokens injected.
    pub injected_tokens: u32,
    /// Emitted IDs recorded for this trace.
    pub emitted_ids: Vec<String>,
    /// Deterministic citation boolean (`None` until `record_turn_outcome`).
    pub cited: Option<bool>,
    /// Exact emitted IDs matched in `assistant_text`.
    pub cited_ids: Vec<String>,
    /// Raw candidates JSON payload, if present.
    pub candidates_json: Option<Value>,
    /// Explicit human feedback, if recorded.
    pub feedback: Option<TraceFeedback>,
    /// Creation timestamp in epoch ms.
    pub created_at: EpochMs,
}

impl TraceRecord {
    /// Deserialize `candidates_json` as a `GateCandidatesPayload` when `op_kind == TraceOpKind::Gate`.
    pub fn gate_payload(&self) -> Option<GateCandidatesPayload> {
        if self.op_kind != TraceOpKind::Gate {
            return None;
        }
        self.candidates_json
            .as_ref()
            .and_then(|v| serde_json::from_value::<GateCandidatesPayload>(v.clone()).ok())
    }

    /// Deserialize `candidates_json` as a `ResumeTracePayload` when `op_kind == TraceOpKind::Resume`.
    pub fn resume_payload(&self) -> Option<ResumeTracePayload> {
        if self.op_kind != TraceOpKind::Resume {
            return None;
        }
        self.candidates_json
            .as_ref()
            .and_then(|v| serde_json::from_value::<ResumeTracePayload>(v.clone()).ok())
    }

    /// Deserialize `candidates_json` as a `VerifyTracePayload` when `op_kind == TraceOpKind::Verify`.
    pub fn verify_payload(&self) -> Option<VerifyTracePayload> {
        if self.op_kind != TraceOpKind::Verify {
            return None;
        }
        self.candidates_json
            .as_ref()
            .and_then(|v| serde_json::from_value::<VerifyTracePayload>(v.clone()).ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_summary(id: &str, root_id: &str) -> TraceCandidateSummary {
        TraceCandidateSummary {
            id: id.to_owned(),
            source: HitSource::Item,
            score: 0.75,
            raw_bm25: -2.0,
            bm25_norm: 0.33,
            entity_boost: 0.35,
            scope_bonus: 0.15,
            kind_bonus: 0.0,
            trust_mult: 1.0,
            anchor_mult: 1.0,
            scope_depth: 0,
            anchor_status: None,
            has_exact_entity_hit: false,
            token_cost: 20,
            byte_cost: Some(80),
            root_id: root_id.to_owned(),
            citation_tokens: Vec::new(),
            pinned: false,
        }
    }

    fn sample_payload(
        candidates: Vec<TraceCandidateSummary>,
        pairwise_jaccard: Vec<f64>,
        trigger_candidate_id: Option<&str>,
    ) -> GateCandidatesPayload {
        GateCandidatesPayload {
            candidates,
            pairwise_jaccard,
            card_overhead_tokens: 16,
            card_overhead_bytes: Some(64),
            decision_reason: None,
            trigger_candidate_id: trigger_candidate_id.map(str::to_owned),
            zone1_recompiled: None,
            zone1_critical_invalidation: None,
            erasure_affected: false,
        }
    }

    #[test]
    fn gate_candidates_payload_pairwise_jaccard_lookup_and_validation() {
        assert_eq!(GateCandidatesPayload::expected_pair_count(0), 0);
        assert_eq!(GateCandidatesPayload::expected_pair_count(1), 0);
        assert_eq!(GateCandidatesPayload::expected_pair_count(2), 1);
        assert_eq!(GateCandidatesPayload::expected_pair_count(4), 6);
        assert_eq!(GateCandidatesPayload::expected_pair_count(10), 45);

        // 4 candidates -> 6 pairs: (0,1), (0,2), (0,3), (1,2), (1,3), (2,3)
        let payload = sample_payload(
            vec![
                sample_summary("c0", "r0"),
                sample_summary("c1", "r1"),
                sample_summary("c2", "r2"),
                sample_summary("c3", "r3"),
            ],
            vec![0.11, 0.22, 0.33, 0.44, 0.55, 0.66],
            Some("c0"),
        );
        assert!(payload.has_valid_pairwise_matrix());

        // Diagonal returns 1.0.
        for i in 0..4 {
            assert_eq!(payload.pairwise_jaccard_at(i, i), 1.0);
        }

        // Exact symmetric lookup for all pairs.
        let expected = [
            (0, 1, 0.11),
            (0, 2, 0.22),
            (0, 3, 0.33),
            (1, 2, 0.44),
            (1, 3, 0.55),
            (2, 3, 0.66),
        ];
        for (a, b, val) in expected {
            assert_eq!(payload.pairwise_jaccard_at(a, b), val);
            assert_eq!(payload.pairwise_jaccard_at(b, a), val);
        }

        // Out-of-bounds off-diagonal returns 0.0.
        assert_eq!(payload.pairwise_jaccard_at(0, 4), 0.0);
        assert_eq!(payload.pairwise_jaccard_at(4, 1), 0.0);
        assert_eq!(payload.pairwise_jaccard_at(9, 10), 0.0);

        // Truncated matrix fails validation.
        let bad = sample_payload(
            vec![sample_summary("c0", "r0"), sample_summary("c1", "r1")],
            Vec::new(),
            None,
        );
        assert!(!bad.has_valid_pairwise_matrix());
    }

    #[test]
    fn gate_candidates_payload_compact_removing_ids_preserves_submatrix_and_flags() {
        // 4 candidates -> pairs: (0,1)=0.1, (0,2)=0.2, (0,3)=0.3, (1,2)=0.4, (1,3)=0.5, (2,3)=0.6
        let mut payload = sample_payload(
            vec![
                sample_summary("c0", "r0"),
                sample_summary("c1", "r1"),
                sample_summary("c2", "r_shared"),
                sample_summary("c3", "r3"),
            ],
            vec![0.1, 0.2, 0.3, 0.4, 0.5, 0.6],
            Some("c1"),
        );

        // Removing an absent ID is a no-op.
        let mut absent = BTreeSet::new();
        absent.insert("missing".to_owned());
        assert!(!payload.compact_removing_ids(&absent, true));
        assert!(!payload.erasure_affected);
        assert_eq!(payload.candidates.len(), 4);

        // With match_root_id = false, removing a root_id leaves the visible descendant intact.
        let mut root_only = BTreeSet::new();
        root_only.insert("r_shared".to_owned());
        assert!(!payload.compact_removing_ids(&root_only, false));
        assert!(!payload.erasure_affected);
        assert_eq!(payload.candidates.len(), 4);

        // Remove c1 by id and c2 by root_id (purge mode); remaining candidates are [c0, c3] with pair (0,3)=0.3.
        let mut removed = BTreeSet::new();
        removed.insert("c1".to_owned());
        removed.insert("r_shared".to_owned());
        assert!(payload.compact_removing_ids(&removed, true));
        assert!(payload.erasure_affected);
        assert!(payload.trigger_candidate_id.is_none());
        assert_eq!(
            payload
                .candidates
                .iter()
                .map(|c| c.id.as_str())
                .collect::<Vec<_>>(),
            vec!["c0", "c3"]
        );
        assert!(payload.has_valid_pairwise_matrix());
        assert_eq!(payload.pairwise_jaccard, vec![0.3]);
        assert_eq!(payload.pairwise_jaccard_at(0, 1), 0.3);

        // Removing only trigger_candidate_id when no candidate matches still marks erasure_affected.
        let mut trig_only = sample_payload(
            vec![sample_summary("c0", "r0")],
            Vec::new(),
            Some("orphan_trigger"),
        );
        let mut rem_trig = BTreeSet::new();
        rem_trig.insert("orphan_trigger".to_owned());
        assert!(trig_only.compact_removing_ids(&rem_trig, false));
        assert!(trig_only.trigger_candidate_id.is_none());
        assert!(trig_only.erasure_affected);
        assert_eq!(trig_only.candidates.len(), 1);

        // Invalid matrix stays empty on compaction rather than synthesizing bogus entries.
        let mut bad_matrix = sample_payload(
            vec![
                sample_summary("c0", "r0"),
                sample_summary("c1", "r1"),
                sample_summary("c2", "r2"),
            ],
            vec![0.5], // expected 3, invalid
            None,
        );
        let mut rem_c1 = BTreeSet::new();
        rem_c1.insert("c1".to_owned());
        assert!(bad_matrix.compact_removing_ids(&rem_c1, false));
        assert_eq!(bad_matrix.candidates.len(), 2);
        assert!(bad_matrix.pairwise_jaccard.is_empty());
        assert!(!bad_matrix.has_valid_pairwise_matrix());
    }
}
