//! Continual-learning curation state and cost-ledger contracts (`CON-06a`, `CUR-02`..`CUR-04`, `M4c`).

use serde::{Deserialize, Serialize};

use super::context::{RequestContext, ScopeChainRequest};
use super::ids::{EpochMs, EventId, ItemId, LamportTs, ScopeId};
use super::links::LinkRecord;
use super::ops::{SaveItemReceipt, SaveItemRequest};
use crate::error::KernelError;

/// Which tier of the continual-learning engine produced a curation run (`CUR-01`..`CUR-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CurationTier {
    /// Tier 1: mechanical Dated Session Digest.
    Digest,
    /// Tier 2: High-Surprise Deep Dream.
    DeepDream,
    /// Tier 2: periodic REM Cross-Session Synthesis.
    RemSynthesis,
    /// Tier 2: Failure / `hurt` Post-Mortem.
    PostMortem,
}

impl CurationTier {
    /// The `curation_budget_log.tier` column value.
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Digest => "digest",
            Self::DeepDream => "deep_dream",
            Self::RemSynthesis => "rem_synthesis",
            Self::PostMortem => "post_mortem",
        }
    }

    /// Parse a stored `curation_budget_log.tier` value.
    pub fn parse_db(raw: &str) -> Result<Self, KernelError> {
        match raw {
            "digest" => Ok(Self::Digest),
            "deep_dream" => Ok(Self::DeepDream),
            "rem_synthesis" => Ok(Self::RemSynthesis),
            "post_mortem" => Ok(Self::PostMortem),
            other => Err(KernelError::Storage(format!(
                "unknown curation tier '{other}' in store"
            ))),
        }
    }
}

/// Per-Scope continual-learning watermarks (`curation_state`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurationState {
    /// Scope these watermarks belong to.
    pub scope_id: ScopeId,
    /// Highest Event Lamport timestamp already curated.
    pub last_curated_lamport_ts: LamportTs,
    /// Wall-clock time the curated watermark last advanced.
    pub last_curated_at: Option<EpochMs>,
    /// Wall-clock time of the last `RemSynthesis` run.
    pub last_rem_at: Option<EpochMs>,
    /// Highest Event Lamport timestamp already scored by the `$0` surprise detector.
    pub surprise_watermark_ts: LamportTs,
    /// Last time any watermark row write happened (Clock-stamped).
    pub updated_at: EpochMs,
}

/// One finished curation run to log and fold into the watermarks (`record_curation_run`).
///
/// Cursors are absolute high-water marks: a value below the stored cursor never moves it back.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordCurationRunRequest {
    /// Scope the run curated.
    pub scope_id: ScopeId,
    /// Tier that ran; only `RemSynthesis` updates `last_rem_at`.
    pub tier: CurationTier,
    /// Curated Lamport watermark after the run.
    pub last_curated_lamport_ts: LamportTs,
    /// Surprise Lamport watermark after the run.
    pub surprise_watermark_ts: LamportTs,
    /// Model that served the run (`1..` non-empty; `"local"`-style labels allowed).
    pub model_id: String,
    /// Reasoning effort requested from the model, if any.
    pub reasoning_effort: Option<String>,
    /// Billed input tokens.
    pub input_tokens: u64,
    /// Portion of the input served from the prompt cache.
    pub cached_input_tokens: u64,
    /// Billed output tokens.
    pub output_tokens: u64,
    /// Estimated cost in millionths of a dollar.
    pub estimated_cost_micros: u64,
    /// Number of deltas the run applied to Items and Links.
    pub deltas_applied: u32,
}

/// Aggregated `curation_budget_log` usage (`CUR-04`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurationBudgetSummary {
    /// Number of logged runs.
    pub run_count: u64,
    /// Sum of billed input tokens.
    pub total_input_tokens: u64,
    /// Sum of cached input tokens.
    pub total_cached_input_tokens: u64,
    /// Sum of billed output tokens.
    pub total_output_tokens: u64,
    /// Sum of estimated cost in millionths of a dollar.
    pub total_cost_micros: u64,
}

/// Bounded, trace-free read of the oldest eligible Events in the primary Scope.
#[derive(Clone, Debug)]
pub struct CurationEventsRequest {
    pub ctx: RequestContext,
    pub scope_chain: ScopeChainRequest,
    pub since_lamport_ts: LamportTs,
    /// Maximum number of Events to return, in `1..=100`.
    pub limit: usize,
}

/// Bounded, trace-free read of active unpinned Items backed by clean L2 evidence.
#[derive(Clone, Debug)]
pub struct CurationItemsRequest {
    pub ctx: RequestContext,
    pub scope_chain: ScopeChainRequest,
    /// Maximum number of Items to return, in `1..=200`.
    pub limit: usize,
}

/// Cursor snapshot taken when planning work, for compare-and-set under the writer lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurationCursors {
    pub last_curated_lamport_ts: LamportTs,
    pub surprise_watermark_ts: LamportTs,
    pub last_rem_at: Option<EpochMs>,
}

impl Default for CurationCursors {
    fn default() -> Self {
        Self {
            last_curated_lamport_ts: LamportTs::ZERO,
            surprise_watermark_ts: LamportTs::ZERO,
            last_rem_at: None,
        }
    }
}

impl From<&CurationState> for CurationCursors {
    fn from(state: &CurationState) -> Self {
        Self {
            last_curated_lamport_ts: state.last_curated_lamport_ts,
            surprise_watermark_ts: state.surprise_watermark_ts,
            last_rem_at: state.last_rem_at,
        }
    }
}

/// Advance the surprise cursor for an unpaid skip.
#[derive(Clone, Debug)]
pub struct AdvanceSurpriseWatermarkRequest {
    pub ctx: RequestContext,
    pub scope_id: ScopeId,
    pub expected_cursors: CurationCursors,
    pub surprise_watermark_ts: LamportTs,
}

/// Per-call counts and estimated cost, in millionths of a dollar.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurationUsage {
    pub input_tokens: u64,
    pub cached_input_tokens: u64,
    pub output_tokens: u64,
    pub estimated_cost_micros: u64,
}

/// Reserve the conservative ceiling for one call before transport.
#[derive(Clone, Debug)]
pub struct ReserveCurationRunRequest {
    pub ctx: RequestContext,
    pub scope_id: ScopeId,
    pub tier: CurationTier,
    pub model_id: String,
    pub reasoning_effort: Option<String>,
    pub upper_bound: CurationUsage,
    pub per_run_cap_micros: u64,
    pub rolling_24h_cap_micros: u64,
}

/// Opaque receipt for a reservation, serializable by trusted callers for later collection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CurationRunId(pub(crate) String);

/// Link whose source is the Item persisted by this delta.
#[derive(Clone, Debug)]
pub struct CurationLink {
    pub rel: String,
    pub dst_id: String,
    pub weight: f64,
    pub meta: serde_json::Value,
}

/// One governed Item save and its proposed outgoing Links.
#[derive(Clone, Debug)]
pub struct CurationSave {
    /// Require separate human review without implicitly requesting a Pin.
    pub review_only: bool,
    pub item: SaveItemRequest,
    pub links: Vec<CurationLink>,
}

/// Apply a validated result against the state and exact evidence used to prepare its input.
#[derive(Clone, Debug)]
pub struct CurationApplication {
    pub scope_chain: ScopeChainRequest,
    pub expected_cursors: CurationCursors,
    /// The exclusive lower bound used for a session slice. REM leaves the Event cursors alone.
    pub since_lamport_ts: LamportTs,
    /// Exact input Event IDs, in ascending Lamport order for a session slice.
    pub event_ids: Vec<EventId>,
    /// Exact presented Item IDs, including eligible lineage targets.
    pub item_ids: Vec<ItemId>,
    pub saves: Vec<CurationSave>,
}

/// Finalize one reserved run.
#[derive(Clone, Debug)]
pub struct SettleCurationRunRequest {
    pub ctx: RequestContext,
    pub run_id: CurationRunId,
    /// When absent, retain the reserved upper bound.
    pub usage: Option<CurationUsage>,
    /// When absent, settle cost alone, leaving all cursors intact.
    pub application: Option<CurationApplication>,
}

/// Committed effects and usage of a successful curation result.
#[derive(Clone, Debug)]
pub struct CurationCommitReceipt {
    pub items: Vec<SaveItemReceipt>,
    pub links: Vec<LinkRecord>,
    pub usage: CurationBudgetSummary,
}

/// Durable result of settlement. Unknown receipts return an error.
#[derive(Debug)]
pub enum CurationSettlement {
    Applied(CurationCommitReceipt),
    CostOnly(CurationBudgetSummary),
    /// Application or usage validation failed. Only the charge was committed.
    Rejected {
        error: KernelError,
        usage: CurationBudgetSummary,
    },
    AlreadySettled,
}
