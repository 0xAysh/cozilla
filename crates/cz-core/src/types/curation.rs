//! Continual-learning curation state and cost-ledger contracts (`CON-06a`, `CUR-02`..`CUR-04`, `M4c`).

use serde::{Deserialize, Serialize};

use super::ids::{EpochMs, LamportTs, ScopeId};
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
