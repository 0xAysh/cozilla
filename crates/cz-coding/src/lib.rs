//! Cozilla coding-agent vertical (`cz-coding`, Layer 3 per ADR-0009).
//!
//! Owns the pre-turn `Gate`, the Zone 1 `L0 TOC` compiler, and offline `mem replay`, built
//! entirely on `cz-core`'s public `Kernel` interface: scoped reads, trace-free recall retrieval,
//! and the atomic `commit_zone1` / `commit_recall` commits. This crate never touches SQLite.

mod anchors;
pub mod curate;
mod gate;
mod harness;
mod policy;
mod replay;
mod resume;
mod salience;
mod search_hints;
mod similar;
mod types;
mod zones;

pub use curate::{
    ApplyCurationRequest, ApplyReservedCurationRequest, CanonicalStateDelta, CanonicalStateKind,
    CorrectionDelta, CrossScopePromotionCandidate, CrossScopePromotionReport,
    CrossScopePromotionRequest, CuratedNonDigestKind, CurationBatch, CurationBatchRequest,
    CurationDelta, CurationInputSet, CurationPrices, CurationProposal, CurationReport,
    DEFAULT_HURT_REVIEW_THRESHOLD, DEFAULT_PIN_MIN_USEFUL, DEFAULT_REM_RUN_CAP_MICROS,
    DEFAULT_ROLLING_CAP_MICROS, DEFAULT_SESSION_RUN_CAP_MICROS, HurtReviewCandidate,
    LEARNINGS_GLOBAL_SCOPE, MAX_REM_DELTAS, MAX_REM_ITEMS, MAX_SCOPE_CHAIN_LEN,
    MAX_SEMANTIC_SIMILAR_HINTS, MAX_SESSION_DELTAS, MAX_SESSION_EVENTS, MIN_PROMOTION_ROOTS,
    MIN_SIMILAR_HINT_SCORE, OutcomeReviewConfig, OutcomeReviewPlan, OutcomeReviewReport,
    OutcomeReviewRequest, PinCandidate, ProceduralDelta, ProceduralKind, ProposedLink,
    RemPlaybookMergeDelta, RemStateMergeDelta, RemSynthesisRequest, ReservedCurationReport,
    SessionDigestDelta, SimilarItemHint, SurpriseCheckRequest, SurpriseReport, SurpriseSignal,
    budget_micros, curator_context, default_reasoning_effort, default_run_cap_micros,
    default_tier_token_headroom, effective_run_cap_micros, loopback_zero_usage,
    parse_curation_proposal,
};
pub use harness::CodingHarness;
pub use policy::{
    apply_coding_policy, coding_echo_markers, coding_kernel_config, coding_scoring_profile,
};
pub use salience::{SalienceConfig, utility_salience_multiplier};
pub use search_hints::{DateRangeHint, parse_date_range_hint};
pub use similar::{
    enrich_similar_active, merge_similar_active, similar_item_exclude_ids, similar_item_query_text,
};
pub use types::{
    AnchorVerification, EventPointer, GatePolicy, GateRequest, GateResponse, ItemSummary,
    ItemVerificationResult, OverflowWarning, ReplayReport, ReplayRequest, ResumeRequest,
    ResumeResponse, VerifyRequest, VerifyResponse, WorkspaceSource, Zone1Packet, Zone1Request,
};
