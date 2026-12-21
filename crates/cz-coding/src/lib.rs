//! Cozilla coding-agent vertical (`cz-coding`, Layer 3 per ADR-0009).
//!
//! Owns the pre-turn `Gate`, the Zone 1 `L0 TOC` compiler, and offline `mem replay`, built
//! entirely on `cz-core`'s public `Kernel` interface: scoped reads, trace-free recall retrieval,
//! and the atomic `commit_zone1` / `commit_recall` commits. This crate never touches SQLite.

mod anchors;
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
