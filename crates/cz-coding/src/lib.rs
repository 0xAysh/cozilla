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
mod types;
mod zones;

pub use harness::CodingHarness;
pub use policy::{
    apply_coding_policy, coding_echo_markers, coding_kernel_config, coding_scoring_profile,
};
pub use types::{
    AnchorVerification, GatePolicy, GateRequest, GateResponse, ItemVerificationResult,
    OverflowWarning, ReplayReport, ReplayRequest, VerifyRequest, VerifyResponse, Zone1Packet,
    Zone1Request,
};
