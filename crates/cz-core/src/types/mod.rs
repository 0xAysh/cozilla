//! Frozen domain newtypes, configs, and request/response contracts (`CON-04`, `CON-06a`).

mod coding;
mod config;
mod context;
mod ids;
mod ops;
mod reads;
mod recall;
mod records;
mod trace;

pub use coding::{
    FeedbackReceipt, FinalizeTurnReceipt, FinalizeTurnRequest, GatePolicy, GateRequest,
    GateResponse, OverflowWarning, ReplayReport, ReplayRequest, SessionTurn, TurnOutcomeReceipt,
    Zone1Packet, Zone1Request,
};
pub(crate) use config::MAX_ECHO_MARKERS;
pub use config::{
    ChannelTrustPolicy, EchoMarker, KernelConfig, KernelFeatures, ScoringProfile, SynchronousLevel,
    ToolTaintPolicy,
};
pub use context::{
    ForgetMode, HumanApproval, RequestContext, ScopeChainRequest, TombstoneTarget, TrustTier,
    UnboundSessionPolicy,
};
pub(crate) use ids::{AnchorId, validate_kind};
pub use ids::{
    AuthorId, ChannelName, EpochMs, EventId, ItemId, LamportTs, ResourceKey, ScopeId, SessionId,
    Sha256Hex, TokenCount, TraceId, WorkspaceRoot,
};
pub use ops::{
    AnchorInput, DiffReport, DoctorReport, EnsureScopeRequest, GcReport, HitSource, InboxRequest,
    IngestReceipt, IngestRequest, PruneReport, QuarantineReport, SaveItemReceipt, SaveItemRequest,
    SearchHit, SearchRequest, SearchResponse, SliceRequest, SliceResponse,
};
pub use reads::{
    EventCursor, EventPage, GetEventsRequest, ItemCursor, ItemPage, ListEventsRequest,
    ListItemsRequest, ScopeStats, ScopeStatsReport,
};
pub use recall::{
    CommitRecallReceipt, CommitRecallRequest, CommitZone1Request, RecallCandidate,
    RecallCandidatesRequest, RecallCandidatesResponse, WarmZone1State, Zone1CommitUpdate,
    Zone1Status,
};
pub use records::{
    AnchorStatus, EventRecord, ForgetTargetPreview, ItemRecord, ItemStatus, ScopeRecord,
    SessionState, SimilarItemHit, TombstoneRecord,
};
pub use trace::{
    GateCandidatesPayload, GateDecisionReason, LatencySummary, TraceCandidateSummary,
    TraceFeedback, TraceOpKind, TraceRecord, TraceStats,
};
pub(crate) use trace::{
    SaveKindClass, SaveTracePayload, SearchTraceCandidate, SearchTracePayload, SliceTracePayload,
    TraceCitationEntry,
};
