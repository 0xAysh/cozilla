//! Frozen domain newtypes, configs, and request/response contracts (`CON-04`, `CON-06a`).

mod change_log;
mod config;
mod context;
mod curation;
mod ids;
mod links;
mod ops;
mod reads;
mod recall;
mod records;
mod trace;
mod utility;

pub use change_log::{ChangeLogEntry, ChangeOp, ChangeTargetKind, IndexableRecord};
pub(crate) use config::MAX_ECHO_MARKERS;
pub use config::{
    ChannelTrustPolicy, EchoMarker, KernelConfig, KernelFeatures, ScoringProfile, SynchronousLevel,
    ToolTaintPolicy,
};
pub use context::{
    ForgetMode, HumanApproval, RequestContext, ScopeChainRequest, TombstoneTarget, TrustTier,
    UnboundSessionPolicy,
};
pub use curation::{
    AdvanceSurpriseWatermarkRequest, CurationApplication, CurationBudgetSummary,
    CurationCommitReceipt, CurationCursors, CurationEventsRequest, CurationItemsRequest,
    CurationLink, CurationRunId, CurationSave, CurationSettlement, CurationState, CurationTier,
    CurationUsage, RecordCurationRunRequest, ReserveCurationRunRequest, SettleCurationRunRequest,
};
pub use ids::{
    AnchorId, AuthorId, ChannelName, EpochMs, EventId, ItemId, LamportTs, LinkId, ResourceKey,
    ScopeId, SessionId, Sha256Hex, TokenCount, TraceId, WorkspaceRoot,
};
pub(crate) use ids::{encode_ulid, validate_kind};
pub use links::{LinkInput, LinkRecord, ListLinksRequest, UpsertLinksRequest};
pub use ops::{
    AnchorCacheWrite, AnchorInput, DiffReport, DoctorReport, EnsureScopeRequest, ExternalCandidate,
    FeedbackReceipt, FinalizeTurnReceipt, FinalizeTurnRequest, GcReport, HitSource, InboxRequest,
    IngestReceipt, IngestRequest, MmrMode, PruneReport, QuarantineReport, QuerySqlRequest,
    QuerySqlResponse, RecordOpTraceRequest, SaveItemReceipt, SaveItemRequest, SearchHit,
    SearchRequest, SearchResponse, SearchSortOrder, SliceRequest, SliceResponse,
    TurnOutcomeReceipt,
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
    AnchorCacheEntry, AnchorRecord, AnchorStatus, EventRecord, ForgetTargetPreview, ItemRecord,
    ItemStatus, ScopeRecord, SessionState, SessionTurn, SimilarItemHit, TombstoneRecord,
};
pub use trace::{
    GateCandidatesPayload, GateDecisionReason, LatencySummary, OpTracePayload, ResumeTracePayload,
    TraceCandidateSummary, TraceFeedback, TraceOpKind, TraceRecord, TraceStats, VerifyTracePayload,
};
pub(crate) use trace::{
    QueryTracePayload, SaveKindClass, SaveTracePayload, SearchTraceCandidate, SearchTracePayload,
    SliceTracePayload, TraceCitationEntry,
};
pub use utility::ItemUtility;
