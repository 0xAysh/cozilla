//! Cozilla core (`cz-core`) — deep embedded Rust + SQLite WAL memory kernel.

mod anchors;
mod brand;
mod change_log;
mod curation;
mod diff;
mod doctor;
mod entity_mentions;
mod error;
mod ingest;
mod invariants;
mod items;
mod kernel;
mod links;
mod migrations;
mod os_adapters;
mod query_sql;
mod reads;
pub(crate) mod sandbox;
pub(crate) mod sanitize;
pub(crate) mod scopes;
mod seams;
mod search;
mod sessions;
mod slice;
mod taint;
mod tokenizer;
pub(crate) mod tombstones;
mod traces;
mod types;
mod utility;

// PV2-A typed recall seams + pure lexical/digest helpers for the coding vertical (`CON-06`, `PRV-04`).
mod recall;
pub use search::{
    MmrKey, RecallReranker, RerankCandidate, RerankScore, compact_snippet, select_mmr_indices,
    validate_external_candidates,
};
pub use tokenizer::jaccard_similarity as lexical_jaccard;

/// Deterministically redact secrets using the kernel's `ING-03` patterns (`CLI-02`).
pub fn redact_secrets(input: &str) -> Result<String, KernelError> {
    sanitize::redact_secrets_str(input).map(|(redacted, _)| redacted)
}
pub use types::{
    CommitRecallReceipt, CommitRecallRequest, CommitZone1Request, RecallCandidate,
    RecallCandidatesRequest, RecallCandidatesResponse, WarmZone1State, Zone1CommitUpdate,
    Zone1Status,
};

pub use anchors::MAX_ANCHORS_PER_ITEM;
pub use brand::BrandConfig;
pub use error::KernelError;
pub use ingest::{IngestEnvelopeDefaults, parse_ingest_envelope_json};
pub use kernel::Kernel;
pub use os_adapters::{OsClock, OsEntropy, OsWorkspaceFs};
pub use seams::{
    Clock, Entropy, FileMeta, ReadOutcome, WorkspaceFs, WorkspaceSnapshot, is_safe_relative_path,
    is_secret_path,
};
pub use tokenizer::tokenize_identifiers;
pub use types::{
    AnchorCacheEntry, AnchorCacheWrite, AnchorId, AnchorInput, AnchorRecord, AnchorStatus,
    AuthorId, ChannelName, ChannelTrustPolicy, DiffReport, DoctorReport, EchoMarker,
    EnsureScopeRequest, EpochMs, EventId, EventRecord, ExternalCandidate, FeedbackReceipt,
    FinalizeTurnReceipt, FinalizeTurnRequest, ForgetMode, ForgetTargetPreview,
    GateCandidatesPayload, GateDecisionReason, GcReport, HitSource, HumanApproval, InboxRequest,
    IngestReceipt, IngestRequest, ItemId, ItemRecord, ItemStatus, KernelConfig, KernelFeatures,
    LamportTs, LatencySummary, MmrMode, OpTracePayload, PruneReport, QuarantineReport,
    QuerySqlRequest, QuerySqlResponse, RecordOpTraceRequest, RequestContext, ResourceKey,
    ResumeTracePayload, SaveItemReceipt, SaveItemRequest, ScopeChainRequest, ScopeId, ScopeRecord,
    ScoringProfile, SearchHit, SearchRequest, SearchResponse, SearchSortOrder, SessionId,
    SessionState, SessionTurn, Sha256Hex, SimilarItemHit, SliceRequest, SliceResponse,
    SynchronousLevel, TokenCount, TombstoneRecord, TombstoneTarget, ToolTaintPolicy,
    TraceCandidateSummary, TraceFeedback, TraceId, TraceOpKind, TraceRecord, TraceStats, TrustTier,
    TurnOutcomeReceipt, UnboundSessionPolicy, VerifyTracePayload, WorkspaceRoot,
};
// Scoped Links and Item utility counters (`M4b`, `STO-12`, `TRC-02b`).
pub use types::{ItemUtility, LinkId, LinkInput, LinkRecord, ListLinksRequest, UpsertLinksRequest};
// Bounded scoped reads (`PV2-A`, `PRV-06`, `RT-41`).
pub use types::{ChangeLogEntry, ChangeOp, ChangeTargetKind, IndexableRecord};
pub use types::{
    EventCursor, EventPage, GetEventsRequest, ItemCursor, ItemPage, ListEventsRequest,
    ListItemsRequest, ScopeStats, ScopeStatsReport,
};
// Continual-learning curation state and cost ledger (`M4c`, `CON-06a`, `CUR-02`..`CUR-04`).
pub use types::{
    AdvanceSurpriseWatermarkRequest, CurationApplication, CurationBudgetSummary,
    CurationCommitReceipt, CurationCursors, CurationEventsRequest, CurationItemsRequest,
    CurationLink, CurationRunId, CurationSave, CurationSettlement, CurationState, CurationTier,
    CurationUsage, RecordCurationRunRequest, ReserveCurationRunRequest, SettleCurationRunRequest,
};
