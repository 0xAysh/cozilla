//! `CodingHarness`: the coding vertical's deep entry module over one `Kernel` (`CON-06`, ADR-0009).

use cz_core::{
    AnchorInput, Clock, Entropy, Kernel, KernelError, RecallReranker, RequestContext,
    SearchRequest, SearchResponse, WorkspaceFs, validate_external_candidates,
};

use crate::search_hints::parse_date_range_hint;
use crate::types::{
    GatePolicy, GateRequest, GateResponse, ReplayReport, ReplayRequest, ResumeRequest,
    ResumeResponse, VerifyRequest, VerifyResponse, Zone1Packet, Zone1Request,
};
use crate::{anchors, gate, replay, resume, zones};

/// Coding-vertical harness: Zone 1 compilation, the pre-turn Gate, and offline replay, built only
/// on `Kernel`'s public interface.
///
/// The `GatePolicy` is validated once at construction, so an invalid policy is unrepresentable.
pub struct CodingHarness<'a, C: Clock, F: WorkspaceFs, E: Entropy> {
    kernel: &'a Kernel<C, F, E>,
    gate_policy: GatePolicy,
}

impl<'a, C: Clock, F: WorkspaceFs, E: Entropy> CodingHarness<'a, C, F, E> {
    /// Bind a harness to `kernel` with an explicit, validated `GatePolicy`.
    pub fn new(kernel: &'a Kernel<C, F, E>, gate_policy: GatePolicy) -> Result<Self, KernelError> {
        gate_policy.validate()?;
        Ok(Self {
            kernel,
            gate_policy,
        })
    }

    /// Bind a harness to `kernel` with `GatePolicy::default()`.
    pub fn with_default_policy(kernel: &'a Kernel<C, F, E>) -> Result<Self, KernelError> {
        Self::new(kernel, GatePolicy::default())
    }

    /// Compile or warm-verify Zone 1 `L0 TOC` (`ZON-01`, `ZON-02`).
    ///
    /// Reads run on scoped read handles; a recompile for a bound Session is persisted through
    /// `Kernel::commit_zone1`, which revalidates every rendered Pin.
    pub fn compile_zone1(&self, req: Zone1Request) -> Result<Zone1Packet, KernelError> {
        zones::compile_zone1(self.kernel, &self.gate_policy, req)
    }

    /// Execute the calibrated `<50 ms` pre-turn Gate (`GAT-01`..`GAT-03`, `ZON-02`, `TRC-01`).
    ///
    /// Renders `<mem-recall>` only from ids accepted by `Kernel::commit_recall`; a concurrent
    /// visibility change re-plans from fresh reads. If the writer stays busy past the short commit
    /// budget the read-consistent card is returned with `trace_id: None, turn_id: None`.
    ///
    /// `external_candidates` are validated before any read or `ERR_PRIVILEGE_VIOLATION` narrowing
    /// check (`SRC-05`), so an out-of-contract list is always `ERR_INVALID_INPUT`.
    pub fn run_gate(&self, req: GateRequest) -> Result<GateResponse, KernelError> {
        validate_external_candidates(&req.external_candidates)?;
        gate::run_gate(self.kernel, &self.gate_policy, &req)
    }

    /// Run offline non-regression replay over logged `gate` traces (`TRC-03`, `RT-30`).
    pub fn replay_traces(&self, req: ReplayRequest) -> Result<ReplayReport, KernelError> {
        replay::replay_traces(self.kernel, &req)
    }

    /// Execute scoped FTS5 + MMR search with optional live per-worktree anchor verification
    /// (`CON-06`, `CON-08`, `SRC-03` item 5, `ANC-01`).
    ///
    /// When `req.verify_anchors` is `true`, verifies the top `<= 12` `Item` hits via
    /// `Kernel::list_anchors_for_items` and applies `anchor_mult` (`Current = 1.00`,
    /// `Unknown = 0.90`, `Drifted = 0.55`, `Missing = 0.25` with `stale_badge = "[STALE · MISSING]"`),
    /// re-sorting by `(score DESC, scope_depth ASC, id ASC)`. Unanchored items, Events, and
    /// `verify_anchors = false` incur zero filesystem calls.
    ///
    /// Note: the `Search` trace persisted by `Kernel::search` records pre-anchor scores.
    ///
    /// When the caller bounds neither `since`, `until`, nor `as_of`, a deterministic date-range
    /// hint in the query (`"in March 2025"`, `"last week"`, ...) fills `since`/`until` from
    /// `Kernel::clock()`; the query text and any explicit bound are never touched (`SRC-07` step 3).
    pub fn search(&self, req: SearchRequest) -> Result<SearchResponse, KernelError> {
        self.search_with_reranker(req, None)
    }

    /// [`Self::search`] with an optional caller-supplied [`RecallReranker`] (`SRC-08b`, `CON-06`).
    ///
    /// Runs `Kernel::search_with_reranker` (or `Kernel::search` when `reranker` is `None`), then
    /// applies capped live per-worktree anchor verification when `req.verify_anchors` is `true`.
    pub fn search_with_reranker(
        &self,
        mut req: SearchRequest,
        reranker: Option<&dyn RecallReranker>,
    ) -> Result<SearchResponse, KernelError> {
        if req.since.is_none()
            && req.until.is_none()
            && req.as_of.is_none()
            && let Some(hint) = parse_date_range_hint(&req.query, self.kernel.clock().now_ms())
        {
            req.since = hint.since;
            req.until = hint.until;
        }
        anchors::search_with_anchors(self.kernel, req, reranker)
    }

    /// Populate save-time `fingerprint` (and `"rolling"` for `code_span`) on `AnchorInput`s lacking
    /// one (`CON-06`, `ANC-02`, `ANC-03`).
    ///
    /// Caller-supplied fingerprints are preserved; inputs that cannot be fingerprinted (no bound
    /// `workspace_root`, guardrail rejection, missing file/span/heading, or unknown verifier) are
    /// returned unchanged and will verify as `Unknown`.
    pub fn fingerprint_anchors(
        &self,
        ctx: &RequestContext,
        anchors: Vec<AnchorInput>,
    ) -> Result<Vec<AnchorInput>, KernelError> {
        anchors::fingerprint_anchors(self.kernel, ctx, anchors)
    }

    /// Verify live per-worktree `Anchor` freshness for `1..=50` Item IDs (`CON-06`, `ANC-01`..`ANC-04`, `RT-19`).
    ///
    /// Invisible and nonexistent Item IDs are omitted identically; visible unanchored Items return
    /// `status: None` with zero filesystem calls. Persists cache deltas when `ctx.workspace_root()`
    /// is bound and records a `TraceOpKind::Verify` trace.
    pub fn verify_items(&self, req: VerifyRequest) -> Result<VerifyResponse, KernelError> {
        anchors::verify_items(self.kernel, req)
    }

    /// Compile a bounded (`<= 650` tokens) Zone-2 `<mem-recall op="resume">` handoff packet for a
    /// worktree Scope (`CON-06`, `CON-08`, `RES-01`..`RES-04`).
    ///
    /// Selects a Checkpoint strictly in `scope_chain.primary`, verifies anchors for up to 12 items,
    /// includes reported or live workspace state without inventing status/test results, and records
    /// a `TraceOpKind::Resume` trace.
    pub fn resume(&self, req: ResumeRequest) -> Result<ResumeResponse, KernelError> {
        resume::resume(self.kernel, req)
    }
}
