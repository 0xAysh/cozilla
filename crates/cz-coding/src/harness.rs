//! `CodingHarness`: the coding vertical's deep entry module over one `Kernel` (`CON-06`, ADR-0009).

use cz_core::{
    AnchorInput, AnchorStatus, Clock, Entropy, HitSource, Kernel, KernelError, RecallReranker,
    RequestContext, SearchHit, SearchRequest, SearchResponse, WorkspaceFs,
    validate_external_candidates,
};

use crate::curate::{
    self, ApplyCurationRequest, ApplyReservedCurationRequest, CrossScopePromotionCandidate,
    CrossScopePromotionReport, CrossScopePromotionRequest, CurationBatch, CurationBatchRequest,
    CurationInputSet, CurationReport, OutcomeReviewPlan, OutcomeReviewReport, OutcomeReviewRequest,
    RemSynthesisRequest, ReservedCurationReport, SurpriseCheckRequest, SurpriseReport,
};
use crate::salience::SalienceConfig;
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
/// Opt-in `item_utility` salience (`SRC-08b`) is off by default; its `SalienceConfig` is validated
/// by [`Self::with_salience_config`].
pub struct CodingHarness<'a, C: Clock, F: WorkspaceFs, E: Entropy> {
    kernel: &'a Kernel<C, F, E>,
    gate_policy: GatePolicy,
    use_utility_salience: bool,
    use_l1_first_packing: bool,
    salience_config: SalienceConfig,
}

impl<'a, C: Clock, F: WorkspaceFs, E: Entropy> CodingHarness<'a, C, F, E> {
    /// Bind a harness to `kernel` with an explicit, validated `GatePolicy`.
    pub fn new(kernel: &'a Kernel<C, F, E>, gate_policy: GatePolicy) -> Result<Self, KernelError> {
        gate_policy.validate()?;
        Ok(Self {
            kernel,
            gate_policy,
            use_utility_salience: false,
            use_l1_first_packing: false,
            salience_config: SalienceConfig::default(),
        })
    }

    /// Bind a harness to `kernel` with `GatePolicy::default()`.
    pub fn with_default_policy(kernel: &'a Kernel<C, F, E>) -> Result<Self, KernelError> {
        Self::new(kernel, GatePolicy::default())
    }

    /// Enable or disable opt-in ACT-R/FSRS `item_utility` salience in `search`,
    /// `search_with_reranker`, and `run_gate` (`SRC-08b`, `TRC-02b`, `CUR-05`; default `false`).
    ///
    /// When enabled, every visible `HitSource::Item` hit or Gate candidate has its score multiplied
    /// by [`crate::utility_salience_multiplier`] over its `Kernel::get_item_utility` counters at
    /// `kernel.clock().now_ms()`, then results re-rank by `(score DESC, scope_depth ASC, id ASC)`
    /// (search: only for `SearchSortOrder::Relevance`). Unobserved Items keep their exact score.
    #[must_use]
    pub fn with_utility_salience(mut self, enabled: bool) -> Self {
        self.use_utility_salience = enabled;
        self
    }

    /// Enable or disable opt-in progressive L1-first packing in `search` and
    /// `search_with_reranker` (`CUR-02`, `R18`; default `false`).
    ///
    /// When enabled, after Anchor and salience processing, suppresses only `HitSource::Event` hits
    /// that are cited in `source_ids` of an actually packed visible non-`Missing` `HitSource::Item`
    /// hit. Items keep their `source_ids` for one-hop `memory_slice`, and uncovered Events stay.
    #[must_use]
    pub fn with_l1_first_packing(mut self, enabled: bool) -> Self {
        self.use_l1_first_packing = enabled;
        self
    }

    /// Replace the salience parameters used when utility salience is enabled.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when `config` fails [`SalienceConfig::validate`].
    pub fn with_salience_config(mut self, config: SalienceConfig) -> Result<Self, KernelError> {
        config.validate()?;
        self.salience_config = config;
        Ok(self)
    }

    /// The active salience configuration, or `None` when utility salience is disabled.
    fn salience(&self) -> Option<&SalienceConfig> {
        self.use_utility_salience.then_some(&self.salience_config)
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
        gate::run_gate_with_salience(self.kernel, &self.gate_policy, self.salience(), &req)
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
    /// applies capped live per-worktree anchor verification when `req.verify_anchors` is `true`,
    /// then opt-in utility salience when enabled by [`Self::with_utility_salience`].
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
        let mut resp = anchors::search_with_anchors(self.kernel, req, reranker, self.salience())?;
        if self.use_l1_first_packing {
            pack_l1_first(&mut resp.hits);
        }
        Ok(resp)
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

    /// Deterministically score untainted primary-Scope Events after `req.since_lamport_ts` at `$0`
    /// (`0` LLM calls) and route to `DeepDream`, `PostMortem`, or `Digest` (`CON-06`, `CUR-04`, `D13`).
    pub fn detect_session_surprise(
        &self,
        req: SurpriseCheckRequest,
    ) -> Result<SurpriseReport, KernelError> {
        curate::surprise::detect_session_surprise(self.kernel, req)
    }

    /// Prepare a bounded (`<= 100` untainted Events) session curation batch (`Digest`, `DeepDream`,
    /// or `PostMortem`), combining lexical `similar_active` and up to `3` Kernel-revalidated caller
    /// semantic hints (`sim >= 0.78`, `CON-06`, `CUR-01`..`CUR-03`).
    pub fn prepare_curation_batch(
        &self,
        req: CurationBatchRequest,
    ) -> Result<CurationBatch, KernelError> {
        curate::prepare_curation_batch(self.kernel, req)
    }

    /// Companion to [`Self::prepare_curation_batch`] for reserved runs: advances any skipped routine
    /// prefix watermark (`D10`) and returns the trusted [`CurationInputSet`] for settlement.
    pub fn prepare_reserved_curation_batch(
        &self,
        req: CurationBatchRequest,
    ) -> Result<(CurationBatch, CurationInputSet), KernelError> {
        curate::prepare_reserved_curation_batch(self.kernel, req)
    }

    /// Prepare a bounded (`<= 200` active L1 `Items` including `session_digest`s) REM Synthesis
    /// batch (`CON-06`, `CUR-02`, `CUR-05`, `D9`).
    pub fn prepare_rem_synthesis_batch(
        &self,
        req: RemSynthesisRequest,
    ) -> Result<CurationBatch, KernelError> {
        curate::prepare_rem_synthesis_batch(self.kernel, req)
    }

    /// Companion to [`Self::prepare_rem_synthesis_batch`] capturing the trusted [`CurationInputSet`]
    /// for reserved settlement.
    pub fn prepare_reserved_rem_synthesis_batch(
        &self,
        req: RemSynthesisRequest,
    ) -> Result<(CurationBatch, CurationInputSet), KernelError> {
        curate::prepare_reserved_rem_synthesis_batch(self.kernel, req)
    }

    /// Validate and apply typed continual-learning deltas under `channel = "curator"`
    /// (`TrustTier::Provisional`, `approval = None`) and evaluate any `policy_candidate` via
    /// offline `replay_traces` (`CON-06`, `CUR-02`..`CUR-06`, `RT-45`).
    pub fn apply_curation_deltas(
        &self,
        req: ApplyCurationRequest,
    ) -> Result<CurationReport, KernelError> {
        curate::apply_curation_deltas(self.kernel, req)
    }

    /// Companion to [`Self::apply_curation_deltas`] settling a reserved run atomically via
    /// `Kernel::settle_curation_run` against the server-captured [`CurationInputSet`] (`D8`, `R11`).
    pub fn apply_reserved_curation(
        &self,
        req: ApplyReservedCurationRequest,
    ) -> Result<ReservedCurationReport, KernelError> {
        curate::apply_reserved_curation(self.kernel, req)
    }

    /// Read-only outcome-utility review planner reusing `Kernel::get_item_utility` and the `M4b`
    /// salience multiplier (`CUR-05`, `R15`).
    pub fn plan_outcome_reviews(
        &self,
        req: &OutcomeReviewRequest,
    ) -> Result<OutcomeReviewPlan, KernelError> {
        curate::promote::plan_outcome_reviews(self.kernel, req)
    }

    /// Propose deduplicated Pin review candidates into `mem inbox` Quarantine and surface
    /// `hurt >= threshold` Provisional Items without deleting anything (`CUR-05`, `R7`, `R15`).
    pub fn propose_outcome_reviews(
        &self,
        req: OutcomeReviewRequest,
    ) -> Result<OutcomeReviewReport, KernelError> {
        curate::promote::propose_outcome_reviews(self.kernel, req)
    }

    /// Plan consolidated cross-Scope promotion proposals from distinct bound child Scopes with
    /// `>= 2` independent `Origin Root`s (`CUR-05`, `R16`).
    pub fn plan_cross_scope_promotions(
        &self,
        req: &CrossScopePromotionRequest,
    ) -> Result<Vec<CrossScopePromotionCandidate>, KernelError> {
        curate::promote::plan_cross_scope_promotions(self.kernel, req)
    }

    /// Apply deduplicated cross-Scope promotion proposals via `channel = "curator"`
    /// (`TrustTier::Provisional`, `approval = None`; protected targets enter Quarantine).
    pub fn propose_cross_scope_promotions(
        &self,
        req: CrossScopePromotionRequest,
    ) -> Result<CrossScopePromotionReport, KernelError> {
        curate::promote::propose_cross_scope_promotions(self.kernel, req)
    }
}

/// Suppress `HitSource::Event` hits cited by an actually packed visible non-`Missing`
/// `HitSource::Item` hit (`CUR-02`, `R18`). Items preserve their `source_ids` for one-hop
/// `memory_slice`, and uncovered Events (or Events cited only by omitted/missing Items) stay.
fn pack_l1_first(hits: &mut Vec<SearchHit>) {
    use std::collections::BTreeSet;

    let mut covered_events: BTreeSet<String> = BTreeSet::new();
    for hit in hits.iter() {
        if hit.source == HitSource::Item && hit.anchor_status != Some(AnchorStatus::Missing) {
            for src in &hit.source_ids {
                if src.starts_with("ev_") {
                    covered_events.insert(src.clone());
                }
            }
        }
    }
    if covered_events.is_empty() {
        return;
    }
    hits.retain(|hit| {
        !(hit.source == HitSource::Event && covered_events.contains(hit.id.as_str()))
    });
}
