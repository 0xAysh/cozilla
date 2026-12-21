use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use cz_core::{
    Clock, Entropy, ExternalCandidate, ItemId, Kernel, RecallCandidatesRequest, RequestContext,
    ScopeChainRequest, SimilarItemHit, WorkspaceFs,
};

use crate::embedder::now;
use crate::{
    DEFAULT_QUERY_K, DegradeReason, EmbedError, Embedder, MAX_QUERY_BUDGET, QuantizationMode,
    QueryOutcome, VectorReader,
};

/// Default cosine similarity floor for write-time `similar_active` lookup (`SRC-08b`).
pub const DEFAULT_SIMILAR_ACTIVE_THRESHOLD: f64 = 0.78;
/// Default maximum number of `similar_active` hints returned on write (`SRC-08b`).
pub const DEFAULT_SIMILAR_ACTIVE_LIMIT: usize = 3;
/// Hard upper cap on `limit` accepted by [`SemanticQuery::similar_active_candidates`].
const MAX_SIMILAR_ACTIVE_LIMIT: usize = 16;

/// Launch-bound, best-effort semantic lookup shared by CLI and MCP recall.
pub struct SemanticQuery {
    path: PathBuf,
    embedder: Arc<dyn Embedder>,
    timeout: Duration,
    quantization: QuantizationMode,
}

impl SemanticQuery {
    /// Configure query-only access. The index is opened lazily on each request.
    ///
    /// `timeout` is clamped to `1 ms..=MAX_QUERY_BUDGET` (500 ms, CON-13 / SRC-05b) and covers
    /// the whole request: opening the index, resolving the Scope Chain, embedding, and scanning.
    pub fn new(path: PathBuf, embedder: Box<dyn Embedder>, timeout: Duration) -> Self {
        Self {
            path,
            embedder: Arc::from(embedder),
            timeout: timeout.clamp(Duration::from_millis(1), MAX_QUERY_BUDGET),
            quantization: QuantizationMode::None,
        }
    }

    /// Enable optional quantized fast scanning (using a valid sibling `.qcache` when present).
    pub fn with_quantization(mut self, mode: QuantizationMode) -> Self {
        self.quantization = mode;
        self
    }

    /// Query only the Kernel-validated Scope Chain.
    ///
    /// Recall never fails because of the sidecar: a missing, failed, or slow lookup yields no
    /// candidates and reports why in [`SemanticOutcome::degraded`].
    pub fn candidates<C: Clock, F: WorkspaceFs, E: Entropy>(
        &self,
        kernel: &Kernel<C, F, E>,
        ctx: &RequestContext,
        scope_chain: &ScopeChainRequest,
        text: &str,
    ) -> SemanticOutcome {
        self.query_with_k(kernel, ctx, scope_chain, text, DEFAULT_QUERY_K, false)
    }

    /// Find up to `limit` (capped at 16) similar active `Item` candidates (`it_*` IDs only) with
    /// cosine similarity `>= min_similarity` (`SRC-08b`).
    pub fn similar_active_candidates<C: Clock, F: WorkspaceFs, E: Entropy>(
        &self,
        kernel: &Kernel<C, F, E>,
        ctx: &RequestContext,
        scope_chain: &ScopeChainRequest,
        text: &str,
        min_similarity: f64,
        limit: usize,
    ) -> SemanticOutcome {
        if !min_similarity.is_finite() || !(0.0..=1.0).contains(&min_similarity) {
            return SemanticOutcome::degraded(DegradeReason::Error(
                "min_similarity must be finite and within [0.0, 1.0]".to_owned(),
            ));
        }
        if limit == 0 {
            return SemanticOutcome::degraded(DegradeReason::Empty);
        }
        let cap = limit.min(MAX_SIMILAR_ACTIVE_LIMIT);
        // Filter to `it_*` rows BEFORE top-k selection so Events never crowd out matching Items.
        let outcome = self.query_with_k(
            kernel,
            ctx,
            scope_chain,
            text,
            MAX_SIMILAR_ACTIVE_LIMIT,
            true,
        );
        if outcome.degraded.is_some() {
            return outcome;
        }
        let filtered: Vec<ExternalCandidate> = outcome
            .candidates
            .into_iter()
            .filter(|candidate| {
                candidate.id.starts_with("it_") && candidate.similarity >= min_similarity
            })
            .take(cap)
            .enumerate()
            .map(|(idx, mut candidate)| {
                candidate.rank = (idx + 1) as u32;
                candidate
            })
            .collect();
        if filtered.is_empty() {
            return SemanticOutcome::degraded(DegradeReason::Empty);
        }
        SemanticOutcome {
            candidates: filtered,
            degraded: None,
        }
    }

    /// Find up to `limit` (capped at 16) Kernel-revalidated active similar `Item` hints (`SRC-08b`).
    ///
    /// Every candidate returned by the sidecar is revalidated strictly through the Kernel's
    /// `SandboxedReadHandle` (`scoped_items` current truth) via `Kernel::retrieve_recall_candidates`
    /// (zero trace writes, zero existence oracle) before returning `SimilarItemHit`s in descending
    /// cosine similarity order, omitting `exclude_ids`.
    #[allow(clippy::too_many_arguments)]
    pub fn similar_active_items<C: Clock, F: WorkspaceFs, E: Entropy>(
        &self,
        kernel: &Kernel<C, F, E>,
        ctx: &RequestContext,
        scope_chain: &ScopeChainRequest,
        text: &str,
        min_similarity: f64,
        limit: usize,
        exclude_ids: &[&ItemId],
    ) -> SimilarItemsOutcome {
        if limit == 0 {
            return SimilarItemsOutcome::degraded(DegradeReason::Empty);
        }
        let cap = limit.min(MAX_SIMILAR_ACTIVE_LIMIT);
        let outcome = self.similar_active_candidates(
            kernel,
            ctx,
            scope_chain,
            text,
            min_similarity,
            MAX_SIMILAR_ACTIVE_LIMIT,
        );
        if let Some(reason) = outcome.degraded {
            return SimilarItemsOutcome::degraded(reason);
        }
        let excluded: HashSet<&str> = exclude_ids.iter().map(|id| id.as_str()).collect();
        let mut probe_candidates = Vec::new();
        for cand in &outcome.candidates {
            if excluded.contains(cand.id.as_str()) {
                continue;
            }
            // Thresholding already ran in `similar_active_candidates`; send `similarity = 1.0` so
            // `retrieve_recall_candidates` acts purely as a fail-closed visibility revalidator.
            probe_candidates.push(ExternalCandidate {
                id: cand.id.clone(),
                rank: (probe_candidates.len() + 1) as u32,
                similarity: 1.0,
            });
        }
        if probe_candidates.is_empty() {
            return SimilarItemsOutcome::degraded(DegradeReason::Empty);
        }
        let recalled = match kernel.retrieve_recall_candidates(RecallCandidatesRequest {
            ctx: ctx.clone(),
            scope_chain: scope_chain.clone(),
            query: String::new(),
            kind: None,
            limit: probe_candidates.len(),
            include_events: false,
            include_items: true,
            exclude_pinned_items: false,
            exclude_caller_session_events: false,
            compact: true,
            external_candidates: probe_candidates.clone(),
        }) {
            Ok(resp) => resp,
            Err(error) => {
                return SimilarItemsOutcome::degraded(DegradeReason::Error(error.to_string()));
            }
        };
        let mut by_id: HashMap<String, SimilarItemHit> =
            HashMap::with_capacity(recalled.candidates.len());
        for cand in recalled.candidates {
            if let Ok(item_id) = ItemId::parse(cand.hit.id.clone()) {
                by_id.insert(
                    cand.hit.id,
                    SimilarItemHit {
                        item_id,
                        scope_id: cand.hit.scope_id,
                        kind: cand.hit.kind,
                        title: cand.hit.title,
                    },
                );
            }
        }
        let mut items = Vec::with_capacity(cap);
        for probe in probe_candidates {
            if let Some(hit) = by_id.remove(&probe.id) {
                items.push(hit);
                if items.len() >= cap {
                    break;
                }
            }
        }
        if items.is_empty() {
            return SimilarItemsOutcome::degraded(DegradeReason::Empty);
        }
        SimilarItemsOutcome {
            items,
            degraded: None,
        }
    }

    fn query_with_k<C: Clock, F: WorkspaceFs, E: Entropy>(
        &self,
        kernel: &Kernel<C, F, E>,
        ctx: &RequestContext,
        scope_chain: &ScopeChainRequest,
        text: &str,
        k: usize,
        items_only: bool,
    ) -> SemanticOutcome {
        let deadline = now() + self.timeout;
        let mut index = match VectorReader::open_existing(&self.path) {
            Ok(Some(index)) => index,
            Ok(None) => return SemanticOutcome::degraded(DegradeReason::MissingIndex),
            Err(error) => {
                return SemanticOutcome::degraded(DegradeReason::Error(error.to_string()));
            }
        };
        // A model mismatch is definite whatever the time, so it is reported even when late.
        match index.check_model(self.embedder.as_ref()) {
            Ok(()) => (),
            Err(EmbedError::ModelMismatch) => {
                return SemanticOutcome::degraded(DegradeReason::ModelMismatch);
            }
            Err(error) => {
                return SemanticOutcome::degraded(DegradeReason::Error(error.to_string()));
            }
        }
        if now() >= deadline {
            return SemanticOutcome::degraded(DegradeReason::Timeout);
        }
        // Validates the request's narrowed chain and resolves CoW ancestors on one read-only
        // connection, without building the sandbox views or reading Session state.
        let scopes = match kernel.resolve_scope_chain(ctx, scope_chain) {
            Ok(scopes) => scopes,
            Err(error) => {
                return SemanticOutcome::degraded(DegradeReason::Error(error.to_string()));
            }
        };
        let result = match self.quantization {
            QuantizationMode::None => index.query_filtered(
                kernel,
                Arc::clone(&self.embedder),
                text,
                &scopes,
                k,
                items_only,
                deadline,
            ),
            mode => index.query_quantized_filtered(
                kernel,
                Arc::clone(&self.embedder),
                text,
                &scopes,
                k,
                items_only,
                deadline,
                mode,
            ),
        };
        result.into()
    }
}

/// Untrusted semantic hints for one request, and why they are missing when they are.
#[derive(Debug, PartialEq)]
pub struct SemanticOutcome {
    /// Similarity-ordered hints with one-based rank; empty when degraded.
    pub candidates: Vec<ExternalCandidate>,
    /// Why no candidates were returned, or `None` when the query produced candidates.
    pub degraded: Option<DegradeReason>,
}

impl SemanticOutcome {
    fn degraded(reason: DegradeReason) -> Self {
        Self {
            candidates: Vec::new(),
            degraded: Some(reason),
        }
    }

    /// The degradation an operator should be told about ([`DegradeReason::is_noteworthy`]).
    pub fn warning(&self) -> Option<&DegradeReason> {
        self.degraded
            .as_ref()
            .filter(|reason| reason.is_noteworthy())
    }
}

/// Kernel-revalidated active similar-item hints for write-time `save_item` enrichment (`SRC-08b`).
#[derive(Debug, PartialEq)]
pub struct SimilarItemsOutcome {
    /// Revalidated visible active items ordered by descending vector similarity.
    pub items: Vec<SimilarItemHit>,
    /// Why no similar items were returned, or `None` when at least one matched.
    pub degraded: Option<DegradeReason>,
}

impl SimilarItemsOutcome {
    fn degraded(reason: DegradeReason) -> Self {
        Self {
            items: Vec::new(),
            degraded: Some(reason),
        }
    }

    /// The degradation an operator should be told about ([`DegradeReason::is_noteworthy`]).
    pub fn warning(&self) -> Option<&DegradeReason> {
        self.degraded
            .as_ref()
            .filter(|reason| reason.is_noteworthy())
    }
}

impl From<QueryOutcome> for SemanticOutcome {
    fn from(outcome: QueryOutcome) -> Self {
        match outcome {
            QueryOutcome::Degraded(reason) => Self::degraded(reason),
            candidates => Self {
                candidates: candidates.into_external_candidates(),
                degraded: None,
            },
        }
    }
}
