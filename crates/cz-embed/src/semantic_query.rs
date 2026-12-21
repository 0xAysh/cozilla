use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use cz_core::{
    Clock, Entropy, ExternalCandidate, Kernel, RequestContext, ScopeChainRequest, WorkspaceFs,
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
        self.query_with_k(kernel, ctx, scope_chain, text, DEFAULT_QUERY_K)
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
        let outcome = self.query_with_k(kernel, ctx, scope_chain, text, 64);
        if outcome.degraded.is_some() {
            return outcome;
        }
        let cap = limit.min(MAX_SIMILAR_ACTIVE_LIMIT);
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

    fn query_with_k<C: Clock, F: WorkspaceFs, E: Entropy>(
        &self,
        kernel: &Kernel<C, F, E>,
        ctx: &RequestContext,
        scope_chain: &ScopeChainRequest,
        text: &str,
        k: usize,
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
            QuantizationMode::None => index.query(
                kernel,
                Arc::clone(&self.embedder),
                text,
                &scopes,
                k,
                deadline,
            ),
            mode => index.query_quantized(
                kernel,
                Arc::clone(&self.embedder),
                text,
                &scopes,
                k,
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
