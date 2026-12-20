use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use cz_core::{
    Clock, Entropy, ExternalCandidate, Kernel, RequestContext, ScopeChainRequest, WorkspaceFs,
};

use crate::embedder::now;
use crate::{
    DEFAULT_QUERY_BUDGET, DEFAULT_QUERY_K, DegradeReason, EmbedError, Embedder, QueryOutcome,
    VectorReader,
};

/// Launch-bound, best-effort semantic lookup shared by CLI and MCP recall.
pub struct SemanticQuery {
    path: PathBuf,
    embedder: Arc<dyn Embedder>,
    timeout: Duration,
}

impl SemanticQuery {
    /// Configure query-only access. The index is opened lazily on each request.
    ///
    /// `timeout` is clamped to [`DEFAULT_QUERY_BUDGET`] (12 ms, CON-13) and covers the whole
    /// request: opening the index, resolving the Scope Chain, embedding, and scanning.
    pub fn new(path: PathBuf, embedder: Box<dyn Embedder>, timeout: Duration) -> Self {
        Self {
            path,
            embedder: Arc::from(embedder),
            timeout: timeout.min(DEFAULT_QUERY_BUDGET),
        }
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
        index
            .query(
                kernel,
                Arc::clone(&self.embedder),
                text,
                &scopes,
                DEFAULT_QUERY_K,
                deadline,
            )
            .into()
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
