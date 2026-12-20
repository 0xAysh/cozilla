use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use cz_core::{
    Clock, Entropy, ExternalCandidate, Kernel, RequestContext, ScopeChainRequest, WorkspaceFs,
};

use crate::embedder::now;
use crate::{DEFAULT_QUERY_BUDGET, DEFAULT_QUERY_K, Embedder, VectorReader};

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

    /// Query only the Kernel-validated Scope Chain. Missing, failed, or slow lookups yield no hints.
    pub fn candidates<C: Clock, F: WorkspaceFs, E: Entropy>(
        &self,
        kernel: &Kernel<C, F, E>,
        ctx: &RequestContext,
        scope_chain: &ScopeChainRequest,
        text: &str,
    ) -> Vec<ExternalCandidate> {
        let deadline = now() + self.timeout;
        let Ok(Some(mut index)) = VectorReader::open_existing(&self.path) else {
            return Vec::new();
        };
        if now() >= deadline {
            return Vec::new();
        }
        // Sessionless inspection yields the validated, resolved chain (including CoW ancestors)
        // without reading warm Session state or counting visible records.
        let Ok(chain) = kernel.inspect_zone1_state(&ctx.clone().with_session_id(None), scope_chain)
        else {
            return Vec::new();
        };
        let scopes: Vec<_> = chain
            .resolved_scopes
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        index
            .query(
                kernel,
                Arc::clone(&self.embedder),
                text,
                &scopes,
                DEFAULT_QUERY_K,
                deadline,
            )
            .into_external_candidates()
    }
}
