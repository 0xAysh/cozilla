//! Launch-injected semantic recall hints for `memory_search` (`MCP-03`, `SRC-05`).
//!
//! `cz-mcp` depends only on `cz-core` and `cz-coding` (`ENG-01`): the launch adapter that owns
//! an optional vector sidecar implements [`SemanticCandidates`] and injects it with
//! [`crate::McpServer::with_semantic_candidates`].

use cz_core::{
    Clock, Entropy, ExternalCandidate, Kernel, RequestContext, ScopeChainRequest, WorkspaceFs,
};

/// Untrusted hints for one `memory_search` call.
#[derive(Debug, Default, PartialEq)]
pub struct SemanticHints {
    /// Similarity-ordered candidates with one-based rank; the Kernel revalidates every ID.
    pub candidates: Vec<ExternalCandidate>,
    /// One-line reason the operator should be told why hints are missing, if any. The server
    /// writes it to stderr only, never into tool output.
    pub warning: Option<String>,
}

/// Best-effort semantic lookup supplied by the launch adapter. It never fails a search.
pub trait SemanticCandidates<C: Clock, F: WorkspaceFs, E: Entropy>: Send + Sync {
    /// Look up hints for `query` within the request's narrowed Scope Chain.
    fn candidates(
        &self,
        kernel: &Kernel<C, F, E>,
        ctx: &RequestContext,
        scope_chain: &ScopeChainRequest,
        query: &str,
    ) -> SemanticHints;
}
