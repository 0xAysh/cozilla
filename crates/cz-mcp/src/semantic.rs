//! Launch-injected semantic recall and write-hint seams (`MCP-03`, `SRC-05`, `SRC-08b`).
//!
//! `cz-mcp` depends only on `cz-core` and `cz-coding` (`ENG-01`): the launch adapter that owns
//! an optional vector sidecar implements [`SemanticCandidates`] and [`SimilarItemLookup`] and
//! injects them via [`crate::McpServer::with_semantic_candidates`] and
//! [`crate::McpServer::with_similar_item_lookup`].

use cz_core::{
    Clock, Entropy, ExternalCandidate, ItemId, Kernel, RequestContext, ScopeChainRequest,
    SimilarItemHit, WorkspaceFs,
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

/// Kernel-revalidated semantic `similar_active` hints for one `memory_save` call (`SRC-08b`).
#[derive(Debug, Default, PartialEq)]
pub struct SimilarItemHints {
    /// Active visible similar items ordered by descending similarity.
    pub items: Vec<SimilarItemHit>,
    /// One-line reason the operator should be told why hints are missing, if any. The server
    /// writes it to stderr only, never into tool output.
    pub warning: Option<String>,
}

/// Best-effort semantic active-item lookup supplied by the launch adapter. It never fails a save.
pub trait SimilarItemLookup<C: Clock, F: WorkspaceFs, E: Entropy>: Send + Sync {
    /// Look up similar active items for `text` within `scope_chain`, omitting `exclude_ids`.
    fn similar_active(
        &self,
        kernel: &Kernel<C, F, E>,
        ctx: &RequestContext,
        scope_chain: &ScopeChainRequest,
        text: &str,
        exclude_ids: &[&ItemId],
    ) -> SimilarItemHints;
}
