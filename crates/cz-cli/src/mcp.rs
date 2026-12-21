//! `mem mcp` subcommand launching the `M4b` 6-tool MCP stdio server (`MCP-01`..`MCP-05`, `OPEN-06`).
//!
//! This is the ONLY module in `cz-cli` that imports `cz_mcp`.

use std::io::Write;
use std::sync::Arc;

use cz_core::{
    Clock, Entropy, ItemId, Kernel, KernelError, RecallReranker, RequestContext, RerankCandidate,
    RerankScore, ScopeChainRequest, WorkspaceFs,
};
use cz_embed::{
    DEFAULT_SIMILAR_ACTIVE_LIMIT, DEFAULT_SIMILAR_ACTIVE_THRESHOLD, EmbedReranker, SemanticQuery,
};
use cz_mcp::{McpServer, SemanticCandidates, SemanticHints, SimilarItemHints, SimilarItemLookup};

use crate::config::{LaunchBinding, LaunchConfig};
use crate::io::CliIo;
use crate::pid_session::{process_start_token, read_pid_session_file_with_start};

/// Run the JSON-RPC 2.0 MCP stdio server over injected `io` against an already-opened `Kernel`
/// using the already-resolved launch `binding` and `ctx` (`MCP-05`, single-resolution startup).
pub(crate) fn run_mcp_with_kernel<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    launch: &LaunchConfig,
    binding: LaunchBinding,
    ctx: RequestContext,
    io: &mut CliIo<'_>,
) -> Result<(), KernelError> {
    launch.ensure_launch_scopes(kernel, &binding)?;
    let semantic_query = launch.semantic_query()?.map(Arc::new);
    let semantic_candidates = semantic_query.as_ref().map(|query| {
        Box::new(SidecarCandidates(Arc::clone(query))) as Box<dyn SemanticCandidates<C, F, E>>
    });
    let similar_items = semantic_query
        .map(|query| Box::new(SidecarSimilarItems(query)) as Box<dyn SimilarItemLookup<C, F, E>>);
    let reranker = launch
        .reranker()?
        .map(|inner| Arc::new(StderrWarningReranker(inner)) as Arc<dyn RecallReranker>);
    // Only a known harness PID (when no static MEM_SESSION_ID is set) probes
    // `$MEM_HOME/sessions/<pid>.session`. Probe the harness PID's live start token ONCE at
    // startup so per-tool-call resolution stays off `ps` while still defending against PID reuse
    // (`CLI-05`, `MCP-05`, `OPEN-06`).
    let server = match (ctx.session_id().is_some(), launch.harness_pid) {
        (false, Some(pid)) => {
            let expected_start = process_start_token(pid);
            let mem_home = launch.mem_home.clone();
            McpServer::new_with_session_resolver(
                kernel,
                ctx,
                Box::new(move || {
                    expected_start
                        .as_ref()
                        .and_then(|start| read_pid_session_file_with_start(&mem_home, pid, start))
                }),
            )?
        }
        _ => McpServer::new(kernel, ctx)?,
    }
    .with_debug(launch.debug)
    .with_semantic_candidates(semantic_candidates)
    .with_reranker(reranker)
    .with_similar_item_lookup(similar_items);
    server.serve_io(&mut io.stdin, &mut io.stdout)
}

/// The optional `cz-embed` sidecar behind `cz-mcp`'s injected lookup seam (`MCP-03`, `ENG-01`).
struct SidecarCandidates(Arc<SemanticQuery>);

impl<C: Clock, F: WorkspaceFs, E: Entropy> SemanticCandidates<C, F, E> for SidecarCandidates {
    fn candidates(
        &self,
        kernel: &Kernel<C, F, E>,
        ctx: &RequestContext,
        scope_chain: &ScopeChainRequest,
        query: &str,
    ) -> SemanticHints {
        let outcome = self.0.candidates(kernel, ctx, scope_chain, query);
        SemanticHints {
            warning: outcome.warning().map(ToString::to_string),
            candidates: outcome.candidates,
        }
    }
}

/// The optional `cz-embed` `similar_active` lookup behind `cz-mcp`'s write-hint seam (`MCP-03`, `SRC-08b`).
struct SidecarSimilarItems(Arc<SemanticQuery>);

impl<C: Clock, F: WorkspaceFs, E: Entropy> SimilarItemLookup<C, F, E> for SidecarSimilarItems {
    fn similar_active(
        &self,
        kernel: &Kernel<C, F, E>,
        ctx: &RequestContext,
        scope_chain: &ScopeChainRequest,
        text: &str,
        exclude_ids: &[&ItemId],
    ) -> SimilarItemHints {
        let outcome = self.0.similar_active_items(
            kernel,
            ctx,
            scope_chain,
            text,
            DEFAULT_SIMILAR_ACTIVE_THRESHOLD,
            DEFAULT_SIMILAR_ACTIVE_LIMIT,
            exclude_ids,
        );
        SimilarItemHints {
            warning: outcome.warning().map(ToString::to_string),
            items: outcome.items,
        }
    }
}

/// Fail-open `RecallReranker` wrapper logging degradation strictly to `stderr` (`MCP-04`, `SRC-08b`).
struct StderrWarningReranker(Arc<EmbedReranker>);

impl RecallReranker for StderrWarningReranker {
    fn rerank(
        &self,
        query: &str,
        candidates: &[RerankCandidate],
    ) -> Result<Vec<RerankScore>, KernelError> {
        let scores = self.0.rerank(query, candidates)?;
        if let Some(reason) = self.0.take_last_degraded() {
            let _ = writeln!(std::io::stderr(), "warning: reranker degraded: {reason}");
        }
        Ok(scores)
    }
}
