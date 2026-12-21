//! `mem mcp` subcommand launching the `M4a` 6-tool MCP stdio server (`MCP-01`..`MCP-05`, `OPEN-06`).
//!
//! This is the ONLY module in `cz-cli` that imports `cz_mcp`.

use cz_core::{
    Clock, Entropy, Kernel, KernelError, RequestContext, ScopeChainRequest, WorkspaceFs,
};
use cz_embed::SemanticQuery;
use cz_mcp::{McpServer, SemanticCandidates, SemanticHints};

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
    // Only a known harness PID (when no static MEM_SESSION_ID is set) probes
    // `$MEM_HOME/sessions/<pid>.session`. Probe the harness PID's live start token ONCE at
    // startup so per-tool-call resolution stays off `ps` while still defending against PID reuse
    // (`CLI-05`, `MCP-05`, `OPEN-06`).
    let server =
        match (ctx.session_id().is_some(), launch.harness_pid) {
            (false, Some(pid)) => {
                let expected_start = process_start_token(pid);
                let mem_home = launch.mem_home.clone();
                McpServer::new_with_session_resolver(
                    kernel,
                    ctx,
                    Box::new(move || {
                        expected_start.as_ref().and_then(|start| {
                            read_pid_session_file_with_start(&mem_home, pid, start)
                        })
                    }),
                )?
            }
            _ => McpServer::new(kernel, ctx)?,
        }
        .with_debug(launch.debug)
        .with_semantic_candidates(launch.semantic_query()?.map(|query| {
            Box::new(SidecarCandidates(query)) as Box<dyn SemanticCandidates<C, F, E>>
        }));
    server.serve_io(&mut io.stdin, &mut io.stdout)
}

/// The optional `cz-embed` sidecar behind `cz-mcp`'s injected lookup seam (`MCP-03`, `ENG-01`).
struct SidecarCandidates(SemanticQuery);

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
