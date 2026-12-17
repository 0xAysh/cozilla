//! `mem mcp` subcommand launching the `VS-01` 3-tool MCP stdio server (`MCP-01`..`MCP-05`, `OPEN-06`).
//!
//! This is the ONLY module in `cz-cli` that imports `cz_mcp`.

use cz_core::{Clock, Entropy, Kernel, KernelError, WorkspaceFs};
use cz_mcp::McpServer;

use crate::config::LaunchConfig;
use crate::io::CliIo;
use crate::pid_session::read_pid_session_file;

/// Run the JSON-RPC 2.0 MCP stdio server over injected `io` against an already-opened `Kernel`.
pub(crate) fn run_mcp_with_kernel<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    launch: &LaunchConfig,
    io: &mut CliIo<'_>,
) -> Result<(), KernelError> {
    let ctx = launch.build_mcp_context()?;
    launch.ensure_launch_scopes(kernel, ctx.binding())?;
    // Only a known harness PID can have a `$MEM_HOME/sessions/<pid>.session` map entry; with no PID
    // the server keeps the static launch session instead of probing a bogus `0.session` file.
    let server = match launch.harness_pid {
        Some(pid) => {
            let mem_home = launch.mem_home.clone();
            McpServer::new_with_session_resolver(
                kernel,
                ctx,
                Box::new(move || read_pid_session_file(&mem_home, pid)),
            )?
        }
        None => McpServer::new(kernel, ctx)?,
    }
    .with_debug(launch.debug);
    server.serve_io(&mut io.stdin, &mut io.stdout)
}
