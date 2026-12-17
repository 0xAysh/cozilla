//! `cz-cli` — generic, testable `mem` CLI edge adapter (`CON-11`, `CLI-01`..`CLI-05`).

mod commands;
mod config;
mod hooks;
mod io;
mod mcp;
mod pid_session;

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use serde_json::{Value, json};

use cz_core::{
    Clock, Entropy, EventId, ItemId, Kernel, KernelError, OsClock, OsEntropy, OsWorkspaceFs,
    ScopeId, SessionId, TombstoneTarget, TraceFeedback, TraceId, TraceOpKind, WorkspaceFs,
};

pub use crate::config::{CliOverrides, LaunchConfig};
pub use crate::hooks::{
    HookEvent, extract_model_from_payload, parse_hook_stdin, run_hook_with_payload,
};
pub use crate::io::{
    BufferedCliIo, CliIo, OsTtyApproval, ScriptedTtyApproval, TtyApproval, generate_challenge,
    run_challenge_protocol,
};

use crate::config::parse_scope_slice;

/// Top-level `mem` CLI parser.
#[derive(Debug, Parser)]
#[command(name = "mem", version, about = "Cozilla local memory CLI")]
pub struct Cli {
    /// Emit machine-readable JSON on stdout with zero extra prose.
    #[arg(long, global = true)]
    pub json: bool,

    /// Explicit path to SQLite database file (overrides MEM_DB_PATH / MEM_HOME).
    #[arg(long, global = true)]
    pub db: Option<PathBuf>,

    /// Optional daemon Unix domain socket path (reserved for VS-04 memd).
    #[arg(long, global = true)]
    pub socket: Option<PathBuf>,

    /// Author identifier (defaults to MEM_AUTHOR or local:human).
    #[arg(long, global = true)]
    pub author: Option<String>,

    /// Session identifier (defaults to MEM_SESSION_ID if set).
    #[arg(long, global = true)]
    pub session: Option<String>,

    /// Workspace root path (defaults to MEM_WORKSPACE_ROOT or current directory).
    #[arg(long, global = true)]
    pub workspace_root: Option<String>,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Commands,
}

/// Supported `mem` subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Stream JSONL events from stdin (or --file) into the Ingest Pipeline.
    Ingest {
        #[arg(long)]
        scope: String,
        #[arg(long)]
        channel: Option<String>,
        #[arg(long)]
        parent: Option<String>,
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long)]
        strict: bool,
    },
    /// Run the <50 ms pre-turn Gate + Zone 1/2 check (reads prompt from stdin).
    Gate {
        #[arg(long)]
        scope: String,
        #[arg(long, value_delimiter = ',')]
        extra_roots: Vec<String>,
        #[arg(long)]
        files: Option<String>,
        #[arg(long)]
        force_cold: bool,
    },
    /// Process harness hook JSON on stdin (user-prompt-submit, post-tool-use, stop).
    Hook {
        event: HookEvent,
        #[arg(long)]
        scope: Option<String>,
        #[arg(long, value_delimiter = ',')]
        extra_roots: Vec<String>,
    },
    /// Run 4-slot weighted FTS5 + lexical MMR search.
    Search {
        query: String,
        #[arg(long)]
        scope: String,
        #[arg(long, value_delimiter = ',')]
        extra_roots: Vec<String>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long, default_value_t = 8)]
        limit: usize,
        #[arg(long)]
        no_events: bool,
        #[arg(long)]
        no_items: bool,
        #[arg(long)]
        full: bool,
    },
    /// Print raw L2 causal slice around an event_id.
    Slice {
        event_id: String,
        #[arg(long)]
        scope: String,
        #[arg(long, value_delimiter = ',')]
        extra_roots: Vec<String>,
        #[arg(long, default_value_t = 6)]
        window: usize,
    },
    /// Save a curated L0/L1 Item.
    Save {
        #[arg(long)]
        scope: String,
        #[arg(long)]
        kind: String,
        #[arg(long)]
        title: String,
        #[arg(long)]
        body: String,
        #[arg(long, default_value = "")]
        tags: String,
        #[arg(long)]
        pin: bool,
        #[arg(long)]
        supersedes: Option<String>,
        #[arg(long)]
        corrects: Option<String>,
        #[arg(long = "source")]
        source_ids: Vec<String>,
        #[arg(long)]
        approve: bool,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Hide via Tombstone (default) or physically scrub SQLite/FTS5/WAL bytes (--purge).
    Forget {
        target_id: String,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        purge: bool,
    },
    /// Non-blocking review of quarantined items pending approval (`TNT-07`, `CLI-02`).
    Inbox {
        #[arg(long)]
        scope: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// Include tainted quarantined items (requires interactive `/dev/tty` confirmation).
        #[arg(long)]
        include_tainted: bool,
    },
    /// Human-approved promotion of quarantined items or clearing of Session Taint (`TNT-07`, `CLI-02`).
    Approve {
        /// One or more quarantined item IDs (`it_...`) to promote with a single TTY confirmation.
        item_ids: Vec<String>,
        /// Pin promoted items so they enter Zone 1 Hard Invariants.
        #[arg(long)]
        pin: bool,
        /// Clear `Session Taint` for a session ID instead of approving items.
        #[arg(long)]
        session_id: Option<String>,
        /// Operator approval reason recorded in the audit Event.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Inspect recent traces, explain a Gate decision (`--explain`), or view dogfooding stats (`--stats`).
    Trace {
        /// Number of recent traces to inspect (default: 20 for list, 200 for --stats).
        #[arg(long)]
        last: Option<usize>,
        #[arg(long)]
        scope: Option<String>,
        #[arg(long)]
        op: Option<String>,
        #[arg(long)]
        explain: Option<String>,
        #[arg(long)]
        stats: bool,
    },
    /// Record explicit `helped` or `hurt` operator feedback on a trace (`TRC-03`).
    Feedback {
        trace_id: String,
        #[arg(value_enum)]
        verdict: FeedbackArg,
    },
    /// Show items, events, and tombstones changed since a timestamp or duration.
    Diff {
        #[arg(long)]
        scope: String,
        #[arg(long, value_delimiter = ',')]
        extra_roots: Vec<String>,
        #[arg(long)]
        since: String,
    },
    /// Offline non-regression replay over logged Gate traces.
    Replay {
        #[arg(long, default_value_t = 50)]
        last: usize,
        #[arg(long)]
        threshold: Option<f64>,
        #[arg(long)]
        margin: Option<f64>,
        #[arg(long)]
        mmr_lambda: Option<f64>,
        #[arg(long)]
        max_card_tokens: Option<u32>,
    },
    /// Verify SQLite WAL integrity, FTS5 sync, and scoped view health.
    Doctor,
    /// Run the VS-01 3-tool MCP JSON-RPC 2.0 stdio server.
    Mcp,
}

/// CLI argument enum for `mem feedback <trace_id> <helped|hurt>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum FeedbackArg {
    /// Recall helped the turn.
    Helped,
    /// Recall hurt or distracted the turn.
    Hurt,
}

/// Format a CLI result into stdout/stderr and map to the canonical process exit code.
///
/// - JSON errors go to `io.stdout` iff `as_json && !is_mcp` (preserving `stdout` for JSON-RPC frames).
/// - Otherwise errors go to `io.stderr` as `error [<code>]: <err>`.
/// - Hook failures always return exit code `1` (NEVER `2`, which Claude Code treats as prompt blocking).
pub fn format_cli_result(
    res: Result<i32, KernelError>,
    as_json: bool,
    is_hook: bool,
    is_mcp: bool,
    io: &mut CliIo<'_>,
) -> u8 {
    match res {
        Ok(code) => u8::try_from(code).unwrap_or(1),
        Err(err) => {
            if as_json && !is_mcp {
                let payload = json!({
                    "code": err.wire_code(),
                    "message": err.to_string()
                });
                if let Ok(text) = serde_json::to_string(&payload) {
                    let _ = writeln!(io.stdout, "{text}");
                }
            } else {
                let _ = writeln!(io.stderr, "error [{}]: {err}", err.wire_code());
            }
            if is_hook {
                1
            } else {
                u8::try_from(err.cli_exit_code()).unwrap_or(10)
            }
        }
    }
}

/// Execute a parsed [`Cli`] in-process against an injected generic [`Kernel`] and [`LaunchConfig`].
pub fn run_cli_with_kernel<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    cli: Cli,
    launch: &LaunchConfig,
    io: &mut CliIo<'_>,
    tty: &mut dyn TtyApproval,
) -> u8 {
    let as_json = cli.json;
    let is_hook = matches!(cli.command, Commands::Hook { .. });
    let is_mcp = matches!(cli.command, Commands::Mcp);
    let res = dispatch_cli_with_kernel(kernel, cli, launch, None, io, tty);
    format_cli_result(res, as_json, is_hook, is_mcp, io)
}

/// Full production process entry point: load `LaunchConfig::from_env`, open OS-backed `Kernel`, and dispatch.
pub fn execute_process_cli(cli: Cli, io: &mut CliIo<'_>, tty: &mut dyn TtyApproval) -> u8 {
    let as_json = cli.json;
    let is_hook = matches!(cli.command, Commands::Hook { .. });
    let is_mcp = matches!(cli.command, Commands::Mcp);

    let overrides = CliOverrides {
        db: cli.db.clone(),
        author: cli.author.clone(),
        session: cli.session.clone(),
        workspace_root: cli.workspace_root.clone(),
    };

    let result = (|| -> Result<i32, KernelError> {
        let launch = LaunchConfig::from_env(&overrides)?;

        if is_mcp {
            let _ = launch.build_mcp_context()?;
        }

        // Read hook stdin and extract live `model`/`model_id` BEFORE `Kernel::open` so
        // `KernelConfig.default_model_id` reflects mid-session model switches.
        let pre_parsed_hook_payload = if is_hook {
            Some(hooks::parse_hook_stdin(io.stdin)?)
        } else {
            None
        };
        let payload_model = pre_parsed_hook_payload
            .as_ref()
            .and_then(hooks::extract_model_from_payload);

        let config = launch.kernel_config(payload_model.as_deref());
        let kernel = Kernel::open(
            config,
            OsClock::new(),
            OsWorkspaceFs::new(),
            OsEntropy::new(),
        )?;

        dispatch_cli_with_kernel(&kernel, cli, &launch, pre_parsed_hook_payload, io, tty)
    })();

    format_cli_result(result, as_json, is_hook, is_mcp, io)
}

fn dispatch_cli_with_kernel<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    cli: Cli,
    launch: &LaunchConfig,
    pre_parsed_hook_payload: Option<Value>,
    io: &mut CliIo<'_>,
    tty: &mut dyn TtyApproval,
) -> Result<i32, KernelError> {
    let _ = cli.socket;
    let overrides = CliOverrides {
        db: cli.db,
        author: cli.author,
        session: cli.session,
        workspace_root: cli.workspace_root,
    };
    let effective_launch = launch.with_cli_overrides(&overrides)?;
    let mut env = commands::CommandEnv {
        kernel,
        launch: &effective_launch,
        as_json: cli.json,
        io,
        tty,
    };

    match cli.command {
        Commands::Ingest {
            scope,
            channel,
            parent,
            file,
            strict,
        } => {
            let scope_id = ScopeId::parse(scope)?;
            let parent_id = parent.map(ScopeId::parse).transpose()?;
            commands::cmd_ingest(
                &mut env,
                commands::IngestArgs {
                    scope: scope_id,
                    channel,
                    parent: parent_id,
                    file,
                    strict,
                },
            )
        }
        Commands::Gate {
            scope,
            extra_roots,
            files,
            force_cold,
        } => {
            let scope_id = ScopeId::parse(scope)?;
            let extras = parse_scope_slice(&extra_roots)?;
            commands::cmd_gate(
                &mut env,
                commands::GateArgs {
                    scope: scope_id,
                    extra_roots: extras,
                    files_csv: files,
                    force_cold,
                },
            )
        }
        Commands::Hook {
            event,
            scope,
            extra_roots,
        } => {
            let scope_chain =
                effective_launch.resolve_hook_scopes(scope.as_deref(), &extra_roots)?;
            let payload = match pre_parsed_hook_payload {
                Some(p) => p,
                None => hooks::parse_hook_stdin(env.io.stdin)?,
            };
            hooks::run_hook_with_payload(
                env.kernel,
                event,
                env.launch,
                scope_chain,
                env.as_json,
                &payload,
                env.io,
            )?;
            Ok(0)
        }
        Commands::Search {
            query,
            scope,
            extra_roots,
            kind,
            limit,
            no_events,
            no_items,
            full,
        } => {
            let scope_id = ScopeId::parse(scope)?;
            let extras = parse_scope_slice(&extra_roots)?;
            commands::cmd_search(
                &mut env,
                commands::SearchArgs {
                    query,
                    scope: scope_id,
                    extra_roots: extras,
                    kind,
                    limit,
                    include_events: !no_events,
                    include_items: !no_items,
                    compact: !full,
                },
            )
        }
        Commands::Slice {
            event_id,
            scope,
            extra_roots,
            window,
        } => {
            let ev_id = EventId::parse(event_id)?;
            let scope_id = ScopeId::parse(scope)?;
            let extras = parse_scope_slice(&extra_roots)?;
            commands::cmd_slice(
                &mut env,
                commands::SliceArgs {
                    event_id: ev_id,
                    scope: scope_id,
                    extra_roots: extras,
                    window,
                },
            )
        }
        Commands::Save {
            scope,
            kind,
            title,
            body,
            tags,
            pin,
            supersedes,
            corrects,
            source_ids,
            approve,
            reason,
        } => {
            let scope_id = ScopeId::parse(scope)?;
            let sup_id = supersedes.map(ItemId::parse).transpose()?;
            let cor_id = corrects.map(ItemId::parse).transpose()?;
            commands::cmd_save(
                &mut env,
                commands::SaveArgs {
                    scope: scope_id,
                    kind,
                    title,
                    body,
                    tags,
                    pinned: pin,
                    supersedes: sup_id,
                    corrects: cor_id,
                    source_ids,
                    approve,
                    reason,
                },
            )
        }
        Commands::Forget {
            target_id,
            reason,
            yes,
            purge,
        } => {
            let target = TombstoneTarget::parse(&target_id)?;
            commands::cmd_forget(
                &mut env,
                commands::ForgetArgs {
                    target,
                    reason,
                    yes,
                    purge,
                },
            )
        }
        Commands::Inbox {
            scope,
            limit,
            include_tainted,
        } => {
            let scope_id = scope.map(ScopeId::parse).transpose()?;
            commands::cmd_inbox(
                &mut env,
                commands::InboxArgs {
                    scope: scope_id,
                    limit,
                    include_tainted,
                },
            )
        }
        Commands::Approve {
            item_ids,
            pin,
            session_id,
            reason,
        } => {
            let parsed_ids = item_ids
                .into_iter()
                .map(ItemId::parse)
                .collect::<Result<Vec<_>, _>>()?;
            let parsed_session = session_id.map(SessionId::parse).transpose()?;
            commands::cmd_approve(
                &mut env,
                commands::ApproveArgs {
                    item_ids: parsed_ids,
                    pin,
                    session_id: parsed_session,
                    reason,
                },
            )
        }
        Commands::Trace {
            last,
            scope,
            op,
            explain,
            stats,
        } => {
            let scope_id = scope.map(ScopeId::parse).transpose()?;
            let op_kind = op.as_deref().map(TraceOpKind::parse).transpose()?;
            let explain_id = explain.map(TraceId::parse).transpose()?;
            commands::cmd_trace(
                &mut env,
                commands::TraceArgs {
                    last,
                    scope: scope_id,
                    op_kind,
                    explain: explain_id,
                    stats,
                },
            )
        }
        Commands::Feedback { trace_id, verdict } => {
            let tid = TraceId::parse(trace_id)?;
            let fb = match verdict {
                FeedbackArg::Helped => TraceFeedback::Helped,
                FeedbackArg::Hurt => TraceFeedback::Hurt,
            };
            commands::cmd_feedback(env.kernel, tid, fb, env.as_json, env.io)
        }
        Commands::Diff {
            scope,
            extra_roots,
            since,
        } => {
            let scope_id = ScopeId::parse(scope)?;
            let extras = parse_scope_slice(&extra_roots)?;
            commands::cmd_diff(
                &mut env,
                commands::DiffArgs {
                    scope: scope_id,
                    extra_roots: extras,
                    since,
                },
            )
        }
        Commands::Replay {
            last,
            threshold,
            margin,
            mmr_lambda,
            max_card_tokens,
        } => commands::cmd_replay(
            &mut env,
            commands::ReplayArgs {
                last,
                threshold,
                margin,
                mmr_lambda,
                max_card_tokens,
            },
        ),
        Commands::Doctor => commands::cmd_doctor(env.kernel, env.as_json, env.io),
        Commands::Mcp => {
            mcp::run_mcp_with_kernel(env.kernel, env.launch, env.io)?;
            Ok(0)
        }
    }
}
