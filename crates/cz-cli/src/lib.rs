//! `cz-cli` — generic, testable `mem` CLI edge adapter (`CON-11`, `CLI-01`..`CLI-06`).

mod approval;
mod auto_scope;
mod catchup;
mod commands;
mod config;
mod embedding;
mod hooks;
mod init;
mod io;
mod local_files;
mod mcp;
mod pid_session;
mod turn;

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use serde_json::{Value, json};

use cz_core::{
    Clock, Entropy, EventId, ItemId, Kernel, KernelError, MmrMode, OsClock, OsEntropy,
    OsWorkspaceFs, RequestContext, ScopeId, SearchSortOrder, SessionId, TombstoneTarget,
    TraceFeedback, TraceId, TraceOpKind, WorkspaceFs,
};

pub use crate::auto_scope::{BindingSource, SHARED_LEARNINGS_SCOPE};
pub use crate::commands::curate::{CurateArgs, CurateMode};
pub use crate::commands::embed::EmbedCommands;
pub use crate::config::{CliOverrides, LaunchBinding, LaunchConfig};
pub use crate::hooks::{HookEvent, parse_hook_stdin, run_hook_with_payload};
pub use crate::init::Harness;
pub use crate::io::{
    BufferedCliIo, CliIo, OsTtyApproval, ScriptedTtyApproval, TtyApproval, generate_challenge,
    run_challenge_protocol,
};
pub use crate::turn::extract_model_from_payload;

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

    /// Require an explicit scope (`--scope` or `MEM_SCOPE`); disables canonical auto-binding.
    #[arg(long, global = true)]
    pub strict_scope: bool,

    /// Thread identifier for non-Git scratch auto-binding (defaults to MEM_THREAD_ID).
    #[arg(long, global = true)]
    pub thread_id: Option<String>,

    /// Opt out of attaching `learnings:global` to auto-bound Scope Chains (`MEM_NO_SHARED_LEARNINGS=1`).
    #[arg(long, global = true)]
    pub no_shared_learnings: bool,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Commands,
}

/// Subcommands under `mem scope`.
#[derive(Debug, Subcommand)]
pub enum ScopeCommands {
    /// Print the deterministic canonical Scope Binding without mutating SQLite (`CON-11`, `CLI-06b`).
    Resolve {
        #[arg(long)]
        scope: Option<String>,
        #[arg(long, value_delimiter = ',')]
        extra_roots: Vec<String>,
    },
}

/// Subcommands under `mem session`.
#[derive(Debug, Subcommand)]
pub enum SessionCommands {
    /// Human-approved deletion of old `session_state` rows (`CON-11`, `CLI-02`, `STO-07`).
    Prune {
        /// Delete rows older than this duration (`10m`, `2h`, `7d`) or epoch ms.
        #[arg(long)]
        older_than: String,
        /// Also delete tainted `session_state` rows (`tainted = 1`).
        #[arg(long)]
        include_tainted: bool,
        /// Operator reason recorded in approval audit context.
        #[arg(long)]
        reason: String,
    },
}

/// Supported `mem` subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Manage the optional local whole-record vector index.
    ///
    /// Select a backend with MEM_EMBED_BACKEND (default off). `ollama` uses a local model
    /// (MEM_EMBED_MODEL, MEM_EMBED_DIMS, MEM_EMBED_URL) and gives semantic, paraphrase-level
    /// recall. `hash` is a deterministic lexical stand-in intended for testing: it matches
    /// shared words and trigrams only and gives no semantic or paraphrase recall.
    Embed {
        #[command(subcommand)]
        command: EmbedCommands,
    },
    /// Initialize `$MEM_HOME`, verify `mem`, report canonical binding, and optionally configure a harness (`CON-11`, `CLI-06a`).
    Init {
        /// Coding harness to configure at user level (`claude`, `codex`, `t3`).
        #[arg(long, value_enum)]
        harness: Option<Harness>,
        /// Print target paths and config snippets without writing any harness files.
        #[arg(long)]
        print: bool,
    },
    /// Inspect canonical Scope resolution (`CON-11`, `CLI-06b`).
    Scope {
        #[command(subcommand)]
        command: ScopeCommands,
    },
    /// Stream JSONL events from stdin (or --file) into the Ingest Pipeline.
    Ingest {
        #[arg(long)]
        scope: Option<String>,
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
        scope: Option<String>,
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
    /// Recover an unfinalized turn for a session that ended without a Stop hook (`CON-11`, `CLI-06c`).
    Catchup {
        #[arg(long)]
        scope: Option<String>,
        #[arg(long, value_delimiter = ',')]
        extra_roots: Vec<String>,
        #[arg(long)]
        transcript: Option<String>,
    },
    /// Run 4-slot weighted FTS5 + lexical MMR search.
    Search {
        query: String,
        #[arg(long)]
        scope: Option<String>,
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
        /// Inclusive lower time bound: epoch ms, a duration ago (`10m`, `2h`, `7d`), or `YYYY-MM-DD` /
        /// `YYYY-MM` (start of that day / month). Omitted bounds fall back to a date in the query.
        #[arg(long)]
        since: Option<String>,
        /// Inclusive upper time bound: epoch ms, a duration ago, or `YYYY-MM-DD` / `YYYY-MM` (end of
        /// that day / month).
        #[arg(long)]
        until: Option<String>,
        /// Hit ordering.
        #[arg(long, value_enum, default_value_t = SortArg::Relevance)]
        sort: SortArg,
        /// Jaccard diversity suppression: `auto` skips it for chronological or list/count queries.
        #[arg(long, value_enum, default_value_t = MmrArg::Auto)]
        mmr: MmrArg,
        /// Bi-temporal read timestamp (epoch ms, duration ago, or `YYYY-MM-DD` / `YYYY-MM`).
        #[arg(long)]
        as_of: Option<String>,
        /// Include Items whose `valid_to` has elapsed when `--as-of` is omitted.
        #[arg(long)]
        include_historical: bool,
        /// Disable 1-hop `scoped_links` neighbor expansion before reranking.
        #[arg(long)]
        no_links: bool,
    },
    /// Run one sandboxed read-only SQL statement over scoped_events / scoped_items / scoped_links.
    Query {
        sql: String,
        #[arg(long)]
        scope: Option<String>,
        #[arg(long, value_delimiter = ',')]
        extra_roots: Vec<String>,
        /// Bi-temporal read timestamp (epoch ms, duration ago, or `YYYY-MM-DD` / `YYYY-MM`).
        #[arg(long)]
        as_of: Option<String>,
    },
    /// Print raw L2 causal slice around an event_id.
    Slice {
        event_id: String,
        #[arg(long)]
        scope: Option<String>,
        #[arg(long, value_delimiter = ',')]
        extra_roots: Vec<String>,
        #[arg(long, default_value_t = 6)]
        window: usize,
    },
    /// Save a curated L0/L1 Item.
    Save {
        #[arg(long)]
        scope: Option<String>,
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
        /// Inline JSON Anchor with verifier and ref_json fields. Repeat up to 16 times.
        #[arg(long = "anchor", value_name = "SPEC")]
        anchors: Vec<String>,
        /// Optional inclusive start of Bi-Temporal validity (epoch ms, duration ago, or `YYYY-MM-DD` / `YYYY-MM`).
        #[arg(long)]
        valid_from: Option<String>,
        /// Optional exclusive end of Bi-Temporal validity (epoch ms, duration ago, or `YYYY-MM-DD` / `YYYY-MM`).
        #[arg(long)]
        valid_to: Option<String>,
        #[arg(long)]
        approve: bool,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Print a Resume Packet for the selected Scope or the current worktree.
    Resume { scope_id: Option<String> },
    /// Check Anchor Freshness for 1–50 Items in the current worktree.
    Verify {
        #[arg(required = true, value_name = "ITEM_ID")]
        item_ids: Vec<String>,
        #[arg(long)]
        scope: Option<String>,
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
    /// Quarantine an item, retire same-root echo copies, and cascade to relying dependents (`TNT-07`).
    Quarantine {
        item_id: String,
        #[arg(long)]
        reason: String,
    },
    /// Manage persisted `session_state` rows (`CON-11`, `STO-07`, `CLI-02`).
    Session {
        #[command(subcommand)]
        command: SessionCommands,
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
        scope: Option<String>,
        #[arg(long, value_delimiter = ',')]
        extra_roots: Vec<String>,
        #[arg(long)]
        since: String,
    },
    /// Curate untainted Events or synthesize active Items with an opt-in model.
    Curate(CurateArgs),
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
    /// Run the M4b 6-tool MCP JSON-RPC 2.0 stdio server.
    Mcp,
}

/// CLI argument enum for `mem search --sort` (`SRC-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum SortArg {
    /// Score order (default).
    Relevance,
    /// `(timestamp ASC, id ASC)`.
    Chronological,
}

impl From<SortArg> for SearchSortOrder {
    fn from(arg: SortArg) -> Self {
        match arg {
            SortArg::Relevance => Self::Relevance,
            SortArg::Chronological => Self::Chronological,
        }
    }
}

/// CLI argument enum for `mem search --mmr` (`SRC-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum MmrArg {
    /// Skip diversity for chronological or aggregation queries (default).
    Auto,
    /// Always diversify.
    On,
    /// Never diversify.
    Off,
}

impl From<MmrArg> for MmrMode {
    fn from(arg: MmrArg) -> Self {
        match arg {
            MmrArg::Auto => Self::Auto,
            MmrArg::On => Self::On,
            MmrArg::Off => Self::Off,
        }
    }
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
    let res = dispatch_cli_with_kernel(kernel, cli, launch, None, None, io, tty);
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
        strict_scope: cli.strict_scope,
        thread_id: cli.thread_id.clone(),
        no_shared_learnings: cli.no_shared_learnings,
    };

    let result = (|| -> Result<i32, KernelError> {
        let launch = LaunchConfig::from_env(&overrides)?;

        if let Commands::Scope {
            command:
                ScopeCommands::Resolve {
                    ref scope,
                    ref extra_roots,
                },
        } = cli.command
        {
            let binding = launch.resolve_binding(scope.as_deref(), extra_roots, None)?;
            return commands::cmd_scope_resolve(&binding, as_json, io);
        }

        if let Commands::Init { harness, print } = cli.command {
            let plan = init::plan_init(&launch, harness, print)?;
            init::ensure_mem_home(plan.mem_home())?;
            let mut kernel_cfg = launch.kernel_config(None);
            kernel_cfg.db_path = plan.db_path().to_path_buf();
            let _kernel = Kernel::open(
                kernel_cfg,
                OsClock::new(),
                OsWorkspaceFs::new(),
                OsEntropy::new(),
            )?;
            return init::commit_and_report_init(plan, harness, print, as_json, io);
        }

        // Curation consumes an existing store. Never bootstrap one for a preview or denial.
        if let Commands::Curate(ref args) = cli.command
            && (args.batch || !launch.db_path.is_file())
        {
            launch.resolve_binding(args.scope.as_deref(), &[], None)?;
            return Err(KernelError::InvalidInput(
                if args.batch {
                    "--batch is unavailable"
                } else {
                    "curation requires an existing store"
                }
                .into(),
            ));
        }

        let pre_resolved_mcp = if is_mcp {
            Some(launch.build_mcp_binding_and_context()?)
        } else {
            None
        };

        // Read hook stdin and extract live `model`/`model_id` BEFORE `Kernel::open` so
        // `KernelConfig.default_model_id` reflects mid-session model switches.
        let pre_parsed_hook_payload = if is_hook {
            Some(hooks::parse_hook_stdin(io.stdin)?)
        } else {
            None
        };
        let payload_model = pre_parsed_hook_payload
            .as_ref()
            .and_then(turn::extract_model_from_payload);

        let config = launch.kernel_config(payload_model.as_deref());
        let kernel = Kernel::open(
            config,
            OsClock::new(),
            OsWorkspaceFs::new(),
            OsEntropy::new(),
        )?;

        dispatch_cli_with_kernel(
            &kernel,
            cli,
            &launch,
            pre_parsed_hook_payload,
            pre_resolved_mcp,
            io,
            tty,
        )
    })();

    format_cli_result(result, as_json, is_hook, is_mcp, io)
}

fn dispatch_cli_with_kernel<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    cli: Cli,
    launch: &LaunchConfig,
    pre_parsed_hook_payload: Option<Value>,
    pre_resolved_mcp: Option<(LaunchBinding, RequestContext)>,
    io: &mut CliIo<'_>,
    tty: &mut dyn TtyApproval,
) -> Result<i32, KernelError> {
    let _ = cli.socket;
    let overrides = CliOverrides {
        db: cli.db,
        author: cli.author,
        session: cli.session,
        workspace_root: cli.workspace_root,
        strict_scope: cli.strict_scope,
        thread_id: cli.thread_id,
        no_shared_learnings: cli.no_shared_learnings,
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
        Commands::Embed { command } => commands::embed::cmd_embed(&mut env, command),
        Commands::Init { harness, print } => {
            init::cmd_init(env.launch, harness, print, env.as_json, env.io)
        }
        Commands::Scope { command } => match command {
            ScopeCommands::Resolve { scope, extra_roots } => {
                let binding =
                    effective_launch.resolve_binding(scope.as_deref(), &extra_roots, None)?;
                commands::cmd_scope_resolve(&binding, env.as_json, env.io)
            }
        },
        Commands::Ingest {
            scope,
            channel,
            parent,
            file,
            strict,
        } => {
            let binding = effective_launch.resolve_binding(scope.as_deref(), &[], None)?;
            let parent_id = parent.map(ScopeId::parse).transpose()?;
            commands::cmd_ingest(
                &mut env,
                commands::IngestArgs {
                    binding,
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
            let binding = effective_launch.resolve_binding(scope.as_deref(), &extra_roots, None)?;
            commands::cmd_gate(
                &mut env,
                commands::GateArgs {
                    binding,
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
            let payload = match pre_parsed_hook_payload {
                Some(p) => p,
                None => hooks::parse_hook_stdin(env.io.stdin)?,
            };
            let payload_session_hint = hooks::extract_session_hint(&payload)?;
            let binding = effective_launch.resolve_binding(
                scope.as_deref(),
                &extra_roots,
                payload_session_hint.as_ref().map(SessionId::as_str),
            )?;
            hooks::run_hook_with_payload(
                env.kernel,
                event,
                env.launch,
                binding,
                env.as_json,
                &payload,
                env.io,
            )?;
            Ok(0)
        }
        Commands::Catchup {
            scope,
            extra_roots,
            transcript,
        } => {
            let session_id = effective_launch.session_id.as_ref().ok_or_else(|| {
                KernelError::InvalidInput(
                    "mem catchup requires --session or MEM_SESSION_ID".to_owned(),
                )
            })?;
            let binding = effective_launch.resolve_binding(scope.as_deref(), &extra_roots, None)?;
            catchup::cmd_catchup(
                env.kernel,
                env.launch,
                session_id,
                binding,
                transcript.as_deref(),
                env.as_json,
                env.io,
            )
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
            since,
            until,
            sort,
            mmr,
            as_of,
            include_historical,
            no_links,
        } => {
            let binding = effective_launch.resolve_binding(scope.as_deref(), &extra_roots, None)?;
            commands::cmd_search(
                &mut env,
                commands::SearchArgs {
                    query,
                    binding,
                    kind,
                    limit,
                    include_events: !no_events,
                    include_items: !no_items,
                    compact: !full,
                    since,
                    until,
                    sort_by: sort.into(),
                    mmr_mode: mmr.into(),
                    as_of,
                    include_historical,
                    expand_links: !no_links,
                },
            )
        }
        Commands::Query {
            sql,
            scope,
            extra_roots,
            as_of,
        } => {
            let binding = effective_launch.resolve_binding(scope.as_deref(), &extra_roots, None)?;
            commands::cmd_query(&mut env, binding, sql, as_of)
        }
        Commands::Slice {
            event_id,
            scope,
            extra_roots,
            window,
        } => {
            let ev_id = EventId::parse(event_id)?;
            let binding = effective_launch.resolve_binding(scope.as_deref(), &extra_roots, None)?;
            commands::cmd_slice(
                &mut env,
                commands::SliceArgs {
                    event_id: ev_id,
                    binding,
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
            anchors,
            valid_from,
            valid_to,
            approve,
            reason,
        } => {
            let binding = effective_launch.resolve_binding(scope.as_deref(), &[], None)?;
            let sup_id = supersedes.map(ItemId::parse).transpose()?;
            let cor_id = corrects.map(ItemId::parse).transpose()?;
            commands::cmd_save(
                &mut env,
                commands::SaveArgs {
                    binding,
                    kind,
                    title,
                    body,
                    tags,
                    pinned: pin,
                    supersedes: sup_id,
                    corrects: cor_id,
                    source_ids,
                    anchors,
                    valid_from,
                    valid_to,
                    approve,
                    reason,
                },
            )
        }
        Commands::Resume { scope_id } => {
            let binding = effective_launch.resolve_binding(scope_id.as_deref(), &[], None)?;
            commands::cmd_resume(&mut env, binding)
        }
        Commands::Verify { item_ids, scope } => {
            let binding = effective_launch.resolve_binding(scope.as_deref(), &[], None)?;
            let item_ids = item_ids
                .into_iter()
                .map(ItemId::parse)
                .collect::<Result<_, _>>()?;
            commands::cmd_verify(&mut env, binding, item_ids)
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
        Commands::Quarantine { item_id, reason } => {
            let parsed_id = ItemId::parse(item_id)?;
            commands::cmd_quarantine(
                &mut env,
                commands::QuarantineArgs {
                    item_id: parsed_id,
                    reason,
                },
            )
        }
        Commands::Session { command } => match command {
            SessionCommands::Prune {
                older_than,
                include_tainted,
                reason,
            } => commands::cmd_session_prune(
                &mut env,
                commands::SessionPruneArgs {
                    older_than,
                    include_tainted,
                    reason,
                },
            ),
        },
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
            commands::trace::cmd_trace(
                &mut env,
                commands::trace::TraceArgs {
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
            commands::trace::cmd_feedback(env.kernel, tid, fb, env.as_json, env.io)
        }
        Commands::Diff {
            scope,
            extra_roots,
            since,
        } => {
            let binding = effective_launch.resolve_binding(scope.as_deref(), &extra_roots, None)?;
            commands::cmd_diff(&mut env, commands::DiffArgs { binding, since })
        }
        Commands::Curate(args) => {
            let binding = effective_launch.resolve_binding(args.scope.as_deref(), &[], None)?;
            commands::curate::cmd_curate(&mut env, binding, args)
        }
        Commands::Replay {
            last,
            threshold,
            margin,
            mmr_lambda,
            max_card_tokens,
        } => commands::trace::cmd_replay(
            &mut env,
            commands::trace::ReplayArgs {
                last,
                threshold,
                margin,
                mmr_lambda,
                max_card_tokens,
            },
        ),
        Commands::Doctor => commands::cmd_doctor(env.kernel, env.as_json, env.io),
        Commands::Mcp => {
            let (binding, ctx) = match pre_resolved_mcp {
                Some(resolved) => resolved,
                None => effective_launch.build_mcp_binding_and_context()?,
            };
            mcp::run_mcp_with_kernel(env.kernel, env.launch, binding, ctx, env.io)?;
            Ok(0)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]
mod tests {
    use std::fs;

    use cz_core::{AuthorId, WorkspaceRoot};
    use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn mcp_pre_resolved_binding_is_used_without_re_reading_git_metadata() {
        let dir = TempDir::new().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let repo = root.join("repo_once");
        fs::create_dir_all(repo.join(".git")).unwrap();

        let mut launch = LaunchConfig::for_test(root.join("mem_home"), root.join("store.db"));
        launch.explicit_author = Some(AuthorId::parse("codex:agent").unwrap());
        launch.workspace_root = Some(WorkspaceRoot::parse(repo.to_str().unwrap()).unwrap());

        // Resolve ONCE before Kernel::open (exact `execute_process_cli` startup sequence).
        let (binding, ctx) = launch.build_mcp_binding_and_context().unwrap();
        let primary = binding.chain.primary.as_str().to_owned();
        assert!(primary.starts_with("repo:"));

        // Corrupt `.git` on disk AFTER startup resolution: any second resolution would fail with
        // InvalidInput!
        fs::remove_dir(repo.join(".git")).unwrap();
        fs::write(repo.join(".git"), "malformed-after-startup\n").unwrap();

        let kernel = Kernel::open(
            launch.kernel_config(None),
            SimClock::default(),
            SimWorkspaceFs::new(),
            SimEntropy::new(4041),
        )
        .unwrap();

        let req_line = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "memory_search",
                "arguments": {
                    "query": "test",
                    "scope": primary,
                }
            }
        })
        .to_string();
        let cli = Cli::try_parse_from(["mem", "mcp"]).unwrap();
        let mut io = BufferedCliIo::with_stdin(&format!("{req_line}\n"));
        let mut tty = ScriptedTtyApproval::Unattended;

        let exit = dispatch_cli_with_kernel(
            &kernel,
            cli,
            &launch,
            None,
            Some((binding, ctx)),
            &mut io.as_io(),
            &mut tty,
        )
        .unwrap();
        assert_eq!(exit, 0);
        let resp: Value = serde_json::from_str(io.stdout_str().trim()).unwrap();
        assert_eq!(resp["id"], 1);
        assert!(
            resp["result"]["isError"].is_null() || resp["result"]["isError"] == false,
            "expected successful memory_search using pre-resolved binding, got: {resp}"
        );
    }
}
