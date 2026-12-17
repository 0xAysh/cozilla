//! `mem` CLI subcommand implementations (`CON-11`, `CLI-01`..`CLI-05`).

use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use cz_coding::{CodingHarness, GatePolicy, GateRequest, ReplayRequest};
use cz_core::{
    AuthorId, ChannelName, Clock, Entropy, EpochMs, EventId, ForgetMode, InboxRequest,
    IngestEnvelopeDefaults, ItemId, Kernel, KernelError, SaveItemRequest, ScopeId, SearchRequest,
    SessionId, SliceRequest, TombstoneTarget, TraceFeedback, TraceId, TraceOpKind, TraceRecord,
    TraceStats, TrustTier, WorkspaceFs, parse_ingest_envelope_json,
};

use crate::auto_scope::BindingSource;
use crate::config::{LaunchBinding, LaunchConfig};
use crate::io::{CliIo, TtyApproval};

const INGEST_BATCH_SIZE: usize = 64;

/// Shared execution environment passed to CLI subcommand handlers.
pub(crate) struct CommandEnv<'a, 'b, C: Clock, F: WorkspaceFs, E: Entropy> {
    pub kernel: &'a Kernel<C, F, E>,
    pub launch: &'a LaunchConfig,
    pub as_json: bool,
    pub io: &'a mut CliIo<'b>,
    pub tty: &'a mut dyn TtyApproval,
}

/// Parsed arguments for `mem ingest`.
pub(crate) struct IngestArgs {
    pub binding: LaunchBinding,
    pub channel: Option<String>,
    pub parent: Option<ScopeId>,
    pub file: Option<PathBuf>,
    pub strict: bool,
}

/// Parsed arguments for `mem gate`.
pub(crate) struct GateArgs {
    pub binding: LaunchBinding,
    pub files_csv: Option<String>,
    pub force_cold: bool,
}

/// Parsed arguments for `mem search`.
pub(crate) struct SearchArgs {
    pub query: String,
    pub binding: LaunchBinding,
    pub kind: Option<String>,
    pub limit: usize,
    pub include_events: bool,
    pub include_items: bool,
    pub compact: bool,
}

/// Parsed arguments for `mem slice`.
pub(crate) struct SliceArgs {
    pub event_id: EventId,
    pub binding: LaunchBinding,
    pub window: usize,
}

/// Parsed arguments for `mem save`.
pub(crate) struct SaveArgs {
    pub binding: LaunchBinding,
    pub kind: String,
    pub title: String,
    pub body: String,
    pub tags: String,
    pub pinned: bool,
    pub supersedes: Option<ItemId>,
    pub corrects: Option<ItemId>,
    pub source_ids: Vec<String>,
    pub approve: bool,
    pub reason: Option<String>,
}

/// Parsed arguments for `mem forget`.
pub(crate) struct ForgetArgs {
    pub target: TombstoneTarget,
    pub reason: String,
    pub yes: bool,
    pub purge: bool,
}

/// Parsed arguments for `mem inbox`.
pub(crate) struct InboxArgs {
    pub scope: Option<ScopeId>,
    pub limit: usize,
    pub include_tainted: bool,
}

/// Parsed arguments for `mem approve`.
pub(crate) struct ApproveArgs {
    pub item_ids: Vec<ItemId>,
    pub pin: bool,
    pub session_id: Option<SessionId>,
    pub reason: Option<String>,
}

/// Parsed arguments for `mem trace`.
pub(crate) struct TraceArgs {
    pub last: Option<usize>,
    pub scope: Option<ScopeId>,
    pub op_kind: Option<TraceOpKind>,
    pub explain: Option<TraceId>,
    pub stats: bool,
}

/// Parsed arguments for `mem diff`.
pub(crate) struct DiffArgs {
    pub binding: LaunchBinding,
    pub since: String,
}

/// Parsed arguments for `mem replay`.
pub(crate) struct ReplayArgs {
    pub last: usize,
    pub threshold: Option<f64>,
    pub margin: Option<f64>,
    pub mmr_lambda: Option<f64>,
    pub max_card_tokens: Option<u32>,
}

/// Enforce `ADR-0008`: without a controlling TTY, downgrade ANY `Trusted` channel to `cli-unattended`.
fn effective_cli_channel<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    has_tty: bool,
    requested: ChannelName,
    author: &AuthorId,
) -> Result<ChannelName, KernelError> {
    if !has_tty && kernel.config().channel_trust.classify(&requested, author) == TrustTier::Trusted
    {
        ChannelName::parse("cli-unattended")
    } else {
        Ok(requested)
    }
}

#[allow(clippy::disallowed_methods)]
fn open_ingest_file(path: &Path) -> Result<File, KernelError> {
    File::open(path)
        .map_err(|e| KernelError::InvalidInput(format!("cannot open {}: {e}", path.display())))
}

fn write_line(out: &mut dyn Write, line: &str) -> Result<(), KernelError> {
    writeln!(out, "{line}").map_err(|e| KernelError::Storage(format!("stdout write error: {e}")))
}

/// Run `mem ingest` streaming JSONL in batches of 64 (`CLI-04`, `ADR-0008`).
pub(crate) fn cmd_ingest<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    args: IngestArgs,
) -> Result<i32, KernelError> {
    if args.parent.is_some() && args.binding.source != BindingSource::Explicit {
        return Err(KernelError::InvalidInput(
            "--parent requires an explicit --scope or MEM_SCOPE".to_owned(),
        ));
    }
    if args.parent.is_none() {
        env.launch.ensure_launch_scopes(env.kernel, &args.binding)?;
    }

    let author = env.launch.author_or_default()?;
    let has_tty = env.tty.has_controlling_tty();
    let raw_channel = args.channel.unwrap_or_else(|| "cli".to_owned());
    let effective_channel = effective_cli_channel(
        env.kernel,
        has_tty,
        ChannelName::parse(raw_channel)?,
        &author,
    )?;

    let defaults = IngestEnvelopeDefaults {
        scope: Some(args.binding.chain.primary),
        parent_scope: args.parent.or(args.binding.parent),
        channel: Some(effective_channel),
        author: Some(author),
        event_time: Some(env.kernel.clock().now_ms()),
        bound_session_id: env.launch.session_id.clone(),
        auto_create_scope: true,
    };

    let stats = match args.file {
        Some(ref path) => {
            let mut reader = BufReader::new(open_ingest_file(path)?);
            ingest_stream(env.kernel, &mut reader, &defaults, has_tty, args.strict)?
        }
        None => ingest_stream(
            env.kernel,
            &mut env.io.stdin,
            &defaults,
            has_tty,
            args.strict,
        )?,
    };

    let summary = json!({
        "ingested": stats.ingested,
        "deduplicated": stats.deduplicated,
        "content_mismatch": stats.content_mismatch,
        "skipped_echo_only": stats.skipped_echo_only,
        "redactions": stats.redactions,
        "errors": stats.errors,
    });
    if env.as_json {
        write_line(env.io.stdout, &serde_json::to_string(&summary)?)?;
    } else {
        write_line(
            env.io.stdout,
            &format!(
                "ingested={} deduplicated={} content_mismatch={} skipped_echo_only={} redactions={} errors={}",
                stats.ingested,
                stats.deduplicated,
                stats.content_mismatch,
                stats.skipped_echo_only,
                stats.redactions,
                stats.errors.len()
            ),
        )?;
    }
    Ok(0)
}

struct IngestStats {
    ingested: usize,
    deduplicated: usize,
    content_mismatch: usize,
    skipped_echo_only: usize,
    redactions: usize,
    errors: Vec<Value>,
}

fn ingest_stream<C: Clock, F: WorkspaceFs, E: Entropy, R: BufRead>(
    kernel: &Kernel<C, F, E>,
    reader: &mut R,
    defaults: &IngestEnvelopeDefaults,
    has_tty: bool,
    strict: bool,
) -> Result<IngestStats, KernelError> {
    let mut batch: Vec<(usize, cz_core::IngestRequest)> = Vec::with_capacity(INGEST_BATCH_SIZE);
    let mut stats = IngestStats {
        ingested: 0,
        deduplicated: 0,
        content_mismatch: 0,
        skipped_echo_only: 0,
        redactions: 0,
        errors: Vec::new(),
    };

    let flush_batch = |batch: &mut Vec<(usize, cz_core::IngestRequest)>,
                       stats: &mut IngestStats|
     -> Result<(), KernelError> {
        if batch.is_empty() {
            return Ok(());
        }
        let items = std::mem::take(batch);
        let reqs: Vec<cz_core::IngestRequest> = items.iter().map(|(_, r)| r.clone()).collect();
        match kernel.ingest(reqs) {
            Ok(receipts) => {
                for r in receipts {
                    stats.redactions += r.redaction_count;
                    if r.skipped_echo_only {
                        stats.skipped_echo_only += 1;
                    } else if r.deduplicated {
                        stats.deduplicated += 1;
                        if r.content_mismatch {
                            stats.content_mismatch += 1;
                        }
                    } else {
                        stats.ingested += 1;
                    }
                }
                Ok(())
            }
            Err(batch_err) => {
                if strict {
                    return Err(batch_err);
                }
                // CLI-04: fall back to per-line ingest so 1 bad line never drops 63 valid lines.
                for (line_no, req) in items {
                    match kernel.ingest(vec![req]) {
                        Ok(receipts) => {
                            for r in receipts {
                                stats.redactions += r.redaction_count;
                                if r.skipped_echo_only {
                                    stats.skipped_echo_only += 1;
                                } else if r.deduplicated {
                                    stats.deduplicated += 1;
                                    if r.content_mismatch {
                                        stats.content_mismatch += 1;
                                    }
                                } else {
                                    stats.ingested += 1;
                                }
                            }
                        }
                        Err(err) => {
                            stats.errors.push(json!({
                                "line": line_no,
                                "code": err.wire_code(),
                                "message": err.to_string()
                            }));
                        }
                    }
                }
                Ok(())
            }
        }
    };

    let mut line = String::new();
    let mut line_no = 0usize;
    loop {
        line.clear();
        let bytes = reader.read_line(&mut line).map_err(|e| {
            KernelError::Storage(format!("read error on line {}: {e}", line_no + 1))
        })?;
        if bytes == 0 {
            break;
        }
        line_no += 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match parse_ingest_envelope_json(trimmed, defaults) {
            Ok(mut req) => {
                // Enforce TTY-gated trusted channels even if JSONL line explicitly wrote a trusted channel (ADR-0008).
                req.channel = effective_cli_channel(kernel, has_tty, req.channel, &req.author)?;
                batch.push((line_no, req));
                if batch.len() >= INGEST_BATCH_SIZE {
                    flush_batch(&mut batch, &mut stats)?;
                }
            }
            Err(err) => {
                if strict {
                    return Err(err);
                }
                stats.errors.push(json!({
                    "line": line_no,
                    "code": err.wire_code(),
                    "message": err.to_string()
                }));
            }
        }
    }

    flush_batch(&mut batch, &mut stats)?;
    Ok(stats)
}

/// Run `mem gate` reading prompt strictly from stdin (`CON-11`, `CLI-05`).
pub(crate) fn cmd_gate<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    args: GateArgs,
) -> Result<i32, KernelError> {
    let mut prompt = String::new();
    env.io
        .stdin
        .read_to_string(&mut prompt)
        .map_err(|e| KernelError::Storage(format!("failed reading prompt from stdin: {e}")))?;

    let open_files: Vec<String> = args
        .files_csv
        .map(|csv| {
            csv.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    if args.binding.source != BindingSource::Explicit {
        env.launch.ensure_launch_scopes(env.kernel, &args.binding)?;
    }
    let scope_chain = args.binding.chain;
    let ctx = env.launch.build_request_context(
        scope_chain.clone(),
        ChannelName::parse("cli")?,
        None,
        None,
    )?;
    let resp = CodingHarness::with_default_policy(env.kernel)?.run_gate(GateRequest {
        ctx,
        scope_chain,
        prompt,
        open_files,
        active_resources: Vec::new(),
        force_cold_refresh: args.force_cold,
        turn_id: None,
        turn_cursor: None,
    })?;

    if env.as_json {
        write_line(env.io.stdout, &serde_json::to_string(&resp)?)?;
    } else {
        if let Some(ref z1) = resp.zone1 {
            write_line(env.io.stdout, &z1.toc_markdown)?;
        }
        if let Some(ref z2) = resp.zone2_xml {
            write_line(env.io.stdout, z2)?;
        }
    }
    Ok(0)
}

/// Run `mem search` (`CON-11`).
pub(crate) fn cmd_search<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    args: SearchArgs,
) -> Result<i32, KernelError> {
    if args.binding.source != BindingSource::Explicit {
        env.launch.ensure_launch_scopes(env.kernel, &args.binding)?;
    }
    let scope_chain = args.binding.chain;
    let ctx = env.launch.build_request_context(
        scope_chain.clone(),
        ChannelName::parse("cli")?,
        None,
        None,
    )?;
    let resp = env.kernel.search(SearchRequest {
        ctx,
        scope_chain,
        query: args.query,
        kind: args.kind,
        limit: args.limit,
        include_events: args.include_events,
        include_items: args.include_items,
        verify_anchors: false,
        compact: args.compact,
    })?;

    if env.as_json {
        write_line(env.io.stdout, &serde_json::to_string(&resp)?)?;
    } else if resp.hits.is_empty() {
        write_line(env.io.stdout, "(no hits)")?;
    } else {
        for h in &resp.hits {
            write_line(
                env.io.stdout,
                &format!(
                    "[{:.3}] {} ({:?} · {} · {}) {}",
                    h.score, h.id, h.source, h.kind, h.scope_id, h.title
                ),
            )?;
            if !h.body.is_empty() {
                write_line(env.io.stdout, &format!("  {}", h.body))?;
            }
        }
    }
    Ok(0)
}

/// Run `mem slice` (`CON-11`).
pub(crate) fn cmd_slice<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    args: SliceArgs,
) -> Result<i32, KernelError> {
    if args.binding.source != BindingSource::Explicit {
        env.launch.ensure_launch_scopes(env.kernel, &args.binding)?;
    }
    let scope_chain = args.binding.chain;
    let ctx = env.launch.build_request_context(
        scope_chain.clone(),
        ChannelName::parse("cli")?,
        None,
        None,
    )?;
    let resp = env.kernel.slice_events(SliceRequest {
        ctx,
        scope_chain,
        event_id: args.event_id,
        window: args.window,
    })?;

    if env.as_json {
        write_line(env.io.stdout, &serde_json::to_string(&resp)?)?;
    } else {
        for ev in &resp.events {
            let marker = if ev.id == resp.center_event_id {
                "*"
            } else {
                " "
            };
            write_line(
                env.io.stdout,
                &format!(
                    "{marker} [ts={}] {} ({} · {}) {}",
                    ev.lamport_ts.0, ev.id, ev.kind, ev.author_id, ev.title
                ),
            )?;
            if !ev.body.is_empty() {
                write_line(env.io.stdout, &format!("    {}", ev.body))?;
            }
        }
    }
    Ok(0)
}

/// Run `mem save` (`CON-11`, `CLI-02`).
pub(crate) fn cmd_save<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    args: SaveArgs,
) -> Result<i32, KernelError> {
    let author = env.launch.author_or_default()?;
    let approval = if args.pinned || args.approve {
        let approval_reason = args
            .reason
            .as_deref()
            .unwrap_or("explicit CLI save approval");
        let summary = format!(
            "Approve save_item: scope={}, kind={}, pinned={}, title=\"{}\"",
            args.binding.chain.primary, args.kind, args.pinned, args.title
        );
        Some(env.tty.require_human_approval(
            env.kernel.entropy(),
            author.clone(),
            approval_reason,
            &summary,
        )?)
    } else {
        None
    };

    env.launch.ensure_launch_scopes(env.kernel, &args.binding)?;
    let scope = args.binding.chain.primary.clone();
    let scope_chain = args.binding.chain;

    let channel = effective_cli_channel(
        env.kernel,
        env.tty.has_controlling_tty(),
        ChannelName::parse("cli")?,
        &author,
    )?;

    // Resolve session_id from CLI flag / MEM_SESSION_ID / OPEN-06 PID-map fallback; NEVER invent a shared `cli_local`.
    let resolved_session = env.launch.resolve_session_with_pid_fallback();
    let ctx = env
        .launch
        .build_request_context(scope_chain, channel, resolved_session, None)?;

    let receipt = env.kernel.save_item(SaveItemRequest {
        ctx,
        scope,
        kind: args.kind,
        title: args.title,
        body: args.body,
        tags: args.tags,
        pinned: args.pinned,
        supersedes_id: args.supersedes,
        corrects_id: args.corrects,
        source_ids: args.source_ids,
        relies_on: Vec::new(),
        root_id: None,
        anchors: Vec::new(),
        meta: json!({}),
        approval,
    })?;

    if env.as_json {
        write_line(env.io.stdout, &serde_json::to_string(&receipt)?)?;
    } else {
        write_line(
            env.io.stdout,
            &format!(
                "saved {} (status={:?}, trust={:?}, pinned={}, requires_approval={})",
                receipt.item.id,
                receipt.item.status,
                receipt.item.trust_tier,
                receipt.item.pinned,
                receipt.requires_human_approval
            ),
        )?;
    }
    Ok(0)
}

/// Run `mem forget` (`CON-11`, `CLI-02`, `ADR-0007`).
pub(crate) fn cmd_forget<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    args: ForgetArgs,
) -> Result<i32, KernelError> {
    let mode = if args.purge {
        ForgetMode::Purge
    } else {
        ForgetMode::Hide
    };
    let target_preview = env.kernel.inspect_forget_target(&args.target)?;

    if !args.yes {
        let preview = json!({
            "dry_run": true,
            "target_id": target_preview.target_id,
            "scope_id": target_preview.scope_id,
            "kind": target_preview.kind,
            "title": target_preview.title,
            "status": target_preview.status,
            "pinned": target_preview.pinned,
            "trust_tier": target_preview.trust_tier,
            "already_tombstoned": target_preview.already_tombstoned,
            "mode": mode,
            "reason": args.reason,
            "message": "Pass --yes to execute forget (requires interactive /dev/tty confirmation)."
        });
        if env.as_json {
            write_line(env.io.stdout, &serde_json::to_string(&preview)?)?;
        } else {
            let status_note = target_preview
                .status
                .map(|s| format!(" status={s:?}"))
                .unwrap_or_default();
            let pin_note = if target_preview.pinned == Some(true) {
                " pinned=true"
            } else {
                ""
            };
            let tomb_note = if target_preview.already_tombstoned {
                " [already tombstoned]"
            } else {
                ""
            };
            write_line(
                env.io.stdout,
                &format!(
                    "DRY RUN: would forget {} [scope={} kind={} trust={:?}{status_note}{pin_note}]{tomb_note} \"{}\" (mode={:?}, reason=\"{}\"). Re-run with --yes to confirm.",
                    target_preview.target_id,
                    target_preview.scope_id,
                    target_preview.kind,
                    target_preview.trust_tier,
                    target_preview.title,
                    mode,
                    args.reason
                ),
            )?;
        }
        return Ok(2);
    }

    let author = env.launch.author_or_default()?;
    let summary = format!(
        "Forget {} [scope={} kind={}] \"{}\" (mode={:?}, reason=\"{}\")",
        target_preview.target_id,
        target_preview.scope_id,
        target_preview.kind,
        target_preview.title,
        mode,
        args.reason
    );
    let approval =
        env.tty
            .require_human_approval(env.kernel.entropy(), author, &args.reason, &summary)?;
    let rec = env
        .kernel
        .forget(args.target, mode, &args.reason, approval)?;

    if env.as_json {
        write_line(env.io.stdout, &serde_json::to_string(&rec)?)?;
    } else {
        write_line(
            env.io.stdout,
            &format!(
                "forgotten {} (mode={:?}, deleted_at={})",
                rec.target_id, rec.mode, rec.deleted_at.0
            ),
        )?;
    }
    Ok(0)
}

/// Run `mem inbox` (`CON-11`, `TNT-07`, `CLI-02`): list quarantined items pending review.
pub(crate) fn cmd_inbox<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    args: InboxArgs,
) -> Result<i32, KernelError> {
    let approval = if args.include_tainted {
        let author = env.launch.author_or_default()?;
        let scope_label = args.scope.as_ref().map_or("all scopes", ScopeId::as_str);
        let summary = format!("Inspect tainted quarantined items in inbox (scope={scope_label})");
        Some(env.tty.require_human_approval(
            env.kernel.entropy(),
            author,
            "inspect tainted inbox items",
            &summary,
        )?)
    } else {
        None
    };

    let items = env.kernel.list_quarantined(InboxRequest {
        scope_id: args.scope,
        limit: args.limit,
        include_tainted: args.include_tainted,
        approval,
    })?;

    if env.as_json {
        write_line(env.io.stdout, &serde_json::to_string(&items)?)?;
    } else if items.is_empty() {
        write_line(env.io.stdout, "(inbox empty)")?;
    } else {
        for item in &items {
            let req_pin = item
                .meta
                .get("requested_pinned")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let pin_tag = if req_pin { " [requested_pin]" } else { "" };
            let reason_tag = item
                .meta
                .get("quarantine_reason")
                .and_then(Value::as_str)
                .map(|r| format!(" reason={r}"))
                .unwrap_or_default();
            write_line(
                env.io.stdout,
                &format!(
                    "{} [{} · {} · trust={:?}]{pin_tag}{reason_tag} {}",
                    item.id, item.scope_id, item.kind, item.trust_tier, item.title
                ),
            )?;
        }
    }
    Ok(0)
}

/// Run `mem approve` (`CON-11`, `TNT-07`, `CLI-02`): promote quarantined items or clear Session Taint.
pub(crate) fn cmd_approve<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    args: ApproveArgs,
) -> Result<i32, KernelError> {
    let author = env.launch.author_or_default()?;
    if let Some(sid) = args.session_id {
        if !args.item_ids.is_empty() || args.pin {
            return Err(KernelError::InvalidInput(
                "--session-id cannot be combined with item IDs or --pin".to_owned(),
            ));
        }
        let reason = args
            .reason
            .as_deref()
            .unwrap_or("explicit CLI clear session taint");
        let summary = format!("Clear Session Taint for session={sid} (reason=\"{reason}\")");
        let approval =
            env.tty
                .require_human_approval(env.kernel.entropy(), author, reason, &summary)?;
        let updated = env.kernel.clear_session_taint(&sid, approval)?;
        if env.as_json {
            write_line(env.io.stdout, &serde_json::to_string(&updated)?)?;
        } else {
            write_line(
                env.io.stdout,
                &format!(
                    "cleared taint for session {} (tainted={})",
                    updated.session_id, updated.tainted
                ),
            )?;
        }
        return Ok(0);
    }

    if args.item_ids.is_empty() {
        return Err(KernelError::InvalidInput(
            "provide one or more item IDs (`it_...`) or `--session-id <id>`".to_owned(),
        ));
    }

    let reason = args
        .reason
        .as_deref()
        .unwrap_or("explicit CLI item approval");
    let id_list: Vec<&str> = args.item_ids.iter().map(ItemId::as_str).collect();
    let summary = format!(
        "Approve {} quarantined item(s): [{}] (pin={}, reason=\"{reason}\")",
        id_list.len(),
        id_list.join(", "),
        args.pin
    );
    // Single `/dev/tty` 4-word challenge for the entire batch (`CLI-02`).
    let approval =
        env.tty
            .require_human_approval(env.kernel.entropy(), author, reason, &summary)?;

    let mut approved = Vec::with_capacity(args.item_ids.len());
    for item_id in &args.item_ids {
        approved.push(
            env.kernel
                .approve_item(item_id, args.pin, approval.clone())?,
        );
    }

    if env.as_json {
        write_line(env.io.stdout, &serde_json::to_string(&approved)?)?;
    } else {
        for item in &approved {
            write_line(
                env.io.stdout,
                &format!(
                    "approved {} (status={:?}, trust={:?}, pinned={})",
                    item.id, item.status, item.trust_tier, item.pinned
                ),
            )?;
        }
    }
    Ok(0)
}

/// Run `mem trace` (`CON-11`, `US-24`): list traces, `--explain <trace_id>`, or `--stats` summary.
pub(crate) fn cmd_trace<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    args: TraceArgs,
) -> Result<i32, KernelError> {
    if let Some(tid) = args.explain {
        if args.stats || args.op_kind.is_some() || args.scope.is_some() || args.last.is_some() {
            return Err(KernelError::InvalidInput(
                "--explain cannot be combined with --stats, --op, --scope, or --last".to_owned(),
            ));
        }
        let trace = env.kernel.get_trace(&tid)?;
        if env.as_json {
            write_line(env.io.stdout, &serde_json::to_string(&trace)?)?;
        } else {
            write_trace_explanation(env.io.stdout, &trace)?;
        }
        return Ok(0);
    }

    if args.stats {
        let effective_last = args.last.unwrap_or(200);
        let summary = env
            .kernel
            .trace_stats(effective_last, args.scope.as_ref(), args.op_kind)?;
        if env.as_json {
            write_line(env.io.stdout, &serde_json::to_string(&summary)?)?;
        } else {
            write_trace_stats(env.io.stdout, &summary)?;
        }
        return Ok(0);
    }

    let effective_last = args.last.unwrap_or(20);
    let traces =
        env.kernel
            .list_traces_filtered(effective_last, args.scope.as_ref(), args.op_kind)?;
    if env.as_json {
        write_line(env.io.stdout, &serde_json::to_string(&traces)?)?;
    } else if traces.is_empty() {
        write_line(env.io.stdout, "(no traces)")?;
    } else {
        for t in &traces {
            let reason_tag = t
                .gate_payload()
                .and_then(|p| p.decision_reason)
                .map(|r| format!(" reason={}", r.short_summary()))
                .unwrap_or_default();
            write_line(
                env.io.stdout,
                &format!(
                    "{} [{}] scope={} ch={} model={} fired={} tok={} cited={:?} fb={:?}{} ({:.2}ms)",
                    t.trace_id,
                    t.op_kind,
                    t.scope_id,
                    t.channel,
                    t.model_id,
                    t.gate_fired,
                    t.injected_tokens,
                    t.cited,
                    t.feedback,
                    reason_tag,
                    t.latency_ms
                ),
            )?;
        }
    }
    Ok(0)
}

/// Run `mem feedback <trace_id> <helped|hurt>` (`TRC-03`, `US-23`).
pub(crate) fn cmd_feedback<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    trace_id: TraceId,
    feedback: TraceFeedback,
    as_json: bool,
    io: &mut CliIo<'_>,
) -> Result<i32, KernelError> {
    let receipt = kernel.record_feedback(&trace_id, feedback)?;
    if as_json {
        write_line(io.stdout, &serde_json::to_string(&receipt)?)?;
    } else {
        write_line(
            io.stdout,
            &format!(
                "recorded feedback={} for {} (op={})",
                receipt.feedback.as_str(),
                receipt.trace_id,
                receipt.op_kind
            ),
        )?;
        if !receipt.affects_replay {
            write_line(
                io.stdout,
                &format!(
                    "note: feedback on '{}' traces is stored for stats, while `mem replay` evaluates 'gate' traces only",
                    receipt.op_kind
                ),
            )?;
        }
    }
    Ok(0)
}

fn write_trace_explanation(out: &mut dyn Write, t: &TraceRecord) -> Result<(), KernelError> {
    write_line(out, &format!("Trace:    {}", t.trace_id))?;
    write_line(
        out,
        &format!(
            "Op:       {}  |  Scope: {}  |  Channel: {}  |  Model: {}",
            t.op_kind, t.scope_id, t.channel, t.model_id
        ),
    )?;
    write_line(
        out,
        &format!(
            "Latency:  {:.2} ms (kernel pre-commit)  |  Gate fired: {}  |  Injected tokens: {}",
            t.latency_ms, t.gate_fired, t.injected_tokens
        ),
    )?;
    write_line(
        out,
        &format!(
            "Outcome:  cited={:?}  cited_ids={:?}  feedback={:?}",
            t.cited, t.cited_ids, t.feedback
        ),
    )?;
    if !t.emitted_ids.is_empty() {
        write_line(out, &format!("Emitted:  {:?}", t.emitted_ids))?;
    }

    if let Some(payload) = t.gate_payload() {
        if let Some(ref reason) = payload.decision_reason {
            write_line(out, &format!("Decision: {}", reason.short_summary()))?;
        }
        if let Some(ref trig) = payload.trigger_candidate_id {
            let emitted_note = if t.emitted_ids.contains(trig) {
                ""
            } else {
                " (omitted by card budget)"
            };
            write_line(out, &format!("Trigger:  {trig}{emitted_note}"))?;
        }
        if payload.erasure_affected {
            write_line(
                out,
                "Erasure:  affected by ForgetMode::Purge (excluded from mem replay)",
            )?;
        }
        if let Some(recompiled) = payload.zone1_recompiled {
            write_line(
                out,
                &format!(
                    "Zone 1:   {} (kernel reuse={}; critical_invalidation={:?}, hash={:?})",
                    if recompiled { "RECOMPILED" } else { "WARM" },
                    !recompiled,
                    payload.zone1_critical_invalidation,
                    t.zone1_hash.as_deref().map(|h| &h[..h.len().min(12)])
                ),
            )?;
        }
        write_line(
            out,
            &format!("Top candidates ({}):", payload.candidates.len()),
        )?;
        for (idx, c) in payload.candidates.iter().enumerate() {
            let emitted_mark = if t.emitted_ids.contains(&c.id) {
                "*"
            } else {
                " "
            };
            write_line(
                out,
                &format!(
                    " {emitted_mark} #{:<2} {} ({:?} d={}) score={:.3} [bm25={:.3} ent={:.3} scope={:.3} kind={:.3} trust={:.2} exact={}] tok={}",
                    idx + 1,
                    c.id,
                    c.source,
                    c.scope_depth,
                    c.score,
                    c.bm25_norm,
                    c.entity_boost,
                    c.scope_bonus,
                    c.kind_bonus,
                    c.trust_mult,
                    c.has_exact_entity_hit,
                    c.token_cost
                ),
            )?;
        }
    } else if let Some(ref val) = t.candidates_json {
        write_line(out, &format!("Details:  {val}"))?;
    }
    Ok(())
}

fn write_trace_stats(out: &mut dyn Write, s: &TraceStats) -> Result<(), KernelError> {
    write_line(
        out,
        &format!(
            "=== Cozilla Observability Stats (last {} traces) ===",
            s.total_traces
        ),
    )?;
    write_line(out, &format!("Ops:          {:?}", s.counts_by_op))?;
    write_line(out, &format!("Models:       {:?}", s.counts_by_model))?;
    write_line(out, &format!("Channels:     {:?}", s.counts_by_channel))?;
    let silence_str = match s.gate_silence_rate {
        Some(r) => format!("{:.1}% silent", r * 100.0),
        None => "n/a (0 gate samples)".to_owned(),
    };
    let avg_tok_str = match s.avg_injected_tokens_when_fired {
        Some(v) => format!("{v:.1}"),
        None => "n/a".to_owned(),
    };
    write_line(
        out,
        &format!(
            "Gate:         {}/{} fired ({}) | avg_tokens_when_fired={} | total_tokens={}",
            s.gate_fired, s.gate_total, silence_str, avg_tok_str, s.total_injected_tokens
        ),
    )?;
    if !s.gate_decision_counts.is_empty() {
        write_line(out, &format!("Decisions:    {:?}", s.gate_decision_counts))?;
    }
    if let Some(rate) = s.gate_citation_rate {
        write_line(
            out,
            &format!(
                "Citations:    {:.1}% of fired turns with outcome ({}/{} fired outcomes; {} total gate outcomes)",
                rate * 100.0,
                s.gate_fired_cited,
                s.gate_fired_with_outcome,
                s.gate_turns_with_outcome
            ),
        )?;
    } else {
        write_line(
            out,
            &format!(
                "Citations:    n/a (0 fired outcomes; {} total gate outcomes)",
                s.gate_turns_with_outcome
            ),
        )?;
    }
    write_line(
        out,
        &format!(
            "Feedback:     helped={}  hurt={}",
            s.feedback_helped, s.feedback_hurt
        ),
    )?;
    if let Some(warm_rate) = s.zone1_warm_rate {
        write_line(
            out,
            &format!(
                "Zone 1 reuse: {:.1}% kernel warm ({} warm, {} recompiled, {} critical invalidations)",
                warm_rate * 100.0,
                s.zone1_warm_turns,
                s.zone1_recompiled_turns,
                s.zone1_critical_invalidations
            ),
        )?;
    }
    if s.gate_latency.count > 0 {
        write_line(
            out,
            &format!(
                "Gate Latency (kernel pre-commit): p50={:.2}ms  p95={:.2}ms  p99={:.2}ms  max={:.2}ms  (n={})",
                s.gate_latency.p50_ms,
                s.gate_latency.p95_ms,
                s.gate_latency.p99_ms,
                s.gate_latency.max_ms,
                s.gate_latency.count
            ),
        )?;
    }
    Ok(())
}

/// Run `mem diff` (`CON-11`).
pub(crate) fn cmd_diff<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    args: DiffArgs,
) -> Result<i32, KernelError> {
    let since_ms = parse_since_arg(&args.since, env.kernel.clock().now_ms())?;
    if args.binding.source != BindingSource::Explicit {
        env.launch.ensure_launch_scopes(env.kernel, &args.binding)?;
    }
    let scope_chain = args.binding.chain;
    let ctx = env.launch.build_request_context(
        scope_chain.clone(),
        ChannelName::parse("cli")?,
        None,
        None,
    )?;
    let report = env.kernel.diff(&ctx, &scope_chain, since_ms)?;
    if env.as_json {
        write_line(env.io.stdout, &serde_json::to_string(&report)?)?;
    } else {
        write_line(
            env.io.stdout,
            &format!(
                "diff since {}: {} items, {} events, {} tombstones",
                report.since_ms.0,
                report.items.len(),
                report.events.len(),
                report.tombstones.len()
            ),
        )?;
    }
    Ok(0)
}

/// Run `mem replay` (`CON-11`, `TRC-03`).
pub(crate) fn cmd_replay<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    args: ReplayArgs,
) -> Result<i32, KernelError> {
    let mut policy = GatePolicy::default();
    if let Some(v) = args.threshold {
        policy.score_threshold = v;
    }
    if let Some(v) = args.margin {
        policy.margin_threshold = v;
    }
    if let Some(v) = args.mmr_lambda {
        policy.mmr_lambda = v;
    }
    if let Some(v) = args.max_card_tokens {
        policy.max_card_tokens = v;
    }

    let report = CodingHarness::with_default_policy(env.kernel)?
        .replay_traces(ReplayRequest::new(args.last, policy))?;
    if env.as_json {
        write_line(env.io.stdout, &serde_json::to_string(&report)?)?;
    } else {
        write_line(
            env.io.stdout,
            &format!(
                "replay total={} erasure_excluded={} unevaluable={} baseline_fired={} candidate_fired={} helped_retained={} helped_lost={} hurt_eliminated={} token_delta={} passed={}",
                report.total_traces,
                report.erasure_excluded_traces,
                report.unevaluable_traces,
                report.baseline_fired,
                report.candidate_fired,
                report.helped_retained,
                report.helped_lost,
                report.hurt_eliminated,
                report.token_delta_total,
                report.passed_non_regression
            ),
        )?;
    }
    if report.passed_non_regression {
        Ok(0)
    } else {
        Ok(6)
    }
}

/// Serialize a [`LaunchBinding`] to the canonical `mem scope resolve --json` JSON shape (`CLI-06b`).
///
/// Reused by `mem init --json` so both commands emit byte-identical `binding` objects.
pub(crate) fn binding_to_json(binding: &LaunchBinding) -> Value {
    let extra_roots: Vec<&str> = binding
        .chain
        .extra_roots
        .iter()
        .map(ScopeId::as_str)
        .collect();
    json!({
        "primary": binding.chain.primary.as_str(),
        "parent_scope": binding.parent.as_ref().map(ScopeId::as_str),
        "extra_roots": extra_roots,
        "ephemeral": binding.ephemeral,
        "source": binding.source.as_str(),
        "workspace_root": binding
            .workspace_root
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        "git_common_dir": binding
            .git_common_dir
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        "worktree_root": binding
            .worktree_root
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
    })
}

/// Run `mem scope resolve` (`CON-11`, `CLI-06b`): print the resolved Scope Binding without mutating SQLite.
pub(crate) fn cmd_scope_resolve(
    binding: &LaunchBinding,
    as_json: bool,
    io: &mut CliIo<'_>,
) -> Result<i32, KernelError> {
    if as_json {
        let payload = binding_to_json(binding);
        write_line(io.stdout, &serde_json::to_string(&payload)?)?;
    } else {
        write_line(io.stdout, &format!("source: {}", binding.source.as_str()))?;
        if binding.ephemeral {
            write_line(
                io.stdout,
                &format!("primary: {} (ephemeral)", binding.chain.primary),
            )?;
        } else {
            write_line(io.stdout, &format!("primary: {}", binding.chain.primary))?;
        }
        if let Some(ref parent) = binding.parent {
            write_line(io.stdout, &format!("parent: {parent}"))?;
        }
        for extra in &binding.chain.extra_roots {
            write_line(io.stdout, &format!("extra_root: {extra}"))?;
        }
    }
    Ok(0)
}

/// Run `mem doctor` (`CON-11`, `STO-04`).
pub(crate) fn cmd_doctor<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    as_json: bool,
    io: &mut CliIo<'_>,
) -> Result<i32, KernelError> {
    let report = kernel.doctor()?;
    if as_json {
        write_line(io.stdout, &serde_json::to_string(&report)?)?;
    } else if report.ok {
        write_line(
            io.stdout,
            &format!(
                "doctor OK (journal_mode={}, user_version={}, quick_check={}, fts=ok, views=ok)",
                report.journal_mode, report.user_version, report.quick_check
            ),
        )?;
    } else {
        write_line(io.stdout, &format!("doctor FAILED: {:?}", report.errors))?;
    }
    if report.ok { Ok(0) } else { Ok(10) }
}

fn parse_since_arg(raw: &str, now_ms: EpochMs) -> Result<EpochMs, KernelError> {
    let s = raw.trim();
    if let Ok(ms) = s.parse::<i64>() {
        return EpochMs::parse_non_negative(ms);
    }
    // UTF-8 safe suffix matching (never slices mid-character on multi-byte suffixes like "5µ").
    for (unit, mult) in [
        ('s', 1_000_i64),
        ('m', 60_000_i64),
        ('h', 3_600_000_i64),
        ('d', 86_400_000_i64),
    ] {
        if let Some(num_part) = s.strip_suffix(unit)
            && !num_part.is_empty()
            && let Ok(n) = num_part.parse::<i64>()
            && n >= 0
        {
            return Ok(EpochMs(
                now_ms.0.saturating_sub(n.saturating_mul(mult)).max(0),
            ));
        }
    }
    Err(KernelError::InvalidInput(format!(
        "invalid --since value '{raw}' (expected epoch ms or duration like 10m, 2h, 7d)"
    )))
}
