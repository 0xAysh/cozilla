//! `mem` CLI subcommand implementations (`CON-11`, `CLI-01`..`CLI-05`).

pub(crate) mod curate;
pub(crate) mod embed;
pub(crate) mod trace;

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use cz_coding::{
    CodingHarness, GateRequest, ResumeRequest, VerifyRequest, enrich_similar_active,
    parse_date_range_hint, similar_item_exclude_ids, similar_item_query_text,
};
use cz_core::{
    AnchorInput, AnchorStatus, AuthorId, ChannelName, Clock, Entropy, EpochMs, EventId, ForgetMode,
    InboxRequest, IngestEnvelopeDefaults, ItemId, Kernel, KernelError, QuerySqlRequest,
    RecallReranker, RequestContext, SaveItemRequest, ScopeChainRequest, ScopeId, SearchRequest,
    SessionId, SliceRequest, TombstoneTarget, TrustTier, WorkspaceFs, parse_ingest_envelope_json,
    redact_secrets,
};
use cz_embed::{DEFAULT_SIMILAR_ACTIVE_LIMIT, DEFAULT_SIMILAR_ACTIVE_THRESHOLD};

use crate::auto_scope::BindingSource;
use crate::config::{LaunchBinding, LaunchConfig};
use crate::io::{CliIo, TtyApproval, write_stdout_line as write_line};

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
    pub since: Option<String>,
    pub until: Option<String>,
    pub sort_by: cz_core::SearchSortOrder,
    pub mmr_mode: cz_core::MmrMode,
    pub as_of: Option<String>,
    pub include_historical: bool,
    pub expand_links: bool,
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
    pub anchors: Vec<String>,
    pub valid_from: Option<String>,
    pub valid_to: Option<String>,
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

/// Parsed arguments for `mem quarantine`.
pub(crate) struct QuarantineArgs {
    pub item_id: ItemId,
    pub reason: String,
}

/// Parsed arguments for `mem session prune`.
pub(crate) struct SessionPruneArgs {
    pub older_than: String,
    pub include_tainted: bool,
    pub reason: String,
}

/// Parsed arguments for `mem diff`.
pub(crate) struct DiffArgs {
    pub binding: LaunchBinding,
    pub since: String,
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

fn read_context<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &CommandEnv<'_, '_, C, F, E>,
    binding: LaunchBinding,
) -> Result<(RequestContext, ScopeChainRequest), KernelError> {
    if binding.source != BindingSource::Explicit {
        env.launch.ensure_launch_scopes(env.kernel, &binding)?;
    }
    let ctx = env.launch.build_request_context(
        binding.chain.clone(),
        ChannelName::parse("cli")?,
        None,
        None,
    )?;
    Ok((ctx, binding.chain))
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

    let (ctx, scope_chain) = read_context(env, args.binding)?;
    let external_candidates =
        env.launch
            .semantic_candidates(env.kernel, &ctx, &scope_chain, &prompt, env.io.stderr)?;
    let resp = CodingHarness::with_default_policy(env.kernel)?.run_gate(GateRequest {
        ctx,
        scope_chain,
        prompt,
        open_files,
        active_resources: Vec::new(),
        force_cold_refresh: args.force_cold,
        turn_id: None,
        turn_cursor: None,
        external_candidates,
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
    let (ctx, scope_chain) = read_context(env, args.binding)?;
    let now_ms = env.kernel.clock().now_ms();
    let since = args
        .since
        .as_deref()
        .map(|raw| parse_time_arg(raw, now_ms, "--since", Edge::Start))
        .transpose()?;
    let until = args
        .until
        .as_deref()
        .map(|raw| parse_time_arg(raw, now_ms, "--until", Edge::End))
        .transpose()?;
    let as_of = args
        .as_of
        .as_deref()
        .map(|raw| parse_time_arg(raw, now_ms, "--as-of", Edge::Start))
        .transpose()?;
    let external_candidates = env.launch.semantic_candidates(
        env.kernel,
        &ctx,
        &scope_chain,
        &args.query,
        env.io.stderr,
    )?;
    let reranker = env.launch.reranker()?;
    // Through the harness so a date in the query fills omitted bounds (`SRC-07` step 3).
    let resp = CodingHarness::with_default_policy(env.kernel)?.search_with_reranker(
        SearchRequest {
            ctx,
            scope_chain,
            query: args.query,
            kind: args.kind,
            limit: args.limit,
            include_events: args.include_events,
            include_items: args.include_items,
            verify_anchors: false,
            compact: args.compact,
            external_candidates,
            since,
            until,
            sort_by: args.sort_by,
            mmr_mode: args.mmr_mode,
            as_of,
            include_historical: args.include_historical,
            expand_links: args.expand_links,
        },
        reranker.as_deref().map(|r| r as &dyn RecallReranker),
    )?;
    if let Some(reason) = reranker.as_deref().and_then(|r| r.take_last_degraded()) {
        writeln!(env.io.stderr, "warning: reranker degraded: {reason}").ok();
    }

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
    let (ctx, scope_chain) = read_context(env, args.binding)?;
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

/// Run `mem query`: sandboxed read-only SQL over `scoped_events` / `scoped_items` / `scoped_links` (`CON-11`, `VS-06`).
///
/// Text mode prints a tab-separated header and rows (tabs, newlines, and backslashes in values
/// escaped) and a final `[truncated]` line when a cap dropped rows; `--json` prints the full response.
pub(crate) fn cmd_query<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    binding: LaunchBinding,
    sql: String,
    as_of: Option<String>,
) -> Result<i32, KernelError> {
    let (ctx, scope_chain) = read_context(env, binding)?;
    let now_ms = env.kernel.clock().now_ms();
    let as_of = as_of
        .as_deref()
        .map(|raw| parse_time_arg(raw, now_ms, "--as-of", Edge::Start))
        .transpose()?;
    let resp = env.kernel.query_sql(QuerySqlRequest {
        ctx,
        scope_chain,
        sql,
        as_of,
    })?;
    if env.as_json {
        write_line(env.io.stdout, &serde_json::to_string(&resp)?)?;
        return Ok(0);
    }
    let header: Vec<String> = resp.columns.iter().map(|c| escape_cell(c)).collect();
    write_line(env.io.stdout, &header.join("\t"))?;
    for row in &resp.rows {
        let cells: Vec<String> = row
            .iter()
            .map(|value| match value {
                serde_json::Value::String(s) => escape_cell(s),
                other => other.to_string(),
            })
            .collect();
        write_line(env.io.stdout, &cells.join("\t"))?;
    }
    if resp.truncated {
        write_line(env.io.stdout, "[truncated]")?;
    }
    Ok(0)
}

fn escape_cell(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            other => out.push(other),
        }
    }
    out
}

/// Run `mem resume` with a live workspace snapshot when available.
pub(crate) fn cmd_resume<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    binding: LaunchBinding,
) -> Result<i32, KernelError> {
    let (ctx, scope_chain) = read_context(env, binding)?;
    let resp = CodingHarness::with_default_policy(env.kernel)?.resume(ResumeRequest {
        ctx,
        scope_chain,
        workspace_snapshot: None,
    })?;
    if env.as_json {
        write_line(env.io.stdout, &serde_json::to_string(&resp)?)?;
    } else {
        write_line(env.io.stdout, &resp.packet_xml)?;
    }
    Ok(0)
}

/// Run `mem verify` and include every relocated span on its Item's line.
pub(crate) fn cmd_verify<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    binding: LaunchBinding,
    item_ids: Vec<ItemId>,
) -> Result<i32, KernelError> {
    let (ctx, scope_chain) = read_context(env, binding)?;
    let resp = CodingHarness::with_default_policy(env.kernel)?.verify_items(VerifyRequest {
        ctx,
        scope_chain,
        item_ids,
    })?;
    if env.as_json {
        write_line(env.io.stdout, &serde_json::to_string(&resp)?)?;
    } else {
        for item in resp.results {
            let status = item.status.map_or("unanchored", AnchorStatus::as_str);
            let mut line = format!("{} {status}", item.item_id);
            for shifted in item
                .anchors
                .into_iter()
                .filter_map(|anchor| anchor.shifted_to)
            {
                line.push_str(" shifted_to=");
                line.push_str(&serde_json::to_string(&shifted)?);
            }
            write_line(env.io.stdout, &line)?;
        }
    }
    Ok(0)
}

fn parse_anchor(spec: &str) -> Result<AnchorInput, KernelError> {
    if !spec.trim_start().starts_with('{') {
        return Err(KernelError::InvalidInput(
            "--anchor requires a JSON object".to_owned(),
        ));
    }
    serde_json::from_str(spec)
        .map_err(|err| KernelError::InvalidInput(format!("invalid --anchor: {err}")))
}

/// Run `mem save` (`CON-11`, `CLI-02`).
pub(crate) fn cmd_save<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    args: SaveArgs,
) -> Result<i32, KernelError> {
    let now_ms = env.kernel.clock().now_ms();
    let valid_from = args
        .valid_from
        .as_deref()
        .map(|raw| parse_time_arg(raw, now_ms, "--valid-from", Edge::Start))
        .transpose()?;
    let valid_to = args
        .valid_to
        .as_deref()
        .map(|raw| parse_time_arg(raw, now_ms, "--valid-to", Edge::Start))
        .transpose()?;
    let anchors = args
        .anchors
        .iter()
        .map(|s| parse_anchor(s))
        .collect::<Result<_, _>>()?;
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

    let anchors =
        CodingHarness::with_default_policy(env.kernel)?.fingerprint_anchors(&ctx, anchors)?;
    let similar_query = env.launch.semantic_query()?;
    let similar_ctx = similar_query.as_ref().map(|_| ctx.clone());
    let mut receipt = env.kernel.save_item(SaveItemRequest {
        ctx,
        scope: scope.clone(),
        kind: args.kind,
        title: args.title,
        body: args.body,
        tags: args.tags,
        pinned: args.pinned,
        supersedes_id: args.supersedes.clone(),
        corrects_id: args.corrects.clone(),
        source_ids: args.source_ids,
        relies_on: Vec::new(),
        root_id: None,
        anchors,
        meta: json!({}),
        approval,
        valid_from,
        valid_to,
    })?;
    if let (Some(sq), Some(sctx)) = (similar_query.as_ref(), similar_ctx.as_ref()) {
        let exclude_ids = similar_item_exclude_ids(
            &receipt.item.id,
            args.supersedes.as_ref(),
            args.corrects.as_ref(),
        );
        let query_text = similar_item_query_text(&receipt.item);
        let outcome = sq.similar_active_items(
            env.kernel,
            sctx,
            &ScopeChainRequest::single(scope.clone()),
            &query_text,
            DEFAULT_SIMILAR_ACTIVE_THRESHOLD,
            DEFAULT_SIMILAR_ACTIVE_LIMIT,
            &exclude_ids,
        );
        if let Some(reason) = outcome.warning() {
            writeln!(
                env.io.stderr,
                "warning: similar-item lookup degraded: {reason}"
            )
            .ok();
        }
        let candidate_ids: Vec<ItemId> = outcome.items.into_iter().map(|hit| hit.item_id).collect();
        enrich_similar_active(
            env.kernel,
            sctx,
            &scope,
            &mut receipt,
            args.supersedes.as_ref(),
            args.corrects.as_ref(),
            &candidate_ids,
            DEFAULT_SIMILAR_ACTIVE_LIMIT,
        )?;
    }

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
    // The Kernel forget has committed; scrubbing the sidecar vector is best-effort (SRC-05).
    if let Err(error) = embed::forget_vector(env, rec.target_id.as_str(), mode) {
        writeln!(
            env.io.stderr,
            "warning: could not delete the forgotten record's vector: {error}"
        )
        .ok();
    }
    if mode == ForgetMode::Purge {
        let backups = crate::local_files::find_migration_backups(&env.launch.db_path);
        if !backups.is_empty() {
            let paths = backups
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            writeln!(
                env.io.stderr,
                "warning: pre-migration backup file(s) may still retain purged bytes; delete them manually if scrubbing a secret: {paths}"
            )
            .ok();
        }
    }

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
    let mut seen_ids = std::collections::BTreeSet::new();
    for item_id in &args.item_ids {
        if !seen_ids.insert(item_id.as_str()) {
            return Err(KernelError::InvalidInput(format!(
                "duplicate item ID in batch approval: {item_id}"
            )));
        }
    }

    let reason = args
        .reason
        .as_deref()
        .unwrap_or("explicit CLI item approval");
    let redacted_reason = redact_secrets(reason)?;
    let id_list: Vec<&str> = args.item_ids.iter().map(ItemId::as_str).collect();
    let pin_note = if args.pin {
        "pin=true (forcing L0 pin)"
    } else {
        "pin=false (honoring any stored requested_pinned)"
    };
    let summary = redact_secrets(&format!(
        "Approve {} quarantined item(s): [{}] ({pin_note}, reason=\"{redacted_reason}\")",
        id_list.len(),
        id_list.join(", "),
    ))?;
    // Single `/dev/tty` 4-word challenge for the entire batch (`CLI-02`).
    let approval =
        env.tty
            .require_human_approval(env.kernel.entropy(), author, &redacted_reason, &summary)?;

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

/// Run `mem quarantine <item_id> --reason <r>` (`CON-11`, `TNT-07`).
pub(crate) fn cmd_quarantine<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    args: QuarantineArgs,
) -> Result<i32, KernelError> {
    let report = env.kernel.quarantine_item(&args.item_id, &args.reason)?;
    if env.as_json {
        write_line(env.io.stdout, &serde_json::to_string(&report)?)?;
    } else {
        write_line(
            env.io.stdout,
            &format!(
                "quarantined {} (retired_copies={}, quarantined_dependents={}, flagged_for_review={})",
                report.target_id,
                report.retired_copies.len(),
                report.quarantined_dependents.len(),
                report.flagged_for_review.len()
            ),
        )?;
    }
    Ok(0)
}

/// Run `mem session prune --older-than <dur> [--include-tainted] --reason <r>` (`CON-11`, `CLI-02`, `STO-07`).
pub(crate) fn cmd_session_prune<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    args: SessionPruneArgs,
) -> Result<i32, KernelError> {
    let older_than_ms = parse_duration_or_epoch(
        &args.older_than,
        env.kernel.clock().now_ms(),
        "--older-than",
        false,
    )?;
    let author = env.launch.author_or_default()?;
    let redacted_reason = redact_secrets(&args.reason)?;
    let summary = redact_secrets(&format!(
        "Prune session_state older than {} ms (include_tainted={}, reason=\"{redacted_reason}\")",
        older_than_ms.0, args.include_tainted
    ))?;
    let approval =
        env.tty
            .require_human_approval(env.kernel.entropy(), author, &redacted_reason, &summary)?;
    let report = env
        .kernel
        .prune_sessions(older_than_ms, args.include_tainted, approval)?;
    if env.as_json {
        write_line(env.io.stdout, &serde_json::to_string(&report)?)?;
    } else {
        write_line(
            env.io.stdout,
            &format!(
                "pruned_sessions={} skipped_tainted={}",
                report.pruned_sessions, report.skipped_tainted
            ),
        )?;
    }
    Ok(0)
}

/// Run `mem diff` (`CON-11`).
pub(crate) fn cmd_diff<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    args: DiffArgs,
) -> Result<i32, KernelError> {
    let since_ms = parse_since_arg(&args.since, env.kernel.clock().now_ms())?;
    let (ctx, scope_chain) = read_context(env, args.binding)?;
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
    parse_duration_or_epoch(raw, now_ms, "--since", false)
}

/// Which end of a day / month a bare date stands for.
#[derive(Clone, Copy)]
enum Edge {
    /// `--since 2025-03-01` = `2025-03-01T00:00:00.000Z`.
    Start,
    /// `--until 2025-03-01` = `2025-03-01T23:59:59.999Z`.
    End,
}

/// `mem search --since/--until`: epoch ms, a duration ago (`10m`, `2h`, `7d`), or an ISO
/// `YYYY-MM-DD` / `YYYY-MM` resolved to the start (`--since`) or end (`--until`) of that period.
fn parse_time_arg(
    raw: &str,
    now_ms: EpochMs,
    flag: &str,
    edge: Edge,
) -> Result<EpochMs, KernelError> {
    let s = raw.trim();
    let b = s.as_bytes();
    let iso_shape = |dash_at: &[usize], len: usize| {
        b.len() == len
            && b.iter().enumerate().all(|(i, c)| {
                if dash_at.contains(&i) {
                    *c == b'-'
                } else {
                    c.is_ascii_digit()
                }
            })
    };
    if iso_shape(&[4, 7], 10) || iso_shape(&[4], 7) {
        let hint = parse_date_range_hint(s, now_ms).ok_or_else(|| {
            KernelError::InvalidInput(format!("invalid {flag} date '{raw}' (not a calendar date)"))
        })?;
        let bound = match edge {
            Edge::Start => hint.since,
            Edge::End => hint.until,
        };
        return bound.ok_or_else(|| {
            KernelError::InvalidInput(format!("invalid {flag} date '{raw}' (not a calendar date)"))
        });
    }
    parse_duration_or_epoch(raw, now_ms, flag, true)
}

fn parse_duration_or_epoch(
    raw: &str,
    now_ms: EpochMs,
    flag: &str,
    accepts_iso_date: bool,
) -> Result<EpochMs, KernelError> {
    let s = raw.trim();
    if let Ok(ms) = s.parse::<i64>() {
        return EpochMs::parse_non_negative(ms).map_err(|_| {
            KernelError::InvalidInput(format!(
                "invalid {flag} value '{raw}' (epoch ms must be >= 0)"
            ))
        });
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
    let expected = if accepts_iso_date {
        "expected epoch ms, duration like 10m, 2h, 7d, or YYYY-MM-DD"
    } else {
        "expected epoch ms or duration like 10m, 2h, 7d"
    };
    Err(KernelError::InvalidInput(format!(
        "invalid {flag} value '{raw}' ({expected})"
    )))
}
