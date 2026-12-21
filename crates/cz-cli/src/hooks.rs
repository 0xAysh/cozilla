//! Harness hook handlers (`mem hook <user-prompt-submit|post-tool-use|stop>`, `CLI-05`, `OPEN-06`).

use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, ErrorKind};
use std::path::{Component, Path, PathBuf};

use serde_json::{Value, json};

use cz_coding::{CodingHarness, GateRequest};
use cz_core::{
    ChannelName, Clock, Entropy, FinalizeTurnRequest, Kernel, KernelError, ResourceKey, SessionId,
    WorkspaceFs, WorkspaceRoot,
};

use crate::catchup::{CatchupReport, CatchupTrigger, catch_up_missed_turn};
use crate::config::{LaunchBinding, LaunchConfig};
use crate::io::{CliIo, write_stdout_line};
use crate::pid_session::write_pid_session_file;
use crate::turn::{
    TranscriptReadOutcome, TurnEventInput, build_turn_ingest_request, canonicalize_transcript_path,
    extract_model_from_payload, open_regular_file_nonblocking,
    read_last_assistant_from_transcript_since, transcript_paths_match, turn_event_refs,
};

/// Hook lifecycle event name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum HookEvent {
    /// Pre-turn prompt submission (runs Gate + Zone 1/2 + records PID session map & turn cursor).
    #[value(name = "user-prompt-submit")]
    UserPromptSubmit,
    /// Post-tool execution (evaluates `ToolTaintPolicy` + records watched resources).
    #[value(name = "post-tool-use")]
    PostToolUse,
    /// Turn completion (ingests turn Event + runs `finalize_turn` on all turn traces idempotently).
    #[value(name = "stop")]
    Stop,
}

/// Read and parse JSON hook payload from `stdin` (empty input becomes `{}`).
pub fn parse_hook_stdin(stdin: &mut dyn BufRead) -> Result<Value, KernelError> {
    let mut stdin_buf = String::new();
    stdin
        .read_to_string(&mut stdin_buf)
        .map_err(|e| KernelError::Storage(format!("failed reading hook stdin: {e}")))?;

    if stdin_buf.trim().is_empty() {
        Ok(json!({}))
    } else {
        Ok(serde_json::from_str(&stdin_buf)?)
    }
}

fn hook_identifier<'a>(payload: &'a Value, field: &str) -> Result<Option<&'a str>, KernelError> {
    match payload.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) if !value.trim().is_empty() => Ok(Some(value)),
        _ => Err(KernelError::InvalidInput(format!(
            "hook {field} must be a nonblank string"
        ))),
    }
}

fn validate_turn_identifier(payload: &Value, field: &str) -> Result<Option<String>, KernelError> {
    let Some(raw) = hook_identifier(payload, field)? else {
        return Ok(None);
    };
    if raw.len() > 128 || raw.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(KernelError::InvalidInput(format!(
            "{field} must be 1..=128 non-control bytes"
        )));
    }
    Ok(Some(raw.trim().to_owned()))
}

/// Resolve the harness per-turn identifier: `turn_id` (Codex) else `prompt_id` (Claude Code),
/// validating both with identical rules before choosing (`CLI-05`, `CLI-06c`).
fn resolve_payload_turn_id(payload: &Value) -> Result<Option<String>, KernelError> {
    let turn_id = validate_turn_identifier(payload, "turn_id")?;
    let prompt_id = validate_turn_identifier(payload, "prompt_id")?;
    Ok(turn_id.or(prompt_id))
}

/// Extract the optional validated harness `session_id` from a hook payload for scratch auto-binding.
pub(crate) fn extract_session_hint(payload: &Value) -> Result<Option<SessionId>, KernelError> {
    hook_identifier(payload, "session_id")?
        .map(SessionId::parse)
        .transpose()
}

/// Execute a harness hook against an already-opened `Kernel` using injected `LaunchConfig` and `CliIo`.
pub fn run_hook_with_payload<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    event: HookEvent,
    launch: &LaunchConfig,
    binding: LaunchBinding,
    as_json: bool,
    payload: &Value,
    io: &mut CliIo<'_>,
) -> Result<(), KernelError> {
    let payload_session = extract_session_hint(payload)?;
    if let (Some(bound), Some(observed)) = (&launch.session_id, &payload_session)
        && bound != observed
    {
        return Err(KernelError::PrivilegeViolation(
            "hook session_id conflicts with the launch session".to_owned(),
        ));
    }
    let session_id = launch
        .session_id
        .as_ref()
        .or(payload_session.as_ref())
        .ok_or_else(|| {
            KernelError::InvalidInput(
                "mem hook requires MEM_SESSION_ID or a harness session_id".to_owned(),
            )
        })?;
    let outside_workspace = payload.get("cwd").is_some_and(|cwd| {
        let observed = cwd.as_str().and_then(|path| fs::canonicalize(path).ok());
        let bound = launch
            .workspace_root
            .as_ref()
            .and_then(|root| fs::canonicalize(root.as_str()).ok());
        observed
            .zip(bound)
            .is_none_or(|(path, root)| !path.starts_with(root))
    });
    if outside_workspace && event != HookEvent::PostToolUse {
        return Err(KernelError::PrivilegeViolation(
            "cannot verify hook cwd under the launch root; check MEM_WORKSPACE_ROOT".to_owned(),
        ));
    }

    let author = launch.author_or_default()?;

    match event {
        HookEvent::UserPromptSubmit => {
            let payload_turn_id = resolve_payload_turn_id(payload)?;

            // Guard same-id retries BEFORE any write (`CLI-06c`, `RT-42`):
            // (a) already finalized => never reopen or call `run_gate`;
            // (b) unfinalized in another Scope => `PrivilegeViolation` before any write;
            // (c) unfinalized in same Scope => preserve original cursor (`transcript_offset`).
            let preserved_cursor = if let Some(tid) = payload_turn_id.as_deref()
                && let Some(existing) = kernel.get_turn(session_id, Some(tid))?
            {
                if existing.finalized {
                    let _ = writeln!(
                        io.stderr,
                        "mem hook warning: turn '{tid}' is already finalized; skipping retry"
                    );
                    if as_json {
                        write_stdout_line(
                            io.stdout,
                            &serde_json::to_string(&json!({
                                "skipped": "turn_already_finalized",
                                "turn_id": existing.turn_id,
                            }))?,
                        )?;
                    }
                    return Ok(());
                }
                let existing_scope = existing
                    .cursor
                    .as_ref()
                    .and_then(|value| value.get("scope"))
                    .and_then(Value::as_str);
                if existing_scope != Some(binding.chain.primary.as_str()) {
                    return Err(KernelError::PrivilegeViolation(
                        "retry turn_id belongs to a different scope".to_owned(),
                    ));
                }
                existing.cursor
            } else {
                None
            };

            launch.ensure_launch_scopes(kernel, &binding)?;
            let scope_chain = binding.chain;

            // Recover any missed prior Stop BEFORE `run_gate` starts the new turn (`CLI-06c`).
            // Pass the incoming turn id so a harness retry of the same prompt never consumes its
            // own in-flight turn. Catch-up failures must never block prompt submission and always
            // produce a structured `failed` report (never `null`).
            let catchup_report = match catch_up_missed_turn(
                kernel,
                launch,
                session_id,
                &scope_chain,
                CatchupTrigger::NextPrompt,
                payload_turn_id.as_deref(),
                None,
            ) {
                Ok(report) => {
                    if let Some(ref error) = report.error {
                        let _ = writeln!(io.stderr, "mem hook warning: catch-up failed: {error}");
                    }
                    report
                }
                Err(error) => {
                    let _ = writeln!(io.stderr, "mem hook warning: catch-up failed: {error}");
                    CatchupReport::failed(session_id, None, 0, error.to_string())
                }
            };

            let turn_cursor = if let Some(cursor) = preserved_cursor {
                // Preserve the original cursor (`scope`, `transcript_path`, `transcript_offset`)
                // across a same-id retry (`CLI-06c`). Known kernel limitation: `cz-core`'s turn
                // upsert still replaces `trace_ids_json` with the retried Gate's trace list.
                cursor
            } else {
                let base_dir = hook_base_dir(payload, launch);
                let mut cursor = payload
                    .get("transcript_path")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .and_then(|raw| transcript_cursor(raw, base_dir))
                    .unwrap_or_else(|| json!({}));
                cursor["scope"] = json!(scope_chain.primary);
                cursor
            };

            let prompt = payload
                .get("prompt")
                .or_else(|| payload.get("user_prompt"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();

            let open_files: Vec<String> = payload
                .get("open_files")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();

            let ctx = launch.build_request_context(
                scope_chain.clone(),
                ChannelName::parse("claude-code")?,
                Some(session_id.clone()),
                None,
            )?;

            let external_candidates =
                launch.semantic_candidates(kernel, &ctx, &scope_chain, &prompt, io.stderr)?;
            // `run_gate` atomically starts `session_turns` AND persists `turn_cursor` in one tx.
            let resp = CodingHarness::with_default_policy(kernel)?.run_gate(GateRequest {
                ctx,
                scope_chain,
                prompt,
                open_files,
                active_resources: Vec::new(),
                force_cold_refresh: false,
                turn_id: payload_turn_id,
                turn_cursor: Some(turn_cursor),
                external_candidates,
            })?;

            if let Some(pid) = launch.harness_pid
                && let Err(error) = write_pid_session_file(&launch.mem_home, pid, session_id)
            {
                let _ = writeln!(
                    io.stderr,
                    "mem hook warning: failed writing PID session map: {error}"
                );
            }

            if as_json {
                let mut out = serde_json::to_value(&resp)?;
                if let Some(obj) = out.as_object_mut() {
                    obj.insert("catchup".to_owned(), serde_json::to_value(&catchup_report)?);
                }
                write_stdout_line(io.stdout, &serde_json::to_string(&out)?)?;
            } else {
                if let Some(ref z1) = resp.zone1 {
                    write_stdout_line(io.stdout, &z1.toc_markdown)?;
                }
                if let Some(ref z2) = resp.zone2_xml {
                    write_stdout_line(io.stdout, z2)?;
                }
            }
            Ok(())
        }
        HookEvent::PostToolUse => {
            launch.ensure_launch_scopes(kernel, &binding)?;
            let scope_chain = binding.chain;
            let tool_name = payload
                .get("tool_name")
                .and_then(Value::as_str)
                .unwrap_or("unknown_tool");
            let tool_input = payload
                .get("tool_input")
                .cloned()
                .unwrap_or_else(|| json!({}));

            let disk_path_unsafe = if is_file_tool(tool_name)
                && let Some(root) = launch.workspace_root.as_ref()
            {
                match tool_input
                    .get("file_path")
                    .or_else(|| tool_input.get("path"))
                {
                    Some(Value::String(raw_path)) => !verify_post_tool_path_on_disk(
                        raw_path,
                        root,
                        hook_base_dir(payload, launch),
                    ),
                    Some(_) => true,
                    None => false,
                }
            } else {
                false
            };

            let should_taint = outside_workspace
                || disk_path_unsafe
                || kernel.config().tool_taint_policy.should_taint(
                    tool_name,
                    &tool_input,
                    launch.workspace_root.as_ref(),
                );

            if should_taint {
                kernel.mark_session_tainted(
                    session_id,
                    &scope_chain.primary,
                    &author,
                    &format!("untrusted_tool:{tool_name}"),
                )?;
            }
            if !outside_workspace
                && !disk_path_unsafe
                && let Some(path) = tool_input
                    .get("file_path")
                    .or_else(|| tool_input.get("path"))
                    .and_then(Value::as_str)
                && let Ok(resource) = ResourceKey::parse(format!("file:{path}"))
                && let Err(error) = kernel.record_watched_resources(
                    session_id,
                    &scope_chain.primary,
                    &author,
                    &[resource],
                )
            {
                let _ = writeln!(
                    io.stderr,
                    "mem hook warning: failed recording watched resource: {error}"
                );
            }

            if as_json {
                write_stdout_line(
                    io.stdout,
                    &serde_json::to_string(&json!({
                        "tool_name": tool_name,
                        "tainted": should_taint
                    }))?,
                )?;
            }
            Ok(())
        }
        HookEvent::Stop => {
            launch.ensure_launch_scopes(kernel, &binding)?;
            let scope_chain = binding.chain;
            let payload_turn_id = resolve_payload_turn_id(payload)?;
            let explicit_ref = hook_identifier(payload, "external_ref")?;

            // Inspect target turn (or newest active/finalized turn) keyed by `(session_id, turn_id)`.
            // Enforce the recorded cursor scope whether the turn is still active or already finalized
            // so a delayed Stop after catch-up cannot bleed into another Scope (`RT-42`, `CLI-06c`).
            let turn = kernel.get_turn(session_id, payload_turn_id.as_deref())?;
            let turn_cursor_scope = turn
                .as_ref()
                .and_then(|t| t.cursor.as_ref())
                .and_then(|value| value["scope"].as_str());
            if turn_cursor_scope.is_some_and(|scope| scope != scope_chain.primary.as_str()) {
                return Err(KernelError::PrivilegeViolation(
                    "Stop scope conflicts with the submitted turn".to_owned(),
                ));
            }
            let active_turn = turn.as_ref().filter(|t| !t.finalized);
            let cursor = active_turn.and_then(|turn| turn.cursor.as_ref());
            let cursor_scope = cursor.and_then(|value| value["scope"].as_str());

            let inline_assistant = payload
                .get("assistant_message")
                .or_else(|| payload.get("last_assistant_message"))
                .or_else(|| payload.get("response"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned);

            let mut observed_model = extract_model_from_payload(payload);

            // Only read transcript entries appended AFTER UserPromptSubmit's atomically persisted
            // byte offset so prior turns can never be misattributed or re-ingested on retry (`TRC-02`).
            let stop_base_dir = hook_base_dir(payload, launch);
            let payload_transcript_path = payload
                .get("transcript_path")
                .and_then(Value::as_str)
                .filter(|path| !path.is_empty());
            let (transcript_text, transcript_model, transcript_unreadable) = cursor
                .filter(|_| cursor_scope.is_some())
                .and_then(|value| {
                    let path = value["transcript_path"].as_str()?;
                    let offset = value["transcript_offset"].as_u64()?;
                    payload_transcript_path
                        .is_none_or(|given| transcript_paths_match(given, stop_base_dir, path))
                        .then_some((path, offset))
                })
                .map(|(path, offset)| {
                    match read_last_assistant_from_transcript_since(path, offset) {
                        TranscriptReadOutcome::Scanned {
                            assistant_text,
                            observed_model,
                            ..
                        } => (assistant_text, observed_model, false),
                        TranscriptReadOutcome::Unreadable => (None, None, true),
                        TranscriptReadOutcome::Truncated | TranscriptReadOutcome::Unchanged => {
                            (None, None, false)
                        }
                    }
                })
                .unwrap_or((None, None, false));

            let has_active_turn = active_turn.is_some();
            if observed_model.is_none() {
                observed_model = transcript_model;
            }

            // Preserve the deterministic dedup key across finalized-turn retries so an inline Stop
            // replay never inserts a duplicate Event (`ING-05`). When a turn id resolves, its
            // derived `external_ref`/`previous_ref` are authoritative; a conflicting payload
            // `external_ref` is rejected before ingest.
            let resolved_turn_id = payload_turn_id.or_else(|| turn.map(|turn| turn.turn_id));
            let (external_ref, previous_ref) = match (explicit_ref, &resolved_turn_id) {
                (Some(key), Some(turn_id)) => {
                    let (ext, prev) = turn_event_refs(session_id, turn_id);
                    if key != ext {
                        return Err(KernelError::InvalidInput(
                            "hook external_ref conflicts with the resolved turn reference"
                                .to_owned(),
                        ));
                    }
                    (Some(ext), Some(prev))
                }
                (None, Some(turn_id)) => {
                    let (ext, prev) = turn_event_refs(session_id, turn_id);
                    (Some(ext), Some(prev))
                }
                (Some(key), None) => (Some(key.to_owned()), None),
                (None, None) => (None, None),
            };

            // If there is no inline assistant message and the recorded transcript is unreadable,
            // warn and leave the turn open so a later Stop or `mem catchup` can recover it (`CLI-06c`).
            if inline_assistant.is_none() && transcript_unreadable {
                let _ = writeln!(
                    io.stderr,
                    "mem hook warning: recorded transcript is unreadable; leaving turn open for retry"
                );
                if as_json {
                    write_stdout_line(
                        io.stdout,
                        &serde_json::to_string(&json!({
                            "event_id": Value::Null,
                            "capture": "unreadable",
                            "turn_id": Value::Null,
                            "cited": Value::Null,
                            "updated_traces": Vec::<String>::new(),
                            "observed_model": observed_model,
                        }))?,
                    )?;
                }
                return Ok(());
            }

            let assistant_text = inline_assistant.or(transcript_text).unwrap_or_default();
            let user_prompt = payload.get("prompt").and_then(Value::as_str).unwrap_or("");

            let (body, mut capture) = if !assistant_text.trim().is_empty() {
                (assistant_text.clone(), "assistant")
            } else if !user_prompt.trim().is_empty() {
                (user_prompt.to_owned(), "prompt_only")
            } else {
                (String::new(), "none")
            };
            if capture != "assistant" && has_active_turn {
                let _ = writeln!(
                    io.stderr,
                    "mem hook warning: no assistant text captured for this turn"
                );
            }

            let mut ingested_id = None;
            let mut tombstoned = false;
            if !body.is_empty() {
                let request = build_turn_ingest_request(TurnEventInput {
                    scope: scope_chain.primary,
                    event_time: kernel.clock().now_ms(),
                    author,
                    session_id,
                    external_ref,
                    keyed: resolved_turn_id.is_some(),
                    title: payload.get("title").and_then(Value::as_str),
                    body,
                    capture,
                    resources: payload.get("resources"),
                })?;
                let receipt = kernel.ingest_session_event(request, previous_ref.as_deref())?;
                tombstoned = receipt.tombstoned;
                if tombstoned {
                    capture = "tombstoned";
                } else if receipt.content_mismatch {
                    return Err(KernelError::Conflict(
                        "Stop already recorded different content for this reference".to_owned(),
                    ));
                } else if receipt.event_id.is_none() {
                    capture = "none";
                }
                ingested_id = receipt.event_id;
            }

            let mut outcome_cited: Option<bool> = None;
            let mut updated_trace_ids: Vec<String> = Vec::new();
            let mut finalized_turn_id: Option<String> = None;
            if !tombstoned && resolved_turn_id.is_some() {
                match kernel.finalize_turn(FinalizeTurnRequest {
                    session_id: session_id.clone(),
                    turn_id: resolved_turn_id,
                    assistant_text,
                    observed_model: observed_model.clone(),
                }) {
                    Ok(receipt) => {
                        outcome_cited = receipt.cited;
                        finalized_turn_id = receipt.turn_id;
                        updated_trace_ids = receipt
                            .evaluated_trace_ids
                            .into_iter()
                            .map(|tid| tid.as_str().to_owned())
                            .collect();
                    }
                    Err(e) => {
                        let _ =
                            writeln!(io.stderr, "mem hook warning: failed finalizing turn: {e}");
                    }
                }
            }

            if as_json {
                write_stdout_line(
                    io.stdout,
                    &serde_json::to_string(&json!({
                        "event_id": ingested_id,
                        "capture": capture,
                        "turn_id": finalized_turn_id,
                        "cited": outcome_cited,
                        "updated_traces": updated_trace_ids,
                        "observed_model": observed_model,
                    }))?,
                )?;
            }
            Ok(())
        }
    }
}

fn is_file_tool(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "Read" | "Edit" | "Write" | "MultiEdit" | "Glob" | "Grep" | "LS"
    )
}

/// Resolve `path` on disk, falling back to canonicalizing the nearest existing non-symlink
/// ancestor for non-existent write targets (`TNT-08`). Returns `None` for dangling/cyclic symlinks,
/// `..` suffixes, or I/O errors so callers fail closed and taint the session.
fn canonicalize_with_existing_ancestor(path: &Path) -> Option<PathBuf> {
    if let Ok(real) = fs::canonicalize(path) {
        return Some(real);
    }
    let mut suffix: Vec<OsString> = Vec::new();
    let mut cur = path;
    loop {
        match fs::symlink_metadata(cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return None;
                }
                let mut base = fs::canonicalize(cur).ok()?;
                for part in suffix.into_iter().rev() {
                    base.push(part);
                }
                return Some(base);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let leaf = cur.file_name()?;
                if leaf == ".." {
                    return None;
                }
                suffix.push(leaf.to_os_string());
                cur = cur.parent()?;
            }
            Err(_) => return None,
        }
    }
}

/// Verify on disk that a `PostToolUse` file-tool path stays strictly inside canonical
/// `workspace_root` and contains no excluded segment (`TNT-08`).
fn verify_post_tool_path_on_disk(
    raw_path: &str,
    workspace_root: &WorkspaceRoot,
    base_dir: Option<&Path>,
) -> bool {
    if raw_path.is_empty() || raw_path.contains('\0') {
        return false;
    }
    let Ok(canon_root) = fs::canonicalize(workspace_root.as_str()) else {
        return false;
    };
    let path = Path::new(raw_path);
    let candidate = if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(base) = base_dir
        && let Ok(canon_base) = fs::canonicalize(base)
        && canon_base.starts_with(&canon_root)
    {
        canon_base.join(path)
    } else {
        canon_root.join(path)
    };
    let Some(resolved) = canonicalize_with_existing_ancestor(&candidate) else {
        return false;
    };
    let Ok(rel) = resolved.strip_prefix(&canon_root) else {
        return false;
    };
    !rel.components().any(|comp| {
        matches!(
            comp,
            Component::Normal(seg)
                if matches!(
                    seg.to_str(),
                    Some("node_modules" | "vendor" | ".venv" | "target")
                )
        )
    })
}

fn hook_base_dir<'a>(payload: &'a Value, launch: &'a LaunchConfig) -> Option<&'a Path> {
    payload
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(Path::new)
        .or_else(|| {
            launch
                .workspace_root
                .as_ref()
                .map(|root| Path::new(root.as_str()))
        })
}

fn transcript_cursor(raw_path: &str, base_dir: Option<&Path>) -> Option<Value> {
    let canonical = canonicalize_transcript_path(raw_path, base_dir)?;
    let canonical_str = canonical.to_str()?;
    let (_file, meta) = open_regular_file_nonblocking(&canonical)?;
    Some(json!({
        "transcript_path": canonical_str,
        "transcript_offset": meta.len(),
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn resolve_payload_turn_id_validates_both_fields_and_rejects_control_chars_before_trim() {
        // Valid precedence: turn_id wins over prompt_id when both are valid.
        assert_eq!(
            resolve_payload_turn_id(&json!({
                "turn_id": "turn_1",
                "prompt_id": "prompt_1"
            }))
            .unwrap(),
            Some("turn_1".to_owned())
        );
        assert_eq!(
            resolve_payload_turn_id(&json!({
                "turn_id": null,
                "prompt_id": "prompt_1"
            }))
            .unwrap(),
            Some("prompt_1".to_owned())
        );
        assert_eq!(resolve_payload_turn_id(&json!({})).unwrap(), None);

        // Invalid `prompt_id` MUST be rejected even when `turn_id` is valid.
        for bad_prompt in [
            json!("x".repeat(129)),
            json!("bad\0prompt"),
            json!("\nbad_prompt\r"),
            json!("\tprompt"),
            json!("   "),
        ] {
            assert!(
                matches!(
                    resolve_payload_turn_id(&json!({
                        "turn_id": "turn_valid",
                        "prompt_id": bad_prompt,
                    })),
                    Err(KernelError::InvalidInput(_))
                ),
                "expected InvalidInput when prompt_id={bad_prompt} alongside valid turn_id"
            );
        }

        // Control characters at leading/trailing edges must NOT be trimmed away before validation.
        for bad_turn in [
            json!("\nturn_1\r"),
            json!("\tturn_1"),
            json!("turn_1\0"),
            json!("x".repeat(129)),
        ] {
            assert!(
                matches!(
                    resolve_payload_turn_id(&json!({ "turn_id": bad_turn })),
                    Err(KernelError::InvalidInput(_))
                ),
                "expected InvalidInput for turn_id={bad_turn}"
            );
        }
    }
}
