//! Harness hook handlers (`mem hook <user-prompt-submit|post-tool-use|stop>`, `CLI-05`, `OPEN-06`).

use std::fs::{self, File};
use std::io::{BufRead, Read, Seek, SeekFrom, Write};

use serde_json::{Value, json};

use cz_coding::{CodingHarness, GateRequest};
use cz_core::{
    ChannelName, Clock, Entropy, FinalizeTurnRequest, IngestRequest, Kernel, KernelError,
    ResourceKey, SessionId, WorkspaceFs,
};

use crate::config::{LaunchBinding, LaunchConfig};
use crate::io::CliIo;
use crate::pid_session::write_pid_session_file;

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

/// Extract validated `model_id` / `model` string from a hook JSON payload, if present.
pub fn extract_model_from_payload(payload: &Value) -> Option<String> {
    payload
        .get("model_id")
        .or_else(|| payload.get("model"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))
        .map(str::to_owned)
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

    launch.ensure_launch_scopes(kernel, &binding)?;
    let scope_chain = binding.chain;
    let author = launch.author_or_default()?;

    match event {
        HookEvent::UserPromptSubmit => {
            let mut turn_cursor = payload
                .get("transcript_path")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .and_then(transcript_cursor)
                .unwrap_or_else(|| json!({}));
            turn_cursor["scope"] = json!(scope_chain.primary);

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

            let payload_turn_id = hook_identifier(payload, "turn_id")?
                .map(str::trim)
                .map(str::to_owned);

            let ctx = launch.build_request_context(
                scope_chain.clone(),
                ChannelName::parse("claude-code")?,
                Some(session_id.clone()),
                None,
            )?;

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
                write_stdout(io.stdout, &serde_json::to_string(&resp)?)?;
            } else {
                if let Some(ref z1) = resp.zone1 {
                    write_stdout(io.stdout, &z1.toc_markdown)?;
                }
                if let Some(ref z2) = resp.zone2_xml {
                    write_stdout(io.stdout, z2)?;
                }
            }
            Ok(())
        }
        HookEvent::PostToolUse => {
            let tool_name = payload
                .get("tool_name")
                .and_then(Value::as_str)
                .unwrap_or("unknown_tool");
            let tool_input = payload
                .get("tool_input")
                .cloned()
                .unwrap_or_else(|| json!({}));

            let should_taint = outside_workspace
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
                && let Some(path) = tool_input
                    .get("file_path")
                    .or_else(|| tool_input.get("path"))
                    .and_then(Value::as_str)
                && let Ok(resource) = ResourceKey::parse(format!("file:{path}"))
            {
                let _ = kernel.record_watched_resources(
                    session_id,
                    &scope_chain.primary,
                    &author,
                    &[resource],
                );
            }

            if as_json {
                write_stdout(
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
            let payload_turn_id = hook_identifier(payload, "turn_id")?
                .map(str::trim)
                .map(str::to_owned);
            let explicit_ref = hook_identifier(payload, "external_ref")?;

            // Inspect target turn (or newest active/finalized turn) keyed by `(session_id, turn_id)`.
            let turn = kernel.get_turn(session_id, payload_turn_id.as_deref())?;
            let active_turn = turn.as_ref().filter(|t| !t.finalized);
            let cursor = active_turn.and_then(|turn| turn.cursor.as_ref());
            let cursor_scope = cursor.and_then(|value| value["scope"].as_str());
            if cursor_scope.is_some_and(|scope| scope != scope_chain.primary.as_str()) {
                return Err(KernelError::PrivilegeViolation(
                    "Stop scope conflicts with the submitted turn".to_owned(),
                ));
            }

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
            let payload_transcript_path = payload
                .get("transcript_path")
                .and_then(Value::as_str)
                .filter(|path| !path.trim().is_empty());
            let (transcript_text, transcript_model) = cursor
                .filter(|_| cursor_scope.is_some())
                .and_then(|value| {
                    let path = value["transcript_path"].as_str()?;
                    let offset = value["transcript_offset"].as_u64()?;
                    payload_transcript_path
                        .is_none_or(|given| given == path)
                        .then_some((path, offset))
                })
                .map(|(path, offset)| extract_last_assistant_from_transcript_since(path, offset))
                .unwrap_or((None, None));

            if observed_model.is_none() {
                observed_model = transcript_model;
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
            if capture != "assistant" && active_turn.is_some() {
                let _ = writeln!(
                    io.stderr,
                    "mem hook warning: no assistant text captured for this turn"
                );
            }

            // Preserve the deterministic dedup key across finalized-turn retries so an inline Stop
            // replay never inserts a duplicate Event (`ING-05`).
            let resolved_turn_id = payload_turn_id.or_else(|| turn.map(|turn| turn.turn_id));
            let (external_ref, previous_ref) = match (explicit_ref, &resolved_turn_id) {
                (Some(key), _) => (Some(key.to_owned()), None),
                (None, Some(turn_id)) => (
                    Some(format!(
                        "hook:stop-v2:{}:{session_id}:{turn_id}",
                        session_id.as_str().len()
                    )),
                    Some(format!("hook:stop:{turn_id}")),
                ),
                (None, None) => (None, None),
            };

            let mut ingested_id = None;
            let mut tombstoned = false;
            if !body.is_empty() {
                let now_ms = kernel.clock().now_ms();
                let mut meta = json!({ "capture": capture });
                if let Some(resources) = payload.get("resources")
                    && resources.is_array()
                {
                    meta["resources"] = resources.clone();
                }
                let request = IngestRequest {
                    scope: scope_chain.primary,
                    parent_scope: None,
                    auto_create_scope: true,
                    channel: ChannelName::parse("claude-code")?,
                    event_time: now_ms,
                    author,
                    session_id: Some(session_id.clone()),
                    bound_session_id: Some(session_id.clone()),
                    external_ref,
                    entities: String::new(),
                    title: payload
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or("agent turn")
                        .to_owned(),
                    body,
                    raw: String::new(),
                    kind: "turn".to_owned(),
                    root_id: None,
                    meta,
                };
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
                write_stdout(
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

fn write_stdout(out: &mut dyn Write, line: &str) -> Result<(), KernelError> {
    writeln!(out, "{line}").map_err(|e| KernelError::Storage(format!("stdout write error: {e}")))
}

#[allow(clippy::disallowed_methods)]
fn transcript_cursor(path: &str) -> Option<Value> {
    let file = fs::metadata(path).ok()?;
    file.is_file().then(|| {
        json!({
            "transcript_path": path,
            "transcript_offset": file.len(),
        })
    })
}

#[allow(clippy::disallowed_methods)]
fn extract_last_assistant_from_transcript_since(
    path: &str,
    offset: u64,
) -> (Option<String>, Option<String>) {
    let Ok(mut file) = File::open(path) else {
        return (None, None);
    };
    if file.seek(SeekFrom::Start(offset)).is_err() {
        return (None, None);
    }
    let mut content = String::new();
    if file.read_to_string(&mut content).is_err() {
        return (None, None);
    }

    for line in content.lines().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let is_assistant = val.get("type").and_then(Value::as_str) == Some("assistant")
            || val.get("role").and_then(Value::as_str) == Some("assistant")
            || val
                .get("message")
                .and_then(|m| m.get("role"))
                .and_then(Value::as_str)
                == Some("assistant");
        if !is_assistant {
            continue;
        }
        let model = val
            .get("message")
            .and_then(|m| m.get("model"))
            .or_else(|| val.get("model"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))
            .map(str::to_owned);

        let content_val = val
            .get("message")
            .and_then(|m| m.get("content"))
            .or_else(|| val.get("content"));
        if let Some(s) = content_val.and_then(Value::as_str)
            && !s.trim().is_empty()
        {
            return (Some(s.to_owned()), model);
        }
        if let Some(arr) = content_val.and_then(Value::as_array) {
            let texts: Vec<&str> = arr
                .iter()
                .filter_map(|part| part.get("text").and_then(Value::as_str))
                .collect();
            let joined = texts.join("\n");
            if !joined.trim().is_empty() {
                return (Some(joined), model);
            }
        }
    }
    (None, None)
}
