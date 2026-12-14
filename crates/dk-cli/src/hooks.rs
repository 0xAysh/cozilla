//! Harness hook handlers (`mem hook <user-prompt-submit|post-tool-use|stop>`, `CLI-05`, `OPEN-06`).

use std::fs::{self, File};
use std::io::{BufRead, Read, Seek, SeekFrom, Write};

use serde_json::{Value, json};

use dk_core::{
    ChannelName, Clock, Entropy, FinalizeTurnRequest, GateRequest, IngestRequest, Kernel,
    KernelError, ResourceKey, ScopeChainRequest, SessionId, WorkspaceFs, WorkspaceRoot,
    write_pid_session_file,
};

use crate::config::LaunchConfig;
use crate::io::CliIo;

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

/// Execute a harness hook against an already-opened `Kernel` using injected `LaunchConfig` and `CliIo`.
pub fn run_hook_with_payload<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    event: HookEvent,
    launch: &LaunchConfig,
    scope_chain: ScopeChainRequest,
    as_json: bool,
    payload: &Value,
    io: &mut CliIo<'_>,
) -> Result<(), KernelError> {
    let payload_session = payload
        .get("session_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(SessionId::parse)
        .transpose()?;
    let session_id = payload_session
        .clone()
        .or_else(|| launch.session_id.clone());

    let payload_root = payload
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(WorkspaceRoot::parse)
        .transpose()?;
    let effective_root = payload_root
        .clone()
        .or_else(|| launch.workspace_root.clone());

    launch.ensure_launch_scopes(kernel, &scope_chain)?;
    let author = launch.author_or_default()?;

    match event {
        HookEvent::UserPromptSubmit => {
            // Record $MEM_HOME/sessions/<harness_pid>.session for OPEN-06 MCP fallback.
            if let (Some(sid), Some(pid)) = (session_id.as_ref(), launch.harness_pid)
                && let Err(e) = write_pid_session_file(&launch.mem_home, pid, sid)
            {
                let _ = writeln!(
                    io.stderr,
                    "mem hook warning: failed writing PID session map: {e}"
                );
            }

            let transcript_path = payload
                .get("transcript_path")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned);
            let transcript_offset = transcript_path
                .as_deref()
                .map(transcript_file_len)
                .unwrap_or(0);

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

            let payload_turn_id = payload
                .get("turn_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);

            let turn_cursor = transcript_path.as_deref().map(|tp| {
                json!({
                    "transcript_path": tp,
                    "transcript_offset": transcript_offset,
                })
            });

            let ctx = launch.build_request_context(
                scope_chain.clone(),
                ChannelName::parse("claude-code")?,
                payload_session,
                payload_root,
            )?;

            // `run_gate` atomically starts `session_turns` AND persists `turn_cursor` in one tx.
            let resp = kernel.run_gate(GateRequest {
                ctx,
                scope_chain,
                prompt,
                open_files,
                active_resources: Vec::new(),
                force_cold_refresh: false,
                turn_id: payload_turn_id,
                turn_cursor,
            })?;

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

            let should_taint = kernel.config().tool_taint_policy.should_taint(
                tool_name,
                &tool_input,
                effective_root.as_ref(),
            );

            let mut tainted_now = false;
            if let Some(ref sid) = session_id {
                if should_taint {
                    kernel.mark_session_tainted(
                        sid,
                        &scope_chain.primary,
                        &author,
                        &format!("untrusted_tool:{tool_name}"),
                    )?;
                    tainted_now = true;
                }
                if let Some(path) = tool_input
                    .get("file_path")
                    .or_else(|| tool_input.get("path"))
                    .and_then(Value::as_str)
                    && let Ok(rk) = ResourceKey::parse(format!("file:{path}"))
                {
                    let _ =
                        kernel.record_watched_resources(sid, &scope_chain.primary, &author, &[rk]);
                }
            }

            if as_json {
                write_stdout(
                    io.stdout,
                    &serde_json::to_string(&json!({
                        "tool_name": tool_name,
                        "tainted": tainted_now
                    }))?,
                )?;
            }
            Ok(())
        }
        HookEvent::Stop => {
            let payload_turn_id = payload
                .get("turn_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);

            // Inspect target turn (or newest active/finalized turn) keyed by `(session_id, turn_id)`.
            let turn = match session_id.as_ref() {
                Some(sid) => match kernel.get_turn(sid, payload_turn_id.as_deref()) {
                    Ok(t) => t,
                    Err(e) => {
                        let _ = writeln!(
                            io.stderr,
                            "mem hook warning: failed reading session turn: {e}"
                        );
                        None
                    }
                },
                None => None,
            };
            let active_turn = turn.as_ref().filter(|t| !t.finalized);
            let cursor_path = active_turn
                .and_then(|t| t.cursor.as_ref())
                .and_then(|c| c.get("transcript_path"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned);
            let cursor_offset = active_turn
                .and_then(|t| t.cursor.as_ref())
                .and_then(|c| c.get("transcript_offset"))
                .and_then(Value::as_u64);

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
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned);

            let (transcript_path, transcript_offset) = if session_id.is_none() {
                (payload_transcript_path, 0)
            } else if let (Some(cp), Some(off)) = (&cursor_path, cursor_offset) {
                match &payload_transcript_path {
                    Some(tp) if tp == cp => (Some(tp.clone()), off),
                    None => (Some(cp.clone()), off),
                    Some(_) => (None, 0),
                }
            } else {
                (None, 0)
            };

            let (transcript_text, transcript_model) = transcript_path
                .as_deref()
                .map(|p| extract_last_assistant_from_transcript_since(p, transcript_offset))
                .unwrap_or((None, None));

            if observed_model.is_none() {
                observed_model = transcript_model;
            }

            let assistant_text = inline_assistant.or(transcript_text).unwrap_or_default();
            let user_prompt = payload.get("prompt").and_then(Value::as_str).unwrap_or("");

            let body = if !assistant_text.trim().is_empty() {
                assistant_text.clone()
            } else {
                user_prompt.to_owned()
            };

            // Preserve the deterministic dedup key across finalized-turn retries so an inline Stop
            // replay never inserts a duplicate Event (`ING-05`).
            let resolved_turn_id = payload_turn_id
                .clone()
                .or_else(|| turn.as_ref().map(|t| t.turn_id.clone()));
            let external_ref = payload
                .get("external_ref")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
                .or_else(|| {
                    resolved_turn_id
                        .as_ref()
                        .map(|tid| format!("hook:stop:{tid}"))
                });

            let mut ingested_id: Option<String> = None;
            if !body.trim().is_empty() {
                let now_ms = kernel.clock().now_ms();
                let mut meta = json!({});
                if let Some(resources) = payload.get("resources")
                    && resources.is_array()
                {
                    meta = json!({ "resources": resources });
                }
                let receipts = kernel.ingest(vec![IngestRequest {
                    scope: scope_chain.primary,
                    parent_scope: None,
                    auto_create_scope: true,
                    channel: ChannelName::parse("claude-code")?,
                    event_time: now_ms,
                    author,
                    session_id: session_id.clone(),
                    bound_session_id: session_id.clone(),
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
                }])?;
                if let Some(r) = receipts.first() {
                    ingested_id = r.event_id.as_ref().map(|id| id.as_str().to_owned());
                }
            }

            let mut outcome_cited: Option<bool> = None;
            let mut updated_trace_ids: Vec<String> = Vec::new();
            let mut finalized_turn_id: Option<String> = None;
            if let Some(ref sid) = session_id {
                match kernel.finalize_turn(FinalizeTurnRequest {
                    session_id: sid.clone(),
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
fn transcript_file_len(path: &str) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

#[allow(clippy::disallowed_methods)]
fn extract_last_assistant_from_transcript_since(
    path: &str,
    offset: u64,
) -> (Option<String>, Option<String>) {
    let Ok(mut file) = File::open(path) else {
        return (None, None);
    };
    let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let start_pos = if offset <= file_len { offset } else { 0 };
    if file.seek(SeekFrom::Start(start_pos)).is_err() {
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
