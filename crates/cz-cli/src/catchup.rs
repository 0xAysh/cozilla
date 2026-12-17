//! Missing-`Stop` transcript catch-up and shared bounded transcript/Event helpers
//! (`CLI-05`, `CLI-06c`, `CON-11`, `CON-13`, `RT-42`).

use std::fs::{self, File, Metadata};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::{Value, json};

use cz_core::{
    AuthorId, ChannelName, Clock, Entropy, EpochMs, EventId, FinalizeTurnRequest, IngestRequest,
    Kernel, KernelError, ScopeChainRequest, ScopeId, SessionId, WorkspaceFs,
};

use crate::config::{LaunchBinding, LaunchConfig};
use crate::io::{CliIo, write_stdout_line};

/// Hard cap on transcript bytes scanned per Stop or catch-up call (`CON-13`, `CLI-06c`).
pub(crate) const MAX_TRANSCRIPT_SCAN_BYTES: u64 = 2 * 1024 * 1024;

/// Trigger that invoked catch-up (`CLI-06c`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CatchupTrigger {
    /// Invoked from `mem hook user-prompt-submit` before starting the next turn: proves the prior
    /// turn has ended, so `truncated` and `no_text` settle (finalize) it with empty text.
    NextPrompt,
    /// Invoked manually via `mem catchup`: only finalizes when assistant text is actually recovered
    /// and ingested (`recovered` / `deduplicated`), leaving live/empty/truncated turns open.
    Manual,
}

/// Outcome status reported by missing-`Stop` catch-up (`CLI-06c`, `CON-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CatchupStatus {
    /// No unfinalized prior turn existed for this session.
    NothingToRecover,
    /// Active unfinalized turn belongs to the incoming prompt retry itself; skipped untouched.
    CurrentTurn,
    /// Active turn's recorded cursor scope did not match the current primary scope.
    ScopeMismatch,
    /// Active turn had no recorded transcript path/offset cursor (never reads from byte 0).
    NoTranscript,
    /// Recorded transcript could not be opened, stated, seeked, or read; turn left unfinalized.
    Unreadable,
    /// Matched an already-tombstoned Event; turn left unfinalized and never resurrected.
    Tombstoned,
    /// Matched an existing `external_ref` with conflicting content; turn left unfinalized.
    Conflict,
    /// Recovered missed assistant text, ingested the turn Event, and finalized the turn.
    Recovered,
    /// Matched an already-ingested identical turn Event and finalized the turn.
    Deduplicated,
    /// Transcript shrank below the recorded offset (`len < offset`); finalized with empty text.
    Truncated,
    /// Transcript had no new assistant text past the recorded offset; finalized with empty text.
    NoText,
    /// Recoverable error during hook catch-up (e.g. body exceeds ingest limit); turn left open.
    Failed,
}

impl CatchupStatus {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::NothingToRecover => "nothing_to_recover",
            Self::CurrentTurn => "current_turn",
            Self::ScopeMismatch => "scope_mismatch",
            Self::NoTranscript => "no_transcript",
            Self::Unreadable => "unreadable",
            Self::Tombstoned => "tombstoned",
            Self::Conflict => "conflict",
            Self::Recovered => "recovered",
            Self::Deduplicated => "deduplicated",
            Self::Truncated => "truncated",
            Self::NoText => "no_text",
            Self::Failed => "failed",
        }
    }
}

/// Structured report emitted by `mem catchup` and embedded under `"catchup"` in
/// `mem hook user-prompt-submit --json` (`CLI-06c`, `CON-11`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct CatchupReport {
    pub session_id: String,
    pub turn_id: Option<String>,
    pub status: CatchupStatus,
    pub event_id: Option<EventId>,
    pub bytes_read: u64,
    pub finalized: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl CatchupReport {
    fn skipped(session_id: &SessionId, turn_id: Option<String>, status: CatchupStatus) -> Self {
        Self {
            session_id: session_id.as_str().to_owned(),
            turn_id,
            status,
            event_id: None,
            bytes_read: 0,
            finalized: false,
            error: None,
        }
    }

    pub(crate) fn failed(
        session_id: &SessionId,
        turn_id: Option<String>,
        bytes_read: u64,
        error: String,
    ) -> Self {
        Self {
            session_id: session_id.as_str().to_owned(),
            turn_id,
            status: CatchupStatus::Failed,
            event_id: None,
            bytes_read,
            finalized: false,
            error: Some(error),
        }
    }
}

/// Recover an unfinalized prior turn for `session_id` if its persisted cursor matches
/// `scope_chain.primary` (`CLI-06c`, `RT-42`).
pub(crate) fn catch_up_missed_turn<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    launch: &LaunchConfig,
    session_id: &SessionId,
    scope_chain: &ScopeChainRequest,
    trigger: CatchupTrigger,
    current_turn_id: Option<&str>,
    transcript_override: Option<&str>,
) -> Result<CatchupReport, KernelError> {
    let Some(turn) = kernel.get_turn(session_id, None)? else {
        return Ok(CatchupReport::skipped(
            session_id,
            None,
            CatchupStatus::NothingToRecover,
        ));
    };
    if turn.finalized {
        return Ok(CatchupReport::skipped(
            session_id,
            None,
            CatchupStatus::NothingToRecover,
        ));
    }
    if current_turn_id.is_some_and(|incoming| incoming == turn.turn_id) {
        return Ok(CatchupReport::skipped(
            session_id,
            Some(turn.turn_id),
            CatchupStatus::CurrentTurn,
        ));
    }

    let settle_empty = |turn_id: &str| -> Result<bool, KernelError> {
        if trigger == CatchupTrigger::NextPrompt {
            let fin = kernel.finalize_turn(FinalizeTurnRequest {
                session_id: session_id.clone(),
                turn_id: Some(turn_id.to_owned()),
                assistant_text: String::new(),
                observed_model: None,
            })?;
            Ok(fin.finalized)
        } else {
            Ok(false)
        }
    };

    let cursor = turn.cursor.as_ref();
    let cursor_scope = cursor
        .and_then(|value| value.get("scope"))
        .and_then(Value::as_str);
    if cursor_scope != Some(scope_chain.primary.as_str()) {
        // NextPrompt proves the prior turn ended: finalize it empty WITHOUT reading its transcript
        // so a later return to the prior Scope cannot recover text written by another Scope (`RT-42`).
        let finalized = match settle_empty(&turn.turn_id) {
            Ok(fin) => fin,
            Err(err) if trigger == CatchupTrigger::NextPrompt => {
                return Ok(CatchupReport::failed(
                    session_id,
                    Some(turn.turn_id),
                    0,
                    err.to_string(),
                ));
            }
            Err(err) => return Err(err),
        };
        return Ok(CatchupReport {
            session_id: session_id.as_str().to_owned(),
            turn_id: Some(turn.turn_id),
            status: CatchupStatus::ScopeMismatch,
            event_id: None,
            bytes_read: 0,
            finalized,
            error: None,
        });
    }

    let Some((recorded_path, recorded_offset)) = cursor.and_then(|value| {
        let path = value.get("transcript_path")?.as_str()?;
        if path.is_empty() {
            return None;
        }
        let offset = value.get("transcript_offset")?.as_u64()?;
        Some((path, offset))
    }) else {
        return Ok(CatchupReport::skipped(
            session_id,
            Some(turn.turn_id),
            CatchupStatus::NoTranscript,
        ));
    };

    if let Some(override_path) = transcript_override {
        if override_path.is_empty() {
            return Err(KernelError::InvalidInput(
                "--transcript must not be empty".to_owned(),
            ));
        }
        let base_dir = launch
            .workspace_root
            .as_ref()
            .map(|root| Path::new(root.as_str()));
        if !transcript_paths_match(override_path, base_dir, recorded_path) {
            return Err(KernelError::PrivilegeViolation(
                "transcript override does not match the recorded turn transcript".to_owned(),
            ));
        }
    }

    match read_last_assistant_from_transcript_since(recorded_path, recorded_offset) {
        TranscriptReadOutcome::Truncated => {
            let finalized = match settle_empty(&turn.turn_id) {
                Ok(fin) => fin,
                Err(err) if trigger == CatchupTrigger::NextPrompt => {
                    return Ok(CatchupReport::failed(
                        session_id,
                        Some(turn.turn_id),
                        0,
                        err.to_string(),
                    ));
                }
                Err(err) => return Err(err),
            };
            Ok(CatchupReport {
                session_id: session_id.as_str().to_owned(),
                turn_id: Some(turn.turn_id),
                status: CatchupStatus::Truncated,
                event_id: None,
                bytes_read: 0,
                finalized,
                error: None,
            })
        }
        TranscriptReadOutcome::Unreadable => Ok(CatchupReport::skipped(
            session_id,
            Some(turn.turn_id),
            CatchupStatus::Unreadable,
        )),
        TranscriptReadOutcome::Unchanged => {
            let finalized = match settle_empty(&turn.turn_id) {
                Ok(fin) => fin,
                Err(err) if trigger == CatchupTrigger::NextPrompt => {
                    return Ok(CatchupReport::failed(
                        session_id,
                        Some(turn.turn_id),
                        0,
                        err.to_string(),
                    ));
                }
                Err(err) => return Err(err),
            };
            Ok(CatchupReport {
                session_id: session_id.as_str().to_owned(),
                turn_id: Some(turn.turn_id),
                status: CatchupStatus::NoText,
                event_id: None,
                bytes_read: 0,
                finalized,
                error: None,
            })
        }
        TranscriptReadOutcome::Scanned {
            assistant_text: None,
            bytes_read,
            ..
        } => {
            let finalized = match settle_empty(&turn.turn_id) {
                Ok(fin) => fin,
                Err(err) if trigger == CatchupTrigger::NextPrompt => {
                    return Ok(CatchupReport::failed(
                        session_id,
                        Some(turn.turn_id),
                        bytes_read,
                        err.to_string(),
                    ));
                }
                Err(err) => return Err(err),
            };
            Ok(CatchupReport {
                session_id: session_id.as_str().to_owned(),
                turn_id: Some(turn.turn_id),
                status: CatchupStatus::NoText,
                event_id: None,
                bytes_read,
                finalized,
                error: None,
            })
        }
        TranscriptReadOutcome::Scanned {
            assistant_text: Some(text),
            observed_model,
            bytes_read,
        } => {
            let recover_result = (|| -> Result<CatchupReport, KernelError> {
                let (external_ref, previous_ref) = turn_event_refs(session_id, &turn.turn_id);
                let request = build_turn_ingest_request(TurnEventInput {
                    scope: scope_chain.primary.clone(),
                    event_time: kernel.clock().now_ms(),
                    author: launch.author_or_default()?,
                    session_id,
                    external_ref: Some(external_ref),
                    keyed: true,
                    title: None,
                    body: text.clone(),
                    capture: "assistant",
                    resources: None,
                })?;
                let receipt = kernel.ingest_session_event(request, Some(&previous_ref))?;
                if receipt.tombstoned {
                    return Ok(CatchupReport {
                        session_id: session_id.as_str().to_owned(),
                        turn_id: Some(turn.turn_id.clone()),
                        status: CatchupStatus::Tombstoned,
                        event_id: receipt.event_id,
                        bytes_read,
                        finalized: false,
                        error: None,
                    });
                }
                if receipt.content_mismatch {
                    return Ok(CatchupReport {
                        session_id: session_id.as_str().to_owned(),
                        turn_id: Some(turn.turn_id.clone()),
                        status: CatchupStatus::Conflict,
                        event_id: receipt.event_id,
                        bytes_read,
                        finalized: false,
                        error: None,
                    });
                }
                if receipt.event_id.is_none() {
                    let finalized = if trigger == CatchupTrigger::NextPrompt {
                        kernel
                            .finalize_turn(FinalizeTurnRequest {
                                session_id: session_id.clone(),
                                turn_id: Some(turn.turn_id.clone()),
                                assistant_text: text,
                                observed_model,
                            })?
                            .finalized
                    } else {
                        false
                    };
                    return Ok(CatchupReport {
                        session_id: session_id.as_str().to_owned(),
                        turn_id: Some(turn.turn_id.clone()),
                        status: CatchupStatus::NoText,
                        event_id: None,
                        bytes_read,
                        finalized,
                        error: None,
                    });
                }

                let fin = kernel.finalize_turn(FinalizeTurnRequest {
                    session_id: session_id.clone(),
                    turn_id: Some(turn.turn_id.clone()),
                    assistant_text: text,
                    observed_model,
                })?;
                let status = if receipt.deduplicated {
                    CatchupStatus::Deduplicated
                } else {
                    CatchupStatus::Recovered
                };
                Ok(CatchupReport {
                    session_id: session_id.as_str().to_owned(),
                    turn_id: Some(turn.turn_id.clone()),
                    status,
                    event_id: receipt.event_id,
                    bytes_read,
                    finalized: fin.finalized,
                    error: None,
                })
            })();
            match recover_result {
                Ok(report) => Ok(report),
                Err(err) if trigger == CatchupTrigger::NextPrompt => Ok(CatchupReport::failed(
                    session_id,
                    Some(turn.turn_id),
                    bytes_read,
                    err.to_string(),
                )),
                Err(err) => Err(err),
            }
        }
    }
}

/// Execute `mem catchup [--scope <id>] [--session <id>] [--transcript <path>]` (`CON-11`, `CLI-06c`).
pub(crate) fn cmd_catchup<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    launch: &LaunchConfig,
    session_id: &SessionId,
    binding: LaunchBinding,
    transcript_override: Option<&str>,
    as_json: bool,
    io: &mut CliIo<'_>,
) -> Result<i32, KernelError> {
    launch.ensure_launch_scopes(kernel, &binding)?;
    let report = catch_up_missed_turn(
        kernel,
        launch,
        session_id,
        &binding.chain,
        CatchupTrigger::Manual,
        None,
        transcript_override,
    )?;

    if as_json {
        write_stdout_line(io.stdout, &serde_json::to_string(&report)?)?;
    } else {
        let turn_label = report.turn_id.as_deref().unwrap_or("-");
        let event_label = report.event_id.as_ref().map_or("-", EventId::as_str);
        write_stdout_line(
            io.stdout,
            &format!(
                "catchup session={} turn={} status={} event={} bytes_read={} finalized={}",
                report.session_id,
                turn_label,
                report.status.as_str(),
                event_label,
                report.bytes_read,
                report.finalized,
            ),
        )?;
    }
    Ok(0)
}

/// Result of scanning a transcript tail from a persisted byte offset (`CLI-06c`, `CON-13`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TranscriptReadOutcome {
    /// Transcript file could not be opened or read.
    Unreadable,
    /// Transcript shrank below the recorded offset (`len < offset`); zero bytes read.
    Truncated,
    /// Transcript did not grow past the recorded offset (`len == offset`); zero bytes read.
    Unchanged,
    /// Scanned up to [`MAX_TRANSCRIPT_SCAN_BYTES`] within `[max(offset, len - 2 MiB), len)`.
    Scanned {
        assistant_text: Option<String>,
        observed_model: Option<String>,
        bytes_read: u64,
    },
}

/// Build the deterministic length-framed `external_ref` and legacy `previous_ref` for a hook turn
/// (`CLI-05`, `CLI-06c`, `ING-05`).
pub(crate) fn turn_event_refs(session_id: &SessionId, turn_id: &str) -> (String, String) {
    (
        format!(
            "hook:stop-v2:{}:{session_id}:{turn_id}",
            session_id.as_str().len()
        ),
        format!("hook:stop:{turn_id}"),
    )
}

/// Parameters for building a canonical hook turn `IngestRequest` shared by `Stop` and catch-up.
pub(crate) struct TurnEventInput<'a> {
    pub scope: ScopeId,
    pub event_time: EpochMs,
    pub author: AuthorId,
    pub session_id: &'a SessionId,
    pub external_ref: Option<String>,
    /// True when the turn Event is keyed by a resolved `turn_id` (`hook:stop-v2:...`).
    /// Keyed turns always use the canonical `"agent turn"` title so catch-up and delayed `Stop`
    /// deduplicate identically, moving any payload `title` into `meta.title` (`ING-05`).
    pub keyed: bool,
    pub title: Option<&'a str>,
    pub body: String,
    pub capture: &'a str,
    pub resources: Option<&'a Value>,
}

/// Construct a byte-identical turn `Event` request for both `Stop` and missing-`Stop` catch-up
/// (`CLI-05`, `CLI-06c`, `ING-05`).
pub(crate) fn build_turn_ingest_request(
    input: TurnEventInput<'_>,
) -> Result<IngestRequest, KernelError> {
    const CANONICAL_TURN_TITLE: &str = "agent turn";

    let mut meta = json!({ "capture": input.capture });
    if let Some(resources) = input.resources
        && resources.is_array()
    {
        meta["resources"] = resources.clone();
    }
    let title = if input.keyed {
        if let Some(payload_title) = input.title.filter(|t| !t.trim().is_empty()) {
            meta["title"] = json!(payload_title);
        }
        CANONICAL_TURN_TITLE.to_owned()
    } else {
        input.title.unwrap_or(CANONICAL_TURN_TITLE).to_owned()
    };
    Ok(IngestRequest {
        scope: input.scope,
        parent_scope: None,
        auto_create_scope: true,
        channel: ChannelName::parse("claude-code")?,
        event_time: input.event_time,
        author: input.author,
        session_id: Some(input.session_id.clone()),
        bound_session_id: Some(input.session_id.clone()),
        external_ref: input.external_ref,
        entities: String::new(),
        title,
        body: input.body,
        raw: String::new(),
        kind: "turn".to_owned(),
        root_id: None,
        meta,
    })
}

/// Resolve `raw` against `base_dir` (when relative) and canonicalize without trimming whitespace
/// (`CLI-06c`).
#[allow(clippy::disallowed_methods)]
pub(crate) fn canonicalize_transcript_path(raw: &str, base_dir: Option<&Path>) -> Option<PathBuf> {
    if raw.is_empty() {
        return None;
    }
    let path = Path::new(raw);
    let candidate = if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(base) = base_dir {
        base.join(path)
    } else {
        path.to_path_buf()
    };
    fs::canonicalize(&candidate).ok()
}

/// Compare a caller-supplied transcript path (`Stop` payload or `mem catchup --transcript`) against
/// the recorded cursor path after canonicalization, preserving all path whitespace (`CLI-06c`).
#[allow(clippy::disallowed_methods)]
pub(crate) fn transcript_paths_match(
    candidate: &str,
    base_dir: Option<&Path>,
    recorded: &str,
) -> bool {
    if candidate.is_empty() || recorded.is_empty() {
        return false;
    }
    if let Some(canon_cand) = canonicalize_transcript_path(candidate, base_dir) {
        let canon_rec = fs::canonicalize(recorded).unwrap_or_else(|_| PathBuf::from(recorded));
        return canon_cand == canon_rec;
    }
    // Candidate does not currently exist on disk (e.g. transiently removed): allow only an exact
    // non-trimmed path match so unreadable handling can proceed without widening to another file.
    if candidate == recorded {
        return true;
    }
    let cand_path = Path::new(candidate);
    if cand_path.is_relative()
        && let Some(base) = base_dir
        && let Ok(canon_base) = fs::canonicalize(base)
    {
        return canon_base.join(cand_path) == Path::new(recorded);
    }
    false
}

/// Open `path` nonblocking on Unix and verify the opened handle is a regular file before reading
/// (`CLI-05`, `CLI-06c`). Prevents hangs on FIFOs or special device files.
#[allow(clippy::disallowed_methods)]
pub(crate) fn open_regular_file_nonblocking(path: &Path) -> Option<(File, Metadata)> {
    let file = {
        #[cfg(unix)]
        {
            use rustix::fs::{Mode, OFlags};
            let fd = rustix::fs::open(
                path,
                OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .ok()?;
            File::from(fd)
        }
        #[cfg(not(unix))]
        {
            File::open(path).ok()?
        }
    };
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    Some((file, meta))
}

/// Read at most [`MAX_TRANSCRIPT_SCAN_BYTES`] from `[max(offset, len - 2 MiB), len)` and extract
/// the last assistant message and model (`CLI-05`, `CLI-06c`, `CON-13`, `RT-42`).
///
/// Never reads before `offset`. When `len <= offset` (no growth or truncation), reads zero bytes.
#[allow(clippy::disallowed_methods)]
pub(crate) fn read_last_assistant_from_transcript_since(
    path: &str,
    offset: u64,
) -> TranscriptReadOutcome {
    let Some((mut file, meta)) = open_regular_file_nonblocking(Path::new(path)) else {
        return TranscriptReadOutcome::Unreadable;
    };

    let file_len = meta.len();
    if file_len < offset {
        return TranscriptReadOutcome::Truncated;
    }
    if file_len == offset {
        return TranscriptReadOutcome::Unchanged;
    }

    let window_start = offset.max(file_len.saturating_sub(MAX_TRANSCRIPT_SCAN_BYTES));
    let to_read = file_len - window_start;
    if file.seek(SeekFrom::Start(window_start)).is_err() {
        return TranscriptReadOutcome::Unreadable;
    }

    let capacity = usize::try_from(to_read).unwrap_or(0);
    let mut buf = Vec::with_capacity(capacity);
    if file.take(to_read).read_to_end(&mut buf).is_err() {
        return TranscriptReadOutcome::Unreadable;
    }
    let bytes_read = buf.len() as u64;

    // If the 2 MiB cap pushed `window_start` past `offset`, drop the potentially partial first line.
    let scan_slice: &[u8] = if window_start > offset {
        match buf.iter().position(|&b| b == b'\n') {
            Some(pos) => &buf[pos + 1..],
            None => &[],
        }
    } else {
        &buf
    };

    let (assistant_text, observed_model) = parse_last_assistant_from_jsonl_bytes(scan_slice);
    TranscriptReadOutcome::Scanned {
        assistant_text,
        observed_model,
        bytes_read,
    }
}

fn parse_last_assistant_from_jsonl_bytes(bytes: &[u8]) -> (Option<String>, Option<String>) {
    for raw_line in bytes.rsplit(|&b| b == b'\n') {
        let Ok(line) = std::str::from_utf8(raw_line) else {
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let codex_payload = (val.get("type").and_then(Value::as_str) == Some("response_item"))
            .then(|| val.get("payload"))
            .flatten()
            .filter(|payload| {
                payload.get("type").and_then(Value::as_str) == Some("message")
                    && payload.get("role").and_then(Value::as_str) == Some("assistant")
            });
        let is_assistant = codex_payload.is_some()
            || val.get("type").and_then(Value::as_str) == Some("assistant")
            || val.get("role").and_then(Value::as_str) == Some("assistant")
            || val
                .get("message")
                .and_then(|m| m.get("role"))
                .and_then(Value::as_str)
                == Some("assistant");
        if !is_assistant {
            continue;
        }

        let model = codex_payload
            .and_then(|p| p.get("model"))
            .or_else(|| val.get("message").and_then(|m| m.get("model")))
            .or_else(|| val.get("model"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))
            .map(str::to_owned);

        let content_val = codex_payload
            .and_then(|p| p.get("content"))
            .or_else(|| val.get("message").and_then(|m| m.get("content")))
            .or_else(|| val.get("content"));
        if let Some(s) = content_val.and_then(Value::as_str)
            && !s.trim().is_empty()
        {
            return (Some(s.to_owned()), model);
        }
        if let Some(arr) = content_val.and_then(Value::as_array) {
            let texts: Vec<&str> = arr
                .iter()
                .filter(|part| {
                    codex_payload.is_none()
                        || matches!(
                            part.get("type").and_then(Value::as_str),
                            Some("output_text" | "text")
                        )
                })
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::io::Write;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn bounded_reader_respects_offset_truncation_and_unchanged() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("transcript.jsonl");
        let prefix =
            "{\"type\":\"assistant\",\"model\":\"old-model\",\"content\":\"prior turn\"}\n";
        fs::write(&path, prefix).unwrap();
        let offset = prefix.len() as u64;
        let path_str = path.to_str().unwrap();

        assert_eq!(
            read_last_assistant_from_transcript_since(path_str, offset),
            TranscriptReadOutcome::Unchanged
        );

        // Truncated file (`len < offset`) must never read before `offset`.
        fs::write(&path, "{\"type\":\"assistant\",\"content\":\"short\"}\n").unwrap();
        assert_eq!(
            read_last_assistant_from_transcript_since(path_str, offset),
            TranscriptReadOutcome::Truncated
        );

        // Missing file returns Unreadable.
        assert_eq!(
            read_last_assistant_from_transcript_since(
                dir.path().join("missing.jsonl").to_str().unwrap(),
                0
            ),
            TranscriptReadOutcome::Unreadable
        );
    }

    #[test]
    fn bounded_reader_caps_at_2_mib_drops_partial_leading_line_and_recovers_last_assistant() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("large.jsonl");
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&path)
            .unwrap();

        // Write a pre-offset line, then > 2.5 MiB of filler lines, then the final assistant turn.
        let pre_offset = "{\"type\":\"assistant\",\"content\":\"before offset\"}\n";
        file.write_all(pre_offset.as_bytes()).unwrap();
        let offset = pre_offset.len() as u64;

        let filler_line = format!(
            "{{\"type\":\"user\",\"content\":\"{}\"}}\n",
            "x".repeat(4000)
        );
        let mut appended = 0usize;
        while appended < 2_600_000 {
            file.write_all(filler_line.as_bytes()).unwrap();
            appended += filler_line.len();
        }
        let final_line = "{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"model\":\"claude-sonnet-4\",\"content\":[{\"type\":\"text\",\"text\":\"part one\"},{\"type\":\"text\",\"text\":\"part two\"}]}}\n";
        file.write_all(final_line.as_bytes()).unwrap();
        file.flush().unwrap();

        let outcome = read_last_assistant_from_transcript_since(path.to_str().unwrap(), offset);
        assert_eq!(
            outcome,
            TranscriptReadOutcome::Scanned {
                assistant_text: Some("part one\npart two".to_owned()),
                observed_model: Some("claude-sonnet-4".to_owned()),
                bytes_read: MAX_TRANSCRIPT_SCAN_BYTES,
            }
        );
    }

    #[cfg(unix)]
    #[test]
    fn bounded_reader_rejects_fifo_promptly_as_unreadable() {
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = TempDir::new().unwrap();
        let fifo_path = dir.path().join("transcript.fifo");
        let mkfifo_ok = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .is_ok_and(|s| s.success());
        if !mkfifo_ok {
            eprintln!("skipping FIFO test: mkfifo unavailable");
            return;
        }

        let (tx, rx) = mpsc::channel();
        let path_str = fifo_path.to_str().unwrap().to_owned();
        let handle = std::thread::spawn(move || {
            let _ = tx.send(read_last_assistant_from_transcript_since(&path_str, 0));
        });
        let received = rx.recv_timeout(Duration::from_secs(2));
        if received.is_err() {
            let _ = OpenOptions::new().write(true).open(&fifo_path);
        }
        let outcome = received.expect("read_last_assistant_from_transcript_since hung on FIFO");
        handle.join().unwrap();
        assert_eq!(outcome, TranscriptReadOutcome::Unreadable);
    }
}
