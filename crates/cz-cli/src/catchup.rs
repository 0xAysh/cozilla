//! Missing-`Stop` transcript catch-up (`CLI-06c`, `CON-11`, `RT-42`).

use std::path::Path;

use serde::Serialize;
use serde_json::Value;

use cz_core::{
    Clock, Entropy, EventId, FinalizeTurnRequest, Kernel, KernelError, ScopeChainRequest,
    SessionId, WorkspaceFs,
};

use crate::config::{LaunchBinding, LaunchConfig};
use crate::io::{CliIo, write_stdout_line};
use crate::turn::{
    TranscriptReadOutcome, TurnEventInput, build_turn_ingest_request,
    read_last_assistant_from_transcript_since, transcript_paths_match, turn_event_refs,
};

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
