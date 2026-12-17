//! Shared bounded transcript reader, turn reference builder, turn `Event` construction,
//! and model normalization used by both `Stop` hooks and missing-`Stop` catch-up
//! (`CLI-05`, `CLI-06c`, `CON-13`, `ING-05`, `RT-42`).

use std::fs::{self, File, Metadata};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use cz_core::{AuthorId, ChannelName, EpochMs, IngestRequest, KernelError, ScopeId, SessionId};

/// Hard cap on transcript bytes scanned per Stop or catch-up call (`CON-13`, `CLI-06c`).
pub(crate) const MAX_TRANSCRIPT_SCAN_BYTES: u64 = 2 * 1024 * 1024;

/// Normalize and validate an observed model identifier from hook payloads or transcript entries.
pub(crate) fn normalize_model_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Extract validated `model_id` / `model` string from a hook JSON payload, if present.
pub fn extract_model_from_payload(payload: &Value) -> Option<String> {
    payload
        .get("model_id")
        .or_else(|| payload.get("model"))
        .and_then(Value::as_str)
        .and_then(normalize_model_id)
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
            .and_then(normalize_model_id);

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
