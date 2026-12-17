//! `$MEM_HOME` resolution and hardened `$MEM_HOME/sessions/<pid>.session` launch-adapter glue
//! (`CLI-05`, `OPEN-06`, `RT-42`, ADR-0008).
//!
//! The harness PID → Session ID map is a Claude-Code-style launch concern, so it lives at the
//! `cz-cli` edge rather than in `cz-core`; `cz-mcp` receives it only as an injected resolver closure.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use cz_core::{BrandConfig, Entropy, KernelError, OsEntropy, SessionId};

/// Hard upper bound on a PID session file size (`CLI-05`).
const MAX_SESSION_FILE_BYTES: u64 = 4096;

/// Opaque OS-level process start identity token used to detect PID reuse (`CLI-05`, `OPEN-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProcessStartToken(String);

impl ProcessStartToken {
    /// Borrow the opaque start token string.
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// On-disk JSON payload stored in `$MEM_HOME/sessions/<pid>.session` (`CLI-05`, `OPEN-06`).
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PidSessionRecord {
    pid: u32,
    process_start: String,
    session_id: String,
}

/// Resolve `MEM_HOME` directory path from explicit env values (`CON-01`).
pub(crate) fn resolve_mem_home_from(
    mem_home_env: Option<&str>,
    user_home_env: Option<&str>,
) -> PathBuf {
    if let Some(home) = mem_home_env.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(home);
    }
    if let Some(user_home) = user_home_env.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(user_home).join(BrandConfig::DEFAULT_DATA_DIR_NAME);
    }
    PathBuf::from(BrandConfig::DEFAULT_DATA_DIR_NAME)
}

/// Return the OS parent process ID on Unix (`OPEN-06`).
pub(crate) fn current_parent_pid() -> Option<u32> {
    #[cfg(unix)]
    {
        Some(std::os::unix::process::parent_id())
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Resolve harness PID from an optional env string, falling back to `current_parent_pid()` (`OPEN-06`).
pub(crate) fn resolve_harness_pid_from(env_pid: Option<&str>) -> Option<u32> {
    if let Some(raw) = env_pid
        && let Ok(pid) = raw.trim().parse::<u32>()
    {
        return Some(pid);
    }
    current_parent_pid()
}

/// Parse field 22 (`starttime`, index 19 after the last `)`) from Linux `/proc/<pid>/stat` (`CLI-05`).
#[cfg(any(target_os = "linux", test))]
fn parse_linux_proc_stat_starttime(stat: &str) -> Option<ProcessStartToken> {
    let close_paren = stat.rfind(')')?;
    let after_comm = &stat[close_paren + 1..];
    let starttime = after_comm.split_whitespace().nth(19)?;
    if starttime.is_empty() || !starttime.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(ProcessStartToken(starttime.to_owned()))
}

/// Probe the live OS process start token for `pid`, returning `None` if dead or unknown (`CLI-05`).
#[cfg(target_os = "linux")]
#[allow(clippy::disallowed_methods)]
pub(crate) fn process_start_token(pid: u32) -> Option<ProcessStartToken> {
    if pid == 0 {
        return None;
    }
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_linux_proc_stat_starttime(&stat)
}

/// Probe the live OS process start token for `pid`, returning `None` if dead or unknown (`CLI-05`).
#[cfg(all(unix, not(target_os = "linux")))]
#[allow(clippy::disallowed_methods)]
pub(crate) fn process_start_token(pid: u32) -> Option<ProcessStartToken> {
    if pid == 0 {
        return None;
    }
    let output = std::process::Command::new("ps")
        .args(["-o", "lstart=", "-p", &pid.to_string()])
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8(output.stdout).ok()?;
    let trimmed = stdout.trim();
    if trimmed.is_empty() || trimmed.contains('\n') {
        return None;
    }
    Some(ProcessStartToken(trimmed.to_owned()))
}

/// Probe the live OS process start token for `pid`, returning `None` on unsupported targets (`CLI-05`).
#[cfg(not(unix))]
pub(crate) fn process_start_token(_pid: u32) -> Option<ProcessStartToken> {
    None
}

fn parse_record_from_file(file: File, expected_pid: u32) -> Option<(PidSessionRecord, SessionId)> {
    let mut buf = Vec::new();
    file.take(MAX_SESSION_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_SESSION_FILE_BYTES {
        return None;
    }
    let record: PidSessionRecord = serde_json::from_slice(&buf).ok()?;
    if record.pid != expected_pid || record.process_start.trim().is_empty() {
        return None;
    }
    let session_id = SessionId::parse(&record.session_id).ok()?;
    Some((record, session_id))
}

/// Read `$MEM_HOME/sessions/<pid>.session` verified against a pre-computed `expected_start` token
/// (`CLI-05`, `OPEN-06`, `RT-42`).
#[allow(clippy::disallowed_methods)]
pub(crate) fn read_pid_session_file_with_start(
    mem_home: &Path,
    pid: u32,
    expected_start: &ProcessStartToken,
) -> Option<SessionId> {
    if pid == 0 || expected_start.as_str().trim().is_empty() {
        return None;
    }
    let path = mem_home.join("sessions").join(format!("{pid}.session"));
    let file = File::open(path).ok()?;
    let (record, session_id) = parse_record_from_file(file, pid)?;
    if record.process_start != expected_start.as_str() {
        return None;
    }
    Some(session_id)
}

/// Read `$MEM_HOME/sessions/<pid>.session` fallback file, verifying live process identity
/// (`CLI-05`, `OPEN-06`, `RT-42`, ADR-0008).
pub(crate) fn read_pid_session_file(mem_home: &Path, pid: u32) -> Option<SessionId> {
    let live_start = process_start_token(pid)?;
    read_pid_session_file_with_start(mem_home, pid, &live_start)
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// Atomically write `$MEM_HOME/sessions/<pid>.session` with mode `0600` inside a `0700` directory
/// (`CLI-05`, `OPEN-06`, `RT-42`).
#[allow(clippy::disallowed_methods)]
pub(crate) fn write_pid_session_file(
    mem_home: &Path,
    pid: u32,
    session_id: &SessionId,
) -> Result<(), KernelError> {
    if pid == 0 {
        return Err(KernelError::InvalidInput(
            "harness pid must be non-zero".to_owned(),
        ));
    }
    let dir = mem_home.join("sessions");
    fs::create_dir_all(&dir)
        .map_err(|e| KernelError::Storage(format!("failed creating sessions dir: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }

    let final_path = dir.join(format!("{pid}.session"));

    // Fast path: skip start-token probe and atomic rewrite if an already-valid file maps this
    // PID to the same Session (`CLI-05`).
    if let Ok(existing) = File::open(&final_path)
        && let Some((_record, existing_sid)) = parse_record_from_file(existing, pid)
        && existing_sid == *session_id
    {
        return Ok(());
    }

    let start_token = process_start_token(pid).ok_or_else(|| {
        KernelError::Storage(format!(
            "failed probing live process start token for pid {pid}"
        ))
    })?;
    let payload = serde_json::to_vec(&PidSessionRecord {
        pid,
        process_start: start_token.0,
        session_id: session_id.as_str().to_owned(),
    })?;

    let mut rand_bytes = [0u8; 8];
    OsEntropy::new().fill(&mut rand_bytes);
    let tmp_name = format!(
        ".{pid}.session.tmp.{}.{}",
        std::process::id(),
        hex_lower(&rand_bytes)
    );
    let tmp_path = dir.join(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| KernelError::Storage(format!("failed creating session temp file: {e}")))?;
    if let Err(e) = file
        .write_all(&payload)
        .and_then(|()| file.flush())
        .and_then(|()| file.sync_data())
    {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(KernelError::Storage(format!(
            "failed writing session temp file: {e}"
        )));
    }
    drop(file);

    if let Err(e) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(KernelError::Storage(format!(
            "failed committing session file: {e}"
        )));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn os_home_and_atomic_pid_session_file_helpers() {
        assert_eq!(
            resolve_mem_home_from(Some("/custom/mem"), Some("/home/alice")),
            PathBuf::from("/custom/mem")
        );
        assert_eq!(
            resolve_mem_home_from(Some("  "), Some("/home/alice")),
            PathBuf::from("/home/alice/.cozilla")
        );
        assert_eq!(resolve_mem_home_from(None, None), PathBuf::from(".cozilla"));
        assert_eq!(resolve_harness_pid_from(Some(" 4242 ")), Some(4242));

        let dir = TempDir::new().unwrap();
        let pid = std::process::id();
        let sid1 = SessionId::parse("sess_pid_1").unwrap();
        let sid2 = SessionId::parse("sess_pid_2").unwrap();
        assert_eq!(read_pid_session_file(dir.path(), pid), None);
        write_pid_session_file(dir.path(), pid, &sid1).unwrap();
        assert_eq!(read_pid_session_file(dir.path(), pid), Some(sid1));

        // Written file must be strict JSON carrying pid, non-empty process_start, and session_id.
        let session_path = dir.path().join("sessions").join(format!("{pid}.session"));
        let parsed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&session_path).unwrap()).unwrap();
        assert_eq!(parsed["pid"], serde_json::json!(pid));
        assert_eq!(parsed["session_id"], serde_json::json!("sess_pid_1"));
        assert!(
            parsed["process_start"]
                .as_str()
                .is_some_and(|s| !s.trim().is_empty()),
            "expected non-empty process_start in {parsed}"
        );

        // Overwriting atomically replaces with the new session ID.
        write_pid_session_file(dir.path(), pid, &sid2).unwrap();
        assert_eq!(read_pid_session_file(dir.path(), pid), Some(sid2));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(dir.path().join("sessions"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let file_mode = fs::metadata(&session_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }
    }

    #[test]
    fn rejects_pid_reuse_legacy_plaintext_and_malformed_json() {
        let dir = TempDir::new().unwrap();
        let pid = std::process::id();
        let sid = SessionId::parse("sess_valid").unwrap();

        // Establish a valid 0700 sessions dir + 0600 file first.
        write_pid_session_file(dir.path(), pid, &sid).unwrap();
        let session_path = dir.path().join("sessions").join(format!("{pid}.session"));

        // 1. Legacy plain-text file must fail closed (`None`), then be replaced on next write.
        fs::write(&session_path, "sess_legacy_plain").unwrap();
        assert_eq!(read_pid_session_file(dir.path(), pid), None);
        write_pid_session_file(dir.path(), pid, &sid).unwrap();
        assert_eq!(read_pid_session_file(dir.path(), pid), Some(sid.clone()));

        // 2. PID reuse: mismatched process_start must fail closed.
        let reused = serde_json::json!({
            "pid": pid,
            "process_start": "Thu Jan  1 00:00:00 1970",
            "session_id": sid.as_str(),
        });
        fs::write(&session_path, reused.to_string()).unwrap();
        assert_eq!(read_pid_session_file(dir.path(), pid), None);

        // 3. Mismatched pid inside JSON must fail closed.
        let wrong_pid = serde_json::json!({
            "pid": pid.wrapping_add(1),
            "process_start": "irrelevant",
            "session_id": sid.as_str(),
        });
        fs::write(&session_path, wrong_pid.to_string()).unwrap();
        assert_eq!(read_pid_session_file(dir.path(), pid), None);

        // 4. Unknown field or missing field must fail closed.
        let unknown_field = serde_json::json!({
            "pid": pid,
            "process_start": "some-start",
            "session_id": sid.as_str(),
            "extra": true,
        });
        fs::write(&session_path, unknown_field.to_string()).unwrap();
        assert_eq!(read_pid_session_file(dir.path(), pid), None);

        let missing_field = serde_json::json!({
            "pid": pid,
            "session_id": sid.as_str(),
        });
        fs::write(&session_path, missing_field.to_string()).unwrap();
        assert_eq!(read_pid_session_file(dir.path(), pid), None);

        // 5. Oversized file (> 4 KiB) must fail closed.
        let huge = format!(
            "{{\"pid\":{pid},\"process_start\":\"{}\",\"session_id\":\"sess_valid\"}}",
            "a".repeat(5000)
        );
        fs::write(&session_path, huge).unwrap();
        assert_eq!(read_pid_session_file(dir.path(), pid), None);

        // 6. Dead/zero PID must fail closed on read and return Err on write.
        assert_eq!(read_pid_session_file(dir.path(), 0), None);
        assert!(write_pid_session_file(dir.path(), 0, &sid).is_err());
        assert!(write_pid_session_file(dir.path(), u32::MAX, &sid).is_err());
    }

    #[test]
    fn linux_proc_stat_parser_extracts_field_22_past_last_paren() {
        // Standard comm without spaces.
        let simple =
            "1234 (mem) S 1 1234 1234 0 -1 4194304 10 0 0 0 5 2 0 0 20 0 1 0 987654321 1000 50";
        assert_eq!(
            parse_linux_proc_stat_starttime(simple),
            Some(ProcessStartToken("987654321".to_owned()))
        );

        // Comm containing spaces and nested parentheses — must split after the LAST ')'.
        let tricky = "42 (node (claude) worker) S 1 42 42 0 -1 4194304 10 0 0 0 5 2 0 0 20 0 1 0 123456789012 1000 50";
        assert_eq!(
            parse_linux_proc_stat_starttime(tricky),
            Some(ProcessStartToken("123456789012".to_owned()))
        );

        // Truncated or malformed /proc/<pid>/stat lines fail closed.
        assert_eq!(parse_linux_proc_stat_starttime("42 (mem) S 1 2 3"), None);
        assert_eq!(parse_linux_proc_stat_starttime("no parens here"), None);
        let non_numeric =
            "1234 (mem) S 1 1234 1234 0 -1 4194304 10 0 0 0 5 2 0 0 20 0 1 0 not_a_tick 1000";
        assert_eq!(parse_linux_proc_stat_starttime(non_numeric), None);
    }
}
