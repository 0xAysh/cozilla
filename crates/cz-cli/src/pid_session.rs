//! `$MEM_HOME` resolution and hardened `$MEM_HOME/sessions/<pid>.session` launch-adapter glue
//! (`CLI-05`, `OPEN-06`, `RT-42`, ADR-0008).
//!
//! The harness PID → Session ID map is a Claude-Code-style launch concern, so it lives at the
//! `cz-cli` edge rather than in `cz-core`; `cz-mcp` receives it only as an injected resolver closure.

#[cfg(unix)]
use std::fs::{self, File};
#[cfg(unix)]
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use serde::{Deserialize, Serialize};

use cz_core::{BrandConfig, KernelError, SessionId};
#[cfg(unix)]
use cz_core::{Entropy, OsEntropy};

/// Hard upper bound on a PID session file size (`CLI-05`).
#[cfg(unix)]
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
#[cfg(unix)]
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

/// Parse field 22 (`starttime`, index 19 after the last `)`) from Linux `/proc/<pid>/stat`,
/// rejecting zombie (`Z`) and dead (`X`/`x`) process states at index 0 (`CLI-05`).
#[cfg(any(target_os = "linux", test))]
fn parse_linux_proc_stat_starttime(stat: &str) -> Option<ProcessStartToken> {
    let close_paren = stat.rfind(')')?;
    let after_comm = &stat[close_paren + 1..];
    let mut fields = after_comm.split_whitespace();
    let state = fields.next()?;
    if state.starts_with('Z') || state.starts_with('X') || state.starts_with('x') {
        return None;
    }
    let starttime = fields.nth(18)?;
    if starttime.is_empty() || !starttime.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(ProcessStartToken(starttime.to_owned()))
}

/// Parse single-line `ps -o stat=,lstart= -p <pid>` output, rejecting zombie/dead states (`CLI-05`).
#[cfg(any(all(unix, not(target_os = "linux")), test))]
fn parse_ps_stat_and_lstart(stdout: &str) -> Option<ProcessStartToken> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() || trimmed.contains('\n') {
        return None;
    }
    let (stat, rest) = trimmed.split_once(char::is_whitespace)?;
    if stat.starts_with('Z') || stat.starts_with('X') {
        return None;
    }
    let lstart = rest.trim();
    if lstart.is_empty() {
        return None;
    }
    Some(ProcessStartToken(lstart.to_owned()))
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
        .args(["-o", "stat=,lstart=", "-p", &pid.to_string()])
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8(output.stdout).ok()?;
    parse_ps_stat_and_lstart(&stdout)
}

/// Probe the live OS process start token for `pid`, returning `None` on unsupported targets (`CLI-05`).
#[cfg(not(unix))]
pub(crate) fn process_start_token(_pid: u32) -> Option<ProcessStartToken> {
    None
}

#[cfg(unix)]
fn current_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

#[cfg(unix)]
fn is_secure_dir_metadata(meta: &fs::Metadata, expected_uid: u32) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    meta.is_dir()
        && !meta.file_type().is_symlink()
        && meta.uid() == expected_uid
        && (meta.permissions().mode() & 0o7777) == 0o700
}

#[cfg(unix)]
fn is_secure_file_metadata(meta: &fs::Metadata, expected_uid: u32) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let mode = meta.permissions().mode() & 0o7777;
    meta.is_file()
        && !meta.file_type().is_symlink()
        && meta.uid() == expected_uid
        && (mode & 0o7077) == 0
}

#[cfg(unix)]
fn open_sessions_dir_for_read(mem_home: &Path, expected_uid: u32) -> Option<File> {
    use rustix::fs::{Mode, OFlags};

    let dir = mem_home.join("sessions");
    let sym_meta = fs::symlink_metadata(&dir).ok()?;
    if sym_meta.file_type().is_symlink() || !sym_meta.is_dir() {
        return None;
    }
    let fd = rustix::fs::open(
        &dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let dir_file = File::from(fd);
    let meta = dir_file.metadata().ok()?;
    if !is_secure_dir_metadata(&meta, expected_uid) {
        return None;
    }
    Some(dir_file)
}

#[cfg(unix)]
fn ensure_sessions_dir_for_write(mem_home: &Path, expected_uid: u32) -> Result<File, KernelError> {
    use std::io::ErrorKind;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    use rustix::fs::{Mode, OFlags};

    let dir = mem_home.join("sessions");
    match fs::symlink_metadata(&dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(KernelError::PrivilegeViolation(
                    "sessions path must be a real directory, not a symlink".to_owned(),
                ));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(mem_home).map_err(|err| {
                KernelError::Storage(format!("failed creating MEM_HOME dir: {err}"))
            })?;
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            if let Err(err) = builder.create(&dir)
                && err.kind() != ErrorKind::AlreadyExists
            {
                return Err(KernelError::Storage(format!(
                    "failed creating sessions dir: {err}"
                )));
            }
        }
        Err(e) => {
            return Err(KernelError::Storage(format!(
                "failed inspecting sessions dir: {e}"
            )));
        }
    }

    let fd = rustix::fs::open(
        &dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        KernelError::PrivilegeViolation(format!(
            "failed opening sessions dir securely without following symlinks: {e}"
        ))
    })?;
    let dir_file = File::from(fd);
    let meta = dir_file
        .metadata()
        .map_err(|e| KernelError::Storage(format!("failed fstat on sessions dir: {e}")))?;
    if !meta.is_dir() {
        return Err(KernelError::PrivilegeViolation(
            "sessions path is not a directory".to_owned(),
        ));
    }
    if meta.uid() != expected_uid {
        return Err(KernelError::PrivilegeViolation(
            "sessions directory is not owned by the current UID".to_owned(),
        ));
    }
    if (meta.permissions().mode() & 0o7777) != 0o700 {
        // Tighten own-UID directory and clear any special mode bits via fchmod on the open dirfd.
        dir_file
            .set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(|e| {
                KernelError::Storage(format!("failed tightening sessions dir mode: {e}"))
            })?;
        let tightened = dir_file
            .metadata()
            .map_err(|e| KernelError::Storage(format!("failed re-stating sessions dir: {e}")))?;
        if !is_secure_dir_metadata(&tightened, expected_uid) {
            return Err(KernelError::PrivilegeViolation(
                "sessions directory permissions could not be tightened to 0700".to_owned(),
            ));
        }
    }
    Ok(dir_file)
}

#[cfg(unix)]
fn read_verified_record_in_dir(
    dir_file: &File,
    pid: u32,
    expected_uid: u32,
) -> Option<(PidSessionRecord, SessionId)> {
    use rustix::fs::{Mode, OFlags};

    let file_name = format!("{pid}.session");
    let fd = rustix::fs::openat(
        dir_file,
        &file_name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let file = File::from(fd);
    let meta = file.metadata().ok()?;
    if !is_secure_file_metadata(&meta, expected_uid) || meta.len() > MAX_SESSION_FILE_BYTES {
        return None;
    }
    parse_record_from_file(file, pid)
}

#[cfg(unix)]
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
pub(crate) fn read_pid_session_file_with_start(
    mem_home: &Path,
    pid: u32,
    expected_start: &ProcessStartToken,
) -> Option<SessionId> {
    if pid == 0 || expected_start.as_str().trim().is_empty() {
        return None;
    }
    #[cfg(unix)]
    {
        let uid = current_uid();
        let dir_file = open_sessions_dir_for_read(mem_home, uid)?;
        let (record, session_id) = read_verified_record_in_dir(&dir_file, pid, uid)?;
        if record.process_start != expected_start.as_str() {
            return None;
        }
        Some(session_id)
    }
    #[cfg(not(unix))]
    {
        let _ = mem_home;
        None
    }
}

/// Read `$MEM_HOME/sessions/<pid>.session` fallback file, verifying live process identity
/// (`CLI-05`, `OPEN-06`, `RT-42`, ADR-0008).
pub(crate) fn read_pid_session_file(mem_home: &Path, pid: u32) -> Option<SessionId> {
    let live_start = process_start_token(pid)?;
    read_pid_session_file_with_start(mem_home, pid, &live_start)
}

#[cfg(unix)]
fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// Atomically write `$MEM_HOME/sessions/<pid>.session` with mode `0600` inside a `0700` directory
/// (`CLI-05`, `OPEN-06`, `RT-42`).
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

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        use rustix::fs::{AtFlags, Mode, OFlags};

        let uid = current_uid();
        let dir_file = ensure_sessions_dir_for_write(mem_home, uid)?;

        let start_token = process_start_token(pid).ok_or_else(|| {
            KernelError::Storage(format!(
                "failed probing live process start token for pid {pid}"
            ))
        })?;

        // Fast path: skip atomic rewrite only when an already-valid, securely permissioned file
        // matches the live `(pid, process_start, session_id)` tuple (`CLI-05`).
        if let Some((record, existing_sid)) = read_verified_record_in_dir(&dir_file, pid, uid)
            && record.pid == pid
            && existing_sid == *session_id
            && record.process_start == start_token.as_str()
        {
            return Ok(());
        }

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
        let final_name = format!("{pid}.session");

        let fd = rustix::fs::openat(
            &dir_file,
            &tmp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|e| KernelError::Storage(format!("failed creating session temp file: {e}")))?;
        let mut file = File::from(fd);

        let write_result = file
            .set_permissions(fs::Permissions::from_mode(0o600))
            .and_then(|()| file.write_all(&payload))
            .and_then(|()| file.flush())
            .and_then(|()| file.sync_data());
        if let Err(e) = write_result {
            drop(file);
            let _ = rustix::fs::unlinkat(&dir_file, &tmp_name, AtFlags::empty());
            return Err(KernelError::Storage(format!(
                "failed writing session temp file: {e}"
            )));
        }
        drop(file);

        if let Err(e) = rustix::fs::renameat(&dir_file, &tmp_name, &dir_file, &final_name) {
            let _ = rustix::fs::unlinkat(&dir_file, &tmp_name, AtFlags::empty());
            return Err(KernelError::Storage(format!(
                "failed committing session file: {e}"
            )));
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let _ = (mem_home, session_id);
        Err(KernelError::Storage(
            "PID session map is only supported on Unix".to_owned(),
        ))
    }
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

        // Zombie ('Z') and dead ('X') processes must be rejected even with a valid starttime.
        let zombie =
            "1234 (mem) Z 1 1234 1234 0 -1 4194304 10 0 0 0 5 2 0 0 20 0 1 0 987654321 1000 50";
        assert_eq!(parse_linux_proc_stat_starttime(zombie), None);
        let dead =
            "1234 (mem) X 1 1234 1234 0 -1 4194304 10 0 0 0 5 2 0 0 20 0 1 0 987654321 1000 50";
        assert_eq!(parse_linux_proc_stat_starttime(dead), None);

        // macOS/BSD `ps -o stat=,lstart=` parser rejects zombie/dead states and keeps only `lstart`.
        assert_eq!(
            parse_ps_stat_and_lstart("Rs+  Thu Dec 17 13:22:25 2026\n"),
            Some(ProcessStartToken("Thu Dec 17 13:22:25 2026".to_owned()))
        );
        assert_eq!(
            parse_ps_stat_and_lstart("Z+   Thu Dec 17 13:22:25 2026\n"),
            None
        );
        assert_eq!(
            parse_ps_stat_and_lstart("Z    Thu Dec 17 13:22:25 2026\n"),
            None
        );
        assert_eq!(parse_ps_stat_and_lstart("S+  \n"), None);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinks_permissive_modes_and_preserves_skip_rewrite_fast_path() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

        let dir = TempDir::new().unwrap();
        let pid = std::process::id();
        let sid = SessionId::parse("sess_hardened").unwrap();
        let sid2 = SessionId::parse("sess_hardened_2").unwrap();

        // 1. Symlinked `<pid>.session` pointing at a valid 0600 JSON file must be rejected on read.
        write_pid_session_file(dir.path(), pid, &sid).unwrap();
        let sessions_dir = dir.path().join("sessions");
        let session_path = sessions_dir.join(format!("{pid}.session"));
        let valid_json = fs::read_to_string(&session_path).unwrap();

        let decoy_target = dir.path().join("decoy.json");
        fs::write(&decoy_target, &valid_json).unwrap();
        fs::set_permissions(&decoy_target, fs::Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(&session_path).unwrap();
        symlink(&decoy_target, &session_path).unwrap();
        assert_eq!(
            read_pid_session_file(dir.path(), pid),
            None,
            "symlinked <pid>.session must fail closed"
        );

        // Writer replaces the symlink atomically with a regular 0600 file without modifying decoy.
        write_pid_session_file(dir.path(), pid, &sid2).unwrap();
        assert!(
            !fs::symlink_metadata(&session_path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(&decoy_target).unwrap(), valid_json);
        assert_eq!(read_pid_session_file(dir.path(), pid), Some(sid2.clone()));

        // 2. Skip-rewrite fast path: rewriting same (pid, sid2) keeps the same inode.
        let ino_before = fs::symlink_metadata(&session_path).unwrap().ino();
        write_pid_session_file(dir.path(), pid, &sid2).unwrap();
        let ino_after = fs::symlink_metadata(&session_path).unwrap().ino();
        assert_eq!(
            ino_before, ino_after,
            "identical valid (pid, session_id) must skip atomic rewrite"
        );

        // 3. Permissive file modes (0644, 0640, 0604) must be rejected on read,
        //    and writer must NOT skip rewriting an insecure file.
        for bad_mode in [0o644, 0o640, 0o604] {
            fs::set_permissions(&session_path, fs::Permissions::from_mode(bad_mode)).unwrap();
            assert_eq!(
                read_pid_session_file(dir.path(), pid),
                None,
                "file mode {bad_mode:o} must fail closed"
            );
        }
        write_pid_session_file(dir.path(), pid, &sid2).unwrap();
        let repaired_mode = fs::symlink_metadata(&session_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(repaired_mode, 0o600);
        assert_eq!(read_pid_session_file(dir.path(), pid), Some(sid2.clone()));

        // 4. Directory with mode 0755 must be rejected on read; writer tightens own-UID dir to 0700.
        fs::set_permissions(&sessions_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            read_pid_session_file(dir.path(), pid),
            None,
            "sessions dir mode 0755 must fail closed on read"
        );
        write_pid_session_file(dir.path(), pid, &sid).unwrap();
        let tightened_dir_mode = fs::symlink_metadata(&sessions_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(tightened_dir_mode, 0o700);
        assert_eq!(read_pid_session_file(dir.path(), pid), Some(sid.clone()));

        // 5. Symlinked `$MEM_HOME/sessions` directory must be rejected on BOTH read AND write.
        let sym_home = TempDir::new().unwrap();
        let real_sessions = dir.path().join("real_sessions");
        fs::create_dir_all(&real_sessions).unwrap();
        fs::set_permissions(&real_sessions, fs::Permissions::from_mode(0o700)).unwrap();
        let real_file = real_sessions.join(format!("{pid}.session"));
        fs::write(&real_file, &valid_json).unwrap();
        fs::set_permissions(&real_file, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&real_sessions, sym_home.path().join("sessions")).unwrap();

        assert_eq!(
            read_pid_session_file(sym_home.path(), pid),
            None,
            "symlinked sessions dir must fail closed on read"
        );
        assert!(
            write_pid_session_file(sym_home.path(), pid, &sid2).is_err(),
            "symlinked sessions dir must fail closed on write"
        );
        // Target directory must remain untouched by rejected write.
        assert_eq!(fs::read_to_string(&real_file).unwrap(), valid_json);

        // 6. Regular file at `$MEM_HOME/sessions` must be rejected on BOTH read AND write.
        let file_home = TempDir::new().unwrap();
        fs::write(file_home.path().join("sessions"), "not a dir").unwrap();
        assert_eq!(read_pid_session_file(file_home.path(), pid), None);
        assert!(write_pid_session_file(file_home.path(), pid, &sid).is_err());

        // 7. Foreign-owned directory or session file must be rejected on BOTH read AND write.
        let foreign_uid = current_uid().wrapping_add(1);
        assert!(
            open_sessions_dir_for_read(dir.path(), foreign_uid).is_none(),
            "foreign-owned sessions dir must fail closed on read"
        );
        assert!(
            matches!(
                ensure_sessions_dir_for_write(dir.path(), foreign_uid),
                Err(KernelError::PrivilegeViolation(_))
            ),
            "foreign-owned sessions dir must fail closed on write"
        );
        let own_dir = open_sessions_dir_for_read(dir.path(), current_uid()).unwrap();
        assert!(
            read_verified_record_in_dir(&own_dir, pid, foreign_uid).is_none(),
            "foreign-owned <pid>.session must fail closed on read"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_rewrites_stale_process_start_and_fails_on_dead_pid_even_with_matching_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let pid = std::process::id();
        let sid = SessionId::parse("sess_resumed").unwrap();

        // Establish the 0700 sessions dir and capture the live process start token.
        write_pid_session_file(dir.path(), pid, &sid).unwrap();
        let live_token = process_start_token(pid).expect("current pid must have a live token");
        let sessions_dir = dir.path().join("sessions");
        let session_path = sessions_dir.join(format!("{pid}.session"));

        // Simulate PID reuse on a resumed session: valid 0600 file with same pid & session_id
        // but a stale process_start token.
        let stale_json = serde_json::json!({
            "pid": pid,
            "process_start": "Thu Jan  1 00:00:00 1970",
            "session_id": sid.as_str(),
        });
        fs::write(&session_path, stale_json.to_string()).unwrap();
        fs::set_permissions(&session_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_pid_session_file(dir.path(), pid), None);

        // Writer MUST NOT skip the rewrite when process_start is stale.
        write_pid_session_file(dir.path(), pid, &sid).unwrap();
        let rewritten: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&session_path).unwrap()).unwrap();
        assert_eq!(rewritten["process_start"], live_token.as_str());
        assert_eq!(read_pid_session_file(dir.path(), pid), Some(sid.clone()));

        // Dead/unknown PID MUST fail even if a matching valid 0600 file already exists on disk.
        let dead_pid = u32::MAX;
        assert_eq!(process_start_token(dead_pid), None);
        let dead_path = sessions_dir.join(format!("{dead_pid}.session"));
        let dead_json = serde_json::json!({
            "pid": dead_pid,
            "process_start": "Thu Jan  1 00:00:00 1970",
            "session_id": sid.as_str(),
        });
        fs::write(&dead_path, dead_json.to_string()).unwrap();
        fs::set_permissions(&dead_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            write_pid_session_file(dir.path(), dead_pid, &sid).is_err(),
            "dead pid write must fail even when a matching file exists"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_special_mode_bits_on_sessions_dir_and_file_and_clears_them_on_write() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let pid = std::process::id();
        let sid = SessionId::parse("sess_special_bits").unwrap();

        write_pid_session_file(dir.path(), pid, &sid).unwrap();
        let sessions_dir = dir.path().join("sessions");
        let session_path = sessions_dir.join(format!("{pid}.session"));

        // 1. Sticky bit on sessions dir (01700) must fail closed on read and be cleared on write.
        fs::set_permissions(&sessions_dir, fs::Permissions::from_mode(0o1700)).unwrap();
        assert_eq!(
            fs::symlink_metadata(&sessions_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o1700
        );
        assert_eq!(
            read_pid_session_file(dir.path(), pid),
            None,
            "sessions dir mode 01700 must fail closed on read"
        );
        write_pid_session_file(dir.path(), pid, &sid).unwrap();
        assert_eq!(
            fs::symlink_metadata(&sessions_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o700,
            "writer must clear special mode bits on sessions dir to exact 0700"
        );
        assert_eq!(read_pid_session_file(dir.path(), pid), Some(sid.clone()));

        // 2. Special bit on session file (01600) must fail closed on read and be replaced on write.
        if fs::set_permissions(&session_path, fs::Permissions::from_mode(0o1600)).is_ok()
            && (fs::symlink_metadata(&session_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777)
                == 0o1600
        {
            assert_eq!(
                read_pid_session_file(dir.path(), pid),
                None,
                "session file mode 01600 must fail closed on read"
            );
            write_pid_session_file(dir.path(), pid, &sid).unwrap();
            assert_eq!(
                fs::symlink_metadata(&session_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777,
                0o600,
                "writer must clear special mode bits on session file to exact 0600"
            );
            assert_eq!(read_pid_session_file(dir.path(), pid), Some(sid));
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_unreaped_zombie_child_process_in_start_token_probe() {
        use std::process::Command;
        use std::time::{Duration, Instant};

        let dir = TempDir::new().unwrap();
        let sid = SessionId::parse("sess_zombie_guard").unwrap();

        let mut child = Command::new("true")
            .spawn()
            .expect("`true` binary must spawn for zombie test");
        let child_pid = child.id();

        // Wait until the exited child enters zombie state (`Z`) WITHOUT reaping it via `try_wait`.
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut saw_zombie = false;
        while Instant::now() < deadline {
            if let Ok(out) = Command::new("ps")
                .args(["-o", "stat=", "-p", &child_pid.to_string()])
                .env("LC_ALL", "C")
                .output()
                && out.status.success()
                && String::from_utf8_lossy(&out.stdout).trim().starts_with('Z')
            {
                saw_zombie = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            saw_zombie,
            "exited unreaped child pid {child_pid} did not enter zombie state within 2s"
        );

        let token = process_start_token(child_pid);
        let write_res = write_pid_session_file(dir.path(), child_pid, &sid);
        let _ = child.wait();

        assert_eq!(token, None, "zombie child must not produce a start token");
        assert!(
            write_res.is_err(),
            "writer must reject zombie child PID without creating a session map"
        );
        assert!(
            !dir.path()
                .join("sessions")
                .join(format!("{child_pid}.session"))
                .exists()
        );
    }
}
