//! `$MEM_HOME` resolution and the `$MEM_HOME/sessions/<pid>.session` launch-adapter glue (`OPEN-06`, ADR-0008).
//!
//! The harness PID → Session ID map is a Claude-Code-style launch concern, so it lives at the
//! `cz-cli` edge rather than in `cz-core`; `cz-mcp` receives it only as an injected resolver closure.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use cz_core::{BrandConfig, Entropy, KernelError, OsEntropy, SessionId};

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

/// Read `$MEM_HOME/sessions/<pid>.session` fallback file (`OPEN-06`, ADR-0008).
#[allow(clippy::disallowed_methods)]
pub(crate) fn read_pid_session_file(mem_home: &Path, pid: u32) -> Option<SessionId> {
    let path = mem_home.join("sessions").join(format!("{pid}.session"));
    let content = fs::read_to_string(path).ok()?;
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return None;
    }
    SessionId::parse(trimmed).ok()
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// Atomically write `$MEM_HOME/sessions/<pid>.session` with mode `0600` inside a `0700` directory (`OPEN-06`).
#[allow(clippy::disallowed_methods)]
pub(crate) fn write_pid_session_file(
    mem_home: &Path,
    pid: u32,
    session_id: &SessionId,
) -> Result<(), KernelError> {
    let dir = mem_home.join("sessions");
    fs::create_dir_all(&dir)
        .map_err(|e| KernelError::Storage(format!("failed creating sessions dir: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }

    let mut rand_bytes = [0u8; 8];
    OsEntropy::new().fill(&mut rand_bytes);
    let tmp_name = format!(
        ".{pid}.session.tmp.{}.{}",
        std::process::id(),
        hex_lower(&rand_bytes)
    );
    let tmp_path = dir.join(tmp_name);
    let final_path = dir.join(format!("{pid}.session"));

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
        .write_all(session_id.as_str().as_bytes())
        .and_then(|()| file.flush())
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
        let sid1 = SessionId::parse("sess_pid_1").unwrap();
        let sid2 = SessionId::parse("sess_pid_2").unwrap();
        assert_eq!(read_pid_session_file(dir.path(), 12345), None);
        write_pid_session_file(dir.path(), 12345, &sid1).unwrap();
        assert_eq!(read_pid_session_file(dir.path(), 12345), Some(sid1));

        // Overwriting atomically replaces with the new session ID.
        write_pid_session_file(dir.path(), 12345, &sid2).unwrap();
        assert_eq!(read_pid_session_file(dir.path(), 12345), Some(sid2));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(dir.path().join("sessions"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let file_mode = fs::metadata(dir.path().join("sessions/12345.session"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }
    }
}
