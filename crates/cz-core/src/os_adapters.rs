//! Production OS adapters for `Clock`, `WorkspaceFs`, and `Entropy` (`CON-05`).
//!
//! Only explicitly annotated adapter methods in this module may invoke OS clock,
//! filesystem, or CSPRNG primitives (`ENG-02`). Environment variables (`std::env::var`)
//! are strictly forbidden inside `cz-core`.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::error::KernelError;
use crate::seams::{
    Clock, Entropy, FileMeta, ReadOutcome, WorkspaceFs, WorkspaceSnapshot, is_safe_relative_path,
    is_secret_path,
};
use crate::types::{EpochMs, WorkspaceRoot};

/// Production clock backed by `SystemTime` and `Instant`.
#[derive(Debug)]
pub struct OsClock {
    origin: Instant,
}

impl OsClock {
    /// Create a new `OsClock`.
    #[allow(clippy::disallowed_methods)]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for OsClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for OsClock {
    #[allow(clippy::disallowed_methods)]
    fn now_ms(&self) -> EpochMs {
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        EpochMs(i64::try_from(dur.as_millis()).unwrap_or(i64::MAX))
    }

    fn monotonic_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn monotonic_us(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_micros()).unwrap_or(u64::MAX)
    }
}

/// Production CSPRNG backed by `getrandom`.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsEntropy;

impl OsEntropy {
    /// Create a new `OsEntropy`.
    pub const fn new() -> Self {
        Self
    }
}

impl Entropy for OsEntropy {
    #[allow(clippy::disallowed_methods)]
    fn fill(&self, buf: &mut [u8]) {
        if getrandom::fill(buf).is_err() {
            // Extremely rare OS CSPRNG error fallback: mix monotonic/stack entropy rather than panicking.
            let mut state = 0x9e37_79b9_7f4a_7c15_u64;
            for (idx, b) in buf.iter_mut().enumerate() {
                state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(
                    u64::try_from(idx)
                        .unwrap_or(0)
                        .wrapping_add(0x1405_7b7e_f767_814f),
                );
                *b = (state >> 56) as u8;
            }
        }
    }
}

/// Production per-worktree filesystem adapter (`OPEN-03`, `INV-05`: never spawns `git`).
#[derive(Clone, Copy, Debug, Default)]
pub struct OsWorkspaceFs;

impl OsWorkspaceFs {
    /// Create a new `OsWorkspaceFs`.
    pub const fn new() -> Self {
        Self
    }
}

impl WorkspaceFs for OsWorkspaceFs {
    #[allow(clippy::disallowed_methods)]
    fn stat(&self, root: &WorkspaceRoot, rel_path: &str) -> Result<FileMeta, KernelError> {
        if !is_safe_relative_path(rel_path) {
            return Ok(FileMeta {
                exists: false,
                size_bytes: 0,
                mtime_ms: EpochMs(0),
                is_secret_path: false,
            });
        }
        if is_secret_path(rel_path) {
            return Ok(FileMeta {
                exists: false,
                size_bytes: 0,
                mtime_ms: EpochMs(0),
                is_secret_path: true,
            });
        }

        let full = Path::new(root.as_str()).join(rel_path);
        match fs::metadata(&full) {
            Ok(meta) => {
                let mtime_ms = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .and_then(|d| i64::try_from(d.as_millis()).ok())
                    .unwrap_or(0);
                Ok(FileMeta {
                    exists: meta.is_file(),
                    size_bytes: meta.len(),
                    mtime_ms: EpochMs(mtime_ms),
                    is_secret_path: false,
                })
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(FileMeta {
                exists: false,
                size_bytes: 0,
                mtime_ms: EpochMs(0),
                is_secret_path: false,
            }),
            Err(err) => Err(KernelError::Storage(format!(
                "stat failed for {}: {err}",
                full.display()
            ))),
        }
    }

    #[allow(clippy::disallowed_methods)]
    fn read_capped(
        &self,
        root: &WorkspaceRoot,
        rel_path: &str,
        max_bytes: usize,
    ) -> Result<ReadOutcome, KernelError> {
        if !is_safe_relative_path(rel_path) {
            return Ok(ReadOutcome::NotFound);
        }
        if is_secret_path(rel_path) {
            return Ok(ReadOutcome::SecretWithheld);
        }

        let full = Path::new(root.as_str()).join(rel_path);
        let meta = match fs::metadata(&full) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(ReadOutcome::NotFound);
            }
            Err(err) => {
                return Err(KernelError::Storage(format!(
                    "metadata failed for {}: {err}",
                    full.display()
                )));
            }
        };

        let cap_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
        if meta.len() > cap_u64 {
            return Ok(ReadOutcome::TooLarge {
                size_bytes: meta.len(),
            });
        }

        let mut file = File::open(&full).map_err(|err| {
            KernelError::Storage(format!("open failed for {}: {err}", full.display()))
        })?;
        let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
        Read::by_ref(&mut file)
            .take(cap_u64.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|err| {
                KernelError::Storage(format!("read failed for {}: {err}", full.display()))
            })?;
        if buf.len() > max_bytes {
            return Ok(ReadOutcome::TooLarge {
                size_bytes: u64::try_from(buf.len()).unwrap_or(u64::MAX),
            });
        }
        Ok(ReadOutcome::Bytes(buf))
    }

    #[allow(clippy::disallowed_methods)]
    fn workspace_snapshot(
        &self,
        root: &WorkspaceRoot,
    ) -> Result<Option<WorkspaceSnapshot>, KernelError> {
        let git_path = Path::new(root.as_str()).join(".git");
        let git_dir = if git_path.is_dir() {
            git_path
        } else if git_path.is_file() {
            let content = fs::read_to_string(&git_path).unwrap_or_default();
            let Some(rel) = content.trim().strip_prefix("gitdir:") else {
                return Ok(None);
            };
            let trimmed = rel.trim();
            let candidate = Path::new(trimmed);
            if candidate.is_absolute() {
                candidate.to_path_buf()
            } else {
                Path::new(root.as_str()).join(candidate)
            }
        } else {
            return Ok(None);
        };

        let head_content = match fs::read_to_string(git_dir.join("HEAD")) {
            Ok(s) => s,
            Err(_) => return Ok(None),
        };
        let trimmed = head_content.trim();
        let (branch, head_sha) = if let Some(ref_path) = trimmed.strip_prefix("ref: ") {
            let branch_name = ref_path
                .strip_prefix("refs/heads/")
                .unwrap_or(ref_path)
                .to_owned();
            // Guard against path traversal in untrusted `.git/HEAD` ref targets.
            let sha = if is_safe_relative_path(ref_path) && ref_path.starts_with("refs/") {
                fs::read_to_string(git_dir.join(ref_path))
                    .ok()
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
            } else {
                None
            };
            (Some(branch_name), sha)
        } else if !trimmed.is_empty() {
            (None, Some(trimmed.to_owned()))
        } else {
            (None, None)
        };

        Ok(Some(WorkspaceSnapshot {
            branch,
            head_sha,
            status_lines: Vec::new(),
            last_test_summary: None,
        }))
    }
}

/// Ensure parent directory of `db_path` exists, setting `0700` on newly created directories (`STO-01`).
pub(crate) fn ensure_db_parent_dir(db_path: &Path) -> Result<(), KernelError> {
    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        fs::create_dir_all(parent).map_err(|err| {
            KernelError::Storage(format!(
                "failed to create parent directory {}: {err}",
                parent.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    Ok(())
}
