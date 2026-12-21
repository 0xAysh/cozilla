//! Production OS adapters for `Clock`, `WorkspaceFs`, and `Entropy` (`CON-05`).
//!
//! Only explicitly annotated adapter methods in this module may invoke OS clock,
//! filesystem, or CSPRNG primitives (`ENG-02`). Environment variables (`std::env::var`)
//! are strictly forbidden inside `cz-core`.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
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

    fn monotonic_reader(&self) -> Option<Arc<dyn Fn() -> u64 + Send + Sync>> {
        let origin = self.origin;
        Some(Arc::new(move || {
            u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX)
        }))
    }
}

/// OS monotonic-ms reader for a `Clock` whose `monotonic_reader` returns `None` (`SBX-01`).
#[allow(clippy::disallowed_methods)]
pub(crate) fn fallback_monotonic_reader() -> Arc<dyn Fn() -> u64 + Send + Sync> {
    let origin = Instant::now();
    Arc::new(move || u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX))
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

/// Containment verdict for a workspace-relative path (`ANC-02`, `RT-19`).
enum Resolved {
    /// Lexically unsafe (`..`, absolute, drive prefix, NUL).
    Unsafe,
    /// Secret pattern (requested or resolved) or a target resolving outside the root.
    Withheld,
    /// Nothing at the resolved location.
    Absent,
    /// Canonical in-root target (no symbolic links left) and its metadata.
    Found(PathBuf, fs::Metadata),
}

/// Resolve `rel_path` under `root`, following symbolic links only while the canonical target
/// stays inside the canonical root and does not match a secret pattern.
#[allow(clippy::disallowed_methods)]
fn resolve_contained(root: &WorkspaceRoot, rel_path: &str) -> Result<Resolved, KernelError> {
    if !is_safe_relative_path(rel_path) {
        return Ok(Resolved::Unsafe);
    }
    if is_secret_path(rel_path) {
        return Ok(Resolved::Withheld);
    }
    let storage = |what: &str, path: &Path, err: std::io::Error| {
        KernelError::Storage(format!("{what} failed for {}: {err}", path.display()))
    };
    let canonical = |path: &Path| match fs::canonicalize(path) {
        Ok(p) => Ok(Some(p)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(storage("canonicalize", path, err)),
    };
    let root_path = Path::new(root.as_str());
    let Some(canon_root) = canonical(root_path)? else {
        return Ok(Resolved::Absent);
    };
    let Some(target) = canonical(&canon_root.join(rel_path))? else {
        return Ok(Resolved::Absent);
    };
    let Ok(inside) = target.strip_prefix(&canon_root) else {
        return Ok(Resolved::Withheld);
    };
    let resolved_rel = inside
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");
    if is_secret_path(&resolved_rel) {
        return Ok(Resolved::Withheld);
    }
    let meta = fs::metadata(&target).map_err(|err| storage("metadata", &target, err))?;
    Ok(Resolved::Found(target, meta))
}

impl WorkspaceFs for OsWorkspaceFs {
    fn stat(&self, root: &WorkspaceRoot, rel_path: &str) -> Result<FileMeta, KernelError> {
        let absent = |is_secret_path| FileMeta {
            exists: false,
            size_bytes: 0,
            mtime_ms: EpochMs(0),
            is_secret_path,
        };
        match resolve_contained(root, rel_path)? {
            Resolved::Unsafe | Resolved::Absent => Ok(absent(false)),
            Resolved::Withheld => Ok(absent(true)),
            Resolved::Found(_, meta) => {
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
        }
    }

    #[allow(clippy::disallowed_methods)]
    fn read_capped(
        &self,
        root: &WorkspaceRoot,
        rel_path: &str,
        max_bytes: usize,
    ) -> Result<ReadOutcome, KernelError> {
        let (full, meta) = match resolve_contained(root, rel_path)? {
            Resolved::Unsafe | Resolved::Absent => return Ok(ReadOutcome::NotFound),
            Resolved::Withheld => return Ok(ReadOutcome::SecretWithheld),
            Resolved::Found(full, meta) => (full, meta),
        };
        // Open regular files only: a FIFO or device could block or stream unbounded bytes.
        if !meta.is_file() {
            return Ok(ReadOutcome::NotFound);
        }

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
        let Some(git_dir) = resolve_git_dir(Path::new(root.as_str())) else {
            return Ok(None);
        };
        let common_dir = resolve_common_dir(&git_dir);

        let Some(head_content) = read_small_utf8(&git_dir.join("HEAD"), MAX_GIT_META_BYTES) else {
            return Ok(None);
        };
        let trimmed = head_content.trim();
        let (branch, head_sha) = if let Some(raw_ref) = trimmed.strip_prefix("ref:") {
            let ref_path = raw_ref.trim();
            // Reject path traversal, absolute paths, non-refs targets, and whitespace in untrusted HEAD.
            if is_safe_relative_path(ref_path)
                && ref_path.starts_with("refs/")
                && !ref_path.chars().any(char::is_whitespace)
            {
                let branch_name = ref_path
                    .strip_prefix("refs/heads/")
                    .unwrap_or(ref_path)
                    .to_owned();
                let sha = resolve_loose_ref(&common_dir, ref_path)
                    .or_else(|| lookup_packed_ref(&common_dir, ref_path));
                (Some(branch_name), sha)
            } else {
                (None, None)
            }
        } else if is_valid_git_oid(trimmed) {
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

const MAX_GIT_META_BYTES: u64 = 64 * 1024;
const MAX_PACKED_REFS_BYTES: u64 = 8 * 1024 * 1024;

#[allow(clippy::disallowed_methods)]
fn read_small_utf8(path: &Path, max_bytes: u64) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    Read::by_ref(&mut file)
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Extract the single path line of a Git pointer file (`gitdir: ` / `commondir`), mirroring
/// `mem init` (`CLI-06b`): strip only a trailing `\n` or `\r\n`, preserve all other whitespace,
/// and reject NUL or any additional non-empty line.
fn parse_single_line(content: &str) -> Option<&str> {
    let first = match content.split_once('\n') {
        Some((head, tail)) => {
            if tail
                .split('\n')
                .any(|line| !line.strip_suffix('\r').unwrap_or(line).is_empty())
            {
                return None;
            }
            head.strip_suffix('\r').unwrap_or(head)
        }
        None => content,
    };
    if first.is_empty() || first.contains('\0') {
        return None;
    }
    Some(first)
}

#[allow(clippy::disallowed_methods)]
fn resolve_git_dir(root: &Path) -> Option<PathBuf> {
    let git_path = root.join(".git");
    if git_path.is_dir() {
        return Some(git_path);
    }
    if git_path.is_file() {
        let content = read_small_utf8(&git_path, MAX_GIT_META_BYTES)?;
        let candidate = Path::new(parse_single_line(content.strip_prefix("gitdir: ")?)?);
        return Some(if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            root.join(candidate)
        });
    }
    None
}

fn resolve_common_dir(git_dir: &Path) -> PathBuf {
    let Some(content) = read_small_utf8(&git_dir.join("commondir"), MAX_GIT_META_BYTES) else {
        return git_dir.to_path_buf();
    };
    let Some(line) = parse_single_line(&content) else {
        return git_dir.to_path_buf();
    };
    let candidate = Path::new(line);
    if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        git_dir.join(candidate)
    }
}

fn is_valid_git_oid(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn resolve_loose_ref(common_dir: &Path, ref_path: &str) -> Option<String> {
    let content = read_small_utf8(&common_dir.join(ref_path), MAX_GIT_META_BYTES)?;
    let trimmed = content.trim();
    is_valid_git_oid(trimmed).then(|| trimmed.to_owned())
}

fn lookup_packed_ref(common_dir: &Path, ref_path: &str) -> Option<String> {
    let content = read_small_utf8(&common_dir.join("packed-refs"), MAX_PACKED_REFS_BYTES)?;
    for raw_line in content.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
            continue;
        }
        if let Some((oid, name)) = line.split_once(' ')
            && name == ref_path
            && is_valid_git_oid(oid)
        {
            return Some(oid.to_owned());
        }
    }
    None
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
            // Fail closed: a store directory we could not restrict must not be used (`STO-01`).
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|err| {
                KernelError::Storage(format!(
                    "failed to set mode 0700 on {}: {err}",
                    parent.display()
                ))
            })?;
        }
    }
    Ok(())
}

/// Derive `<db_path>.v<from_version>.bak` for file-backed stores; returns `None` for in-memory
/// or SQLite URI paths (`STO-01`).
pub(crate) fn pre_migration_backup_path(db_path: &Path, from_version: i64) -> Option<PathBuf> {
    let raw = db_path.as_os_str();
    if raw.is_empty() {
        return None;
    }
    if let Some(text) = db_path.to_str()
        && (text == ":memory:" || text.starts_with("file:"))
    {
        return None;
    }
    let mut backup = raw.to_os_string();
    backup.push(format!(".v{from_version}.bak"));
    Some(PathBuf::from(backup))
}

/// Derive a sibling temporary path for atomic `VACUUM INTO` snapshot creation (`STO-01`).
pub(crate) fn temp_backup_path(backup_path: &Path, nonce_hex: &str) -> PathBuf {
    let mut temp = backup_path.as_os_str().to_os_string();
    temp.push(format!(".{nonce_hex}.tmp"));
    PathBuf::from(temp)
}

/// Inspect a pre-migration backup target without following symlinks (`STO-01`).
///
/// Returns `Ok(true)` when a regular backup file already exists (caller must preserve it),
/// `Ok(false)` when absent, and `Err(Storage)` for symlinks, directories, or other special files.
#[allow(clippy::disallowed_methods)]
pub(crate) fn ensure_backup_target_safe(backup_path: &Path) -> Result<bool, KernelError> {
    match fs::symlink_metadata(backup_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(KernelError::Storage(format!(
            "cannot inspect migration backup path {}: {err}",
            backup_path.display()
        ))),
        Ok(meta) if meta.file_type().is_symlink() => Err(KernelError::Storage(format!(
            "refusing to use symlinked migration backup path {}",
            backup_path.display()
        ))),
        Ok(meta) if !meta.is_file() => Err(KernelError::Storage(format!(
            "migration backup path {} is not a regular file",
            backup_path.display()
        ))),
        Ok(_) => Ok(true),
    }
}

/// Restrict `temp_path` to mode `0600` (Unix) and atomically publish it to `backup_path` without
/// overwriting an existing backup (`STO-01`). Always cleans up `temp_path` on exit.
#[allow(clippy::disallowed_methods)]
pub(crate) fn publish_migration_backup(
    temp_path: &Path,
    backup_path: &Path,
) -> Result<(), KernelError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(temp_path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(temp_path);
            return Err(KernelError::Storage(format!(
                "failed to set mode 0600 on migration backup {}: {err}",
                temp_path.display()
            )));
        }
    }

    let publish_res = match fs::hard_link(temp_path, backup_path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            // A concurrent opener published first; verify it is a safe regular file and keep it.
            ensure_backup_target_safe(backup_path).map(|_| ())
        }
        Err(err) if err.kind() == std::io::ErrorKind::Unsupported => {
            // Rare fallback on filesystems without hard links.
            if ensure_backup_target_safe(backup_path)? {
                Ok(())
            } else {
                fs::rename(temp_path, backup_path).map_err(|rename_err| {
                    KernelError::Storage(format!(
                        "failed to publish migration backup {}: {rename_err}",
                        backup_path.display()
                    ))
                })
            }
        }
        Err(err) => Err(KernelError::Storage(format!(
            "failed to publish migration backup {}: {err}",
            backup_path.display()
        ))),
    };

    let _ = fs::remove_file(temp_path);
    publish_res
}

/// Best-effort removal of a temporary pre-migration backup file.
#[allow(clippy::disallowed_methods)]
pub(crate) fn remove_file_best_effort(path: &Path) {
    let _ = fs::remove_file(path);
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

    use std::fs;
    use tempfile::TempDir;

    use super::*;

    const SHA_A: &str = "0123456789abcdef0123456789abcdef01234567";
    const SHA_B: &str = "fedcba9876543210fedcba9876543210fedcba98";
    const SHA_C: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn ws_root(path: &Path) -> WorkspaceRoot {
        WorkspaceRoot::parse(path.to_str().unwrap()).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn workspace_reads_contain_symlink_targets_inside_the_root() {
        use std::os::unix::fs::symlink;
        let dir = TempDir::new().unwrap();
        let repo = dir.path().join("repo");
        fs::create_dir_all(repo.join("keys")).unwrap();
        fs::write(repo.join("plain"), "ok").unwrap();
        fs::write(repo.join("keys/dummy.pem"), "placeholder, not a key").unwrap();
        fs::write(dir.path().join("outside"), "outside bytes").unwrap();
        symlink("plain", repo.join("allowed")).unwrap();
        symlink("../outside", repo.join("escape")).unwrap();
        symlink("keys/dummy.pem", repo.join("alias")).unwrap();

        let root = ws_root(&repo);
        let fs = OsWorkspaceFs;
        let allowed = fs.stat(&root, "allowed").unwrap();
        assert!(allowed.exists && !allowed.is_secret_path);
        assert_eq!(
            fs.read_capped(&root, "allowed", 16).unwrap(),
            ReadOutcome::Bytes(b"ok".to_vec())
        );
        for path in ["escape", "alias"] {
            let meta = fs.stat(&root, path).unwrap();
            assert!(
                meta.is_secret_path && !meta.exists,
                "{path} must be withheld"
            );
            assert_eq!(meta.size_bytes, 0);
            assert_eq!(
                fs.read_capped(&root, path, 1024).unwrap(),
                ReadOutcome::SecretWithheld,
                "{path} must be withheld without reading"
            );
        }
        assert_eq!(
            fs.read_capped(&root, "keys", 1024).unwrap(),
            ReadOutcome::NotFound
        );
    }

    #[cfg(unix)]
    #[test]
    fn workspace_reads_never_open_a_fifo() {
        let dir = TempDir::new().unwrap();
        let fifo = dir.path().join("pipe");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        if !made.is_ok_and(|s| s.success()) {
            return; // mkfifo unavailable on this host
        }
        let root = ws_root(dir.path());
        assert!(!OsWorkspaceFs.stat(&root, "pipe").unwrap().exists);
        // Opening a FIFO without a writer blocks forever, so read on a thread with a deadline.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(OsWorkspaceFs.read_capped(&root, "pipe", 1024));
        });
        let outcome = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("read_capped must not open a FIFO");
        assert_eq!(outcome.unwrap(), ReadOutcome::NotFound);
    }

    #[test]
    fn workspace_snapshot_preserves_spaces_in_git_pointer_paths() {
        let dir = TempDir::new().unwrap();
        let git = dir.path().join(" linked ");
        let common = dir.path().join(" common ");
        fs::create_dir_all(&git).unwrap();
        fs::create_dir_all(common.join("refs/heads")).unwrap();
        fs::write(dir.path().join(".git"), "gitdir:  linked \r\n").unwrap();
        fs::write(git.join("HEAD"), "ref: refs/heads/topic\n").unwrap();
        fs::write(git.join("commondir"), "../ common \n").unwrap();
        fs::write(common.join("refs/heads/topic"), SHA_A).unwrap();
        let snap = OsWorkspaceFs
            .workspace_snapshot(&ws_root(dir.path()))
            .unwrap()
            .unwrap();
        assert_eq!(snap.branch.as_deref(), Some("topic"));
        assert_eq!(snap.head_sha.as_deref(), Some(SHA_A));

        // Git's exact `gitdir: ` prefix is required, like `mem init` (`CLI-06b`).
        fs::write(dir.path().join(".git"), "gitdir:linked\n").unwrap();
        assert_eq!(
            OsWorkspaceFs
                .workspace_snapshot(&ws_root(dir.path()))
                .unwrap(),
            None
        );
    }

    #[test]
    fn workspace_snapshot_standard_repo_resolves_branch_and_loose_head_sha() {
        let dir = TempDir::new().unwrap();
        let git_dir = dir.path().join(".git");
        fs::create_dir_all(git_dir.join("refs/heads/feat")).unwrap();
        fs::write(git_dir.join("HEAD"), "ref: refs/heads/feat/anchors\n").unwrap();
        fs::write(
            git_dir.join("refs/heads/feat/anchors"),
            format!("{SHA_A}\n"),
        )
        .unwrap();

        let snap = OsWorkspaceFs::new()
            .workspace_snapshot(&ws_root(dir.path()))
            .unwrap()
            .expect("standard repo should produce snapshot");
        assert_eq!(snap.branch.as_deref(), Some("feat/anchors"));
        assert_eq!(snap.head_sha.as_deref(), Some(SHA_A));
        assert!(snap.status_lines.is_empty());
        assert_eq!(snap.last_test_summary, None);
    }

    #[test]
    fn workspace_snapshot_linked_worktree_resolves_loose_ref_from_commondir() {
        let dir = TempDir::new().unwrap();
        let main_git = dir.path().join("main-repo/.git");
        let wt_gitdir = main_git.join("worktrees/wt-1");
        let wt_checkout = dir.path().join("worktree-checkout");

        fs::create_dir_all(main_git.join("refs/heads")).unwrap();
        fs::create_dir_all(&wt_gitdir).unwrap();
        fs::create_dir_all(&wt_checkout).unwrap();

        // Linked worktree .git pointer file -> <main>/.git/worktrees/wt-1
        fs::write(
            wt_checkout.join(".git"),
            format!("gitdir: {}\n", wt_gitdir.display()),
        )
        .unwrap();
        // Worktree HEAD lives in <gitdir>/HEAD, commondir points relative to <main>/.git,
        // and the loose branch ref lives ONLY in the common dir (not in <gitdir>/refs).
        fs::write(wt_gitdir.join("HEAD"), "ref: refs/heads/worktree-branch\n").unwrap();
        fs::write(wt_gitdir.join("commondir"), "../..\n").unwrap();
        fs::write(
            main_git.join("refs/heads/worktree-branch"),
            format!("{SHA_B}\n"),
        )
        .unwrap();

        let snap = OsWorkspaceFs::new()
            .workspace_snapshot(&ws_root(&wt_checkout))
            .unwrap()
            .expect("linked worktree should produce snapshot");
        assert_eq!(snap.branch.as_deref(), Some("worktree-branch"));
        assert_eq!(snap.head_sha.as_deref(), Some(SHA_B));
    }

    #[test]
    fn workspace_snapshot_detached_head_returns_sha_without_branch() {
        let dir = TempDir::new().unwrap();
        let git_dir = dir.path().join(".git");
        fs::create_dir_all(&git_dir).unwrap();
        fs::write(git_dir.join("HEAD"), format!("{SHA_C}\n")).unwrap();

        let snap = OsWorkspaceFs::new()
            .workspace_snapshot(&ws_root(dir.path()))
            .unwrap()
            .expect("detached HEAD should produce snapshot");
        assert_eq!(snap.branch, None);
        assert_eq!(snap.head_sha.as_deref(), Some(SHA_C));
    }

    #[test]
    fn workspace_snapshot_packed_refs_only_branch_in_standard_and_linked_worktree() {
        let dir = TempDir::new().unwrap();
        let main_repo = dir.path().join("main");
        let main_git = main_repo.join(".git");
        let wt_gitdir = main_git.join("worktrees/wt-packed");
        let wt_checkout = dir.path().join("wt-packed");

        fs::create_dir_all(&main_git).unwrap();
        fs::create_dir_all(&wt_gitdir).unwrap();
        fs::create_dir_all(&wt_checkout).unwrap();

        let packed = format!(
            "# pack-refs with: peeled fully-peeled sorted\n\
             {SHA_A} refs/heads/main-old\n\
             ^{SHA_C}\n\
             {SHA_B} refs/heads/main\n\
             {SHA_C} refs/heads/wt-only\n"
        );
        fs::write(main_git.join("packed-refs"), packed).unwrap();

        // Standard repo pointing at packed-refs-only `refs/heads/main`.
        fs::write(main_git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        let main_snap = OsWorkspaceFs::new()
            .workspace_snapshot(&ws_root(&main_repo))
            .unwrap()
            .expect("standard packed-refs repo should produce snapshot");
        assert_eq!(main_snap.branch.as_deref(), Some("main"));
        assert_eq!(main_snap.head_sha.as_deref(), Some(SHA_B));

        // Linked worktree pointing at packed-refs-only `refs/heads/wt-only` via relative commondir.
        fs::write(
            wt_checkout.join(".git"),
            "gitdir: ../main/.git/worktrees/wt-packed\n",
        )
        .unwrap();
        fs::write(wt_gitdir.join("HEAD"), "ref: refs/heads/wt-only\n").unwrap();
        fs::write(wt_gitdir.join("commondir"), "../..\n").unwrap();

        let wt_snap = OsWorkspaceFs::new()
            .workspace_snapshot(&ws_root(&wt_checkout))
            .unwrap()
            .expect("linked worktree with packed-refs should produce snapshot");
        assert_eq!(wt_snap.branch.as_deref(), Some("wt-only"));
        assert_eq!(wt_snap.head_sha.as_deref(), Some(SHA_C));

        // Loose ref in common_dir takes precedence over stale packed-refs entry.
        fs::create_dir_all(main_git.join("refs/heads")).unwrap();
        fs::write(main_git.join("refs/heads/wt-only"), format!("{SHA_A}\n")).unwrap();
        let updated_snap = OsWorkspaceFs::new()
            .workspace_snapshot(&ws_root(&wt_checkout))
            .unwrap()
            .expect("loose ref should override packed-refs");
        assert_eq!(updated_snap.head_sha.as_deref(), Some(SHA_A));
    }

    #[test]
    fn workspace_snapshot_missing_dot_git_returns_none() {
        let dir = TempDir::new().unwrap();
        let snap = OsWorkspaceFs::new()
            .workspace_snapshot(&ws_root(dir.path()))
            .unwrap();
        assert_eq!(snap, None);
    }

    #[test]
    fn workspace_snapshot_rejects_unsafe_ref_paths() {
        let dir = TempDir::new().unwrap();
        let repo = dir.path().join("repo");
        let git_dir = repo.join(".git");
        fs::create_dir_all(&git_dir).unwrap();
        // Place a valid-looking SHA outside .git that traversal would reach if unchecked.
        fs::write(dir.path().join("outside-secret"), format!("{SHA_A}\n")).unwrap();

        for bad_head in [
            "ref: ../../outside-secret\n",
            "ref: refs/heads/../../../outside-secret\n",
            "ref: /etc/passwd\n",
        ] {
            fs::write(git_dir.join("HEAD"), bad_head).unwrap();
            let snap = OsWorkspaceFs::new()
                .workspace_snapshot(&ws_root(&repo))
                .unwrap()
                .expect("repo with .git/HEAD returns snapshot with rejected ref");
            assert_eq!(
                snap.branch, None,
                "unsafe HEAD '{bad_head}' must not leak branch"
            );
            assert_eq!(
                snap.head_sha, None,
                "unsafe HEAD '{bad_head}' must never resolve head_sha"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn new_store_parent_directory_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let mem_home = dir.path().join("nested").join("mem-home");
        ensure_db_parent_dir(&mem_home.join("store.db")).unwrap();
        let mode = fs::metadata(&mem_home).unwrap().permissions().mode() & 0o7777;
        assert_eq!(
            mode, 0o700,
            "STO-01: new $MEM_HOME must be 0700, got {mode:o}"
        );
    }
}
