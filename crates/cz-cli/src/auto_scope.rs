//! Pure filesystem canonical Scope auto-binding (`CLI-06b`, `RT-42`, `CON-11`).
//!
//! Derives collision-proof canonical `Scope` identifiers (`repo:<h>`, `ws:<h>`, `scratch:<h>`,
//! `user:local`) directly from disk with zero `git` subprocesses.

use std::borrow::Cow;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use serde::Serialize;
use sha2::{Digest, Sha256};

use cz_core::{KernelError, ScopeId};

use crate::local_files::hex_lower;

/// Hard cap on Git pointer/commondir metadata files read during auto-binding (`CLI-06b`).
const MAX_GIT_METADATA_BYTES: u64 = 64 * 1024;

/// Origin of a resolved launch `Scope Binding` (`CLI-06b`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingSource {
    /// Bound explicitly via `--scope` and/or `MEM_SCOPE`.
    Explicit,
    /// Auto-bound to a standalone Git checkout (`repo:<hash>`).
    Repo,
    /// Auto-bound to a linked Git worktree (`ws:<hash>`, CoW parent `repo:<hash>`).
    Worktree,
    /// Auto-bound outside Git with a thread/session identifier (`scratch:<hash>`, ephemeral).
    Scratch,
    /// Auto-bound outside Git without a thread/session identifier (`user:local`).
    UserLocal,
}

impl BindingSource {
    /// Stable lowercase identifier matching the `mem scope resolve --json` wire format.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::Repo => "repo",
            Self::Worktree => "worktree",
            Self::Scratch => "scratch",
            Self::UserLocal => "user_local",
        }
    }
}

/// Output of pure filesystem auto-binding from a launch `workspace_root` (`CLI-06b`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AutoScopeResolution {
    pub primary: ScopeId,
    pub parent: Option<ScopeId>,
    pub ephemeral: bool,
    pub source: BindingSource,
    pub workspace_root: PathBuf,
    pub git_common_dir: Option<PathBuf>,
    pub worktree_root: Option<PathBuf>,
}

/// Compute the first 12 lowercase hex characters of `SHA-256(bytes)`.
pub(crate) fn hash_prefix_12(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_lower(&digest[..6])
}

fn path_bytes(path: &Path) -> Cow<'_, [u8]> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Cow::Borrowed(path.as_os_str().as_bytes())
    }
    #[cfg(not(unix))]
    {
        Cow::Owned(path.to_string_lossy().into_owned().into_bytes())
    }
}

/// Format a canonical repository `ScopeId` (`repo:<sha256[..12]>`) from a canonical git common dir.
pub(crate) fn format_repo_scope(git_common_dir: &Path) -> Result<ScopeId, KernelError> {
    let hash = hash_prefix_12(&path_bytes(git_common_dir));
    ScopeId::parse(format!("repo:{hash}"))
}

/// Format a canonical linked-worktree `ScopeId` (`ws:<sha256[..12]>`) from a canonical worktree root.
pub(crate) fn format_worktree_scope(worktree_root: &Path) -> Result<ScopeId, KernelError> {
    let hash = hash_prefix_12(&path_bytes(worktree_root));
    ScopeId::parse(format!("ws:{hash}"))
}

/// Format an ephemeral non-Git scratch `ScopeId` (`scratch:<sha256[..12]>`) from a thread ID.
pub(crate) fn format_scratch_scope(thread_id: &str) -> Result<ScopeId, KernelError> {
    let hash = hash_prefix_12(thread_id.as_bytes());
    ScopeId::parse(format!("scratch:{hash}"))
}

/// Return the default non-Git `user:local` `ScopeId`.
pub(crate) fn user_local_scope() -> Result<ScopeId, KernelError> {
    ScopeId::parse("user:local")
}

/// Canonical protected scope for curated cross-repo learnings (`CLI-06b`).
///
/// Auto-bound sessions attach this scope as the lowest-priority `extra_root` (unless opted out
/// via `--no-shared-learnings` / `MEM_NO_SHARED_LEARNINGS=1` or explicit `--scope` / `MEM_SCOPE`).
/// Because it is ensured with `protected = 1`, no agent can silently publish unreviewed data into
/// it across repositories; unapproved writes enter `mem inbox` Quarantine (`TNT-05`).
pub const SHARED_LEARNINGS_SCOPE: &str = "learnings:global";

/// Return the canonical shared learnings `ScopeId` (`learnings:global`).
pub(crate) fn shared_learnings_scope() -> Result<ScopeId, KernelError> {
    ScopeId::parse(SHARED_LEARNINGS_SCOPE)
}

#[allow(clippy::disallowed_methods)]
fn canonicalize_workspace_dir(workspace_root: &Path) -> Result<PathBuf, KernelError> {
    let canonical_workspace = fs::canonicalize(workspace_root).map_err(|err| {
        KernelError::InvalidInput(format!(
            "cannot canonicalize workspace root '{}': {err}",
            workspace_root.display()
        ))
    })?;
    let ws_meta = fs::metadata(&canonical_workspace).map_err(|err| {
        KernelError::InvalidInput(format!(
            "cannot inspect workspace root '{}': {err}",
            canonical_workspace.display()
        ))
    })?;
    if !ws_meta.is_dir() {
        return Err(KernelError::InvalidInput(format!(
            "workspace root '{}' is not a directory",
            canonical_workspace.display()
        )));
    }
    Ok(canonical_workspace)
}

#[allow(clippy::disallowed_methods)]
fn find_git_entry(canonical_workspace: &Path) -> Result<Option<(PathBuf, PathBuf)>, KernelError> {
    let mut cursor = Some(canonical_workspace);
    while let Some(dir) = cursor {
        let dot_git = dir.join(".git");
        match fs::symlink_metadata(&dot_git) {
            Err(err) if err.kind() == ErrorKind::NotFound => {
                cursor = dir.parent();
            }
            Err(err) => {
                return Err(KernelError::InvalidInput(format!(
                    "cannot inspect git entry '{}': {err}",
                    dot_git.display()
                )));
            }
            Ok(_) => {
                return Ok(Some((dir.to_path_buf(), dot_git)));
            }
        }
    }
    Ok(None)
}

/// Discover the canonical Git worktree root enclosing `workspace_root`, if any (`INV-03`, `CLI-06a`).
///
/// Reuses the same upward `.git` filesystem walk as [`resolve_workspace_scope`] without
/// requiring a thread identifier or binding source.
pub(crate) fn discover_git_worktree_root(
    workspace_root: &Path,
) -> Result<Option<PathBuf>, KernelError> {
    let canonical_workspace = canonicalize_workspace_dir(workspace_root)?;
    Ok(find_git_entry(&canonical_workspace)?.map(|(checkout_root, _)| checkout_root))
}

/// Resolve a canonical `Scope` from `workspace_root` using pure filesystem inspection (`CLI-06b`, `RT-42`).
///
/// Walks upward from the canonicalized `workspace_root` looking for `.git`:
/// - `.git` directory ⇒ standalone repo (`repo:<h(git_common_dir)>`).
/// - `.git` pointer file with `gitdir:` + `commondir` ⇒ linked worktree (`ws:<h(worktree_root)>`, parent `repo:<h(git_common_dir)>`).
/// - `.git` pointer file without `commondir` (submodule / `--separate-git-dir`) ⇒ standalone repo (`repo:<h(gitdir)>`).
/// - Malformed `.git` file or unreadable `gitdir` ⇒ `KernelError::InvalidInput` (never falls back to `user:local`).
/// - No `.git` found ⇒ `scratch:<h(thread_id)>` (`ephemeral = true`, parent `user:local`) if `thread_id` is non-empty, else `user:local`.
#[allow(clippy::disallowed_methods)]
pub(crate) fn resolve_workspace_scope(
    workspace_root: &Path,
    thread_id: Option<&str>,
) -> Result<AutoScopeResolution, KernelError> {
    let canonical_workspace = canonicalize_workspace_dir(workspace_root)?;

    if let Some((dir, dot_git)) = find_git_entry(&canonical_workspace)? {
        let meta = fs::metadata(&dot_git).map_err(|err| {
            KernelError::InvalidInput(format!(
                "unreadable git entry '{}': {err}",
                dot_git.display()
            ))
        })?;
        if meta.is_dir() {
            return resolve_git_dir(&canonical_workspace, &dir, &dot_git);
        }
        if meta.is_file() {
            return resolve_git_file(&canonical_workspace, &dir, &dot_git);
        }
        return Err(KernelError::InvalidInput(format!(
            "malformed .git entry '{}' (expected directory or file)",
            dot_git.display()
        )));
    }

    if let Some(tid) = thread_id.map(str::trim).filter(|s| !s.is_empty()) {
        Ok(AutoScopeResolution {
            primary: format_scratch_scope(tid)?,
            parent: Some(user_local_scope()?),
            ephemeral: true,
            source: BindingSource::Scratch,
            workspace_root: canonical_workspace,
            git_common_dir: None,
            worktree_root: None,
        })
    } else {
        Ok(AutoScopeResolution {
            primary: user_local_scope()?,
            parent: None,
            ephemeral: false,
            source: BindingSource::UserLocal,
            workspace_root: canonical_workspace,
            git_common_dir: None,
            worktree_root: None,
        })
    }
}

#[allow(clippy::disallowed_methods)]
fn resolve_git_dir(
    canonical_workspace: &Path,
    checkout_root: &Path,
    dot_git: &Path,
) -> Result<AutoScopeResolution, KernelError> {
    let git_dir = fs::canonicalize(dot_git).map_err(|err| {
        KernelError::InvalidInput(format!(
            "cannot canonicalize git directory '{}': {err}",
            dot_git.display()
        ))
    })?;
    let git_common_dir = match read_commondir(&git_dir)? {
        Some(common) => common,
        None => git_dir,
    };
    let primary = format_repo_scope(&git_common_dir)?;
    Ok(AutoScopeResolution {
        primary,
        parent: None,
        ephemeral: false,
        source: BindingSource::Repo,
        workspace_root: canonical_workspace.to_path_buf(),
        git_common_dir: Some(git_common_dir),
        worktree_root: Some(checkout_root.to_path_buf()),
    })
}

fn bytes_to_path(bytes: &[u8], context: &str) -> Result<PathBuf, KernelError> {
    if bytes.is_empty() || bytes.contains(&0) {
        return Err(KernelError::InvalidInput(format!("malformed {context}")));
    }
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        Ok(PathBuf::from(OsStr::from_bytes(bytes)))
    }
    #[cfg(not(unix))]
    {
        let text = std::str::from_utf8(bytes)
            .map_err(|err| KernelError::InvalidInput(format!("non-UTF-8 {context}: {err}")))?;
        Ok(PathBuf::from(text))
    }
}

/// Extract a single path line from raw bytes: strip only a trailing `\n` or `\r\n`, preserve all
/// other whitespace in the path, and reject any additional non-empty line (`CLI-06b`, `RT-42`).
fn parse_single_line_path_bytes(bytes: &[u8]) -> Option<&[u8]> {
    let first = if let Some(nl) = bytes.iter().position(|&b| b == b'\n') {
        let head = &bytes[..nl];
        let head = head.strip_suffix(b"\r").unwrap_or(head);
        let tail = &bytes[nl + 1..];
        if tail
            .split(|&b| b == b'\n')
            .any(|line| !line.strip_suffix(b"\r").unwrap_or(line).is_empty())
        {
            return None;
        }
        head
    } else {
        bytes
    };
    if first.is_empty() || first.contains(&0) {
        return None;
    }
    Some(first)
}

/// Parse a Git `.git` pointer file matching Git's exact `gitdir: ` prefix and line-ending rules.
fn parse_gitdir_pointer_bytes(bytes: &[u8], dot_git: &Path) -> Result<PathBuf, KernelError> {
    let rest = bytes.strip_prefix(b"gitdir: ").ok_or_else(|| {
        KernelError::InvalidInput(format!(
            "malformed .git file '{}': expected 'gitdir: <path>'",
            dot_git.display()
        ))
    })?;
    let path_bytes = parse_single_line_path_bytes(rest).ok_or_else(|| {
        KernelError::InvalidInput(format!(
            "malformed .git file '{}': expected single-line 'gitdir: <path>'",
            dot_git.display()
        ))
    })?;
    bytes_to_path(path_bytes, &format!(".git file '{}'", dot_git.display()))
}

/// Parse a Git `commondir` file matching strict trailing-newline rules and preserving whitespace.
fn parse_commondir_bytes(bytes: &[u8], commondir_path: &Path) -> Result<PathBuf, KernelError> {
    let path_bytes = parse_single_line_path_bytes(bytes).ok_or_else(|| {
        KernelError::InvalidInput(format!(
            "malformed git commondir '{}'",
            commondir_path.display()
        ))
    })?;
    bytes_to_path(
        path_bytes,
        &format!("git commondir '{}'", commondir_path.display()),
    )
}

/// Open a Git metadata file nonblocking, verify the opened handle is a regular file, and read at
/// most [`MAX_GIT_METADATA_BYTES`] (`CLI-06b`, `RT-42`).
#[allow(clippy::disallowed_methods)]
fn read_git_metadata_bounded(path: &Path, label: &str) -> Result<Vec<u8>, KernelError> {
    let file = {
        #[cfg(unix)]
        {
            use rustix::fs::{Mode, OFlags};
            let fd = rustix::fs::open(
                path,
                OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|err| {
                KernelError::InvalidInput(format!(
                    "cannot open {label} '{}': {err}",
                    path.display()
                ))
            })?;
            File::from(fd)
        }
        #[cfg(not(unix))]
        {
            File::open(path).map_err(|err| {
                KernelError::InvalidInput(format!(
                    "cannot open {label} '{}': {err}",
                    path.display()
                ))
            })?
        }
    };
    let meta = file.metadata().map_err(|err| {
        KernelError::InvalidInput(format!("cannot stat {label} '{}': {err}", path.display()))
    })?;
    if !meta.is_file() {
        return Err(KernelError::InvalidInput(format!(
            "malformed {label} '{}': expected a regular file",
            path.display()
        )));
    }
    if meta.len() > MAX_GIT_METADATA_BYTES {
        return Err(KernelError::InvalidInput(format!(
            "{label} '{}' exceeds {MAX_GIT_METADATA_BYTES} bytes",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    file.take(MAX_GIT_METADATA_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|err| {
            KernelError::InvalidInput(format!("cannot read {label} '{}': {err}", path.display()))
        })?;
    if buf.len() as u64 > MAX_GIT_METADATA_BYTES {
        return Err(KernelError::InvalidInput(format!(
            "{label} '{}' exceeds {MAX_GIT_METADATA_BYTES} bytes",
            path.display()
        )));
    }
    Ok(buf)
}

#[allow(clippy::disallowed_methods)]
fn resolve_git_file(
    canonical_workspace: &Path,
    checkout_root: &Path,
    dot_git: &Path,
) -> Result<AutoScopeResolution, KernelError> {
    let bytes = read_git_metadata_bounded(dot_git, ".git file")?;
    let raw_gitdir = parse_gitdir_pointer_bytes(&bytes, dot_git)?;

    let joined_gitdir = checkout_root.join(&raw_gitdir);
    let gitdir = fs::canonicalize(&joined_gitdir).map_err(|err| {
        KernelError::InvalidInput(format!(
            "unreadable gitdir '{}' referenced by '{}': {err}",
            joined_gitdir.display(),
            dot_git.display()
        ))
    })?;
    let gitdir_meta = fs::metadata(&gitdir).map_err(|err| {
        KernelError::InvalidInput(format!(
            "cannot inspect gitdir '{}' referenced by '{}': {err}",
            gitdir.display(),
            dot_git.display()
        ))
    })?;
    if !gitdir_meta.is_dir() {
        return Err(KernelError::InvalidInput(format!(
            "gitdir '{}' referenced by '{}' is not a directory",
            gitdir.display(),
            dot_git.display()
        )));
    }

    if let Some(git_common_dir) = read_commondir(&gitdir)? {
        let primary = format_worktree_scope(checkout_root)?;
        let parent = format_repo_scope(&git_common_dir)?;
        Ok(AutoScopeResolution {
            primary,
            parent: Some(parent),
            ephemeral: false,
            source: BindingSource::Worktree,
            workspace_root: canonical_workspace.to_path_buf(),
            git_common_dir: Some(git_common_dir),
            worktree_root: Some(checkout_root.to_path_buf()),
        })
    } else {
        let primary = format_repo_scope(&gitdir)?;
        Ok(AutoScopeResolution {
            primary,
            parent: None,
            ephemeral: false,
            source: BindingSource::Repo,
            workspace_root: canonical_workspace.to_path_buf(),
            git_common_dir: Some(gitdir),
            worktree_root: Some(checkout_root.to_path_buf()),
        })
    }
}

#[allow(clippy::disallowed_methods)]
fn read_commondir(git_dir: &Path) -> Result<Option<PathBuf>, KernelError> {
    let commondir_path = git_dir.join("commondir");
    match fs::symlink_metadata(&commondir_path) {
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(KernelError::InvalidInput(format!(
            "cannot inspect git commondir '{}': {err}",
            commondir_path.display()
        ))),
        Ok(_) => {
            let bytes = read_git_metadata_bounded(&commondir_path, "git commondir")?;
            let rel_common = parse_commondir_bytes(&bytes, &commondir_path)?;
            let joined = git_dir.join(&rel_common);
            let canonical = fs::canonicalize(&joined).map_err(|err| {
                KernelError::InvalidInput(format!(
                    "unreadable git commondir target '{}' referenced by '{}': {err}",
                    joined.display(),
                    commondir_path.display()
                ))
            })?;
            let meta = fs::metadata(&canonical).map_err(|err| {
                KernelError::InvalidInput(format!(
                    "cannot inspect git commondir target '{}': {err}",
                    canonical.display()
                ))
            })?;
            if !meta.is_dir() {
                return Err(KernelError::InvalidInput(format!(
                    "git commondir target '{}' is not a directory",
                    canonical.display()
                )));
            }
            Ok(Some(canonical))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn literal_hash_vectors_match_spec() {
        assert_eq!(
            format_repo_scope(Path::new("/Users/alice/work/api/.git"))
                .unwrap()
                .as_str(),
            "repo:47cae251db54"
        );
        assert_eq!(
            format_repo_scope(Path::new("/Users/alice/oss/api/.git"))
                .unwrap()
                .as_str(),
            "repo:3dd376a147c5"
        );
        assert_eq!(
            format_worktree_scope(Path::new("/Users/alice/work/api-wt-feature"))
                .unwrap()
                .as_str(),
            "ws:629c8e0a6978"
        );
        assert_eq!(
            format_scratch_scope("some-thread-id").unwrap().as_str(),
            "scratch:fc3b64840421"
        );
    }

    #[test]
    #[allow(clippy::disallowed_methods)]
    fn gitdir_and_commondir_parsing_matches_strict_git_rules() {
        let dir = tempfile::TempDir::new().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();

        // Sibling dirs `metadata` and `metadata ` (trailing space): pointer `gitdir: metadata \n`
        // MUST select `metadata `, never `metadata`.
        let checkout = root.join("checkout");
        let meta_no_space = checkout.join("metadata");
        let meta_with_space = checkout.join("metadata ");
        fs::create_dir_all(&meta_no_space).unwrap();
        fs::create_dir_all(&meta_with_space).unwrap();

        fs::write(checkout.join(".git"), "gitdir: metadata \n").unwrap();
        let resolved = resolve_workspace_scope(&checkout, None).unwrap();
        assert_eq!(resolved.source, BindingSource::Repo);
        assert_eq!(
            resolved.git_common_dir.as_deref(),
            Some(meta_with_space.as_path()),
            "trailing space in gitdir path must be preserved"
        );

        // CRLF line ending also strips only `\r\n` and preserves trailing space.
        fs::write(checkout.join(".git"), "gitdir: metadata \r\n").unwrap();
        let resolved_crlf = resolve_workspace_scope(&checkout, None).unwrap();
        assert_eq!(
            resolved_crlf.git_common_dir.as_deref(),
            Some(meta_with_space.as_path())
        );

        // Missing space after `gitdir:` is invalid.
        fs::write(checkout.join(".git"), "gitdir:metadata\n").unwrap();
        assert!(matches!(
            resolve_workspace_scope(&checkout, None),
            Err(KernelError::InvalidInput(_))
        ));

        // Additional non-empty line in `.git` is invalid.
        fs::write(checkout.join(".git"), "gitdir: metadata\nbad\n").unwrap();
        assert!(matches!(
            resolve_workspace_scope(&checkout, None),
            Err(KernelError::InvalidInput(_))
        ));

        // `commondir` preserves trailing space and rejects additional non-empty lines.
        let common_no_space = root.join("common");
        let common_with_space = root.join("common ");
        fs::create_dir_all(&common_no_space).unwrap();
        fs::create_dir_all(&common_with_space).unwrap();
        fs::write(checkout.join(".git"), "gitdir: metadata \n").unwrap();
        fs::write(meta_with_space.join("commondir"), "../../common \n").unwrap();
        let wt_resolved = resolve_workspace_scope(&checkout, None).unwrap();
        assert_eq!(wt_resolved.source, BindingSource::Worktree);
        assert_eq!(
            wt_resolved.git_common_dir.as_deref(),
            Some(common_with_space.as_path()),
            "trailing space in commondir path must be preserved"
        );

        fs::write(meta_with_space.join("commondir"), "../../common\nextra\n").unwrap();
        assert!(matches!(
            resolve_workspace_scope(&checkout, None),
            Err(KernelError::InvalidInput(_))
        ));
    }

    #[test]
    fn parse_gitdir_and_commondir_byte_unit_cases() {
        let p = Path::new(".git");
        assert_eq!(
            parse_gitdir_pointer_bytes(b"gitdir: metadata \n", p).unwrap(),
            PathBuf::from("metadata ")
        );
        assert_eq!(
            parse_gitdir_pointer_bytes(b"gitdir:  metadata \r\n", p).unwrap(),
            PathBuf::from(" metadata ")
        );
        assert!(matches!(
            parse_gitdir_pointer_bytes(b"gitdir:metadata\n", p),
            Err(KernelError::InvalidInput(_))
        ));
        assert!(matches!(
            parse_gitdir_pointer_bytes(b"gitdir: metadata\nbad\n", p),
            Err(KernelError::InvalidInput(_))
        ));
        assert!(matches!(
            parse_gitdir_pointer_bytes(b"gitdir: \n", p),
            Err(KernelError::InvalidInput(_))
        ));

        let c = Path::new("commondir");
        assert_eq!(
            parse_commondir_bytes(b"../.. \n", c).unwrap(),
            PathBuf::from("../.. ")
        );
        assert!(matches!(
            parse_commondir_bytes(b"../..\nextra\n", c),
            Err(KernelError::InvalidInput(_))
        ));
        assert!(matches!(
            parse_commondir_bytes(b"\n", c),
            Err(KernelError::InvalidInput(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn git_metadata_fifo_and_oversize_fail_promptly_with_invalid_input() {
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = tempfile::TempDir::new().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();

        // 1. Oversized `.git` pointer (> 64 KiB) -> InvalidInput.
        let big_checkout = root.join("big_dot_git");
        fs::create_dir_all(&big_checkout).unwrap();
        let big_payload = format!("gitdir: {}\n", "a".repeat(65 * 1024));
        fs::write(big_checkout.join(".git"), big_payload).unwrap();
        assert!(matches!(
            resolve_workspace_scope(&big_checkout, None),
            Err(KernelError::InvalidInput(_))
        ));

        // 2. Oversized `commondir` (> 64 KiB) -> InvalidInput.
        let big_common = root.join("big_common");
        fs::create_dir_all(big_common.join(".git")).unwrap();
        fs::write(
            big_common.join(".git").join("commondir"),
            format!("{}\n", "b".repeat(65 * 1024)),
        )
        .unwrap();
        assert!(matches!(
            resolve_workspace_scope(&big_common, None),
            Err(KernelError::InvalidInput(_))
        ));

        // 3. FIFO at `gitdir/commondir` must NEVER hang and must fail closed with InvalidInput.
        let fifo_checkout = root.join("fifo_common");
        let git_dir = fifo_checkout.join(".git");
        fs::create_dir_all(&git_dir).unwrap();
        let commondir_fifo = git_dir.join("commondir");
        let mkfifo_ok = std::process::Command::new("mkfifo")
            .arg(&commondir_fifo)
            .status()
            .is_ok_and(|s| s.success());
        if !mkfifo_ok {
            eprintln!("skipping FIFO test: mkfifo unavailable");
            return;
        }

        let (tx, rx) = mpsc::channel();
        let target = fifo_checkout.clone();
        let handle = std::thread::spawn(move || {
            let _ = tx.send(resolve_workspace_scope(&target, None));
        });
        let received = rx.recv_timeout(Duration::from_secs(2));
        if received.is_err() {
            // Unblock the stalled reader so the test process can exit cleanly.
            let _ = fs::OpenOptions::new().write(true).open(&commondir_fifo);
        }
        let res = received.expect("resolve_workspace_scope hung on FIFO commondir");
        handle.join().unwrap();
        assert!(
            matches!(res, Err(KernelError::InvalidInput(_))),
            "expected InvalidInput for FIFO commondir, got {res:?}"
        );
    }
}
