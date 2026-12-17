//! Pure filesystem canonical Scope auto-binding (`CLI-06b`, `RT-42`, `CON-11`).
//!
//! Derives collision-proof canonical `Scope` identifiers (`repo:<h>`, `ws:<h>`, `scratch:<h>`,
//! `user:local`) directly from disk with zero `git` subprocesses.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::Serialize;
use sha2::{Digest, Sha256};

use cz_core::{KernelError, ScopeId};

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
    let mut out = String::with_capacity(12);
    for byte in &digest[..6] {
        let _ = write!(out, "{byte:02x}");
    }
    out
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

#[allow(clippy::disallowed_methods)]
fn resolve_git_file(
    canonical_workspace: &Path,
    checkout_root: &Path,
    dot_git: &Path,
) -> Result<AutoScopeResolution, KernelError> {
    let content = fs::read_to_string(dot_git).map_err(|err| {
        KernelError::InvalidInput(format!(
            "cannot read .git file '{}': {err}",
            dot_git.display()
        ))
    })?;
    let first_line = content.lines().next().unwrap_or("");
    let raw_gitdir = first_line
        .strip_prefix("gitdir:")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            KernelError::InvalidInput(format!(
                "malformed .git file '{}': expected first line 'gitdir: <path>'",
                dot_git.display()
            ))
        })?;

    let joined_gitdir = checkout_root.join(raw_gitdir);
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
            let raw = fs::read_to_string(&commondir_path).map_err(|err| {
                KernelError::InvalidInput(format!(
                    "cannot read git commondir '{}': {err}",
                    commondir_path.display()
                ))
            })?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(KernelError::InvalidInput(format!(
                    "malformed empty git commondir '{}'",
                    commondir_path.display()
                )));
            }
            let joined = git_dir.join(trimmed);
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
}
