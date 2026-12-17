//! Executable validation, Git worktree discovery, and `INV-03` destination guards (`CLI-06a`, `INV-03`).

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::ErrorKind;
#[cfg(not(unix))]
use std::path::Component;
use std::path::{Path, PathBuf};

use cz_core::KernelError;

use crate::config::{LaunchBinding, LaunchConfig};
use crate::local_files::normalize_trailing_slashes_and_dots;

use super::Harness;
use super::files::PlannedFile;

/// Require a canonical executable path to be valid UTF-8 so harness JSON/TOML/shell rendering
/// never installs a lossy `U+FFFD` replacement path (`CLI-06a`).
fn require_utf8_binary_path(canonical: &Path) -> Result<String, KernelError> {
    canonical.to_str().map(str::to_owned).ok_or_else(|| {
        KernelError::InvalidInput(format!(
            "mem binary path '{}' is not valid UTF-8 and cannot be installed into harness configuration",
            canonical.display()
        ))
    })
}

/// Verify `mem_binary` resolves to an existing, regular, executable file with a valid UTF-8 path (`CLI-06a`).
#[allow(clippy::disallowed_methods)]
pub(super) fn verify_mem_binary(mem_binary: Option<&Path>) -> Result<String, KernelError> {
    let raw = mem_binary.ok_or_else(|| {
        KernelError::InvalidInput(
            "cannot determine path to the running `mem` binary for `mem init`".to_owned(),
        )
    })?;
    let canonical = fs::canonicalize(raw).map_err(|err| {
        KernelError::InvalidInput(format!(
            "mem binary '{}' does not exist or cannot be resolved: {err}",
            raw.display()
        ))
    })?;
    let meta = fs::metadata(&canonical).map_err(|err| {
        KernelError::InvalidInput(format!(
            "cannot inspect mem binary '{}': {err}",
            canonical.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(KernelError::InvalidInput(format!(
            "mem binary '{}' is not a regular file",
            canonical.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o111) == 0 {
            return Err(KernelError::InvalidInput(format!(
                "mem binary '{}' is not executable",
                canonical.display()
            )));
        }
    }
    require_utf8_binary_path(&canonical)
}

#[cfg(unix)]
fn split_absolute_raw_segments(path: &Path) -> Option<(PathBuf, Vec<OsString>)> {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    let bytes = path.as_os_str().as_bytes();
    if !bytes.starts_with(b"/") {
        return None;
    }
    let segments = bytes
        .split(|&b| b == b'/')
        .filter(|seg| !seg.is_empty())
        .map(|seg| OsString::from_vec(seg.to_vec()))
        .collect();
    Some((PathBuf::from("/"), segments))
}

#[cfg(not(unix))]
fn split_absolute_raw_segments(path: &Path) -> Option<(PathBuf, Vec<OsString>)> {
    if !path.is_absolute() {
        return None;
    }
    let mut root = PathBuf::new();
    let mut segments = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(prefix) => root.push(prefix.as_os_str()),
            Component::RootDir => root.push(comp.as_os_str()),
            Component::CurDir => segments.push(OsString::from(".")),
            Component::ParentDir => segments.push(OsString::from("..")),
            Component::Normal(seg) => segments.push(seg.to_os_string()),
        }
    }
    Some((root, segments))
}

fn build_raw_prefix(root: &Path, segments: &[OsString]) -> PathBuf {
    let mut prefix = root.to_path_buf();
    for seg in segments {
        prefix.push(seg);
    }
    prefix
}

fn append_validated_suffix(
    base: &mut PathBuf,
    suffix: &[OsString],
    original: &Path,
) -> Result<(), KernelError> {
    let dot = OsStr::new(".");
    let dotdot = OsStr::new("..");
    for seg in suffix {
        if seg.as_os_str() == dot || seg.as_os_str() == dotdot {
            return Err(KernelError::InvalidInput(format!(
                "refusing destination path '{}' containing '{}' in non-existing suffix",
                original.display(),
                seg.to_string_lossy()
            )));
        }
        base.push(seg);
    }
    Ok(())
}

/// Resolve a path that may not exist yet by canonicalizing its longest existing prefix
/// (following symlinks, including dangling symlinks at the leaf) and rejecting any `.` or `..`
/// component in the remaining not-yet-existing suffix (`CLI-06a`, `INV-03`).
fn resolve_canonical_path(path: &Path, base_dir: Option<&Path>) -> Result<PathBuf, KernelError> {
    resolve_canonical_path_depth(path, base_dir, 0)
}

fn resolve_canonical_path_depth(
    path: &Path,
    base_dir: Option<&Path>,
    depth: u8,
) -> Result<PathBuf, KernelError> {
    const MAX_DANGLING_SYMLINK_DEPTH: u8 = 16;

    let anchored = if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(base) = base_dir {
        base.join(path)
    } else {
        path.to_path_buf()
    };

    let (root, segments) = split_absolute_raw_segments(&anchored).ok_or_else(|| {
        KernelError::InvalidInput(format!(
            "cannot resolve non-absolute destination path '{}'",
            path.display()
        ))
    })?;

    for k in (0..=segments.len()).rev() {
        let prefix = build_raw_prefix(&root, &segments[..k]);
        match fs::canonicalize(&prefix) {
            Ok(mut canon) => {
                append_validated_suffix(&mut canon, &segments[k..], path)?;
                return Ok(canon);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if k > 0
                    && let Ok(meta) = fs::symlink_metadata(&prefix)
                    && meta.file_type().is_symlink()
                {
                    if depth >= MAX_DANGLING_SYMLINK_DEPTH {
                        return Err(KernelError::InvalidInput(format!(
                            "symlink depth exceeded while resolving destination path '{}'",
                            path.display()
                        )));
                    }
                    let link_target = fs::read_link(&prefix).map_err(|read_err| {
                        KernelError::InvalidInput(format!(
                            "cannot read symlink '{}': {read_err}",
                            prefix.display()
                        ))
                    })?;
                    let parent = build_raw_prefix(&root, &segments[..k - 1]);
                    let mut resolved =
                        resolve_canonical_path_depth(&link_target, Some(&parent), depth + 1)?;
                    append_validated_suffix(&mut resolved, &segments[k..], path)?;
                    return Ok(resolved);
                }
            }
            Err(err) => {
                return Err(KernelError::InvalidInput(format!(
                    "cannot canonicalize target path '{}': {err}",
                    path.display()
                )));
            }
        }
    }

    Err(KernelError::InvalidInput(format!(
        "cannot canonicalize target path '{}'",
        path.display()
    )))
}

/// Resolve the canonical path of a file's parent directory (even if not yet created).
pub(super) fn resolve_canonical_parent(
    target: &Path,
    base_dir: Option<&Path>,
) -> Result<PathBuf, KernelError> {
    let anchored = if target.is_absolute() {
        target.to_path_buf()
    } else if let Some(base) = base_dir {
        base.join(target)
    } else {
        target.to_path_buf()
    };
    let (root, segments) = split_absolute_raw_segments(&anchored).ok_or_else(|| {
        KernelError::InvalidInput(format!(
            "cannot resolve parent of non-absolute destination path '{}'",
            target.display()
        ))
    })?;
    let parent_len = segments.len().saturating_sub(1);
    let parent = build_raw_prefix(&root, &segments[..parent_len]);
    resolve_canonical_path(&parent, None)
}

/// Enforce `INV-03` and destination path hygiene: validate every destination path (rejecting
/// `.` / `..` in non-existing suffixes even outside Git) and refuse any `$MEM_HOME`, `store.db`,
/// or harness target whose canonical path (following leaf symlinks) or canonical parent lies
/// inside the workspace's Git worktree root, regardless of whether the Scope Binding is explicit
/// or auto-bound.
///
/// Discovers the enclosing Git worktree from the raw `launch_cwd` when `binding.workspace_root`
/// is absent (e.g. a cwd containing characters rejected by `WorkspaceRoot::parse`), and fails
/// closed with `InvalidInput` when no starting path is available at all.
pub(super) fn check_inv03_guard(
    launch: &LaunchConfig,
    binding: &LaunchBinding,
    mem_home: &Path,
    db_path: &Path,
    target_files: &[PathBuf],
) -> Result<(), KernelError> {
    let canon_mem_home = resolve_canonical_path(mem_home, None)?;
    let canon_mem_home_parent = resolve_canonical_parent(mem_home, None)?;

    let canon_db = resolve_canonical_path(db_path, None)?;
    let canon_db_parent = resolve_canonical_parent(db_path, None)?;

    let mut resolved_targets = Vec::with_capacity(target_files.len());
    for target in target_files {
        let canon_target = resolve_canonical_path(target, None)?;
        let canon_parent = resolve_canonical_parent(target, None)?;
        resolved_targets.push((target, canon_parent, canon_target));
    }

    let wt_root = match &binding.worktree_root {
        Some(raw_wt_root) => {
            Some(fs::canonicalize(raw_wt_root).unwrap_or_else(|_| raw_wt_root.clone()))
        }
        None => {
            let start_dir = match binding.workspace_root.as_deref() {
                Some(ws) => launch.resolve_path_against_launch_cwd(ws)?,
                None => launch.launch_cwd.clone().ok_or_else(|| {
                    KernelError::InvalidInput(
                        "cannot verify INV-03 Git worktree guard without a workspace root or launch working directory; pass --workspace-root"
                            .to_owned(),
                    )
                })?,
            };
            crate::auto_scope::discover_git_worktree_root(&start_dir)?
        }
    };
    let Some(wt_root) = wt_root else {
        return Ok(());
    };

    if canon_mem_home_parent.starts_with(&wt_root) || canon_mem_home.starts_with(&wt_root) {
        return Err(KernelError::PrivilegeViolation(format!(
            "refusing to initialize MEM_HOME '{}' inside Git worktree '{}' (INV-03)",
            mem_home.display(),
            wt_root.display()
        )));
    }

    if canon_db_parent.starts_with(&wt_root) || canon_db.starts_with(&wt_root) {
        return Err(KernelError::PrivilegeViolation(format!(
            "refusing to initialize store '{}' inside Git worktree '{}' (INV-03)",
            db_path.display(),
            wt_root.display()
        )));
    }

    for (target, canon_parent, canon_target) in resolved_targets {
        if canon_parent.starts_with(&wt_root) || canon_target.starts_with(&wt_root) {
            return Err(KernelError::PrivilegeViolation(format!(
                "refusing to write harness config '{}' inside Git worktree '{}' (INV-03)",
                target.display(),
                wt_root.display()
            )));
        }
    }
    Ok(())
}

pub(super) fn check_no_symlinked_targets(
    harness: Option<Harness>,
    target_files: &[PathBuf],
) -> Result<(), KernelError> {
    let hint = match harness {
        Some(h) => format!("mem init --harness {} --print", h.as_str()),
        None => "mem init --print".to_owned(),
    };
    for target in target_files {
        match fs::symlink_metadata(target) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(KernelError::PrivilegeViolation(format!(
                    "refusing to modify symlinked harness target '{}'; run `{hint}` to apply the snippet manually",
                    target.display()
                )));
            }
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(KernelError::Storage(format!(
                    "failed inspecting harness target '{}': {err}",
                    target.display()
                )));
            }
        }
    }
    Ok(())
}

pub(super) fn check_mem_home_not_symlink(mem_home: &Path) -> Result<(), KernelError> {
    let normalized = normalize_trailing_slashes_and_dots(mem_home);
    match fs::symlink_metadata(&normalized) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            Err(KernelError::PrivilegeViolation(format!(
                "MEM_HOME '{}' must be a real directory, not a symlink",
                mem_home.display()
            )))
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(KernelError::Storage(format!(
            "failed inspecting MEM_HOME '{}': {err}",
            mem_home.display()
        ))),
    }
}

pub(super) fn check_db_path_not_symlink(db_path: &Path) -> Result<(), KernelError> {
    let normalized = normalize_trailing_slashes_and_dots(db_path);
    match fs::symlink_metadata(&normalized) {
        Ok(meta) if meta.file_type().is_symlink() => Err(KernelError::PrivilegeViolation(format!(
            "refusing to open symlinked store '{}'",
            db_path.display()
        ))),
        Ok(meta) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() > 1 {
                    return Err(KernelError::PrivilegeViolation(format!(
                        "refusing to open hard-linked store '{}' (link count {} > 1); SQLite modifies the file in place and could mutate another linked path",
                        db_path.display(),
                        meta.nlink()
                    )));
                }
            }
            #[cfg(not(unix))]
            let _ = meta;
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(KernelError::Storage(format!(
            "failed inspecting store '{}': {err}",
            db_path.display()
        ))),
    }
}

pub(super) fn check_no_duplicate_planned_targets(
    planned_files: &[PlannedFile],
) -> Result<(), KernelError> {
    let mut seen: BTreeMap<(PathBuf, OsString), (&'static str, &Path)> = BTreeMap::new();
    for file in planned_files {
        let canon_parent = resolve_canonical_parent(&file.path, None)?;
        let leaf = file
            .path
            .file_name()
            .ok_or_else(|| {
                KernelError::InvalidInput(format!(
                    "target path '{}' has no file name",
                    file.path.display()
                ))
            })?
            .to_os_string();
        if let Some((prev_kind, prev_path)) =
            seen.insert((canon_parent, leaf), (file.kind, &file.path))
        {
            return Err(KernelError::InvalidInput(format!(
                "duplicate mem init target: '{}' ({prev_kind}) and '{}' ({}) resolve to the same file",
                prev_path.display(),
                file.path.display(),
                file.kind
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn require_utf8_binary_path_rejects_invalid_utf8_bytes() {
        use std::os::unix::ffi::OsStringExt;

        let valid = Path::new("/usr/local/bin/mem");
        assert_eq!(
            require_utf8_binary_path(valid).unwrap(),
            "/usr/local/bin/mem"
        );

        let non_utf8 = PathBuf::from(OsString::from_vec(b"/usr/local/bin/mem-\xff".to_vec()));
        let err = require_utf8_binary_path(&non_utf8).unwrap_err();
        assert!(
            matches!(err, KernelError::InvalidInput(ref msg) if msg.contains("UTF-8")),
            "expected InvalidInput mentioning UTF-8, got {err:?}"
        );
    }
}
