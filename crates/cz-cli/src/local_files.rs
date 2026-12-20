//! Shared local filesystem primitives for `mem init` and PID session files (`CLI-05`, `CLI-06a`).
//!
//! Centralizes current-UID lookup, verified `0700` private directory creation/tightening via an
//! open directory descriptor, atomic same-directory file replacement, harness parent directory
//! creation, and lowercase-hex formatting.

#[cfg(unix)]
use std::ffi::OsStr;
#[cfg(unix)]
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use cz_core::{Entropy, KernelError, OsEntropy};

/// Encode `bytes` as lowercase hexadecimal characters.
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Return the current real user ID on Unix.
#[cfg(unix)]
pub(crate) fn current_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

/// Strip trailing path separators and terminal `.` components so leaf symlink inspection
/// inspects the real leaf entry rather than letting the OS traverse a symlinked directory prefix.
/// Preserves meaningful `..` parent traversal and the root directory `/`.
pub(crate) fn normalize_trailing_slashes_and_dots(path: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};

        let mut bytes = path.as_os_str().as_bytes();
        loop {
            while bytes.len() > 1 && bytes.ends_with(b"/") {
                bytes = &bytes[..bytes.len() - 1];
            }
            if bytes.len() > 2 && bytes.ends_with(b"/.") {
                bytes = &bytes[..bytes.len() - 2];
                continue;
            }
            if bytes == b"/." {
                bytes = b"/";
                break;
            }
            break;
        }
        PathBuf::from(OsString::from_vec(bytes.to_vec()))
    }
    #[cfg(not(unix))]
    {
        let mut out = PathBuf::new();
        for comp in path.components() {
            out.push(comp.as_os_str());
        }
        out
    }
}

/// Return `true` iff `meta` is a real directory (not a symlink) owned by `expected_uid` with exact
/// mode `0700` (including zero special bits under `0o7777`).
#[cfg(unix)]
pub(crate) fn is_private_dir_metadata(meta: &fs::Metadata, expected_uid: u32) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    meta.is_dir()
        && !meta.file_type().is_symlink()
        && meta.uid() == expected_uid
        && (meta.permissions().mode() & 0o7777) == 0o700
}

/// Ensure `dir` exists as a real `0700` directory owned by `expected_uid` and return its verified
/// open directory descriptor (`CLI-05`, `CLI-06a`).
///
/// Rejects symlinks (including trailing `/` or `/.`), non-directories, and foreign-owned
/// directories with `PrivilegeViolation`. Tightens looser or special-bit modes on an owned
/// directory to exact `0700` via `fchmod` on the open descriptor and re-verifies with `fstat`.
#[cfg(unix)]
#[allow(clippy::disallowed_methods)]
pub(crate) fn open_private_dir(
    dir: &Path,
    expected_uid: u32,
    label: &str,
) -> Result<File, KernelError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    use rustix::fs::{Mode, OFlags};

    let normalized = normalize_trailing_slashes_and_dots(dir);

    match fs::symlink_metadata(&normalized) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(KernelError::PrivilegeViolation(format!(
                    "{label} '{}' must be a real directory, not a symlink",
                    dir.display()
                )));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if let Some(parent) = normalized.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent).map_err(|e| {
                    KernelError::Storage(format!(
                        "failed creating parent directory for {label} '{}': {e}",
                        parent.display()
                    ))
                })?;
            }
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            if let Err(err) = builder.create(&normalized)
                && err.kind() != ErrorKind::AlreadyExists
            {
                return Err(KernelError::Storage(format!(
                    "failed creating {label} '{}': {err}",
                    dir.display()
                )));
            }
        }
        Err(err) => {
            return Err(KernelError::Storage(format!(
                "failed inspecting {label} '{}': {err}",
                dir.display()
            )));
        }
    }

    let open_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = match (normalized.parent(), normalized.file_name()) {
        (Some(parent), Some(leaf)) if !parent.as_os_str().is_empty() => {
            let parent_fd = rustix::fs::open(
                parent,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| {
                KernelError::PrivilegeViolation(format!(
                    "failed opening parent directory of {label} '{}': {e}",
                    dir.display()
                ))
            })?;
            let parent_file = File::from(parent_fd);
            rustix::fs::openat(&parent_file, leaf, open_flags, Mode::empty())
        }
        _ => rustix::fs::open(&normalized, open_flags, Mode::empty()),
    }
    .map_err(|e| {
        KernelError::PrivilegeViolation(format!(
            "failed opening {label} '{}' securely without following symlinks: {e}",
            dir.display()
        ))
    })?;

    let dir_file = File::from(fd);
    let meta = dir_file
        .metadata()
        .map_err(|e| KernelError::Storage(format!("failed fstat on {label}: {e}")))?;
    if !meta.is_dir() {
        return Err(KernelError::PrivilegeViolation(format!(
            "{label} '{}' is not a directory",
            dir.display()
        )));
    }
    if meta.uid() != expected_uid {
        return Err(KernelError::PrivilegeViolation(format!(
            "{label} '{}' is not owned by the current UID",
            dir.display()
        )));
    }
    if (meta.permissions().mode() & 0o7777) != 0o700 {
        dir_file
            .set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(|e| {
                KernelError::Storage(format!(
                    "failed tightening {label} '{}' permissions to 0700: {e}",
                    dir.display()
                ))
            })?;
        let tightened = dir_file
            .metadata()
            .map_err(|e| KernelError::Storage(format!("failed re-stating {label}: {e}")))?;
        if !is_private_dir_metadata(&tightened, expected_uid) {
            return Err(KernelError::PrivilegeViolation(format!(
                "{label} '{}' permissions could not be tightened to 0700",
                dir.display()
            )));
        }
    }
    Ok(dir_file)
}

/// Non-Unix fallback for ensuring a real private directory exists without following symlinks.
#[cfg(not(unix))]
#[allow(clippy::disallowed_methods)]
pub(crate) fn ensure_private_dir_non_unix(dir: &Path, label: &str) -> Result<(), KernelError> {
    let normalized = normalize_trailing_slashes_and_dots(dir);
    match fs::symlink_metadata(&normalized) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(KernelError::PrivilegeViolation(format!(
                    "{label} '{}' must be a real directory, not a symlink",
                    dir.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(&normalized).map_err(|e| {
                KernelError::Storage(format!("failed creating {label} '{}': {e}", dir.display()))
            })
        }
        Err(err) => Err(KernelError::Storage(format!(
            "failed inspecting {label} '{}': {err}",
            dir.display()
        ))),
    }
}

/// Ensure a general harness parent directory exists, creating missing directories with mode `0700`
/// without tightening existing directories and while permitting an existing symlink to a directory.
#[allow(clippy::disallowed_methods)]
pub(crate) fn create_dir_all_0700(dir: &Path) -> Result<(), KernelError> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.is_dir() {
                return Ok(());
            }
            if meta.file_type().is_symlink() && fs::metadata(dir).is_ok_and(|m| m.is_dir()) {
                return Ok(());
            }
            Err(KernelError::InvalidInput(format!(
                "path '{}' exists and is not a directory",
                dir.display()
            )))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if let Some(parent) = dir.parent() {
                create_dir_all_0700(parent)?;
            }
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            if let Err(err) = builder.create(dir)
                && err.kind() != ErrorKind::AlreadyExists
            {
                return Err(KernelError::Storage(format!(
                    "failed creating directory '{}': {err}",
                    dir.display()
                )));
            }
            Ok(())
        }
        Err(err) => Err(KernelError::Storage(format!(
            "failed inspecting directory '{}': {err}",
            dir.display()
        ))),
    }
}

/// Generate a collision-resistant hidden same-directory temporary file name for `leaf`.
pub(crate) fn temp_sibling_name(leaf: &std::ffi::OsStr) -> String {
    let mut rand_bytes = [0u8; 8];
    OsEntropy::new().fill(&mut rand_bytes);
    format!(
        ".{}.tmp.{}.{}",
        leaf.to_string_lossy(),
        std::process::id(),
        hex_lower(&rand_bytes)
    )
}

/// Atomically replace `leaf` inside verified open directory `dir_file` using a same-directory
/// `O_CREAT|O_EXCL|O_NOFOLLOW` temp file, exact `mode & 0o777`, `write_all` + `flush` +
/// `sync_data`, `renameat`, and `unlinkat` cleanup on failure (`CLI-05`, `CLI-06a`).
#[cfg(unix)]
pub(crate) fn replace_at(
    dir_file: &File,
    leaf: &OsStr,
    display_path: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<(), KernelError> {
    use std::os::unix::fs::PermissionsExt;

    use rustix::fs::{AtFlags, Mode, OFlags};

    let tmp_name = temp_sibling_name(leaf);
    let masked_mode = mode & 0o777;
    let create_mode = Mode::from_raw_mode(masked_mode as _);
    let fd = rustix::fs::openat(
        dir_file,
        &tmp_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        create_mode,
    )
    .map_err(|e| {
        KernelError::Storage(format!(
            "failed creating temp file for '{}': {e}",
            display_path.display()
        ))
    })?;
    let mut file = File::from(fd);

    let write_result = file
        .set_permissions(fs::Permissions::from_mode(masked_mode))
        .and_then(|()| file.write_all(bytes))
        .and_then(|()| file.flush())
        .and_then(|()| file.sync_data());
    if let Err(e) = write_result {
        drop(file);
        let _ = rustix::fs::unlinkat(dir_file, &tmp_name, AtFlags::empty());
        return Err(KernelError::Storage(format!(
            "failed writing temp file for '{}': {e}",
            display_path.display()
        )));
    }
    drop(file);

    if let Err(e) = rustix::fs::renameat(dir_file, &tmp_name, dir_file, leaf) {
        let _ = rustix::fs::unlinkat(dir_file, &tmp_name, AtFlags::empty());
        return Err(KernelError::Storage(format!(
            "failed committing '{}': {e}",
            display_path.display()
        )));
    }
    Ok(())
}

/// Non-Unix fallback for atomic same-directory replacement via exclusive temp file + rename.
#[cfg(not(unix))]
#[allow(clippy::disallowed_methods)]
pub(crate) fn replace_path_non_unix(
    parent: &Path,
    leaf: &std::ffi::OsStr,
    path: &Path,
    bytes: &[u8],
) -> Result<(), KernelError> {
    let tmp_path = parent.join(temp_sibling_name(leaf));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| {
            KernelError::Storage(format!(
                "failed creating temp file for '{}': {e}",
                path.display()
            ))
        })?;
    let write_result = file
        .write_all(bytes)
        .and_then(|()| file.flush())
        .and_then(|()| file.sync_data());
    if let Err(e) = write_result {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(KernelError::Storage(format!(
            "failed writing temp file for '{}': {e}",
            path.display()
        )));
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(KernelError::Storage(format!(
            "failed committing '{}': {e}",
            path.display()
        )));
    }
    Ok(())
}

/// Return sorted sibling pre-migration backup paths matching `<db_file_name>.v<digits>.bak`
/// (`STO-01`, `STO-09`). Best-effort: returns an empty list if the parent directory cannot be read.
#[allow(clippy::disallowed_methods)]
pub(crate) fn find_migration_backups(db_path: &Path) -> Vec<PathBuf> {
    let (Some(parent), Some(base_name)) = (
        db_path.parent().filter(|p| !p.as_os_str().is_empty()),
        db_path.file_name().and_then(|n| n.to_str()),
    ) else {
        return Vec::new();
    };
    let prefix = format!("{base_name}.v");
    let Ok(entries) = fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut backups: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name();
            let text = name.to_str()?;
            let rest = text.strip_prefix(&prefix)?.strip_suffix(".bak")?;
            (!rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())).then(|| entry.path())
        })
        .collect();
    backups.sort();
    backups
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn normalize_trailing_slashes_and_dots_strips_terminal_only() {
        assert_eq!(
            normalize_trailing_slashes_and_dots(Path::new("/tmp/link/")),
            Path::new("/tmp/link")
        );
        assert_eq!(
            normalize_trailing_slashes_and_dots(Path::new("/tmp/link/.")),
            Path::new("/tmp/link")
        );
        assert_eq!(
            normalize_trailing_slashes_and_dots(Path::new("/tmp/link/././")),
            Path::new("/tmp/link")
        );
        assert_eq!(
            normalize_trailing_slashes_and_dots(Path::new("/tmp/a/../link/.")),
            Path::new("/tmp/a/../link")
        );
        assert_eq!(
            normalize_trailing_slashes_and_dots(Path::new("/tmp/link/..")),
            Path::new("/tmp/link/..")
        );
        assert_eq!(
            normalize_trailing_slashes_and_dots(Path::new("/tmp/link/.hidden")),
            Path::new("/tmp/link/.hidden")
        );
        assert_eq!(
            normalize_trailing_slashes_and_dots(Path::new("/")),
            Path::new("/")
        );
        assert_eq!(
            normalize_trailing_slashes_and_dots(Path::new("/.")),
            Path::new("/")
        );
    }
}
