//! Planned file reads, backups, conflict checks, and atomic commits for `mem init` (`CLI-06a`).

#[cfg(unix)]
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use serde::Serialize;

use cz_core::KernelError;

#[cfg(unix)]
use crate::local_files::replace_at;
#[cfg(not(unix))]
use crate::local_files::replace_path_non_unix;
use crate::local_files::{create_dir_all_0700, temp_sibling_name};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum FileAction {
    Created,
    Updated,
    Unchanged,
    Printed,
}

impl FileAction {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Updated => "updated",
            Self::Unchanged => "unchanged",
            Self::Printed => "printed",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub(super) struct InitFileReport {
    pub path: String,
    pub kind: String,
    pub action: FileAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
}

pub(super) struct ExistingBackup {
    pub bytes: Vec<u8>,
    pub mode: u32,
}

/// Exclusive state of one planned `mem init` target: prevents printed or unchanged targets from
/// carrying disk writes, and ensures updates always carry their original snapshot for conflict
/// verification and one-time backup publication.
pub(super) enum PlannedEdit {
    Printed {
        snippet: String,
    },
    Unchanged {
        snippet: Option<String>,
    },
    Create {
        new_bytes: Vec<u8>,
        mode: u32,
    },
    Replace {
        new_bytes: Vec<u8>,
        mode: u32,
        backup: ExistingBackup,
    },
}

impl PlannedEdit {
    pub(super) const fn action(&self) -> FileAction {
        match self {
            Self::Printed { .. } => FileAction::Printed,
            Self::Unchanged { .. } => FileAction::Unchanged,
            Self::Create { .. } => FileAction::Created,
            Self::Replace { .. } => FileAction::Updated,
        }
    }

    pub(super) const fn needs_backup(&self) -> bool {
        matches!(self, Self::Replace { .. })
    }
}

pub(super) struct PlannedFile {
    pub path: PathBuf,
    pub kind: &'static str,
    pub edit: PlannedEdit,
}

#[allow(clippy::disallowed_methods)]
pub(super) fn read_existing_file(path: &Path) -> Result<Option<(Vec<u8>, u32)>, KernelError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(KernelError::Storage(format!(
                "failed inspecting '{}': {err}",
                path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(KernelError::PrivilegeViolation(format!(
            "refusing to modify symlinked harness target '{}'",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(KernelError::InvalidInput(format!(
            "target path '{}' exists and is not a regular file",
            path.display()
        )));
    }
    let bytes = fs::read(path).map_err(|err| {
        KernelError::Storage(format!("failed reading '{}': {err}", path.display()))
    })?;
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o777
    };
    #[cfg(not(unix))]
    let mode = 0o600;
    Ok(Some((bytes, mode)))
}

/// Plan creation or replacement for a dedicated file fully owned by `mem init`.
pub(super) fn plan_owned_text_file(
    path: PathBuf,
    kind: &'static str,
    content: String,
    print: bool,
) -> Result<PlannedFile, KernelError> {
    if print {
        return Ok(PlannedFile {
            path,
            kind,
            edit: PlannedEdit::Printed { snippet: content },
        });
    }
    let desired_bytes = content.into_bytes();
    let edit = match read_existing_file(&path)? {
        None => PlannedEdit::Create {
            new_bytes: desired_bytes,
            mode: 0o600,
        },
        Some((orig_bytes, mode)) => {
            if orig_bytes == desired_bytes {
                PlannedEdit::Unchanged { snippet: None }
            } else {
                PlannedEdit::Replace {
                    new_bytes: desired_bytes,
                    mode,
                    backup: ExistingBackup {
                        bytes: orig_bytes,
                        mode,
                    },
                }
            }
        }
    };
    Ok(PlannedFile { path, kind, edit })
}

pub(super) fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".mem-init.bak");
    PathBuf::from(os)
}

/// Inspect a backup destination without following symlinks.
///
/// Returns `Ok(false)` when absent, `Ok(true)` when an existing regular file (preserved as-is),
/// `Err(PrivilegeViolation)` when a symlink, `Err(InvalidInput)` when a directory or special file,
/// and `Err(Storage)` for any other metadata error.
pub(super) fn validate_backup_destination(bak_path: &Path) -> Result<bool, KernelError> {
    match fs::symlink_metadata(bak_path) {
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(KernelError::Storage(format!(
            "failed inspecting backup destination '{}': {err}",
            bak_path.display()
        ))),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(KernelError::PrivilegeViolation(format!(
                    "refusing to use symlinked backup destination '{}'",
                    bak_path.display()
                )));
            }
            if !meta.is_file() {
                return Err(KernelError::InvalidInput(format!(
                    "backup destination '{}' exists and is not a regular file",
                    bak_path.display()
                )));
            }
            Ok(true)
        }
    }
}

/// Publish a one-time backup with exclusive no-replace semantics (`CLI-06a`).
///
/// If a regular backup file already exists (or wins a concurrent race), keeps it as-is.
/// Rejects symlinks, directories, and non-regular entries.
fn write_backup_no_replace(bak_path: &Path, bytes: &[u8], mode: u32) -> Result<(), KernelError> {
    if validate_backup_destination(bak_path)? {
        return Ok(());
    }

    let parent = bak_path.parent().ok_or_else(|| {
        KernelError::InvalidInput(format!(
            "backup path '{}' has no parent directory",
            bak_path.display()
        ))
    })?;
    let file_name = bak_path.file_name().ok_or_else(|| {
        KernelError::InvalidInput(format!(
            "backup path '{}' has no file name",
            bak_path.display()
        ))
    })?;
    create_dir_all_0700(parent)?;

    let tmp_name = temp_sibling_name(file_name);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        use rustix::fs::{AtFlags, Mode, OFlags};
        use rustix::io::Errno;

        let dir_fd = rustix::fs::open(
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            KernelError::Storage(format!(
                "failed opening backup directory '{}': {e}",
                parent.display()
            ))
        })?;
        let dir_file = File::from(dir_fd);

        let create_mode = Mode::from_raw_mode((mode & 0o777) as _);
        let fd = rustix::fs::openat(
            &dir_file,
            &tmp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            create_mode,
        )
        .map_err(|e| {
            KernelError::Storage(format!(
                "failed creating temp backup file for '{}': {e}",
                bak_path.display()
            ))
        })?;
        let mut file = File::from(fd);

        let write_result = file
            .set_permissions(fs::Permissions::from_mode(mode & 0o777))
            .and_then(|()| file.write_all(bytes))
            .and_then(|()| file.flush())
            .and_then(|()| file.sync_data());
        if let Err(e) = write_result {
            drop(file);
            let _ = rustix::fs::unlinkat(&dir_file, &tmp_name, AtFlags::empty());
            return Err(KernelError::Storage(format!(
                "failed writing temp backup file for '{}': {e}",
                bak_path.display()
            )));
        }
        drop(file);

        let link_res =
            rustix::fs::linkat(&dir_file, &tmp_name, &dir_file, file_name, AtFlags::empty());
        let _ = rustix::fs::unlinkat(&dir_file, &tmp_name, AtFlags::empty());

        match link_res {
            Ok(()) => Ok(()),
            Err(Errno::EXIST) => {
                // Another entry exists (or won a concurrent race); validate it is a regular file.
                let _ = validate_backup_destination(bak_path)?;
                Ok(())
            }
            Err(Errno::PERM | Errno::OPNOTSUPP) => {
                // Fallback for filesystems that disallow hard links: create exclusively in place.
                match rustix::fs::openat(
                    &dir_file,
                    file_name,
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    create_mode,
                ) {
                    Ok(direct_fd) => {
                        let mut direct = File::from(direct_fd);
                        let res = direct
                            .set_permissions(fs::Permissions::from_mode(mode & 0o777))
                            .and_then(|()| direct.write_all(bytes))
                            .and_then(|()| direct.flush())
                            .and_then(|()| direct.sync_data());
                        if let Err(e) = res {
                            drop(direct);
                            let _ = rustix::fs::unlinkat(&dir_file, file_name, AtFlags::empty());
                            return Err(KernelError::Storage(format!(
                                "failed writing backup file '{}': {e}",
                                bak_path.display()
                            )));
                        }
                        Ok(())
                    }
                    Err(Errno::EXIST) => {
                        let _ = validate_backup_destination(bak_path)?;
                        Ok(())
                    }
                    Err(e) => Err(KernelError::Storage(format!(
                        "failed creating backup file '{}': {e}",
                        bak_path.display()
                    ))),
                }
            }
            Err(e) => Err(KernelError::Storage(format!(
                "failed publishing backup file '{}': {e}",
                bak_path.display()
            ))),
        }
    }

    #[cfg(not(unix))]
    {
        let _ = (mode, tmp_name);
        #[allow(clippy::disallowed_methods)]
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(bak_path)
        {
            Ok(mut file) => {
                let res = file
                    .write_all(bytes)
                    .and_then(|()| file.flush())
                    .and_then(|()| file.sync_data());
                if let Err(e) = res {
                    drop(file);
                    let _ = fs::remove_file(bak_path);
                    return Err(KernelError::Storage(format!(
                        "failed writing backup file '{}': {e}",
                        bak_path.display()
                    )));
                }
                Ok(())
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                let _ = validate_backup_destination(bak_path)?;
                Ok(())
            }
            Err(e) => Err(KernelError::Storage(format!(
                "failed creating backup file '{}': {e}",
                bak_path.display()
            ))),
        }
    }
}

#[cfg(unix)]
fn verify_target_in_dir(
    dir_file: &File,
    file_name: &OsStr,
    display_path: &Path,
    expected_orig: Option<&[u8]>,
) -> Result<(), KernelError> {
    use std::io::Read;

    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;

    let conflict = || {
        KernelError::Conflict(format!(
            "{} changed during mem init; re-run",
            display_path.display()
        ))
    };

    match rustix::fs::openat(
        dir_file,
        file_name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Err(Errno::NOENT) => {
            if expected_orig.is_some() {
                return Err(conflict());
            }
            Ok(())
        }
        Err(Errno::LOOP) => Err(conflict()),
        Err(err) => Err(KernelError::Storage(format!(
            "failed re-reading '{}' before commit: {err}",
            display_path.display()
        ))),
        Ok(fd) => {
            let mut file = File::from(fd);
            let meta = file.metadata().map_err(|e| {
                KernelError::Storage(format!(
                    "failed inspecting '{}' before commit: {e}",
                    display_path.display()
                ))
            })?;
            if !meta.is_file() {
                return Err(conflict());
            }
            let Some(expected) = expected_orig else {
                return Err(conflict());
            };
            let mut current = Vec::new();
            file.read_to_end(&mut current).map_err(|e| {
                KernelError::Storage(format!(
                    "failed reading '{}' before commit: {e}",
                    display_path.display()
                ))
            })?;
            if current.as_slice() != expected {
                return Err(conflict());
            }
            Ok(())
        }
    }
}

fn commit_one_write(
    path: &Path,
    new_bytes: &[u8],
    mode: u32,
    existing_backup: Option<&ExistingBackup>,
) -> Result<(), KernelError> {
    let parent = path.parent().ok_or_else(|| {
        KernelError::InvalidInput(format!(
            "target path '{}' has no parent directory",
            path.display()
        ))
    })?;
    let file_name = path.file_name().ok_or_else(|| {
        KernelError::InvalidInput(format!("target path '{}' has no file name", path.display()))
    })?;
    let expected_orig = existing_backup.map(|b| b.bytes.as_slice());

    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags};
        use rustix::io::Errno;

        if expected_orig.is_none() {
            create_dir_all_0700(parent)?;
        }
        let dir_fd = match rustix::fs::open(
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) if expected_orig.is_some() => {
                return Err(KernelError::Conflict(format!(
                    "{} changed during mem init; re-run",
                    path.display()
                )));
            }
            Err(e) => {
                return Err(KernelError::Storage(format!(
                    "failed opening target directory '{}': {e}",
                    parent.display()
                )));
            }
        };
        let dir_file = File::from(dir_fd);

        verify_target_in_dir(&dir_file, file_name, path, expected_orig)?;

        if let Some(backup) = existing_backup {
            let bak_path = backup_path_for(path);
            write_backup_no_replace(&bak_path, &backup.bytes, backup.mode)?;
        }
        replace_at(&dir_file, file_name, path, new_bytes, mode)
    }

    #[cfg(not(unix))]
    {
        let _ = mode;
        if expected_orig.is_none() {
            create_dir_all_0700(parent)?;
        }
        let current = read_existing_file(path)?;
        if current.as_ref().map(|(b, _)| b.as_slice()) != expected_orig {
            return Err(KernelError::Conflict(format!(
                "{} changed during mem init; re-run",
                path.display()
            )));
        }
        if let Some(backup) = existing_backup {
            let bak_path = backup_path_for(path);
            write_backup_no_replace(&bak_path, &backup.bytes, backup.mode)?;
        }
        replace_path_non_unix(parent, file_name, path, new_bytes)
    }
}

pub(super) fn commit_planned_files(
    planned: Vec<PlannedFile>,
) -> Result<Vec<InitFileReport>, KernelError> {
    let mut reports = Vec::with_capacity(planned.len());
    for file in planned {
        let action = file.edit.action();
        let snippet = match file.edit {
            PlannedEdit::Printed { snippet } => Some(snippet),
            PlannedEdit::Unchanged { snippet } => snippet,
            PlannedEdit::Create { new_bytes, mode } => {
                commit_one_write(&file.path, &new_bytes, mode, None)?;
                None
            }
            PlannedEdit::Replace {
                new_bytes,
                mode,
                backup,
            } => {
                commit_one_write(&file.path, &new_bytes, mode, Some(&backup))?;
                None
            }
        };
        reports.push(InitFileReport {
            path: file.path.to_string_lossy().into_owned(),
            kind: file.kind.to_owned(),
            action,
            snippet,
        });
    }
    Ok(reports)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn write_backup_no_replace_keeps_first_backup_and_rejects_dir_or_symlink() {
        let dir = TempDir::new().unwrap();
        let bak = dir.path().join("settings.json.mem-init.bak");

        // First write succeeds; second write leaves the first backup untouched.
        write_backup_no_replace(&bak, b"first-backup", 0o600).unwrap();
        write_backup_no_replace(&bak, b"second-backup", 0o600).unwrap();
        assert_eq!(fs::read(&bak).unwrap(), b"first-backup");

        // Directory at backup path fails with InvalidInput.
        let dir_bak = dir.path().join("dir.mem-init.bak");
        fs::create_dir_all(&dir_bak).unwrap();
        assert!(matches!(
            write_backup_no_replace(&dir_bak, b"data", 0o600),
            Err(KernelError::InvalidInput(_))
        ));

        // Dangling symlink at backup path fails with PrivilegeViolation.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let sym_bak = dir.path().join("sym.mem-init.bak");
            symlink(dir.path().join("missing"), &sym_bak).unwrap();
            assert!(matches!(
                write_backup_no_replace(&sym_bak, b"data", 0o600),
                Err(KernelError::PrivilegeViolation(_))
            ));
        }
    }
}
