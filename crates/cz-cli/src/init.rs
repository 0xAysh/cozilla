//! Zero-friction setup (`mem init [--harness claude|codex|t3] [--print]`, `CLI-06a`, `CNN-01`, `INV-03`).
//!
//! Creates `$MEM_HOME` (`0700`), ensures `store.db` exists, verifies the running `mem` binary,
//! reports the canonical Scope Binding, and optionally installs user-level harness hooks, MCP
//! server entries, and shell deny rules without ever touching Git-tracked repository files.

use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::{Component, Path, PathBuf};

use clap::ValueEnum;
use serde::Serialize;
use serde_json::Value;

use cz_core::{
    Clock, Entropy, Kernel, KernelError, OsClock, OsEntropy, OsWorkspaceFs, WorkspaceFs,
};

use crate::commands::{CommandEnv, binding_to_json};
use crate::config::{LaunchBinding, LaunchConfig};

/// Supported coding-agent harnesses for `mem init --harness <name>` (`CLI-06a`, `CNN-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Harness {
    /// Anthropic Claude Code (`~/.claude/settings.json` + `~/.claude.json`).
    Claude,
    /// OpenAI Codex CLI (`$CODEX_HOME/{config.toml,hooks.json,rules/cozilla-mem.rules}`).
    Codex,
    /// T3 Code (`~/.t3/userdata/settings.json` + installed provider hooks/deny rules).
    T3,
}

impl Harness {
    /// Canonical lowercase wire identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::T3 => "t3",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum FileAction {
    #[allow(dead_code)]
    Created,
    #[allow(dead_code)]
    Updated,
    #[allow(dead_code)]
    Unchanged,
    #[allow(dead_code)]
    Printed,
}

impl FileAction {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Updated => "updated",
            Self::Unchanged => "unchanged",
            Self::Printed => "printed",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
struct InitFileReport {
    path: String,
    kind: String,
    action: FileAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    snippet: Option<String>,
}

#[derive(Debug, Serialize)]
struct InitReport {
    mem_home: String,
    db_path: String,
    mem_binary: String,
    harness: Option<&'static str>,
    mode: &'static str,
    binding: Value,
    files: Vec<InitFileReport>,
    notices: Vec<String>,
}

struct PreflightContext {
    binding: LaunchBinding,
    mem_binary: PathBuf,
}

#[cfg(unix)]
fn current_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

/// Ensure `$MEM_HOME` exists as a real `0700` directory owned by the current UID (`CLI-06a`).
///
/// Tightens looser permissions on an owned directory to `0700` without following symlinks.
/// Rejects symlinks, non-directories, and foreign-owned directories with `PrivilegeViolation`.
pub(crate) fn ensure_mem_home(mem_home: &Path) -> Result<(), KernelError> {
    #[cfg(unix)]
    {
        ensure_mem_home_for_uid(mem_home, current_uid())
    }
    #[cfg(not(unix))]
    {
        match fs::symlink_metadata(mem_home) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(KernelError::PrivilegeViolation(format!(
                        "MEM_HOME '{}' must be a real directory, not a symlink",
                        mem_home.display()
                    )));
                }
                Ok(())
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                fs::create_dir_all(mem_home).map_err(|e| {
                    KernelError::Storage(format!(
                        "failed creating MEM_HOME '{}': {e}",
                        mem_home.display()
                    ))
                })
            }
            Err(err) => Err(KernelError::Storage(format!(
                "failed inspecting MEM_HOME '{}': {err}",
                mem_home.display()
            ))),
        }
    }
}

#[cfg(unix)]
fn ensure_mem_home_for_uid(mem_home: &Path, expected_uid: u32) -> Result<(), KernelError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    use rustix::fs::{Mode, OFlags};

    match fs::symlink_metadata(mem_home) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(KernelError::PrivilegeViolation(format!(
                    "MEM_HOME '{}' must be a real directory, not a symlink",
                    mem_home.display()
                )));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if let Some(parent) = mem_home.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent).map_err(|e| {
                    KernelError::Storage(format!(
                        "failed creating parent directory for MEM_HOME '{}': {e}",
                        parent.display()
                    ))
                })?;
            }
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            if let Err(err) = builder.create(mem_home)
                && err.kind() != ErrorKind::AlreadyExists
            {
                return Err(KernelError::Storage(format!(
                    "failed creating MEM_HOME '{}': {err}",
                    mem_home.display()
                )));
            }
        }
        Err(err) => {
            return Err(KernelError::Storage(format!(
                "failed inspecting MEM_HOME '{}': {err}",
                mem_home.display()
            )));
        }
    }

    let fd = rustix::fs::open(
        mem_home,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        KernelError::PrivilegeViolation(format!(
            "failed opening MEM_HOME '{}' securely without following symlinks: {e}",
            mem_home.display()
        ))
    })?;
    let dir_file = File::from(fd);
    let meta = dir_file
        .metadata()
        .map_err(|e| KernelError::Storage(format!("failed fstat on MEM_HOME: {e}")))?;
    if !meta.is_dir() {
        return Err(KernelError::PrivilegeViolation(format!(
            "MEM_HOME '{}' is not a directory",
            mem_home.display()
        )));
    }
    if meta.uid() != expected_uid {
        return Err(KernelError::PrivilegeViolation(format!(
            "MEM_HOME '{}' is not owned by the current UID",
            mem_home.display()
        )));
    }
    if (meta.permissions().mode() & 0o777) != 0o700 {
        dir_file
            .set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(|e| {
                KernelError::Storage(format!(
                    "failed tightening MEM_HOME '{}' permissions to 0700: {e}",
                    mem_home.display()
                ))
            })?;
        let tightened = dir_file
            .metadata()
            .map_err(|e| KernelError::Storage(format!("failed re-stating MEM_HOME: {e}")))?;
        if (tightened.permissions().mode() & 0o777) != 0o700 || tightened.uid() != expected_uid {
            return Err(KernelError::PrivilegeViolation(format!(
                "MEM_HOME '{}' permissions could not be tightened to 0700",
                mem_home.display()
            )));
        }
    }
    Ok(())
}

/// Verify `mem_binary` resolves to an existing, regular, executable file (`CLI-06a`).
#[allow(clippy::disallowed_methods)]
fn verify_mem_binary(mem_binary: Option<&Path>) -> Result<PathBuf, KernelError> {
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
    Ok(canonical)
}

/// Resolve a path that may not exist yet by canonicalizing its nearest existing ancestor
/// and applying the remaining lexical path components.
fn resolve_canonical_path(path: &Path, base_dir: Option<&Path>) -> Result<PathBuf, KernelError> {
    enum TailComp {
        Normal(std::ffi::OsString),
        ParentDir,
    }

    let anchored = if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(base) = base_dir {
        base.join(path)
    } else {
        path.to_path_buf()
    };

    let mut existing = anchored.as_path();
    let mut tail: Vec<TailComp> = Vec::new();
    loop {
        match fs::canonicalize(existing) {
            Ok(mut canon) => {
                for comp in tail.into_iter().rev() {
                    match comp {
                        TailComp::Normal(seg) => canon.push(seg),
                        TailComp::ParentDir => {
                            let _ = canon.pop();
                        }
                    }
                }
                return Ok(canon);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if let Some(comp) = existing.components().next_back() {
                    match comp {
                        Component::Normal(seg) => tail.push(TailComp::Normal(seg.to_os_string())),
                        Component::ParentDir => tail.push(TailComp::ParentDir),
                        Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
                    }
                } else {
                    return Ok(anchored);
                }
                match existing.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() => existing = parent,
                    _ => return Ok(anchored),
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
}

/// Resolve the canonical path of a file's parent directory (even if not yet created).
fn resolve_canonical_parent(
    target: &Path,
    base_dir: Option<&Path>,
) -> Result<PathBuf, KernelError> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    resolve_canonical_path(parent, base_dir)
}

/// Enforce `INV-03`: refuse any target whose canonical parent directory (or canonical existing
/// target) lies inside the current workspace's Git worktree root.
fn check_inv03_guard(
    binding: &LaunchBinding,
    mem_home: &Path,
    db_path: &Path,
    target_files: &[PathBuf],
) -> Result<(), KernelError> {
    let Some(ref raw_wt_root) = binding.worktree_root else {
        return Ok(());
    };
    let wt_root = fs::canonicalize(raw_wt_root).unwrap_or_else(|_| raw_wt_root.clone());
    let base_dir = binding.workspace_root.as_deref();

    let canon_mem_home = resolve_canonical_path(mem_home, base_dir)?;
    if canon_mem_home.starts_with(&wt_root) {
        return Err(KernelError::PrivilegeViolation(format!(
            "refusing to initialize MEM_HOME '{}' inside Git worktree '{}' (INV-03)",
            mem_home.display(),
            wt_root.display()
        )));
    }

    let canon_db_parent = resolve_canonical_parent(db_path, base_dir)?;
    if canon_db_parent.starts_with(&wt_root) {
        return Err(KernelError::PrivilegeViolation(format!(
            "refusing to initialize store '{}' inside Git worktree '{}' (INV-03)",
            db_path.display(),
            wt_root.display()
        )));
    }

    for target in target_files {
        let canon_parent = resolve_canonical_parent(target, base_dir)?;
        if canon_parent.starts_with(&wt_root) {
            return Err(KernelError::PrivilegeViolation(format!(
                "refusing to write harness config '{}' inside Git worktree '{}' (INV-03)",
                target.display(),
                wt_root.display()
            )));
        }
        if let Ok(canon_target) = fs::canonicalize(target)
            && canon_target.starts_with(&wt_root)
        {
            return Err(KernelError::PrivilegeViolation(format!(
                "refusing to write harness config '{}' resolving inside Git worktree '{}' (INV-03)",
                target.display(),
                wt_root.display()
            )));
        }
    }
    Ok(())
}

fn claude_settings_path(launch: &LaunchConfig) -> Result<PathBuf, KernelError> {
    if let Some(ref dir) = launch.claude_config_dir {
        Ok(dir.join("settings.json"))
    } else if let Some(ref home) = launch.user_home {
        Ok(home.join(".claude").join("settings.json"))
    } else {
        Err(KernelError::InvalidInput(
            "HOME or CLAUDE_CONFIG_DIR must be set to configure Claude Code".to_owned(),
        ))
    }
}

fn claude_json_path(launch: &LaunchConfig) -> Result<PathBuf, KernelError> {
    if let Some(ref dir) = launch.claude_config_dir {
        Ok(dir.join(".claude.json"))
    } else if let Some(ref home) = launch.user_home {
        Ok(home.join(".claude.json"))
    } else {
        Err(KernelError::InvalidInput(
            "HOME or CLAUDE_CONFIG_DIR must be set to configure Claude Code".to_owned(),
        ))
    }
}

fn claude_config_dir(launch: &LaunchConfig) -> Option<PathBuf> {
    launch
        .claude_config_dir
        .clone()
        .or_else(|| launch.user_home.as_ref().map(|h| h.join(".claude")))
}

fn codex_home_dir(launch: &LaunchConfig) -> Result<PathBuf, KernelError> {
    if let Some(ref dir) = launch.codex_home {
        Ok(dir.clone())
    } else if let Some(ref home) = launch.user_home {
        Ok(home.join(".codex"))
    } else {
        Err(KernelError::InvalidInput(
            "HOME or CODEX_HOME must be set to configure Codex CLI".to_owned(),
        ))
    }
}

fn codex_home_opt(launch: &LaunchConfig) -> Option<PathBuf> {
    launch
        .codex_home
        .clone()
        .or_else(|| launch.user_home.as_ref().map(|h| h.join(".codex")))
}

fn t3_settings_path(launch: &LaunchConfig) -> Result<PathBuf, KernelError> {
    let home = launch.user_home.as_ref().ok_or_else(|| {
        KernelError::InvalidInput("HOME must be set to configure T3 Code".to_owned())
    })?;
    Ok(home.join(".t3").join("userdata").join("settings.json"))
}

#[allow(clippy::disallowed_methods)]
fn dir_exists(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_dir())
}

fn planned_target_paths(
    launch: &LaunchConfig,
    harness: Option<Harness>,
) -> Result<Vec<PathBuf>, KernelError> {
    let Some(h) = harness else {
        return Ok(Vec::new());
    };
    match h {
        Harness::Claude => Ok(vec![
            claude_settings_path(launch)?,
            claude_json_path(launch)?,
        ]),
        Harness::Codex => {
            let codex_dir = codex_home_dir(launch)?;
            Ok(vec![
                codex_dir.join("config.toml"),
                codex_dir.join("hooks.json"),
                codex_dir.join("rules").join("cozilla-mem.rules"),
            ])
        }
        Harness::T3 => {
            let mut paths = vec![t3_settings_path(launch)?];
            if let Some(cdir) = claude_config_dir(launch)
                && dir_exists(&cdir)
            {
                paths.push(cdir.join("settings.json"));
            }
            if let Some(xdir) = codex_home_opt(launch)
                && dir_exists(&xdir)
            {
                paths.push(xdir.join("hooks.json"));
                paths.push(xdir.join("rules").join("cozilla-mem.rules"));
            }
            Ok(paths)
        }
    }
}

fn preflight_init(
    launch: &LaunchConfig,
    harness: Option<Harness>,
) -> Result<PreflightContext, KernelError> {
    let binding = launch.resolve_binding(None, &[], None)?;
    let mem_binary = verify_mem_binary(launch.mem_binary.as_deref())?;
    let targets = planned_target_paths(launch, harness)?;
    check_inv03_guard(&binding, &launch.mem_home, &launch.db_path, &targets)?;
    Ok(PreflightContext {
        binding,
        mem_binary,
    })
}

/// Process-entry preflight for `mem init`: validates binding, `mem_binary`, and `INV-03`,
/// then creates/tightens `$MEM_HOME` (`0700`) strictly BEFORE `Kernel::open` (`CLI-06a`).
pub(crate) fn preflight_and_prepare_mem_home(
    launch: &LaunchConfig,
    harness: Option<Harness>,
) -> Result<(), KernelError> {
    let _ = preflight_init(launch, harness)?;
    ensure_mem_home(&launch.mem_home)
}

#[allow(clippy::disallowed_methods)]
fn ensure_store_db_exists<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    launch: &LaunchConfig,
) -> Result<(), KernelError> {
    if kernel.config().db_path == launch.db_path && fs::metadata(&launch.db_path).is_ok() {
        return Ok(());
    }
    if fs::metadata(&launch.db_path).is_ok() {
        return Ok(());
    }
    let _opened = Kernel::open(
        launch.kernel_config(None),
        OsClock::new(),
        OsWorkspaceFs::new(),
        OsEntropy::new(),
    )?;
    Ok(())
}

fn write_line(out: &mut dyn Write, line: &str) -> Result<(), KernelError> {
    writeln!(out, "{line}").map_err(|e| KernelError::Storage(format!("stdout write error: {e}")))
}

/// Execute `mem init [--harness claude|codex|t3] [--print]` (`CLI-06a`, `CNN-01`, `INV-03`).
pub(crate) fn cmd_init<C: Clock, F: WorkspaceFs, E: Entropy>(
    env: &mut CommandEnv<'_, '_, C, F, E>,
    harness: Option<Harness>,
    print: bool,
) -> Result<i32, KernelError> {
    let preflight = preflight_init(env.launch, harness)?;
    ensure_mem_home(&env.launch.mem_home)?;
    ensure_store_db_exists(env.kernel, env.launch)?;

    let files = Vec::<InitFileReport>::new();
    let notices = Vec::<String>::new();

    let report = InitReport {
        mem_home: env.launch.mem_home.to_string_lossy().into_owned(),
        db_path: env.launch.db_path.to_string_lossy().into_owned(),
        mem_binary: preflight.mem_binary.to_string_lossy().into_owned(),
        harness: harness.map(Harness::as_str),
        mode: if print { "print" } else { "write" },
        binding: binding_to_json(&preflight.binding),
        files,
        notices,
    };

    if env.as_json {
        write_line(env.io.stdout, &serde_json::to_string(&report)?)?;
    } else {
        write_line(env.io.stdout, &format!("mem_home: {}", report.mem_home))?;
        write_line(env.io.stdout, &format!("db_path: {}", report.db_path))?;
        write_line(env.io.stdout, &format!("mem_binary: {}", report.mem_binary))?;
        let mut scope_line = format!(
            "scope: {} ({})",
            preflight.binding.chain.primary,
            preflight.binding.source.as_str()
        );
        if let Some(ref parent) = preflight.binding.parent {
            scope_line.push_str(&format!(", parent={parent}"));
        }
        if preflight.binding.ephemeral {
            scope_line.push_str(", ephemeral");
        }
        write_line(env.io.stdout, &scope_line)?;

        for file in &report.files {
            if let Some(ref snippet) = file.snippet {
                write_line(
                    env.io.stdout,
                    &format!("target: {} ({})", file.path, file.kind),
                )?;
                write!(env.io.stdout, "{snippet}")
                    .map_err(|e| KernelError::Storage(format!("stdout write error: {e}")))?;
                if !snippet.ends_with('\n') {
                    write_line(env.io.stdout, "")?;
                }
            } else {
                write_line(
                    env.io.stdout,
                    &format!("{}: {} ({})", file.action.as_str(), file.path, file.kind),
                )?;
            }
        }
        for notice in &report.notices {
            write_line(env.io.stdout, &format!("notice: {notice}"))?;
        }
    }

    Ok(0)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[cfg(unix)]
    #[test]
    fn ensure_mem_home_rejects_foreign_uid() {
        let dir = TempDir::new().unwrap();
        let mem_home = dir.path().join("mem_home");
        ensure_mem_home(&mem_home).unwrap();
        let foreign_uid = current_uid().wrapping_add(1);
        assert!(matches!(
            ensure_mem_home_for_uid(&mem_home, foreign_uid),
            Err(KernelError::PrivilegeViolation(_))
        ));
    }
}
