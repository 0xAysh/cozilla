//! Zero-friction setup (`mem init [--harness claude|codex|t3] [--print]`, `CLI-06a`, `CNN-01`, `INV-03`).
//!
//! Creates `$MEM_HOME` (`0700`), ensures `store.db` exists, verifies the running `mem` binary,
//! reports the canonical Scope Binding, and optionally installs user-level harness hooks, MCP
//! server entries, and shell deny rules without ever touching Git-tracked repository files.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
#[cfg(not(unix))]
use std::path::Component;
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use serde::Serialize;
use serde_json::{Map, Value, json};

use cz_core::{Entropy, KernelError, OsEntropy};

use crate::commands::binding_to_json;
use crate::config::{LaunchBinding, LaunchConfig};
use crate::io::{CliIo, write_stdout_line};

const AUTHOR_CLAUDE: &str = "claude-code:agent";
const AUTHOR_CODEX: &str = "codex:agent";
const AUTHOR_T3: &str = "t3:agent";
const CODEX_TRUST_NOTICE: &str = "Run /hooks inside Codex to trust the new hooks (Codex keeps new hooks Untrusted until approved).";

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
    Created,
    Updated,
    Unchanged,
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

struct ExistingBackup {
    bytes: Vec<u8>,
    mode: u32,
}

struct PendingWrite {
    new_bytes: Vec<u8>,
    mode: u32,
    existing_backup: Option<ExistingBackup>,
}

struct PlannedFile {
    path: PathBuf,
    kind: &'static str,
    action: FileAction,
    snippet: Option<String>,
    write_op: Option<PendingWrite>,
}

struct PreflightContext {
    binding: LaunchBinding,
    mem_home: PathBuf,
    db_path: PathBuf,
    mem_binary: String,
}

#[cfg(unix)]
fn current_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

/// Strip trailing path separators and terminal `.` components so leaf symlink inspection
/// inspects the real leaf entry rather than letting the OS traverse a symlinked directory prefix.
/// Preserves meaningful `..` parent traversal and the root directory `/`.
fn normalize_trailing_slashes_and_dots(path: &Path) -> PathBuf {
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

/// Ensure `$MEM_HOME` exists as a real `0700` directory owned by the current UID (`CLI-06a`).
///
/// Tightens looser permissions on an owned directory to `0700` without following symlinks.
/// Rejects symlinks (including trailing `/` or `/.`), non-directories, and foreign-owned
/// directories with `PrivilegeViolation`.
pub(crate) fn ensure_mem_home(mem_home: &Path) -> Result<(), KernelError> {
    #[cfg(unix)]
    {
        ensure_mem_home_for_uid(mem_home, current_uid())
    }
    #[cfg(not(unix))]
    {
        let normalized = normalize_trailing_slashes_and_dots(mem_home);
        match fs::symlink_metadata(&normalized) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(KernelError::PrivilegeViolation(format!(
                        "MEM_HOME '{}' must be a real directory, not a symlink",
                        mem_home.display()
                    )));
                }
                Ok(())
            }
            Err(err) if err.kind() == ErrorKind::NotFound => fs::create_dir_all(&normalized)
                .map_err(|e| {
                    KernelError::Storage(format!(
                        "failed creating MEM_HOME '{}': {e}",
                        mem_home.display()
                    ))
                }),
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

    let normalized = normalize_trailing_slashes_and_dots(mem_home);

    match fs::symlink_metadata(&normalized) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(KernelError::PrivilegeViolation(format!(
                    "MEM_HOME '{}' must be a real directory, not a symlink",
                    mem_home.display()
                )));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if let Some(parent) = normalized.parent()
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
            if let Err(err) = builder.create(&normalized)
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
                    "failed opening parent directory of MEM_HOME '{}': {e}",
                    mem_home.display()
                ))
            })?;
            let parent_file = File::from(parent_fd);
            rustix::fs::openat(&parent_file, leaf, open_flags, Mode::empty())
        }
        _ => rustix::fs::open(&normalized, open_flags, Mode::empty()),
    }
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

/// Require a canonical executable path to be valid UTF-8 so harness JSON/TOML/shell rendering
/// never installs a lossy `U+FFFD` replacement path (`CLI-06a`).
fn require_utf8_binary_path(canonical: &Path) -> Result<String, KernelError> {
    canonical
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| {
            KernelError::InvalidInput(format!(
                "mem binary path '{}' is not valid UTF-8 and cannot be installed into harness configuration",
                canonical.display()
            ))
        })
}

/// Verify `mem_binary` resolves to an existing, regular, executable file with a valid UTF-8 path (`CLI-06a`).
#[allow(clippy::disallowed_methods)]
fn verify_mem_binary(mem_binary: Option<&Path>) -> Result<String, KernelError> {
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
fn resolve_canonical_parent(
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
fn check_inv03_guard(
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

fn claude_settings_path(launch: &LaunchConfig) -> Result<PathBuf, KernelError> {
    if let Some(ref dir) = launch.claude_config_dir {
        Ok(launch
            .resolve_path_against_launch_cwd(dir)?
            .join("settings.json"))
    } else if let Some(ref home) = launch.user_home {
        Ok(launch
            .resolve_path_against_launch_cwd(home)?
            .join(".claude")
            .join("settings.json"))
    } else {
        Err(KernelError::InvalidInput(
            "HOME or CLAUDE_CONFIG_DIR must be set to configure Claude Code".to_owned(),
        ))
    }
}

fn claude_json_path(launch: &LaunchConfig) -> Result<PathBuf, KernelError> {
    if let Some(ref dir) = launch.claude_config_dir {
        Ok(launch
            .resolve_path_against_launch_cwd(dir)?
            .join(".claude.json"))
    } else if let Some(ref home) = launch.user_home {
        Ok(launch
            .resolve_path_against_launch_cwd(home)?
            .join(".claude.json"))
    } else {
        Err(KernelError::InvalidInput(
            "HOME or CLAUDE_CONFIG_DIR must be set to configure Claude Code".to_owned(),
        ))
    }
}

fn claude_config_dir(launch: &LaunchConfig) -> Result<Option<PathBuf>, KernelError> {
    if let Some(ref dir) = launch.claude_config_dir {
        Ok(Some(launch.resolve_path_against_launch_cwd(dir)?))
    } else if let Some(ref home) = launch.user_home {
        Ok(Some(
            launch
                .resolve_path_against_launch_cwd(home)?
                .join(".claude"),
        ))
    } else {
        Ok(None)
    }
}

fn codex_home_dir(launch: &LaunchConfig) -> Result<PathBuf, KernelError> {
    if let Some(ref dir) = launch.codex_home {
        launch.resolve_path_against_launch_cwd(dir)
    } else if let Some(ref home) = launch.user_home {
        Ok(launch.resolve_path_against_launch_cwd(home)?.join(".codex"))
    } else {
        Err(KernelError::InvalidInput(
            "HOME or CODEX_HOME must be set to configure Codex CLI".to_owned(),
        ))
    }
}

fn codex_home_opt(launch: &LaunchConfig) -> Result<Option<PathBuf>, KernelError> {
    if let Some(ref dir) = launch.codex_home {
        Ok(Some(launch.resolve_path_against_launch_cwd(dir)?))
    } else if let Some(ref home) = launch.user_home {
        Ok(Some(
            launch.resolve_path_against_launch_cwd(home)?.join(".codex"),
        ))
    } else {
        Ok(None)
    }
}

fn t3_settings_path(launch: &LaunchConfig) -> Result<PathBuf, KernelError> {
    let home = launch.user_home.as_ref().ok_or_else(|| {
        KernelError::InvalidInput("HOME must be set to configure T3 Code".to_owned())
    })?;
    Ok(launch
        .resolve_path_against_launch_cwd(home)?
        .join(".t3")
        .join("userdata")
        .join("settings.json"))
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
            if let Some(cdir) = claude_config_dir(launch)?
                && dir_exists(&cdir)
            {
                paths.push(cdir.join("settings.json"));
            }
            if let Some(xdir) = codex_home_opt(launch)?
                && dir_exists(&xdir)
            {
                paths.push(xdir.join("hooks.json"));
                paths.push(xdir.join("rules").join("cozilla-mem.rules"));
            }
            Ok(paths)
        }
    }
}

fn posix_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

fn hook_command(author: &str, mem_binary: &str, event: &str) -> String {
    format!(
        "MEM_AUTHOR={author} {} hook {event}",
        posix_single_quote(mem_binary)
    )
}

fn build_hook_specs(author: &str, mem_binary: &str) -> [(&'static str, String, Value); 3] {
    let ups_cmd = hook_command(author, mem_binary, "user-prompt-submit");
    let ptu_cmd = hook_command(author, mem_binary, "post-tool-use");
    let stop_cmd = hook_command(author, mem_binary, "stop");
    [
        (
            "UserPromptSubmit",
            ups_cmd.clone(),
            json!({
                "hooks": [
                    {
                        "type": "command",
                        "command": ups_cmd,
                        "timeout": 10
                    }
                ]
            }),
        ),
        (
            "PostToolUse",
            ptu_cmd.clone(),
            json!({
                "matcher": "*",
                "hooks": [
                    {
                        "type": "command",
                        "command": ptu_cmd,
                        "timeout": 10
                    }
                ]
            }),
        ),
        (
            "Stop",
            stop_cmd.clone(),
            json!({
                "hooks": [
                    {
                        "type": "command",
                        "command": stop_cmd,
                        "timeout": 15
                    }
                ]
            }),
        ),
    ]
}

fn claude_deny_rules(mem_binary: &str) -> Vec<String> {
    let mut rules = Vec::with_capacity(12);
    for prefix in ["mem", mem_binary] {
        rules.push(format!("Bash({prefix} approve *)"));
        rules.push(format!("Bash({prefix} forget *)"));
        rules.push(format!("Bash({prefix} session prune *)"));
        rules.push(format!("Bash({prefix} inbox *--include-tainted*)"));
        rules.push(format!("Bash({prefix} save *--pin*)"));
        rules.push(format!("Bash({prefix} save *--approve*)"));
    }
    rules
}

fn mcp_server_entry(author: &str, mem_binary: &str, include_stdio_type: bool) -> Value {
    let mut obj = Map::new();
    if include_stdio_type {
        obj.insert("type".to_owned(), Value::String("stdio".to_owned()));
    }
    obj.insert("command".to_owned(), Value::String(mem_binary.to_owned()));
    obj.insert("args".to_owned(), json!(["mcp"]));
    obj.insert("env".to_owned(), json!({ "MEM_AUTHOR": author }));
    Value::Object(obj)
}

fn pretty_json_with_newline(value: &Value) -> Result<String, KernelError> {
    let mut out = serde_json::to_string_pretty(value)?;
    out.push('\n');
    Ok(out)
}

fn group_matcher_covers_all(group: &Value) -> bool {
    match group.get("matcher") {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.is_empty() || s == "*",
        Some(_) => false,
    }
}

fn group_has_command(group: &Value, expected_cmd: &str) -> bool {
    group
        .get("hooks")
        .and_then(Value::as_array)
        .is_some_and(|handlers| {
            handlers
                .iter()
                .any(|handler| handler.get("command").and_then(Value::as_str) == Some(expected_cmd))
        })
}

fn merge_hooks_into_object(
    root: &mut Map<String, Value>,
    path: &Path,
    author: &str,
    mem_binary: &str,
    notices: &mut Vec<String>,
) -> Result<bool, KernelError> {
    let hooks_entry = root
        .entry("hooks".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let hooks_obj = hooks_entry.as_object_mut().ok_or_else(|| {
        KernelError::InvalidInput(format!(
            "expected 'hooks' to be a JSON object in '{}'",
            path.display()
        ))
    })?;

    let mut changed = false;
    for (event_name, expected_cmd, group) in build_hook_specs(author, mem_binary) {
        let arr_entry = hooks_obj
            .entry(event_name.to_owned())
            .or_insert_with(|| Value::Array(Vec::new()));
        let groups = arr_entry.as_array_mut().ok_or_else(|| {
            KernelError::InvalidInput(format!(
                "expected 'hooks.{event_name}' to be a JSON array in '{}'",
                path.display()
            ))
        })?;
        let already_covers_all = groups.iter().any(|existing_group| {
            group_matcher_covers_all(existing_group)
                && group_has_command(existing_group, &expected_cmd)
        });
        if !already_covers_all {
            let has_restricted_overlap = groups.iter().any(|existing_group| {
                !group_matcher_covers_all(existing_group)
                    && group_has_command(existing_group, &expected_cmd)
            });
            groups.push(group);
            changed = true;
            if has_restricted_overlap {
                notices.push(format!(
                    "Existing hooks.{event_name} group in '{}' runs mem with a restricted matcher; appended an all-tools group too (remove the custom restricted group to avoid duplicate hook execution).",
                    path.display()
                ));
            }
        }
    }
    Ok(changed)
}

fn merge_deny_rules_into_object(
    root: &mut Map<String, Value>,
    path: &Path,
    mem_binary: &str,
) -> Result<bool, KernelError> {
    let perms_entry = root
        .entry("permissions".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let perms_obj = perms_entry.as_object_mut().ok_or_else(|| {
        KernelError::InvalidInput(format!(
            "expected 'permissions' to be a JSON object in '{}'",
            path.display()
        ))
    })?;
    let deny_entry = perms_obj
        .entry("deny".to_owned())
        .or_insert_with(|| Value::Array(Vec::new()));
    let deny_arr = deny_entry.as_array_mut().ok_or_else(|| {
        KernelError::InvalidInput(format!(
            "expected 'permissions.deny' to be a JSON array in '{}'",
            path.display()
        ))
    })?;

    let mut changed = false;
    for rule in claude_deny_rules(mem_binary) {
        if !deny_arr.iter().any(|v| v.as_str() == Some(rule.as_str())) {
            deny_arr.push(Value::String(rule));
            changed = true;
        }
    }
    Ok(changed)
}

fn merge_mcp_server_into_object(
    root: &mut Map<String, Value>,
    path: &Path,
    entry: Value,
    notices: &mut Vec<String>,
) -> Result<bool, KernelError> {
    let servers_entry = root
        .entry("mcpServers".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let servers_obj = servers_entry.as_object_mut().ok_or_else(|| {
        KernelError::InvalidInput(format!(
            "expected 'mcpServers' to be a JSON object in '{}'",
            path.display()
        ))
    })?;

    if let Some(existing) = servers_obj.get("mem") {
        if *existing != entry {
            notices.push(format!(
                "Existing mcpServers.mem in '{}' differs from generated config; left untouched.",
                path.display()
            ));
        }
        return Ok(false);
    }

    servers_obj.insert("mem".to_owned(), entry);
    Ok(true)
}

#[allow(clippy::disallowed_methods)]
fn read_existing_file(path: &Path) -> Result<Option<(Vec<u8>, u32)>, KernelError> {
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

fn plan_json_merge<F>(
    path: PathBuf,
    kind: &'static str,
    print: bool,
    mut apply: F,
) -> Result<PlannedFile, KernelError>
where
    F: FnMut(&mut Map<String, Value>, &Path) -> Result<bool, KernelError>,
{
    if print {
        let mut snippet_map = Map::new();
        let _ = apply(&mut snippet_map, &path)?;
        let snippet = pretty_json_with_newline(&Value::Object(snippet_map))?;
        return Ok(PlannedFile {
            path,
            kind,
            action: FileAction::Printed,
            snippet: Some(snippet),
            write_op: None,
        });
    }

    let existing = read_existing_file(&path)?;
    let (mut root, existed_backup) = match existing {
        Some((bytes, mode)) => {
            let parsed: Value = serde_json::from_slice(&bytes).map_err(|err| {
                KernelError::InvalidInput(format!("invalid JSON in '{}': {err}", path.display()))
            })?;
            let map = match parsed {
                Value::Object(map) => map,
                _ => {
                    return Err(KernelError::InvalidInput(format!(
                        "expected top-level JSON object in '{}'",
                        path.display()
                    )));
                }
            };
            (map, Some(ExistingBackup { bytes, mode }))
        }
        None => (Map::new(), None),
    };

    let changed = apply(&mut root, &path)?;
    if !changed && existed_backup.is_some() {
        return Ok(PlannedFile {
            path,
            kind,
            action: FileAction::Unchanged,
            snippet: None,
            write_op: None,
        });
    }

    let rendered = pretty_json_with_newline(&Value::Object(root))?;
    let (action, mode, existing_backup) = match existed_backup {
        Some(bak) => {
            let m = bak.mode;
            (FileAction::Updated, m, Some(bak))
        }
        None => (FileAction::Created, 0o600, None),
    };

    Ok(PlannedFile {
        path,
        kind,
        action,
        snippet: None,
        write_op: Some(PendingWrite {
            new_bytes: rendered.into_bytes(),
            mode,
            existing_backup,
        }),
    })
}

fn plan_claude_settings(
    path: PathBuf,
    mem_binary: &str,
    print: bool,
    notices: &mut Vec<String>,
) -> Result<PlannedFile, KernelError> {
    plan_json_merge(path, "claude_settings", print, |root, p| {
        let hooks_changed = merge_hooks_into_object(root, p, AUTHOR_CLAUDE, mem_binary, notices)?;
        let deny_changed = merge_deny_rules_into_object(root, p, mem_binary)?;
        Ok(hooks_changed || deny_changed)
    })
}

fn plan_claude_mcp(
    path: PathBuf,
    mem_binary: &str,
    print: bool,
    notices: &mut Vec<String>,
) -> Result<PlannedFile, KernelError> {
    let entry = mcp_server_entry(AUTHOR_CLAUDE, mem_binary, true);
    plan_json_merge(path, "claude_mcp", print, |root, p| {
        merge_mcp_server_into_object(root, p, entry.clone(), notices)
    })
}

fn escape_double_quoted_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CodexMcpTomlStatus {
    /// Safe to attempt appending `[mcp_servers.mem]` and validating the candidate TOML.
    CanAppend,
    /// `mcp_servers.mem` already exists in any TOML form (table, subtable, inline, dotted, escaped).
    AlreadyDefined,
    /// `mcp_servers` exists without `mem`, but is not a standard table extendable by a
    /// `[mcp_servers.mem]` header (e.g. inline table, dotted keys, array of tables, or scalar).
    CannotSafelyAppend,
}

fn classify_codex_mcp_toml(toml_text: &str) -> Result<CodexMcpTomlStatus, toml_edit::TomlError> {
    let doc = toml_edit::Document::parse(toml_text)?;
    let Some(mcp_servers) = doc.get("mcp_servers") else {
        return Ok(CodexMcpTomlStatus::CanAppend);
    };
    if mcp_servers
        .as_table_like()
        .is_some_and(|servers| servers.contains_key("mem"))
    {
        return Ok(CodexMcpTomlStatus::AlreadyDefined);
    }
    match mcp_servers {
        toml_edit::Item::Table(table) if !table.is_dotted() => Ok(CodexMcpTomlStatus::CanAppend),
        _ => Ok(CodexMcpTomlStatus::CannotSafelyAppend),
    }
}

fn candidate_defines_mem_binary(candidate_text: &str, mem_binary: &str) -> bool {
    toml_edit::Document::parse(candidate_text)
        .ok()
        .and_then(|doc| {
            doc.get("mcp_servers")
                .and_then(toml_edit::Item::as_table_like)
                .and_then(|servers| servers.get("mem"))
                .and_then(toml_edit::Item::as_table_like)
                .and_then(|mem| mem.get("command"))
                .and_then(toml_edit::Item::as_str)
                .map(|cmd| cmd == mem_binary)
        })
        .unwrap_or(false)
}

fn codex_mcp_toml_block(mem_binary: &str) -> String {
    let escaped_bin = escape_double_quoted_string(mem_binary);
    format!(
        "[mcp_servers.mem]\n\
         command = \"{escaped_bin}\"\n\
         args = [\"mcp\"]\n\
         startup_timeout_sec = 10\n\
         tool_timeout_sec = 30\n\
         \n\
         [mcp_servers.mem.env]\n\
         MEM_AUTHOR = \"{AUTHOR_CODEX}\"\n"
    )
}

fn codex_rules_content(mem_binary: &str) -> String {
    let escaped_bin = escape_double_quoted_string(mem_binary);
    format!(
        "# Managed by `mem init --harness codex`\n\
         prefix_rule(\n\
         \x20   pattern = [\"mem\", [\"approve\", \"forget\"]],\n\
         \x20   decision = \"forbidden\",\n\
         \x20   justification = \"Human-only memory governance command; cannot be executed by the agent.\",\n\
         )\n\
         prefix_rule(\n\
         \x20   pattern = [\"{escaped_bin}\", [\"approve\", \"forget\"]],\n\
         \x20   decision = \"forbidden\",\n\
         \x20   justification = \"Human-only memory governance command; cannot be executed by the agent.\",\n\
         )\n\
         prefix_rule(\n\
         \x20   pattern = [\"mem\", \"session\", \"prune\"],\n\
         \x20   decision = \"forbidden\",\n\
         \x20   justification = \"Human-only session prune command; cannot be executed by the agent.\",\n\
         )\n\
         prefix_rule(\n\
         \x20   pattern = [\"{escaped_bin}\", \"session\", \"prune\"],\n\
         \x20   decision = \"forbidden\",\n\
         \x20   justification = \"Human-only session prune command; cannot be executed by the agent.\",\n\
         )\n\
         prefix_rule(\n\
         \x20   pattern = [\"mem\", [\"inbox\", \"save\"]],\n\
         \x20   decision = \"forbidden\",\n\
         \x20   justification = \"Use the `mem` MCP tools instead of shell `mem inbox`/`mem save` (prefix_rule cannot match mid-command --include-tainted/--pin/--approve flags).\",\n\
         )\n\
         prefix_rule(\n\
         \x20   pattern = [\"{escaped_bin}\", [\"inbox\", \"save\"]],\n\
         \x20   decision = \"forbidden\",\n\
         \x20   justification = \"Use the `mem` MCP tools instead of shell `mem inbox`/`mem save` (prefix_rule cannot match mid-command --include-tainted/--pin/--approve flags).\",\n\
         )\n"
    )
}

fn plan_codex_config_toml(
    path: PathBuf,
    mem_binary: &str,
    print: bool,
    notices: &mut Vec<String>,
) -> Result<PlannedFile, KernelError> {
    let block = codex_mcp_toml_block(mem_binary);
    if print {
        return Ok(PlannedFile {
            path,
            kind: "codex_mcp",
            action: FileAction::Printed,
            snippet: Some(block),
            write_op: None,
        });
    }

    match read_existing_file(&path)? {
        None => Ok(PlannedFile {
            path,
            kind: "codex_mcp",
            action: FileAction::Created,
            snippet: None,
            write_op: Some(PendingWrite {
                new_bytes: block.into_bytes(),
                mode: 0o600,
                existing_backup: None,
            }),
        }),
        Some((orig_bytes, mode)) => {
            let text = std::str::from_utf8(&orig_bytes).map_err(|err| {
                KernelError::InvalidInput(format!(
                    "existing TOML file '{}' is not valid UTF-8: {err}",
                    path.display()
                ))
            })?;
            let status = classify_codex_mcp_toml(text).map_err(|err| {
                KernelError::InvalidInput(format!("invalid TOML in '{}': {err}", path.display()))
            })?;
            match status {
                CodexMcpTomlStatus::AlreadyDefined => {
                    notices.push(format!(
                        "mem MCP server already defined in {}; left untouched",
                        path.display()
                    ));
                    return Ok(PlannedFile {
                        path,
                        kind: "codex_mcp",
                        action: FileAction::Unchanged,
                        snippet: None,
                        write_op: None,
                    });
                }
                CodexMcpTomlStatus::CannotSafelyAppend => {
                    notices.push(format!(
                        "cannot safely append [mcp_servers.mem] to {}: mcp_servers is defined inline; add the printed block manually",
                        path.display()
                    ));
                    return Ok(PlannedFile {
                        path,
                        kind: "codex_mcp",
                        action: FileAction::Unchanged,
                        snippet: Some(block),
                        write_op: None,
                    });
                }
                CodexMcpTomlStatus::CanAppend => {}
            }
            let mut new_bytes = orig_bytes.clone();
            if !new_bytes.is_empty() {
                if new_bytes.ends_with(b"\n\n") {
                    // Already separated by a blank line.
                } else if new_bytes.ends_with(b"\n") {
                    new_bytes.push(b'\n');
                } else {
                    new_bytes.extend_from_slice(b"\n\n");
                }
            }
            new_bytes.extend_from_slice(block.as_bytes());
            let candidate_valid = std::str::from_utf8(&new_bytes)
                .ok()
                .is_some_and(|candidate| candidate_defines_mem_binary(candidate, mem_binary));
            if !candidate_valid {
                notices.push(format!(
                    "cannot safely append [mcp_servers.mem] to {}: appended TOML did not validate; add the printed block manually",
                    path.display()
                ));
                return Ok(PlannedFile {
                    path,
                    kind: "codex_mcp",
                    action: FileAction::Unchanged,
                    snippet: Some(block),
                    write_op: None,
                });
            }
            Ok(PlannedFile {
                path,
                kind: "codex_mcp",
                action: FileAction::Updated,
                snippet: None,
                write_op: Some(PendingWrite {
                    new_bytes,
                    mode,
                    existing_backup: Some(ExistingBackup {
                        bytes: orig_bytes,
                        mode,
                    }),
                }),
            })
        }
    }
}

fn plan_codex_hooks(
    path: PathBuf,
    mem_binary: &str,
    print: bool,
    notices: &mut Vec<String>,
) -> Result<PlannedFile, KernelError> {
    plan_json_merge(path, "codex_hooks", print, |root, p| {
        merge_hooks_into_object(root, p, AUTHOR_CODEX, mem_binary, notices)
    })
}

fn plan_owned_text_file(
    path: PathBuf,
    kind: &'static str,
    content: String,
    print: bool,
) -> Result<PlannedFile, KernelError> {
    if print {
        return Ok(PlannedFile {
            path,
            kind,
            action: FileAction::Printed,
            snippet: Some(content),
            write_op: None,
        });
    }
    let desired_bytes = content.into_bytes();
    match read_existing_file(&path)? {
        None => Ok(PlannedFile {
            path,
            kind,
            action: FileAction::Created,
            snippet: None,
            write_op: Some(PendingWrite {
                new_bytes: desired_bytes,
                mode: 0o600,
                existing_backup: None,
            }),
        }),
        Some((orig_bytes, mode)) => {
            if orig_bytes == desired_bytes {
                return Ok(PlannedFile {
                    path,
                    kind,
                    action: FileAction::Unchanged,
                    snippet: None,
                    write_op: None,
                });
            }
            Ok(PlannedFile {
                path,
                kind,
                action: FileAction::Updated,
                snippet: None,
                write_op: Some(PendingWrite {
                    new_bytes: desired_bytes,
                    mode,
                    existing_backup: Some(ExistingBackup {
                        bytes: orig_bytes,
                        mode,
                    }),
                }),
            })
        }
    }
}

fn plan_codex_rules(
    path: PathBuf,
    mem_binary: &str,
    print: bool,
) -> Result<PlannedFile, KernelError> {
    plan_owned_text_file(path, "codex_rules", codex_rules_content(mem_binary), print)
}

fn plan_t3_settings(
    path: PathBuf,
    mem_binary: &str,
    print: bool,
    notices: &mut Vec<String>,
) -> Result<PlannedFile, KernelError> {
    let entry = mcp_server_entry(AUTHOR_T3, mem_binary, false);
    plan_json_merge(path, "t3_settings", print, |root, p| {
        merge_mcp_server_into_object(root, p, entry.clone(), notices)
    })
}

#[allow(clippy::disallowed_methods)]
fn claude_json_has_mem_mcp(path: &Path) -> bool {
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    let Ok(parsed) = serde_json::from_slice::<Value>(&bytes) else {
        return false;
    };
    parsed
        .get("mcpServers")
        .and_then(Value::as_object)
        .is_some_and(|servers| servers.contains_key("mem"))
}

#[allow(clippy::disallowed_methods)]
fn codex_toml_has_mem_mcp(path: &Path) -> bool {
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    matches!(
        classify_codex_mcp_toml(&text),
        Ok(CodexMcpTomlStatus::AlreadyDefined)
    )
}

fn plan_harness(
    launch: &LaunchConfig,
    harness: Harness,
    mem_binary: &str,
    print: bool,
    notices: &mut Vec<String>,
) -> Result<Vec<PlannedFile>, KernelError> {
    match harness {
        Harness::Claude => Ok(vec![
            plan_claude_settings(claude_settings_path(launch)?, mem_binary, print, notices)?,
            plan_claude_mcp(claude_json_path(launch)?, mem_binary, print, notices)?,
        ]),
        Harness::Codex => {
            let codex_dir = codex_home_dir(launch)?;
            notices.push(CODEX_TRUST_NOTICE.to_owned());
            Ok(vec![
                plan_codex_config_toml(codex_dir.join("config.toml"), mem_binary, print, notices)?,
                plan_codex_hooks(codex_dir.join("hooks.json"), mem_binary, print, notices)?,
                plan_codex_rules(
                    codex_dir.join("rules").join("cozilla-mem.rules"),
                    mem_binary,
                    print,
                )?,
            ])
        }
        Harness::T3 => {
            let mut planned = vec![plan_t3_settings(
                t3_settings_path(launch)?,
                mem_binary,
                print,
                notices,
            )?];

            if let Some(cdir) = claude_config_dir(launch)?
                && dir_exists(&cdir)
            {
                planned.push(plan_claude_settings(
                    cdir.join("settings.json"),
                    mem_binary,
                    print,
                    notices,
                )?);
            }
            if let Ok(cjson) = claude_json_path(launch)
                && claude_json_has_mem_mcp(&cjson)
            {
                notices.push(format!(
                    "Warning: `mem` MCP server is already configured in '{}'; T3 Code also injects ~/.t3/userdata/settings.json, which may cause duplicate MCP registration.",
                    cjson.display()
                ));
            }

            if let Some(xdir) = codex_home_opt(launch)? {
                if dir_exists(&xdir) {
                    planned.push(plan_codex_hooks(
                        xdir.join("hooks.json"),
                        mem_binary,
                        print,
                        notices,
                    )?);
                    planned.push(plan_codex_rules(
                        xdir.join("rules").join("cozilla-mem.rules"),
                        mem_binary,
                        print,
                    )?);
                    notices.push(CODEX_TRUST_NOTICE.to_owned());
                }
                let xtoml = xdir.join("config.toml");
                if codex_toml_has_mem_mcp(&xtoml) {
                    notices.push(format!(
                        "Warning: `mem` MCP server is already configured in '{}'; T3 Code also injects ~/.t3/userdata/settings.json, which may cause duplicate MCP registration.",
                        xtoml.display()
                    ));
                }
            }

            Ok(planned)
        }
    }
}

#[allow(clippy::disallowed_methods)]
fn create_dir_all_0700(dir: &Path) -> Result<(), KernelError> {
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

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".mem-init.bak");
    PathBuf::from(os)
}

/// Inspect a backup destination without following symlinks.
///
/// Returns `Ok(false)` when absent, `Ok(true)` when an existing regular file (preserved as-is),
/// `Err(PrivilegeViolation)` when a symlink, `Err(InvalidInput)` when a directory or special file,
/// and `Err(Storage)` for any other metadata error.
fn validate_backup_destination(bak_path: &Path) -> Result<bool, KernelError> {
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

    let mut rand_bytes = [0u8; 8];
    OsEntropy::new().fill(&mut rand_bytes);
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        file_name.to_string_lossy(),
        std::process::id(),
        hex_lower(&rand_bytes)
    );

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

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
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

#[cfg(unix)]
fn atomic_write_in_dir(
    dir_file: &File,
    file_name: &OsStr,
    display_path: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<(), KernelError> {
    use std::os::unix::fs::PermissionsExt;

    use rustix::fs::{AtFlags, Mode, OFlags};

    let mut rand_bytes = [0u8; 8];
    OsEntropy::new().fill(&mut rand_bytes);
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        file_name.to_string_lossy(),
        std::process::id(),
        hex_lower(&rand_bytes)
    );

    let create_mode = Mode::from_raw_mode((mode & 0o777) as _);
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
        .set_permissions(fs::Permissions::from_mode(mode & 0o777))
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

    if let Err(e) = rustix::fs::renameat(dir_file, &tmp_name, dir_file, file_name) {
        let _ = rustix::fs::unlinkat(dir_file, &tmp_name, AtFlags::empty());
        return Err(KernelError::Storage(format!(
            "failed committing '{}': {e}",
            display_path.display()
        )));
    }
    Ok(())
}

fn commit_one_planned_file(path: &Path, write_op: &PendingWrite) -> Result<(), KernelError> {
    let parent = path.parent().ok_or_else(|| {
        KernelError::InvalidInput(format!(
            "target path '{}' has no parent directory",
            path.display()
        ))
    })?;
    let file_name = path.file_name().ok_or_else(|| {
        KernelError::InvalidInput(format!("target path '{}' has no file name", path.display()))
    })?;
    let expected_orig = write_op
        .existing_backup
        .as_ref()
        .map(|b| b.bytes.as_slice());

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

        if let Some(ref backup) = write_op.existing_backup {
            let bak_path = backup_path_for(path);
            write_backup_no_replace(&bak_path, &backup.bytes, backup.mode)?;
        }
        atomic_write_in_dir(
            &dir_file,
            file_name,
            path,
            &write_op.new_bytes,
            write_op.mode,
        )
    }

    #[cfg(not(unix))]
    {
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
        if let Some(ref backup) = write_op.existing_backup {
            let bak_path = backup_path_for(path);
            write_backup_no_replace(&bak_path, &backup.bytes, backup.mode)?;
        }

        let mut rand_bytes = [0u8; 8];
        OsEntropy::new().fill(&mut rand_bytes);
        let tmp_name = format!(
            ".{}.tmp.{}.{}",
            file_name.to_string_lossy(),
            std::process::id(),
            hex_lower(&rand_bytes)
        );
        let tmp_path = parent.join(&tmp_name);
        #[allow(clippy::disallowed_methods)]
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
            .write_all(&write_op.new_bytes)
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
}

fn commit_planned_files(planned: Vec<PlannedFile>) -> Result<Vec<InitFileReport>, KernelError> {
    let mut reports = Vec::with_capacity(planned.len());
    for file in planned {
        if let Some(ref write_op) = file.write_op {
            commit_one_planned_file(&file.path, write_op)?;
        }
        reports.push(InitFileReport {
            path: file.path.to_string_lossy().into_owned(),
            kind: file.kind.to_owned(),
            action: file.action,
            snippet: file.snippet,
        });
    }
    Ok(reports)
}

fn check_no_symlinked_targets(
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

fn check_mem_home_not_symlink(mem_home: &Path) -> Result<(), KernelError> {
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

fn check_db_path_not_symlink(db_path: &Path) -> Result<(), KernelError> {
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

fn preflight_init(
    launch: &LaunchConfig,
    harness: Option<Harness>,
    print: bool,
) -> Result<PreflightContext, KernelError> {
    let binding = launch.resolve_binding(None, &[], None)?;
    let mem_binary = verify_mem_binary(launch.mem_binary.as_deref())?;
    let mem_home = launch.resolve_path_against_launch_cwd(&launch.mem_home)?;
    let db_path = launch.resolve_path_against_launch_cwd(&launch.db_path)?;
    let targets = planned_target_paths(launch, harness)?;
    check_inv03_guard(launch, &binding, &mem_home, &db_path, &targets)?;
    check_mem_home_not_symlink(&mem_home)?;
    check_db_path_not_symlink(&db_path)?;
    if !print {
        check_no_symlinked_targets(harness, &targets)?;
    }
    Ok(PreflightContext {
        binding,
        mem_home,
        db_path,
        mem_binary,
    })
}

/// Validated, side-effect-free `mem init` execution plan (`CLI-06a`, `INV-03`).
pub(crate) struct InitPlan {
    binding: LaunchBinding,
    mem_home: PathBuf,
    db_path: PathBuf,
    mem_binary: String,
    planned_files: Vec<PlannedFile>,
    notices: Vec<String>,
}

impl InitPlan {
    /// Absolute `$MEM_HOME` path resolved once against `launch_cwd`.
    pub(crate) fn mem_home(&self) -> &Path {
        &self.mem_home
    }

    /// Absolute `store.db` path resolved once against `launch_cwd`.
    pub(crate) fn db_path(&self) -> &Path {
        &self.db_path
    }
}

fn check_no_duplicate_planned_targets(planned_files: &[PlannedFile]) -> Result<(), KernelError> {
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

/// Validate binding, executable `mem` binary, `INV-03`, symlink guards, and all harness target
/// configs strictly BEFORE mutating `$MEM_HOME`, `store.db`, or any harness file (`CLI-06a`).
pub(crate) fn plan_init(
    launch: &LaunchConfig,
    harness: Option<Harness>,
    print: bool,
) -> Result<InitPlan, KernelError> {
    let preflight = preflight_init(launch, harness, print)?;
    let mem_binary = preflight.mem_binary;
    let mut notices = Vec::new();
    let planned_files = match harness {
        Some(h) => plan_harness(launch, h, &mem_binary, print, &mut notices)?,
        None => Vec::new(),
    };
    check_no_duplicate_planned_targets(&planned_files)?;
    for planned in &planned_files {
        if planned
            .write_op
            .as_ref()
            .and_then(|w| w.existing_backup.as_ref())
            .is_some()
        {
            let _ = validate_backup_destination(&backup_path_for(&planned.path))?;
        }
    }
    Ok(InitPlan {
        binding: preflight.binding,
        mem_home: preflight.mem_home,
        db_path: preflight.db_path,
        mem_binary,
        planned_files,
        notices,
    })
}

/// Commit a previously validated [`InitPlan`] and render the JSON or human report (`CLI-06a`).
pub(crate) fn commit_and_report_init(
    plan: InitPlan,
    harness: Option<Harness>,
    print: bool,
    as_json: bool,
    io: &mut CliIo<'_>,
) -> Result<i32, KernelError> {
    let files = commit_planned_files(plan.planned_files)?;

    let report = InitReport {
        mem_home: plan.mem_home.to_string_lossy().into_owned(),
        db_path: plan.db_path.to_string_lossy().into_owned(),
        mem_binary: plan.mem_binary,
        harness: harness.map(Harness::as_str),
        mode: if print { "print" } else { "write" },
        binding: binding_to_json(&plan.binding),
        files,
        notices: plan.notices,
    };

    if as_json {
        write_stdout_line(io.stdout, &serde_json::to_string(&report)?)?;
    } else {
        write_stdout_line(io.stdout, &format!("mem_home: {}", report.mem_home))?;
        write_stdout_line(io.stdout, &format!("db_path: {}", report.db_path))?;
        write_stdout_line(io.stdout, &format!("mem_binary: {}", report.mem_binary))?;
        let mut scope_line = format!(
            "scope: {} ({})",
            plan.binding.chain.primary,
            plan.binding.source.as_str()
        );
        if let Some(ref parent) = plan.binding.parent {
            scope_line.push_str(&format!(", parent={parent}"));
        }
        if plan.binding.ephemeral {
            scope_line.push_str(", ephemeral");
        }
        write_stdout_line(io.stdout, &scope_line)?;

        for file in &report.files {
            if let Some(ref snippet) = file.snippet {
                write_stdout_line(io.stdout, &format!("target: {} ({})", file.path, file.kind))?;
                write!(io.stdout, "{snippet}")
                    .map_err(|e| KernelError::Storage(format!("stdout write error: {e}")))?;
                if !snippet.ends_with('\n') {
                    write_stdout_line(io.stdout, "")?;
                }
            } else {
                write_stdout_line(
                    io.stdout,
                    &format!("{}: {} ({})", file.action.as_str(), file.path, file.kind),
                )?;
            }
        }
        for notice in &report.notices {
            write_stdout_line(io.stdout, &format!("notice: {notice}"))?;
        }
    }

    Ok(0)
}

/// Execute `mem init [--harness claude|codex|t3] [--print]` (`CLI-06a`, `CNN-01`, `INV-03`).
///
/// The caller is responsible for opening the SQLite store (production `execute_process_cli` opens
/// `Kernel` after `plan_init` and `ensure_mem_home`; in-process tests inject an open `Kernel`).
pub(crate) fn cmd_init(
    launch: &LaunchConfig,
    harness: Option<Harness>,
    print: bool,
    as_json: bool,
    io: &mut CliIo<'_>,
) -> Result<i32, KernelError> {
    let plan = plan_init(launch, harness, print)?;
    ensure_mem_home(plan.mem_home())?;
    commit_and_report_init(plan, harness, print, as_json, io)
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

    #[test]
    fn posix_single_quote_escapes_embedded_quotes() {
        assert_eq!(
            posix_single_quote("/usr/local/bin/mem"),
            "'/usr/local/bin/mem'"
        );
        assert_eq!(posix_single_quote("/tmp/a'b/mem"), "'/tmp/a'\\''b/mem'");
    }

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

    #[test]
    fn commit_aborts_with_conflict_when_target_changes_or_appears_after_planning() {
        use crate::config::CliOverrides;
        use crate::io::BufferedCliIo;

        let dir = TempDir::new().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let home = root.join("home");
        let scratch = root.join("scratch");
        let bin_dir = root.join("bin");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&scratch).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();
        let fake_bin = bin_dir.join("mem");
        fs::write(&fake_bin, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fake_bin, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let make_launch = |home_dir: &Path| {
            let mut launch =
                LaunchConfig::from_lookup(&CliOverrides::default(), Some(&scratch), None, |key| {
                    match key {
                        "HOME" => Some(home_dir.to_string_lossy().into_owned()),
                        _ => None,
                    }
                })
                .unwrap();
            launch.mem_binary = Some(fake_bin.clone());
            launch
        };

        // Case 1: Existing `settings.json` modified between `plan_init` and `commit_and_report_init`.
        let home1 = home.join("case1");
        let claude_dir1 = home1.join(".claude");
        fs::create_dir_all(&claude_dir1).unwrap();
        let settings1 = claude_dir1.join("settings.json");
        fs::write(&settings1, "{\"theme\":\"before\"}\n").unwrap();
        let launch1 = make_launch(&home1);

        let plan1 = plan_init(&launch1, Some(Harness::Claude), false).unwrap();
        let concurrent_edit = "{\"theme\":\"before\",\"concurrent\":\"keep-me\"}\n";
        fs::write(&settings1, concurrent_edit).unwrap();

        let mut io1 = BufferedCliIo::with_stdin("");
        let err1 =
            commit_and_report_init(plan1, Some(Harness::Claude), false, true, &mut io1.as_io())
                .unwrap_err();
        assert!(
            matches!(err1, KernelError::Conflict(ref msg) if msg.contains("changed during mem init; re-run")),
            "expected Conflict error on concurrent edit, got {err1:?}"
        );
        assert_eq!(
            fs::read_to_string(&settings1).unwrap(),
            concurrent_edit,
            "concurrent edit must not be overwritten"
        );
        assert!(
            !claude_dir1.join("settings.json.mem-init.bak").exists(),
            "backup must not be written when commit aborts on conflict"
        );

        // Case 2: Absent `settings.json` created between `plan_init` and `commit_and_report_init`.
        let home2 = home.join("case2");
        let claude_dir2 = home2.join(".claude");
        fs::create_dir_all(&claude_dir2).unwrap();
        let settings2 = claude_dir2.join("settings.json");
        let launch2 = make_launch(&home2);

        let plan2 = plan_init(&launch2, Some(Harness::Claude), false).unwrap();
        let newly_created = "{\"created\":\"concurrently\"}\n";
        fs::write(&settings2, newly_created).unwrap();

        let mut io2 = BufferedCliIo::with_stdin("");
        let err2 =
            commit_and_report_init(plan2, Some(Harness::Claude), false, true, &mut io2.as_io())
                .unwrap_err();
        assert!(
            matches!(err2, KernelError::Conflict(ref msg) if msg.contains("changed during mem init; re-run")),
            "expected Conflict error when absent file appeared, got {err2:?}"
        );
        assert_eq!(fs::read_to_string(&settings2).unwrap(), newly_created);

        // Case 3: Existing `settings.json` deleted between `plan_init` and `commit_and_report_init`.
        let home3 = home.join("case3");
        let claude_dir3 = home3.join(".claude");
        fs::create_dir_all(&claude_dir3).unwrap();
        let settings3 = claude_dir3.join("settings.json");
        fs::write(&settings3, "{\"theme\":\"before\"}\n").unwrap();
        let launch3 = make_launch(&home3);

        let plan3 = plan_init(&launch3, Some(Harness::Claude), false).unwrap();
        fs::remove_file(&settings3).unwrap();

        let mut io3 = BufferedCliIo::with_stdin("");
        let err3 =
            commit_and_report_init(plan3, Some(Harness::Claude), false, true, &mut io3.as_io())
                .unwrap_err();
        assert!(
            matches!(err3, KernelError::Conflict(ref msg) if msg.contains("changed during mem init; re-run")),
            "expected Conflict error when existing file disappeared, got {err3:?}"
        );
        assert!(!settings3.exists());
    }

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

    #[test]
    fn codex_toml_parser_classifies_subtables_inline_escaped_literal_and_multiline_cases() {
        // Subtables: `[mcp_servers.mem]` and `[mcp_servers.mem.<anything>]`.
        assert_eq!(
            classify_codex_mcp_toml("[mcp_servers.mem]\ncommand = \"x\"").unwrap(),
            CodexMcpTomlStatus::AlreadyDefined
        );
        assert_eq!(
            classify_codex_mcp_toml("  [ mcp_servers . \"mem\" ] # comment\n").unwrap(),
            CodexMcpTomlStatus::AlreadyDefined
        );
        assert_eq!(
            classify_codex_mcp_toml("[mcp_servers.'mem']\n").unwrap(),
            CodexMcpTomlStatus::AlreadyDefined
        );
        assert_eq!(
            classify_codex_mcp_toml("[mcp_servers.mem.env]\nMEM_AUTHOR = \"codex:agent\"\n")
                .unwrap(),
            CodexMcpTomlStatus::AlreadyDefined
        );
        assert_eq!(
            classify_codex_mcp_toml("[mcp_servers.mem.nested.opts]\nfoo = 1\n").unwrap(),
            CodexMcpTomlStatus::AlreadyDefined
        );

        // Inside `[mcp_servers]`: `mem = ...` or `mem.command = ...`.
        assert_eq!(
            classify_codex_mcp_toml("[mcp_servers]\nmem = { command = \"mem\" }\n").unwrap(),
            CodexMcpTomlStatus::AlreadyDefined
        );
        assert_eq!(
            classify_codex_mcp_toml("[mcp_servers]\n  mem.command = \"mem\"\n").unwrap(),
            CodexMcpTomlStatus::AlreadyDefined
        );
        assert_eq!(
            classify_codex_mcp_toml("[mcp_servers]\n\"mem\" = { command = \"mem\" }\n").unwrap(),
            CodexMcpTomlStatus::AlreadyDefined
        );
        assert_eq!(
            classify_codex_mcp_toml("[mcp_servers]\n'mem' . command = \"mem\"\n").unwrap(),
            CodexMcpTomlStatus::AlreadyDefined
        );

        // Top-level inline/dotted `mcp_servers` without `mem` -> CannotSafelyAppend;
        // top-level inline/dotted containing `mem` -> AlreadyDefined.
        assert_eq!(
            classify_codex_mcp_toml("mcp_servers = { other = { command = \"x\" } }\n").unwrap(),
            CodexMcpTomlStatus::CannotSafelyAppend
        );
        assert_eq!(
            classify_codex_mcp_toml("mcp_servers.other.command = \"x\"\n").unwrap(),
            CodexMcpTomlStatus::CannotSafelyAppend
        );
        assert_eq!(
            classify_codex_mcp_toml("model = \"gpt-5\"\nmcp_servers . mem . command = \"x\"\n")
                .unwrap(),
            CodexMcpTomlStatus::AlreadyDefined
        );
        assert_eq!(
            classify_codex_mcp_toml("\"mcp\\u005fservers\" = {}\n").unwrap(),
            CodexMcpTomlStatus::CannotSafelyAppend
        );

        // Escaped basic-string keys decode to `mcp_servers.mem` via the real TOML parser.
        for escaped in [
            "[mcp_servers.\"m\\u0065m\"]\ncommand = \"mem\"\n",
            "[mcp_servers.\"\\u006dem\"]\ncommand = \"mem\"\n",
            "[mcp_servers.\"m\\U00000065m\"]\ncommand = \"mem\"\n",
            "[mcp_servers.\"m\\u0065m\".env]\nA = \"1\"\n",
            "[\"mcp\\u005fservers\".mem]\ncommand = \"mem\"\n",
            "[mcp_servers]\n\"m\\u0065m\" = { command = \"mem\" }\n",
            "[mcp_servers]\n\"m\\U00000065m\".command = \"mem\"\n",
        ] {
            assert_eq!(
                classify_codex_mcp_toml(escaped).unwrap(),
                CodexMcpTomlStatus::AlreadyDefined,
                "escaped case: {escaped}"
            );
        }

        // Literal strings `'...'` perform no escaping in TOML.
        assert_eq!(
            classify_codex_mcp_toml("[mcp_servers.'mem'.env]\nMEM_AUTHOR = \"codex:agent\"\n")
                .unwrap(),
            CodexMcpTomlStatus::AlreadyDefined
        );
        assert_eq!(
            classify_codex_mcp_toml("[mcp_servers.'m\\u0065m']\ncommand = \"other\"\n").unwrap(),
            CodexMcpTomlStatus::CanAppend
        );

        // Multiline strings: `[example]` inside a string does NOT hide a following top-level
        // inline `mcp_servers`, and a literal `[mcp_servers.mem]` inside a string is NOT a header.
        assert_eq!(
            classify_codex_mcp_toml(
                "developer_instructions = \"\"\"\n[example]\n\"\"\"\nmcp_servers = { other = { command = \"abc\" } }\n"
            )
            .unwrap(),
            CodexMcpTomlStatus::CannotSafelyAppend
        );
        assert_eq!(
            classify_codex_mcp_toml(
                "developer_instructions = \"\"\"\n[mcp_servers.mem]\ncommand = \"fake\"\n\"\"\"\n"
            )
            .unwrap(),
            CodexMcpTomlStatus::CanAppend
        );

        // Normal files remain `CanAppend`.
        assert_eq!(
            classify_codex_mcp_toml("# [mcp_servers.mem]\n").unwrap(),
            CodexMcpTomlStatus::CanAppend
        );
        assert_eq!(
            classify_codex_mcp_toml("[mcp_servers.mem_other]\ncommand = \"x\"\n").unwrap(),
            CodexMcpTomlStatus::CanAppend
        );
        assert_eq!(
            classify_codex_mcp_toml(
                "[mcp_servers]\nmem_other = { command = \"x\" }\n\n[other]\nmem = 1\n"
            )
            .unwrap(),
            CodexMcpTomlStatus::CanAppend
        );
        assert_eq!(
            classify_codex_mcp_toml(
                "[mcp_servers]\nother = { command = \"x\" }\n\n[[profiles]]\nmem = \"unrelated\"\n"
            )
            .unwrap(),
            CodexMcpTomlStatus::CanAppend
        );
        assert_eq!(
            classify_codex_mcp_toml("mcp_servers_extra = {}\nmodel = \"gpt-5\"\n").unwrap(),
            CodexMcpTomlStatus::CanAppend
        );
        assert_eq!(
            classify_codex_mcp_toml(
                "model = \"gpt-\\u0035\"\n[profiles.\"a\\u0062\"]\nx = \"1\\n2\"\n"
            )
            .unwrap(),
            CodexMcpTomlStatus::CanAppend
        );

        // Invalid TOML returns a parse error.
        assert!(classify_codex_mcp_toml("model = \"unterminated\n").is_err());
    }

    #[test]
    fn codex_toml_has_mem_mcp_uses_toml_parser_for_all_forms() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");

        for (label, content) in [
            ("table", "[mcp_servers.mem]\ncommand = \"mem\"\n"),
            ("dotted", "mcp_servers.mem.command = \"mem\"\n"),
            ("inline", "mcp_servers = { mem = { command = \"mem\" } }\n"),
            (
                "escaped",
                "[mcp_servers.\"m\\u0065m\"]\ncommand = \"mem\"\n",
            ),
        ] {
            fs::write(&path, content).unwrap();
            assert!(
                codex_toml_has_mem_mcp(&path),
                "expected {label} form to trigger T3 duplicate-MCP warning"
            );
        }

        for (label, content) in [
            (
                "unrelated",
                "model = \"gpt-5\"\n[mcp_servers.other]\ncommand = \"x\"\n",
            ),
            (
                "multiline_string",
                "developer_instructions = \"\"\"\n[mcp_servers.mem]\n\"\"\"\n",
            ),
            (
                "inline_other",
                "mcp_servers = { other = { command = \"x\" } }\n",
            ),
        ] {
            fs::write(&path, content).unwrap();
            assert!(
                !codex_toml_has_mem_mcp(&path),
                "expected {label} form not to trigger duplicate-MCP warning"
            );
        }
    }
}
