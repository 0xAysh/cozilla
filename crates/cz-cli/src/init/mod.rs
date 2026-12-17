//! Zero-friction setup (`mem init [--harness claude|codex|t3] [--print]`, `CLI-06a`, `CNN-01`, `INV-03`).
//!
//! Creates `$MEM_HOME` (`0700`), ensures `store.db` exists, verifies the running `mem` binary,
//! reports the canonical Scope Binding, and optionally installs user-level harness hooks, MCP
//! server entries, and shell deny rules without ever touching Git-tracked repository files.

mod codex;
mod files;
mod guard;
mod json;
mod targets;

use std::path::{Path, PathBuf};

use clap::ValueEnum;
use serde::Serialize;
use serde_json::Value;

use cz_core::KernelError;

use crate::commands::binding_to_json;
use crate::config::{LaunchBinding, LaunchConfig};
use crate::io::{CliIo, write_stdout_line};
#[cfg(not(unix))]
use crate::local_files::ensure_private_dir_non_unix;
#[cfg(unix)]
use crate::local_files::{current_uid, open_private_dir};

use self::files::{InitFileReport, PlannedFile};
use self::targets::{ResolvedHarnessTargets, TargetRole};

pub(super) const AUTHOR_CLAUDE: &str = "claude-code:agent";
pub(super) const AUTHOR_CODEX: &str = "codex:agent";
pub(super) const AUTHOR_T3: &str = "t3:agent";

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
    mem_home: PathBuf,
    db_path: PathBuf,
    mem_binary: String,
    resolved_targets: ResolvedHarnessTargets,
}

/// Ensure `$MEM_HOME` exists as a real `0700` directory owned by the current UID (`CLI-06a`).
///
/// Tightens looser permissions on an owned directory to `0700` without following symlinks.
/// Rejects symlinks (including trailing `/` or `/.`), non-directories, and foreign-owned
/// directories with `PrivilegeViolation`.
pub(crate) fn ensure_mem_home(mem_home: &Path) -> Result<(), KernelError> {
    #[cfg(unix)]
    {
        open_private_dir(mem_home, current_uid(), "MEM_HOME").map(|_| ())
    }
    #[cfg(not(unix))]
    {
        ensure_private_dir_non_unix(mem_home, "MEM_HOME")
    }
}

fn preflight_init(
    launch: &LaunchConfig,
    harness: Option<Harness>,
    print: bool,
) -> Result<PreflightContext, KernelError> {
    let binding = launch.resolve_binding(None, &[], None)?;
    let mem_binary = guard::verify_mem_binary(launch.mem_binary.as_deref())?;
    let mem_home = launch.resolve_path_against_launch_cwd(&launch.mem_home)?;
    let db_path = launch.resolve_path_against_launch_cwd(&launch.db_path)?;
    let resolved_targets = targets::resolve_harness_targets(launch, harness)?;
    let target_paths = resolved_targets.target_paths();
    guard::check_inv03_guard(launch, &binding, &mem_home, &db_path, &target_paths)?;
    guard::check_mem_home_not_symlink(&mem_home)?;
    guard::check_db_path_not_symlink(&db_path)?;
    if !print {
        guard::check_no_symlinked_targets(harness, &target_paths)?;
    }
    Ok(PreflightContext {
        binding,
        mem_home,
        db_path,
        mem_binary,
        resolved_targets,
    })
}

fn maybe_warn_t3_claude_mcp(probe: Option<&Path>, notices: &mut Vec<String>) {
    if let Some(cjson) = probe
        && json::claude_json_has_mem_mcp(cjson)
    {
        notices.push(format!(
            "Warning: `mem` MCP server is already configured in '{}'; T3 Code also injects ~/.t3/userdata/settings.json, which may cause duplicate MCP registration.",
            cjson.display()
        ));
    }
}

fn plan_harness_targets(
    harness: Harness,
    resolved: ResolvedHarnessTargets,
    mem_binary: &str,
    print: bool,
    notices: &mut Vec<String>,
) -> Result<Vec<PlannedFile>, KernelError> {
    if harness == Harness::Codex {
        notices.push(codex::CODEX_TRUST_NOTICE.to_owned());
    }

    let mut planned = Vec::with_capacity(resolved.targets.len());
    let mut checked_t3_claude_probe = false;
    let mut planned_codex_in_t3 = false;

    for target in resolved.targets {
        if harness == Harness::T3
            && !checked_t3_claude_probe
            && matches!(target.role, TargetRole::CodexHooks | TargetRole::CodexRules)
        {
            maybe_warn_t3_claude_mcp(resolved.t3_claude_mcp_probe.as_deref(), notices);
            checked_t3_claude_probe = true;
        }
        let file = match target.role {
            TargetRole::ClaudeSettings => {
                json::plan_claude_settings(target.path, mem_binary, print, notices)?
            }
            TargetRole::ClaudeMcp => {
                json::plan_claude_mcp(target.path, mem_binary, print, notices)?
            }
            TargetRole::CodexMcp => {
                codex::plan_codex_config_toml(target.path, mem_binary, print, notices)?
            }
            TargetRole::CodexHooks => {
                if harness == Harness::T3 {
                    planned_codex_in_t3 = true;
                }
                json::plan_codex_hooks(target.path, mem_binary, print, notices)?
            }
            TargetRole::CodexRules => codex::plan_codex_rules(target.path, mem_binary, print)?,
            TargetRole::T3Settings => {
                json::plan_t3_settings(target.path, mem_binary, print, notices)?
            }
        };
        planned.push(file);
    }

    if harness == Harness::T3 {
        if !checked_t3_claude_probe {
            maybe_warn_t3_claude_mcp(resolved.t3_claude_mcp_probe.as_deref(), notices);
        }
        if planned_codex_in_t3 {
            notices.push(codex::CODEX_TRUST_NOTICE.to_owned());
        }
        if let Some(ref xtoml) = resolved.t3_codex_mcp_probe
            && codex::codex_toml_has_mem_mcp(xtoml)
        {
            notices.push(format!(
                "Warning: `mem` MCP server is already configured in '{}'; T3 Code also injects ~/.t3/userdata/settings.json, which may cause duplicate MCP registration.",
                xtoml.display()
            ));
        }
    }

    Ok(planned)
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
        Some(h) => plan_harness_targets(
            h,
            preflight.resolved_targets,
            &mem_binary,
            print,
            &mut notices,
        )?,
        None => Vec::new(),
    };
    guard::check_no_duplicate_planned_targets(&planned_files)?;
    for planned in &planned_files {
        if planned.edit.needs_backup() {
            let _ = files::validate_backup_destination(&files::backup_path_for(&planned.path))?;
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
    let files = files::commit_planned_files(plan.planned_files)?;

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
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    #[cfg(unix)]
    #[test]
    fn ensure_mem_home_rejects_foreign_uid() {
        let dir = TempDir::new().unwrap();
        let mem_home = dir.path().join("mem_home");
        ensure_mem_home(&mem_home).unwrap();
        let foreign_uid = current_uid().wrapping_add(1);
        assert!(matches!(
            open_private_dir(&mem_home, foreign_uid, "MEM_HOME"),
            Err(KernelError::PrivilegeViolation(_))
        ));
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
}
