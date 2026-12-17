//! Provider directory resolution and ordered target specs for `mem init` (`CLI-06a`, `CNN-01`).

use std::fs;
use std::path::{Path, PathBuf};

use cz_core::KernelError;

use crate::config::LaunchConfig;

use super::Harness;

/// Semantic role of a single harness file managed by `mem init`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TargetRole {
    ClaudeSettings,
    ClaudeMcp,
    CodexMcp,
    CodexHooks,
    CodexRules,
    T3Settings,
}

/// Ordered target path paired with its harness role.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TargetSpec {
    pub path: PathBuf,
    pub role: TargetRole,
}

/// Provider targets and optional duplicate-MCP probe paths resolved once per `mem init` run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct ResolvedHarnessTargets {
    pub targets: Vec<TargetSpec>,
    pub t3_claude_mcp_probe: Option<PathBuf>,
    pub t3_codex_mcp_probe: Option<PathBuf>,
}

impl ResolvedHarnessTargets {
    pub(super) fn target_paths(&self) -> Vec<PathBuf> {
        self.targets.iter().map(|t| t.path.clone()).collect()
    }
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

/// Resolve all provider directories, ordered target specs, and optional T3 probe paths once.
pub(super) fn resolve_harness_targets(
    launch: &LaunchConfig,
    harness: Option<Harness>,
) -> Result<ResolvedHarnessTargets, KernelError> {
    let Some(h) = harness else {
        return Ok(ResolvedHarnessTargets::default());
    };
    match h {
        Harness::Claude => Ok(ResolvedHarnessTargets {
            targets: vec![
                TargetSpec {
                    path: claude_settings_path(launch)?,
                    role: TargetRole::ClaudeSettings,
                },
                TargetSpec {
                    path: claude_json_path(launch)?,
                    role: TargetRole::ClaudeMcp,
                },
            ],
            t3_claude_mcp_probe: None,
            t3_codex_mcp_probe: None,
        }),
        Harness::Codex => {
            let codex_dir = codex_home_dir(launch)?;
            Ok(ResolvedHarnessTargets {
                targets: vec![
                    TargetSpec {
                        path: codex_dir.join("config.toml"),
                        role: TargetRole::CodexMcp,
                    },
                    TargetSpec {
                        path: codex_dir.join("hooks.json"),
                        role: TargetRole::CodexHooks,
                    },
                    TargetSpec {
                        path: codex_dir.join("rules").join("cozilla-mem.rules"),
                        role: TargetRole::CodexRules,
                    },
                ],
                t3_claude_mcp_probe: None,
                t3_codex_mcp_probe: None,
            })
        }
        Harness::T3 => {
            let mut targets = vec![TargetSpec {
                path: t3_settings_path(launch)?,
                role: TargetRole::T3Settings,
            }];
            if let Some(cdir) = claude_config_dir(launch)?
                && dir_exists(&cdir)
            {
                targets.push(TargetSpec {
                    path: cdir.join("settings.json"),
                    role: TargetRole::ClaudeSettings,
                });
            }
            let t3_claude_mcp_probe = claude_json_path(launch).ok();
            let mut t3_codex_mcp_probe = None;
            if let Some(xdir) = codex_home_opt(launch)? {
                if dir_exists(&xdir) {
                    targets.push(TargetSpec {
                        path: xdir.join("hooks.json"),
                        role: TargetRole::CodexHooks,
                    });
                    targets.push(TargetSpec {
                        path: xdir.join("rules").join("cozilla-mem.rules"),
                        role: TargetRole::CodexRules,
                    });
                }
                t3_codex_mcp_probe = Some(xdir.join("config.toml"));
            }
            Ok(ResolvedHarnessTargets {
                targets,
                t3_claude_mcp_probe,
                t3_codex_mcp_probe,
            })
        }
    }
}
