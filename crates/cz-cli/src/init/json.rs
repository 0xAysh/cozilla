//! JSON harness config rendering, merges, and planners for Claude Code, Codex hooks, and T3 Code (`CLI-06a`).

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use cz_core::KernelError;

use super::files::{ExistingBackup, PlannedEdit, PlannedFile, read_existing_file};
use super::{AUTHOR_CLAUDE, AUTHOR_CODEX, AUTHOR_T3};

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
            edit: PlannedEdit::Printed { snippet },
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
            edit: PlannedEdit::Unchanged { snippet: None },
        });
    }

    let rendered = pretty_json_with_newline(&Value::Object(root))?;
    let edit = match existed_backup {
        Some(backup) => PlannedEdit::Replace {
            new_bytes: rendered.into_bytes(),
            mode: backup.mode,
            backup,
        },
        None => PlannedEdit::Create {
            new_bytes: rendered.into_bytes(),
            mode: 0o600,
        },
    };

    Ok(PlannedFile { path, kind, edit })
}

pub(super) fn plan_claude_settings(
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

pub(super) fn plan_claude_mcp(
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

pub(super) fn plan_codex_hooks(
    path: PathBuf,
    mem_binary: &str,
    print: bool,
    notices: &mut Vec<String>,
) -> Result<PlannedFile, KernelError> {
    plan_json_merge(path, "codex_hooks", print, |root, p| {
        merge_hooks_into_object(root, p, AUTHOR_CODEX, mem_binary, notices)
    })
}

pub(super) fn plan_t3_settings(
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
pub(super) fn claude_json_has_mem_mcp(path: &Path) -> bool {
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn posix_single_quote_escapes_embedded_quotes() {
        assert_eq!(
            posix_single_quote("/usr/local/bin/mem"),
            "'/usr/local/bin/mem'"
        );
        assert_eq!(posix_single_quote("/tmp/a'b/mem"), "'/tmp/a'\\''b/mem'");
    }
}
