//! Codex CLI TOML MCP block, append validation (`toml_edit`), and exec-policy rules (`CLI-06a`).

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use cz_core::KernelError;

use super::AUTHOR_CODEX;
use super::files::{
    ExistingBackup, PlannedEdit, PlannedFile, plan_owned_text_file, read_existing_file,
};

pub(super) const CODEX_TRUST_NOTICE: &str = "Run /hooks inside Codex to trust the new hooks (Codex keeps new hooks Untrusted until approved).";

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

pub(super) fn plan_codex_config_toml(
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
            edit: PlannedEdit::Printed { snippet: block },
        });
    }

    match read_existing_file(&path)? {
        None => Ok(PlannedFile {
            path,
            kind: "codex_mcp",
            edit: PlannedEdit::Create {
                new_bytes: block.into_bytes(),
                mode: 0o600,
            },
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
                        edit: PlannedEdit::Unchanged { snippet: None },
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
                        edit: PlannedEdit::Unchanged {
                            snippet: Some(block),
                        },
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
                    edit: PlannedEdit::Unchanged {
                        snippet: Some(block),
                    },
                });
            }
            Ok(PlannedFile {
                path,
                kind: "codex_mcp",
                edit: PlannedEdit::Replace {
                    new_bytes,
                    mode,
                    backup: ExistingBackup {
                        bytes: orig_bytes,
                        mode,
                    },
                },
            })
        }
    }
}

pub(super) fn plan_codex_rules(
    path: PathBuf,
    mem_binary: &str,
    print: bool,
) -> Result<PlannedFile, KernelError> {
    plan_owned_text_file(path, "codex_rules", codex_rules_content(mem_binary), print)
}

#[allow(clippy::disallowed_methods)]
pub(super) fn codex_toml_has_mem_mcp(path: &Path) -> bool {
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    matches!(
        classify_codex_mcp_toml(&text),
        Ok(CodexMcpTomlStatus::AlreadyDefined)
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]
mod tests {
    use super::*;
    use tempfile::TempDir;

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
