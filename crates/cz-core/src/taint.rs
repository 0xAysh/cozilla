//! Channel trust classification (`TNT-01`) and fail-closed tool taint policy (`TNT-08`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::types::{AuthorId, ChannelName, TrustTier, WorkspaceRoot};

/// Channels on which `ChannelTrustPolicy::trusted_authors` may lift `Tainted` → `Provisional` (`TNT-01`).
const TRUSTED_AUTHOR_LIFT_CHANNELS: &[&str] = &["slack", "discord", "telegram", "github-pr"];

/// Channel-to-TrustTier policy (`TNT-01`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelTrustPolicy {
    /// Channels mapped to `TrustTier::Trusted`.
    pub trusted_channels: BTreeSet<String>,
    /// Channels mapped to `TrustTier::Tainted`.
    pub tainted_channels: BTreeSet<String>,
    /// Prefixes mapped to `TrustTier::Tainted` (e.g. `untrusted:`, `ext:`).
    pub tainted_prefixes: Vec<String>,
    /// Operator-configured trusted authors lifted to `Provisional` on messaging/PR channels only.
    pub trusted_authors: BTreeMap<String, BTreeSet<String>>,
}

impl Default for ChannelTrustPolicy {
    fn default() -> Self {
        let trusted_channels = [
            "cli",
            "human",
            "local-git",
            "local-test",
            "claude-code",
            "codex",
            "t3-code",
            "gemini-cli",
            "cursor",
            "obsidian",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        let tainted_channels = [
            "web",
            "http-fetch",
            "external-readme",
            "github-issue",
            "github-pr",
            "email",
            "telegram",
            "slack",
            "discord",
            "untrusted-tool",
            "third-party-doc",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        Self {
            trusted_channels,
            tainted_channels,
            tainted_prefixes: vec!["untrusted:".to_owned(), "ext:".to_owned()],
            trusted_authors: BTreeMap::new(),
        }
    }
}

impl ChannelTrustPolicy {
    /// Deterministically derive `TrustTier` from channel and author (`TNT-01`).
    pub fn classify(&self, channel: &ChannelName, author: &AuthorId) -> TrustTier {
        let ch = channel.as_str();
        let is_tainted = self.tainted_channels.contains(ch)
            || self.tainted_prefixes.iter().any(|p| ch.starts_with(p));
        if is_tainted {
            if TRUSTED_AUTHOR_LIFT_CHANNELS.contains(&ch)
                && let Some(authors) = self.trusted_authors.get(ch)
                && authors.contains(author.as_str())
            {
                return TrustTier::Provisional;
            }
            return TrustTier::Tainted;
        }
        if self.trusted_channels.contains(ch) {
            return TrustTier::Trusted;
        }
        TrustTier::Provisional
    }
}

/// Default-taint allowlist for tool calls (`TNT-08`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolTaintPolicy {
    /// Explicitly allowlisted safe tool names.
    pub allowed_tools: BTreeSet<String>,
    /// Allowed MCP server name prefixes whose `memory_*` tools are trusted as kernel tools.
    #[serde(default = "default_allowed_mcp_servers")]
    pub allowed_mcp_servers: BTreeSet<String>,
    /// Additional operator-configured local build/test runners (exact leading token sequences).
    #[serde(default)]
    pub allowed_shell_runners: Vec<Vec<String>>,
}

fn default_allowed_mcp_servers() -> BTreeSet<String> {
    ["cozilla", "cozilla-mcp", "cozilla_mcp", "cz", "mem"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

const KERNEL_MCP_TOOLS: &[&str] = &[
    "memory_search",
    "memory_slice",
    "memory_save",
    "memory_resume",
    "memory_verify",
    "memory_query",
    "memory_claim",
];

const EXCLUDED_WORKSPACE_SEGMENTS: &[&str] = &["node_modules", "vendor", ".venv", "target"];

impl Default for ToolTaintPolicy {
    fn default() -> Self {
        let allowed_tools = [
            "Read",
            "Edit",
            "Write",
            "MultiEdit",
            "Glob",
            "Grep",
            "LS",
            "TodoWrite",
            "TodoRead",
            "memory_search",
            "memory_slice",
            "memory_save",
            "memory_resume",
            "memory_verify",
            "memory_query",
            "memory_claim",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        Self {
            allowed_tools,
            allowed_mcp_servers: default_allowed_mcp_servers(),
            allowed_shell_runners: Vec::new(),
        }
    }
}

impl ToolTaintPolicy {
    /// Return `true` if `tool_name` is a workspace file/directory tool (`TNT-08`).
    pub fn is_workspace_file_tool(tool_name: &str) -> bool {
        matches!(
            tool_name,
            "Read" | "Edit" | "Write" | "MultiEdit" | "Glob" | "Grep" | "LS"
        )
    }

    /// Return `true` if `tool_name` is a workspace directory-search tool that legitimately
    /// defaults to the workspace root when `path`/`file_path` is omitted (`TNT-08`).
    pub fn is_pathless_search_tool(tool_name: &str) -> bool {
        matches!(tool_name, "Glob" | "Grep" | "LS")
    }

    /// Return `true` if a path segment names an excluded dependency/build tree (`TNT-08`).
    /// Matched ASCII case-insensitively to stay safe on case-insensitive filesystems (APFS/NTFS).
    pub fn is_excluded_workspace_segment(segment: &str) -> bool {
        EXCLUDED_WORKSPACE_SEGMENTS
            .iter()
            .any(|excluded| segment.eq_ignore_ascii_case(excluded))
    }

    /// Return `true` if the tool invocation may bring untrusted external content into the session (`TNT-08`, `RT-23`).
    pub fn should_taint(
        &self,
        tool_name: &str,
        tool_input: &Value,
        workspace_root: Option<&WorkspaceRoot>,
    ) -> bool {
        if KERNEL_MCP_TOOLS.contains(&tool_name) {
            return false;
        }
        // Only allow exact `mcp__<configured-server>__<kernel_tool>` names (never arbitrary `__memory_*`).
        if let Some(rest) = tool_name.strip_prefix("mcp__")
            && let Some((server, tool)) = rest.split_once("__")
            && self.allowed_mcp_servers.contains(server)
            && KERNEL_MCP_TOOLS.contains(&tool)
        {
            return false;
        }
        if Self::is_workspace_file_tool(tool_name) {
            if !self.allowed_tools.contains(tool_name) {
                return true;
            }
            let path = match tool_input
                .get("file_path")
                .or_else(|| tool_input.get("path"))
            {
                Some(Value::String(s)) => s.as_str(),
                Some(_) => return true,
                None => {
                    // Only directory-search tools (`Glob`/`Grep`/`LS`) may omit `path` when
                    // `workspace_root` is bound; pathless `Read`/`Edit`/`Write`/`MultiEdit` fail closed.
                    return !Self::is_pathless_search_tool(tool_name) || workspace_root.is_none();
                }
            };
            return !is_safe_workspace_tool_path(path, workspace_root);
        }
        if tool_name == "Bash" || tool_name == "Shell" {
            let cmd = tool_input
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            return !self.is_safe_local_shell_command(cmd, workspace_root);
        }
        !self.allowed_tools.contains(tool_name)
    }

    fn is_safe_local_shell_command(
        &self,
        cmd: &str,
        workspace_root: Option<&WorkspaceRoot>,
    ) -> bool {
        if cmd.is_empty() || cmd.chars().any(is_shell_metachar) {
            return false;
        }
        let tokens: Vec<&str> = cmd.split_whitespace().collect();
        let Some(&lead) = tokens.first() else {
            return false;
        };
        if is_banned_shell_command(&tokens) {
            return false;
        }

        // Enforce risky-flag checks regardless of whether matched by defaults or operator runners.
        if (lead == "git" && has_risky_git_flag(&tokens[1..]))
            || (lead == "make" && has_risky_make_flag(&tokens[1..]))
            || (lead == "cargo" && has_risky_cargo_flag(&tokens[1..], workspace_root))
        {
            return false;
        }

        if tokens.len() >= 2
            && matches!(
                (lead, tokens[1]),
                ("git", "status" | "diff" | "log" | "show")
                    | ("cargo", "test" | "check" | "clippy" | "fmt")
                    | ("make", "check-fast" | "check-deep" | "check-boundary")
            )
        {
            return true;
        }

        self.allowed_shell_runners.iter().any(|runner| {
            !runner.is_empty()
                && tokens.len() >= runner.len()
                && runner.iter().zip(tokens.iter()).all(|(r, t)| {
                    !r.is_empty()
                        && !r.chars().any(|c| c.is_whitespace() || is_shell_metachar(c))
                        && r == t
                })
        })
    }
}

fn is_shell_metachar(c: char) -> bool {
    matches!(
        c,
        ';' | '&'
            | '|'
            | '`'
            | '>'
            | '<'
            | '\n'
            | '\r'
            | '\0'
            | '('
            | ')'
            | '$'
            | '"'
            | '\''
            | '*'
            | '?'
            | '['
            | ']'
            | '~'
    )
}

fn is_banned_shell_command(tokens: &[&str]) -> bool {
    let Some(&lead) = tokens.first() else {
        return true;
    };
    if matches!(lead, "curl" | "wget" | "gh" | "npm" | "pip" | "pip3") {
        return true;
    }
    if tokens.len() >= 2 {
        return matches!(
            (lead, tokens[1]),
            ("git", "clone" | "fetch" | "pull") | ("cargo", "fetch" | "install" | "add" | "update")
        );
    }
    false
}

fn matches_long_flag(tok: &str, flag: &str) -> bool {
    tok == flag || (tok.starts_with(flag) && tok.as_bytes().get(flag.len()).copied() == Some(b'='))
}

fn matches_short_flag(tok: &str, flag: &str) -> bool {
    !tok.starts_with("--") && tok.starts_with(flag)
}

fn has_risky_git_flag(args: &[&str]) -> bool {
    args.iter().any(|&tok| {
        matches_short_flag(tok, "-c")
            || matches_short_flag(tok, "-C")
            || matches_long_flag(tok, "--config-env")
            || matches_long_flag(tok, "--ext-diff")
            || matches_long_flag(tok, "--output")
            || matches_long_flag(tok, "--exec-path")
            || matches_long_flag(tok, "--git-dir")
            || matches_long_flag(tok, "--work-tree")
    })
}

fn has_risky_make_flag(args: &[&str]) -> bool {
    args.iter().any(|&tok| {
        matches_short_flag(tok, "-f")
            || matches_short_flag(tok, "-C")
            || matches_short_flag(tok, "-e")
            || matches_long_flag(tok, "--file")
            || matches_long_flag(tok, "--makefile")
            || matches_long_flag(tok, "--directory")
            || matches_long_flag(tok, "--eval")
    })
}

fn has_risky_cargo_flag(args: &[&str], workspace_root: Option<&WorkspaceRoot>) -> bool {
    let mut iter = args.iter().copied();
    while let Some(tok) = iter.next() {
        if matches_long_flag(tok, "--config") {
            return true;
        }
        if tok == "--manifest-path" {
            let Some(path) = iter.next() else {
                return true;
            };
            if !is_safe_workspace_tool_path(path, workspace_root) {
                return true;
            }
        } else if let Some(path) = tok.strip_prefix("--manifest-path=")
            && !is_safe_workspace_tool_path(path, workspace_root)
        {
            return true;
        }
    }
    false
}

fn is_safe_workspace_tool_path(path: &str, workspace_root: Option<&WorkspaceRoot>) -> bool {
    // Both absolute and relative paths require a known workspace_root to be verifiable (TNT-08).
    let Some(root) = workspace_root else {
        return false;
    };
    if path.is_empty() || path.contains('\0') {
        return false;
    }
    let norm = path.replace('\\', "/");
    // Reject any path traversal segments.
    if norm.split('/').any(|seg| seg == "..") {
        return false;
    }
    // Resolve relative portion against workspace_root.
    let rel: &str = if norm.starts_with('/') {
        let root_norm = root.as_str().replace('\\', "/");
        let root_trimmed = root_norm.trim_end_matches('/');
        if norm == root_trimmed {
            ""
        } else if let Some(stripped) = norm.strip_prefix(&format!("{root_trimmed}/")) {
            stripped
        } else {
            // Absolute path outside workspace_root MUST taint (TNT-08).
            return false;
        }
    } else if norm.starts_with('~') {
        return false;
    } else {
        let bytes = norm.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return false;
        }
        norm.trim_start_matches("./")
    };

    // Exclude vendored / dependency / build trees at any depth, bare or subpath (TNT-08).
    !rel.split('/')
        .any(ToolTaintPolicy::is_excluded_workspace_segment)
}
