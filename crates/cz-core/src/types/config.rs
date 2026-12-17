//! Kernel configuration and trust/taint policy types.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use super::coding::GatePolicy;
use super::context::{TrustTier, UnboundSessionPolicy};
use super::ids::{AuthorId, ChannelName, WorkspaceRoot};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// SQLite WAL `PRAGMA synchronous` setting (`STO-01`, `OPEN-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum SynchronousLevel {
    /// Default WAL setting: process-crash safe.
    Normal,
    /// Power-loss durable fsync per commit.
    Full,
}

impl SynchronousLevel {
    /// SQLite `PRAGMA synchronous` keyword.
    pub const fn as_sql(self) -> &'static str {
        match self {
            Self::Normal => "NORMAL",
            Self::Full => "FULL",
        }
    }
}

/// Channel-to-TrustTier policy (`TNT-01`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelTrustPolicy {
    /// Channels mapped to `TrustTier::Trusted`.
    pub trusted_channels: BTreeSet<String>,
    /// Channels mapped to `TrustTier::Tainted`.
    pub tainted_channels: BTreeSet<String>,
    /// Prefixes mapped to `TrustTier::Tainted` (e.g. `untrusted:`, `ext:`).
    pub tainted_prefixes: Vec<String>,
    /// Operator-configured trusted authors on tainted channels lifted to `Provisional`.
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
            if let Some(authors) = self.trusted_authors.get(ch)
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
    "memory_claim",
];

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
            "memory_claim",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        Self {
            allowed_tools,
            allowed_mcp_servers: default_allowed_mcp_servers(),
        }
    }
}

impl ToolTaintPolicy {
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
        if matches!(
            tool_name,
            "Read" | "Edit" | "Write" | "MultiEdit" | "Glob" | "Grep" | "LS"
        ) {
            let Some(path) = tool_input
                .get("file_path")
                .or_else(|| tool_input.get("path"))
                .and_then(Value::as_str)
            else {
                // Directory-less Grep/Glob inside workspace is allowed only when workspace_root is known.
                return workspace_root.is_none();
            };
            return !is_safe_workspace_tool_path(path, workspace_root);
        }
        if tool_name == "Bash" || tool_name == "Shell" {
            let cmd = tool_input
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            return !is_safe_local_shell_command(cmd);
        }
        !self.allowed_tools.contains(tool_name)
    }
}

fn is_safe_workspace_tool_path(path: &str, workspace_root: Option<&WorkspaceRoot>) -> bool {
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
        let Some(root) = workspace_root else {
            return false;
        };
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

    // Exclude vendored / dependency trees inside the workspace (TNT-08).
    for excluded in ["node_modules", "vendor", ".venv", "target"] {
        if rel == excluded
            || rel.starts_with(&format!("{excluded}/"))
            || rel.contains(&format!("/{excluded}/"))
        {
            return false;
        }
    }
    true
}

fn is_safe_local_shell_command(cmd: &str) -> bool {
    if cmd.is_empty() {
        return false;
    }
    // Fail closed on ANY shell chaining, redirection, command substitution, or subshell metacharacters!
    if cmd.chars().any(|c| {
        matches!(
            c,
            ';' | '&' | '|' | '`' | '>' | '<' | '\n' | '\r' | '\0' | '(' | ')' | '$'
        )
    }) {
        return false;
    }
    let tokens: Vec<&str> = cmd.split_whitespace().collect();
    if tokens.len() < 2 {
        return false;
    }
    matches!(
        (tokens[0], tokens[1]),
        ("git", "status" | "diff" | "log" | "show")
            | ("cargo", "test" | "check" | "clippy" | "fmt")
            | ("make", "check-fast" | "check-deep" | "check-boundary")
    )
}

/// Explicit typed feature flags (`ENG-04`; all off by default on Day 1).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelFeatures {
    /// Reserved for future experimental hooks; always `false` in v1.
    pub experimental_extensions: bool,
}

/// Configuration passed to `Kernel::open`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KernelConfig {
    /// Path to SQLite database file.
    pub db_path: PathBuf,
    /// WAL synchronous durability level (`STO-01`).
    pub synchronous: SynchronousLevel,
    /// SQLite busy timeout in milliseconds (`STO-01`).
    pub busy_timeout_ms: u32,
    /// Channel trust classification policy (`TNT-01`).
    pub channel_trust: ChannelTrustPolicy,
    /// Tool taint allowlist (`TNT-08`).
    pub tool_taint_policy: ToolTaintPolicy,
    /// Policy when `RequestContext.session_id` is `None` (`TNT-05`).
    pub unbound_session_policy: UnboundSessionPolicy,
    /// Gate threshold, MMR, and Zone 1 TTL policy (`GAT-01`).
    pub gate_policy: GatePolicy,
    /// Trace retention window in days (`TRC-04`, default 30).
    pub trace_retention_days: u32,
    /// Optional model ID label recorded in `traces`.
    pub default_model_id: String,
    /// Typed feature flags (`ENG-04`).
    pub features: KernelFeatures,
}

impl KernelConfig {
    /// Create a default `KernelConfig` for the given database path.
    pub fn for_db(db_path: impl Into<PathBuf>) -> Self {
        Self {
            db_path: db_path.into(),
            synchronous: SynchronousLevel::Normal,
            busy_timeout_ms: 5000,
            channel_trust: ChannelTrustPolicy::default(),
            tool_taint_policy: ToolTaintPolicy::default(),
            unbound_session_policy: UnboundSessionPolicy::Quarantine,
            gate_policy: GatePolicy::default(),
            trace_retention_days: 30,
            default_model_id: "unknown".to_owned(),
            features: KernelFeatures::default(),
        }
    }
}
