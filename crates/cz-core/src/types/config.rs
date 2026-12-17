//! Kernel configuration and trust/taint policy types.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use super::coding::GatePolicy;
use super::context::{TrustTier, UnboundSessionPolicy};
use super::ids::{AuthorId, ChannelName, WorkspaceRoot, validate_kind};
use crate::error::KernelError;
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

/// Caller-supplied scoring weights for FTS5 retrieval and search diversification
/// (`SRC-03`, `SRC-04`, `PRV-07`).
///
/// `ScoringProfile::default()` is neutral (zero bonuses); a vertical supplies domain `kind`
/// bonuses through `KernelConfig::scoring_profile`. The per-hit kind bonus is computed as
/// `base_bonus + kind_bonuses.get(kind).unwrap_or(0.0)` (in that float order). Any change to
/// scoring weights remains governed by the replay and golden-fixture non-regression law.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScoringProfile {
    /// Base bonus added to every curated `Item` hit (neutral: `0.0`).
    pub item_base_bonus: f64,
    /// Extra per-`kind` bonus for `Item` hits.
    pub item_kind_bonuses: BTreeMap<String, f64>,
    /// Base bonus added to every L2 `Event` hit (neutral: `0.0`).
    pub event_base_bonus: f64,
    /// Extra per-`kind` bonus for `Event` hits.
    pub event_kind_bonuses: BTreeMap<String, f64>,
    /// Lexical MMR relevance/diversity trade-off used by `Kernel::search` (`0.0..=1.0`, default `0.70`).
    pub mmr_lambda: f64,
}

impl Default for ScoringProfile {
    fn default() -> Self {
        Self {
            item_base_bonus: 0.0,
            item_kind_bonuses: BTreeMap::new(),
            event_base_bonus: 0.0,
            event_kind_bonuses: BTreeMap::new(),
            mmr_lambda: 0.70,
        }
    }
}

impl ScoringProfile {
    /// Reject bonuses outside `0.0..=10.0` (so every effective `base + kind` sum stays finite), invalid
    /// `kind` keys, and an out-of-range `mmr_lambda`.
    pub fn validate(&self) -> Result<(), KernelError> {
        check_bonus("item_base_bonus", self.item_base_bonus)?;
        check_bonus("event_base_bonus", self.event_base_bonus)?;
        for (field, bonuses) in [
            ("item_kind_bonuses", &self.item_kind_bonuses),
            ("event_kind_bonuses", &self.event_kind_bonuses),
        ] {
            for (kind, bonus) in bonuses {
                validate_kind(kind)?;
                check_bonus(&format!("{field}[{kind}]"), *bonus)?;
            }
        }
        if !self.mmr_lambda.is_finite() || !(0.0..=1.0).contains(&self.mmr_lambda) {
            return Err(KernelError::InvalidInput(format!(
                "scoring mmr_lambda must be finite and in 0.0..=1.0, got {}",
                self.mmr_lambda
            )));
        }
        Ok(())
    }
}

/// Upper bound of one scoring bonus; BM25-normalized scores live in `0.0..=1.0`, so this is generous
/// while guaranteeing `base + kind` sums can never overflow to infinity.
const MAX_BONUS: f64 = 10.0;

fn check_bonus(label: &str, value: f64) -> Result<(), KernelError> {
    if !(0.0..=MAX_BONUS).contains(&value) {
        return Err(KernelError::InvalidInput(format!(
            "scoring {label} must be in 0.0..={MAX_BONUS}, got {value}"
        )));
    }
    Ok(())
}

/// Maximum number of echo markers one Kernel accepts (`ING-02`).
pub(crate) const MAX_ECHO_MARKERS: usize = 32;

/// Structured echo-block marker stripped deterministically by the Ingest Pipeline and `save_item`
/// before indexing (`ING-02`, `PRV-07`).
///
/// Typed variants keep caller input out of the regex grammar entirely: labels are restricted to
/// `[A-Za-z0-9 _-]`, so no caller-supplied regex syntax is ever compiled (zero ReDoS surface).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EchoMarker {
    /// Case-insensitive wrapper `<tag ...>...</tag>`.
    XmlTag {
        /// ASCII tag name (`[A-Za-z]([A-Za-z0-9_-]{0,62}[A-Za-z0-9])?`); the last character must be
        /// alphanumeric so the `\b` that ends the opening tag can match.
        tag: String,
    },
    /// Paired HTML comment block `<!-- label ... --> ... <!-- /label -->`.
    HtmlCommentBlock {
        /// ASCII label (`[A-Za-z0-9 _-]{1,64}`, non-blank, ending in `[A-Za-z0-9]`).
        label: String,
    },
    /// Single HTML comment `<!-- label ... -->`.
    HtmlCommentSingle {
        /// ASCII label (`[A-Za-z0-9 _-]{1,64}`, non-blank, ending in `[A-Za-z0-9]`).
        label: String,
    },
}

impl EchoMarker {
    /// Validate `tag` and construct an `XmlTag` marker.
    pub fn xml_tag(tag: impl Into<String>) -> Result<Self, KernelError> {
        let marker = Self::XmlTag { tag: tag.into() };
        marker.validate()?;
        Ok(marker)
    }

    /// Validate `label` and construct an `HtmlCommentBlock` marker.
    pub fn html_comment_block(label: impl Into<String>) -> Result<Self, KernelError> {
        let marker = Self::HtmlCommentBlock {
            label: label.into(),
        };
        marker.validate()?;
        Ok(marker)
    }

    /// Validate `label` and construct an `HtmlCommentSingle` marker.
    pub fn html_comment_single(label: impl Into<String>) -> Result<Self, KernelError> {
        let marker = Self::HtmlCommentSingle {
            label: label.into(),
        };
        marker.validate()?;
        Ok(marker)
    }

    /// Re-check the grammar of a marker built directly from its public variant fields.
    pub fn validate(&self) -> Result<(), KernelError> {
        match self {
            Self::XmlTag { tag } => {
                let mut bytes = tag.bytes();
                let valid = tag.len() <= 64
                    && bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
                    && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                    && ends_alphanumeric(tag);
                if !valid {
                    return Err(KernelError::InvalidInput(format!(
                        "echo marker tag must match [A-Za-z]([A-Za-z0-9_-]{{0,62}}[A-Za-z0-9])?, got {tag:?}"
                    )));
                }
            }
            Self::HtmlCommentBlock { label } | Self::HtmlCommentSingle { label } => {
                let valid = (1..=64).contains(&label.len())
                    && !label.trim().is_empty()
                    && ends_alphanumeric(label)
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'_' | b'-'));
                if !valid {
                    return Err(KernelError::InvalidInput(format!(
                        "echo marker label must be non-blank [A-Za-z0-9 _-]{{1,64}} ending in [A-Za-z0-9], got {label:?}"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Regex source for a validated marker (labels contain no regex metacharacters outside classes).
    pub(crate) fn pattern(&self) -> String {
        match self {
            Self::XmlTag { tag } => format!(r"(?is)<{tag}\b[^>]*>.*?</{tag}>"),
            Self::HtmlCommentBlock { label } => {
                format!(r"(?s)<!--\s*{label}\b.*?<!--\s*/{label}\s*-->")
            }
            Self::HtmlCommentSingle { label } => format!(r"(?s)<!--\s*{label}\b.*?-->"),
        }
    }
}

/// A trailing non-word character defeats the `\b` that every marker pattern ends its opener with.
fn ends_alphanumeric(s: &str) -> bool {
    s.bytes()
        .next_back()
        .is_some_and(|b| b.is_ascii_alphanumeric())
}

/// Coding-vertical `Item`/`Event` kind bonuses currently baked into the kernel.
///
/// PV2-A Step 1 keeps these as the `KernelConfig::for_db` default so behavior is identical; a later
/// step moves them to `cz_coding::coding_scoring_profile()` and flips the default to neutral.
fn current_coding_scoring_profile() -> ScoringProfile {
    ScoringProfile {
        item_base_bonus: 0.10,
        item_kind_bonuses: ["anti_pattern", "warning", "rule"]
            .into_iter()
            .map(|kind| (kind.to_owned(), 0.08))
            .collect(),
        event_base_bonus: 0.0,
        event_kind_bonuses: ["file_change", "contract", "outcome"]
            .into_iter()
            .map(|kind| (kind.to_owned(), 0.04))
            .collect(),
        mmr_lambda: 0.70,
    }
}

/// Coding-vertical echo markers currently baked into the kernel, in their historical strip order
/// (see `current_coding_scoring_profile` for the migration plan).
fn current_coding_echo_markers() -> Vec<EchoMarker> {
    vec![
        EchoMarker::XmlTag {
            tag: "mem-recall".to_owned(),
        },
        EchoMarker::XmlTag {
            tag: "cozilla-recall".to_owned(),
        },
        EchoMarker::XmlTag {
            tag: "memkernel-recall".to_owned(),
        },
        EchoMarker::XmlTag {
            tag: "debrief-recall".to_owned(),
        },
        EchoMarker::HtmlCommentBlock {
            label: "MEM L0 TOC".to_owned(),
        },
        EchoMarker::HtmlCommentSingle {
            label: "MEMKERNEL L0 TOC".to_owned(),
        },
    ]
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
    /// Kind bonuses and MMR lambda applied by `Kernel::search` (`SRC-03`, `PRV-07`).
    pub scoring_profile: ScoringProfile,
    /// Echo-block markers stripped from ingested text (`ING-02`, `PRV-07`; at most 32).
    pub echo_markers: Vec<EchoMarker>,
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
            scoring_profile: current_coding_scoring_profile(),
            echo_markers: current_coding_echo_markers(),
            trace_retention_days: 30,
            default_model_id: "unknown".to_owned(),
            features: KernelFeatures::default(),
        }
    }
}
