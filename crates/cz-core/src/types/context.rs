//! Caller identity, trust, and approval types bound by edge adapters (`CON-04`).

use std::fmt;

use serde::{Deserialize, Serialize};

use super::ids::{
    AuthorId, ChannelName, EventId, ItemId, LinkId, ScopeId, SessionId, WorkspaceRoot,
};
use crate::error::KernelError;

/// Target of `Kernel::forget`: strictly an `EventId` or `ItemId`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum TombstoneTarget {
    /// Erase an L2 Event.
    Event(EventId),
    /// Erase an L0/L1 Item.
    Item(ItemId),
    /// Erase a scoped Link (`M4b`, `STO-12`).
    Link(LinkId),
}

impl TombstoneTarget {
    /// Parse a target string starting with `ev_`, `it_`, or `lk_`.
    pub fn parse(raw: &str) -> Result<Self, KernelError> {
        if raw.starts_with("ev_") {
            Ok(Self::Event(EventId::parse(raw)?))
        } else if raw.starts_with("it_") {
            Ok(Self::Item(ItemId::parse(raw)?))
        } else if raw.starts_with("lk_") {
            Ok(Self::Link(LinkId::parse(raw)?))
        } else {
            Err(KernelError::InvalidInput(format!(
                "tombstone target must start with 'ev_', 'it_', or 'lk_': {raw}"
            )))
        }
    }

    /// Borrow the underlying ID string.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Event(id) => id.as_str(),
            Self::Item(id) => id.as_str(),
            Self::Link(id) => id.as_str(),
        }
    }
}

impl TryFrom<String> for TombstoneTarget {
    type Error = KernelError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<TombstoneTarget> for String {
    fn from(value: TombstoneTarget) -> Self {
        match value {
            TombstoneTarget::Event(id) => id.into(),
            TombstoneTarget::Item(id) => id.into(),
            TombstoneTarget::Link(id) => id.into(),
        }
    }
}

impl fmt::Display for TombstoneTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Erasure mode for `Kernel::forget` (`ADR-0007`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForgetMode {
    /// Insert a Tombstone hiding the record from all reads (default).
    Hide,
    /// Hide AND scrub payload bytes from SQLite, FTS5, and WAL (`mem forget --purge`).
    Purge,
}

/// Ordered Scope Chain request (primary scope + optional extra ancestor roots).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeChainRequest {
    /// Most specific scope (depth 0).
    pub primary: ScopeId,
    /// Additional roots walked after `primary`'s ancestor chain.
    #[serde(default)]
    pub extra_roots: Vec<ScopeId>,
}

impl ScopeChainRequest {
    /// Construct a single-root scope chain request.
    pub fn single(primary: ScopeId) -> Self {
        Self {
            primary,
            extra_roots: Vec::new(),
        }
    }
}

/// Caller identity bound by edge adapters from launch config, NEVER from LLM tool arguments (`CON-04`).
///
/// Fields are sealed and `Deserialize` is intentionally omitted so untrusted wire payloads
/// cannot deserialize a forged `RequestContext`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RequestContext {
    session_id: Option<SessionId>,
    author_id: AuthorId,
    channel: ChannelName,
    binding: ScopeChainRequest,
    workspace_root: Option<WorkspaceRoot>,
}

impl RequestContext {
    /// Construct a transport-bound `RequestContext` from validated launch identity fields (`CON-04`).
    pub fn new(
        session_id: Option<SessionId>,
        author_id: AuthorId,
        channel: ChannelName,
        binding: ScopeChainRequest,
        workspace_root: Option<WorkspaceRoot>,
    ) -> Self {
        Self {
            session_id,
            author_id,
            channel,
            binding,
            workspace_root,
        }
    }

    /// Active harness session ID, if bound.
    pub fn session_id(&self) -> Option<&SessionId> {
        self.session_id.as_ref()
    }

    /// Acting human or agent instance ID.
    pub fn author_id(&self) -> &AuthorId {
        &self.author_id
    }

    /// Channel bound by the transport adapter.
    pub fn channel(&self) -> &ChannelName {
        &self.channel
    }

    /// Widest Scope Chain this caller may read or write; requests may only narrow it.
    pub fn binding(&self) -> &ScopeChainRequest {
        &self.binding
    }

    /// Per-request worktree root for read-time Anchor freshness (`OPEN-03`).
    pub fn workspace_root(&self) -> Option<&WorkspaceRoot> {
        self.workspace_root.as_ref()
    }

    /// Return a copy of this context with an updated session ID (used by the `OPEN-06` launch-adapter session reload).
    pub fn with_session_id(mut self, session_id: Option<SessionId>) -> Self {
        self.session_id = session_id;
        self
    }

    /// Return a copy of this context with an updated transport-bound channel (e.g. `mcp-tool`).
    pub fn with_channel(mut self, channel: ChannelName) -> Self {
        self.channel = channel;
        self
    }
}

/// Kernel-assigned provenance trust tier (`Tainted < Provisional < Trusted`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustTier {
    /// Untrusted external content or tainted session.
    Tainted,
    /// Unverified agent/tool write or unknown channel.
    Provisional,
    /// Verified local human or trusted harness action.
    Trusted,
}

impl TrustTier {
    /// SQLite text representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tainted => "tainted",
            Self::Provisional => "provisional",
            Self::Trusted => "trusted",
        }
    }

    /// Parse from SQLite text representation.
    pub fn parse_db(s: &str) -> Result<Self, KernelError> {
        match s {
            "tainted" => Ok(Self::Tainted),
            "provisional" => Ok(Self::Provisional),
            "trusted" => Ok(Self::Trusted),
            other => Err(KernelError::Storage(format!("unknown trust_tier: {other}"))),
        }
    }
}

/// Proof token required for privileged mutations (`CON-04`, `MCP-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HumanApproval {
    approver: AuthorId,
    reason: String,
    _sealed: (),
}

impl HumanApproval {
    /// Construct a `HumanApproval` after an explicit local human confirmation (`CLI-02`).
    pub fn from_explicit_human(
        approver: AuthorId,
        reason: impl Into<String>,
    ) -> Result<Self, KernelError> {
        let reason = reason.into();
        if reason.trim().is_empty() {
            return Err(KernelError::InvalidInput(
                "human approval reason must not be empty".to_owned(),
            ));
        }
        let (reason, _) = crate::sanitize::redact_secrets_str(&reason)?;
        Ok(Self {
            approver,
            reason,
            _sealed: (),
        })
    }

    /// Approver's `AuthorId`.
    pub fn approver(&self) -> &AuthorId {
        &self.approver
    }

    /// Approval reason string.
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

/// Policy when `RequestContext.session_id` is `None` during `save_item` (`TNT-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnboundSessionPolicy {
    /// Fail closed: route writes into non-blocking Quarantine inbox (default).
    Quarantine,
    /// Opt-in for deployments with no untrusted tools: allow as Provisional.
    Provisional,
}
