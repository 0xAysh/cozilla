//! Validated newtype identifiers and scalar wrappers (`CON-04`, `CON-06a`).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::KernelError;
use crate::seams::{Clock, Entropy};

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn is_crockford_ulid(s: &str) -> bool {
    s.len() == 26 && s.bytes().all(|b| CROCKFORD_ALPHABET.contains(&b)) && s.as_bytes()[0] <= b'7'
}

/// Encode a 48-bit millisecond timestamp + 80-bit random payload into a 26-char Crockford ULID.
pub(crate) fn generate_ulid(clock: &dyn Clock, entropy: &dyn Entropy) -> String {
    let mut rand_bytes = [0u8; 10];
    entropy.fill(&mut rand_bytes);
    encode_ulid(clock.now_ms(), rand_bytes)
}

/// Encode `now_ms` (clamped to 48 bits) and an 80-bit payload as a 26-char Crockford ULID.
pub(crate) fn encode_ulid(now_ms: EpochMs, rand_bytes: [u8; 10]) -> String {
    let ts_ms = u64::try_from(now_ms.0.max(0)).unwrap_or(0) & ((1u64 << 48) - 1);
    let mut value: u128 = u128::from(ts_ms) << 80;
    for (idx, byte) in rand_bytes.iter().enumerate() {
        let shift = (9 - idx) * 8;
        value |= u128::from(*byte) << shift;
    }

    let mut out = [0u8; 26];
    for i in (0..26).rev() {
        let digit = (value & 0x1F) as usize;
        out[i] = CROCKFORD_ALPHABET[digit];
        value >>= 5;
    }

    // All bytes come from ASCII CROCKFORD_ALPHABET.
    String::from_utf8(out.to_vec()).unwrap_or_else(|_| "00000000000000000000000000".to_owned())
}

fn validate_non_control_utf8(s: &str, max_bytes: usize, label: &str) -> Result<(), KernelError> {
    if s.is_empty() || s.len() > max_bytes {
        return Err(KernelError::InvalidInput(format!(
            "{label} must be 1..={max_bytes} bytes"
        )));
    }
    if s.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(KernelError::InvalidInput(format!(
            "{label} must not contain NUL or control characters"
        )));
    }
    Ok(())
}

/// Identity values (`SessionId`, `AuthorId`) must be canonical at INGRESS: surrounding whitespace would
/// let `" s "` and `"s"` name distinct Sessions and split Session Taint across them (ADR-0008).
/// Rows already stored (including v3 stores) are decoded with the lenient `parse_stored` instead.
fn validate_identity(s: &str, max_bytes: usize, label: &str) -> Result<(), KernelError> {
    validate_non_control_utf8(s, max_bytes, label)?;
    if s.trim() != s {
        return Err(KernelError::InvalidInput(format!(
            "{label} must not have leading or trailing whitespace"
        )));
    }
    Ok(())
}

/// Validated Scope identifier (`1..=128` ASCII `[a-zA-Z0-9:._/-]`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ScopeId(String);

impl ScopeId {
    /// Parse and validate a `ScopeId`.
    pub fn parse(s: impl Into<String>) -> Result<Self, KernelError> {
        let s = s.into();
        if s.is_empty() || s.len() > 128 {
            return Err(KernelError::InvalidInput(
                "scope_id must be 1..=128 bytes".to_owned(),
            ));
        }
        if !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'/' | b'-'))
        {
            return Err(KernelError::InvalidInput(format!(
                "scope_id contains invalid characters: {s}"
            )));
        }
        Ok(Self(s))
    }

    /// Borrow inner string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ScopeId {
    type Error = KernelError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<ScopeId> for String {
    fn from(value: ScopeId) -> Self {
        value.0
    }
}

impl fmt::Display for ScopeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

macro_rules! define_ulid_id {
    ($name:ident, $prefix:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// Parse and validate a prefixed Crockford ULID.
            pub fn parse(s: impl Into<String>) -> Result<Self, KernelError> {
                let s = s.into();
                let Some(rest) = s.strip_prefix($prefix) else {
                    return Err(KernelError::InvalidInput(format!(
                        "{} must start with '{}'",
                        stringify!($name),
                        $prefix
                    )));
                };
                if !is_crockford_ulid(rest) {
                    return Err(KernelError::InvalidInput(format!(
                        "{} must be '{}' + 26-char Crockford ULID",
                        stringify!($name),
                        $prefix
                    )));
                }
                Ok(Self(s))
            }

            /// Generate a new prefixed Crockford ULID using the injected `Clock` and `Entropy` seams.
            pub fn generate(clock: &dyn Clock, entropy: &dyn Entropy) -> Self {
                Self(format!("{}{}", $prefix, generate_ulid(clock, entropy)))
            }

            /// Borrow inner string slice.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = KernelError;
            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::parse(value)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

define_ulid_id!(EventId, "ev_", "Validated Event identifier (`ev_<ULID>`).");
define_ulid_id!(ItemId, "it_", "Validated Item identifier (`it_<ULID>`).");
define_ulid_id!(TraceId, "tr_", "Validated Trace identifier (`tr_<ULID>`).");
define_ulid_id!(
    AnchorId,
    "an_",
    "Validated Anchor identifier (`an_<ULID>`)."
);
define_ulid_id!(
    LinkId,
    "lk_",
    "Validated scoped Link identifier (`lk_<ULID>`, `M4b`)."
);

/// Validated Session identifier (`1..=128` non-control UTF-8).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SessionId(String);

impl SessionId {
    /// Parse and validate a `SessionId`.
    pub fn parse(s: impl Into<String>) -> Result<Self, KernelError> {
        let s = s.into();
        validate_identity(&s, 128, "session_id")?;
        Ok(Self(s))
    }

    /// Decode an identity already persisted in the store: the original non-control/length rules only,
    /// so rows written before the canonical-whitespace rule stay readable (never use for ingress).
    pub(crate) fn parse_stored(s: impl Into<String>) -> Result<Self, KernelError> {
        let s = s.into();
        validate_non_control_utf8(&s, 128, "session_id")?;
        Ok(Self(s))
    }

    /// Borrow inner string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for SessionId {
    type Error = KernelError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<SessionId> for String {
    fn from(value: SessionId) -> Self {
        value.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated Author identifier (`1..=128` non-control UTF-8).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AuthorId(String);

impl AuthorId {
    /// Parse and validate an `AuthorId`.
    pub fn parse(s: impl Into<String>) -> Result<Self, KernelError> {
        let s = s.into();
        validate_identity(&s, 128, "author_id")?;
        Ok(Self(s))
    }

    /// Decode an identity already persisted in the store: the original non-control/length rules only,
    /// so rows written before the canonical-whitespace rule stay readable (never use for ingress).
    pub(crate) fn parse_stored(s: impl Into<String>) -> Result<Self, KernelError> {
        let s = s.into();
        validate_non_control_utf8(&s, 128, "author_id")?;
        Ok(Self(s))
    }

    /// Borrow inner string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for AuthorId {
    type Error = KernelError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<AuthorId> for String {
    fn from(value: AuthorId) -> Self {
        value.0
    }
}

impl fmt::Display for AuthorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated Channel name (`1..=64` lowercase ASCII `[a-z0-9:._-]`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ChannelName(String);

impl ChannelName {
    /// Parse and validate a `ChannelName`.
    pub fn parse(s: impl Into<String>) -> Result<Self, KernelError> {
        let s = s.into();
        if s.is_empty() || s.len() > 64 {
            return Err(KernelError::InvalidInput(
                "channel must be 1..=64 bytes".to_owned(),
            ));
        }
        if !s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b':' | b'.' | b'_' | b'-')
        }) {
            return Err(KernelError::InvalidInput(format!(
                "channel must be lowercase [a-z0-9:._-]: {s}"
            )));
        }
        Ok(Self(s))
    }

    /// Borrow inner string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ChannelName {
    type Error = KernelError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<ChannelName> for String {
    fn from(value: ChannelName) -> Self {
        value.0
    }
}

impl fmt::Display for ChannelName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated Resource key (`1..=256` `<prefix>:<value>`, e.g. `file:src/auth/session.ts`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ResourceKey(String);

impl ResourceKey {
    /// Parse and validate a `ResourceKey` (`CLM-01`).
    pub fn parse(s: impl Into<String>) -> Result<Self, KernelError> {
        let s = s.into();
        validate_non_control_utf8(&s, 256, "resource_key")?;
        let Some((prefix, value)) = s.split_once(':') else {
            return Err(KernelError::InvalidInput(format!(
                "resource_key must follow <prefix>:<value>: {s}"
            )));
        };
        if prefix.is_empty()
            || prefix.len() > 16
            || !prefix
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
            || value.is_empty()
        {
            return Err(KernelError::InvalidInput(format!(
                "resource_key has invalid prefix or empty value: {s}"
            )));
        }
        Ok(Self(s))
    }

    /// Borrow inner string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ResourceKey {
    type Error = KernelError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<ResourceKey> for String {
    fn from(value: ResourceKey) -> Self {
        value.0
    }
}

impl fmt::Display for ResourceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Monotonic causal sequence timestamp (`>= 1` for persisted events; `0` for empty cursor).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LamportTs(pub u64);

impl LamportTs {
    /// Empty watchlist cursor value.
    pub const ZERO: Self = Self(0);

    /// Construct an event Lamport timestamp (must be `>= 1`).
    pub fn new_event(v: u64) -> Result<Self, KernelError> {
        if v == 0 {
            return Err(KernelError::InvalidInput(
                "event lamport_ts must be >= 1".to_owned(),
            ));
        }
        Ok(Self(v))
    }
}

/// Unix epoch timestamp in milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EpochMs(pub i64);

impl EpochMs {
    /// Construct a non-negative event timestamp.
    pub fn parse_non_negative(ms: i64) -> Result<Self, KernelError> {
        if ms < 0 {
            return Err(KernelError::InvalidInput(
                "event_time must be >= 0".to_owned(),
            ));
        }
        Ok(Self(ms))
    }
}

/// Deterministic estimated token count (`ceil(utf8_bytes / 4)`, `CON-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TokenCount(pub u32);

impl TokenCount {
    /// Estimate token count as `ceil(utf8_bytes / 4)`.
    pub fn estimate(text: &str) -> Self {
        let bytes = text.len();
        let tokens = bytes.div_ceil(4);
        Self(u32::try_from(tokens).unwrap_or(u32::MAX))
    }
}

/// Validated 64-character lowercase SHA-256 hex digest.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Sha256Hex(String);

impl Sha256Hex {
    /// Parse and validate a 64-char lowercase hex SHA-256 string.
    pub fn parse(s: impl Into<String>) -> Result<Self, KernelError> {
        let s = s.into();
        if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(KernelError::InvalidInput(
                "sha256 must be 64 lowercase hex characters".to_owned(),
            ));
        }
        Ok(Self(s))
    }

    /// Construct a guaranteed-valid `Sha256Hex` directly from a 32-byte SHA-256 digest.
    pub fn from_digest(digest: [u8; 32]) -> Self {
        Self(crate::sandbox::hex_lower(&digest))
    }

    /// Borrow inner hex string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Shared open-string `kind` validation for Events and Items (`ING-01`, `TNT-03`).
pub(crate) fn validate_kind(kind: &str) -> Result<(), KernelError> {
    if kind.trim().is_empty()
        || kind.len() > 64
        || kind.chars().any(|c| c == '\0' || c.is_control())
    {
        return Err(KernelError::InvalidInput(
            "kind must be 1..=64 non-control characters".to_owned(),
        ));
    }
    Ok(())
}

impl TryFrom<String> for Sha256Hex {
    type Error = KernelError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<Sha256Hex> for String {
    fn from(value: Sha256Hex) -> Self {
        value.0
    }
}

impl fmt::Display for Sha256Hex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated canonical non-empty workspace root path (`1..=1024` bytes, no NUL/control chars, `OPEN-03`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct WorkspaceRoot(String);

impl WorkspaceRoot {
    /// Parse and validate a `WorkspaceRoot`.
    pub fn parse(s: impl Into<String>) -> Result<Self, KernelError> {
        let s = s.into();
        validate_non_control_utf8(&s, 1024, "workspace_root")?;
        Ok(Self(s))
    }

    /// Borrow inner path string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for WorkspaceRoot {
    type Error = KernelError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<WorkspaceRoot> for String {
    fn from(value: WorkspaceRoot) -> Self {
        value.0
    }
}

impl fmt::Display for WorkspaceRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
