//! Scoped `Links` contracts (`CON-06`, `STO-12`, `M4b`).

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::context::{RequestContext, ScopeChainRequest, TrustTier};
use super::ids::{EpochMs, LinkId, ScopeId};

/// One typed directed edge to upsert (`STO-12`).
///
/// `src_id` / `dst_id` are `EventId`s, `ItemId`s (validated when prefixed `ev_` / `it_`), or opaque
/// entity keys such as `entity:pgbouncer` (non-empty, trimmed, `<= 256` bytes, no control chars).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkInput {
    /// Edge source.
    pub src_id: String,
    /// Relation, `1..=64` ASCII `[a-z0-9_:-]` (e.g. `mentions`, `about`, `depends_on`).
    pub rel: String,
    /// Edge destination.
    pub dst_id: String,
    /// Finite weight in `(0.0, 1000.0]` (default `1.0`).
    #[serde(default = "default_weight")]
    pub weight: f64,
    /// JSON object metadata (`<= 127` levels, `<= 4 KiB` after echo-stripping and redaction).
    #[serde(default = "empty_object")]
    pub meta: Value,
}

fn default_weight() -> f64 {
    1.0
}

fn empty_object() -> Value {
    Value::Object(serde_json::Map::new())
}

/// Request for `Kernel::upsert_links` (`<= 64` edges into one bound Scope).
#[derive(Clone, Debug)]
pub struct UpsertLinksRequest {
    /// Transport-bound caller identity (its Session and Channel must not be tainted).
    pub ctx: RequestContext,
    /// Owning Scope (must lie within `ctx.binding`).
    pub scope_id: ScopeId,
    /// Edges to upsert, idempotent on the active `(scope_id, src_id, rel, dst_id)`.
    pub links: Vec<LinkInput>,
}

/// Request for `Kernel::list_links`: reads strictly through `scoped_links` (`STO-12`).
#[derive(Clone, Debug)]
pub struct ListLinksRequest {
    /// Transport-bound caller identity.
    pub ctx: RequestContext,
    /// Scope chain to read (must narrow `ctx.binding`).
    pub scope_chain: ScopeChainRequest,
    /// Optional exact `src_id` filter.
    pub src_id: Option<String>,
    /// Optional exact `dst_id` filter.
    pub dst_id: Option<String>,
    /// Optional exact `rel` filter.
    pub rel: Option<String>,
    /// Page size (`1..=200`).
    pub limit: usize,
    /// Bi-Temporal read time for Item endpoints (`STO-11`); `None` = current truth.
    pub as_of: Option<EpochMs>,
    /// With `as_of = None`, keep links whose Item endpoint's validity window closed.
    pub include_historical: bool,
}

/// One persisted scoped Link.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LinkRecord {
    /// Link identifier.
    pub id: LinkId,
    /// Owning Scope.
    pub scope_id: ScopeId,
    /// Edge source.
    pub src_id: String,
    /// Relation.
    pub rel: String,
    /// Edge destination.
    pub dst_id: String,
    /// Kernel-assigned provenance (`trusted` or `provisional`; tainted writers are refused).
    pub trust_tier: TrustTier,
    /// Edge weight.
    pub weight: f64,
    /// Sanitized metadata object.
    pub meta: Value,
    /// Creation time in epoch ms.
    pub created_at: EpochMs,
}
