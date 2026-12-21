//! Bounded scoped read request/response types (`CON-06`, `PRV-06`, `RT-41`).

use serde::{Deserialize, Serialize};

use super::context::{RequestContext, ScopeChainRequest};
use super::ids::{EpochMs, EventId, ItemId, LamportTs, ScopeId, Sha256Hex};
use super::records::{EventRecord, ItemRecord};

/// Exclusive descending pagination cursor for `Kernel::list_events` (`CON-06`, `PRV-06`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventCursor {
    /// Lamport timestamp of the last returned Event.
    pub lamport_ts: LamportTs,
    /// EventId tie-breaker of the last returned Event.
    pub event_id: EventId,
}

/// Request for `Kernel::list_events` (`CON-06`, `PRV-06`).
#[derive(Clone, Debug)]
pub struct ListEventsRequest {
    /// Transport-bound caller identity.
    pub ctx: RequestContext,
    /// Scope chain to query (must narrow `ctx.binding`).
    pub scope_chain: ScopeChainRequest,
    /// Optional exact-match `kind` allowlist applied BEFORE `LIMIT` (empty = all kinds; max 16, each validated).
    pub kinds: Vec<String>,
    /// When `true`, only Events stored in `scope_chain.primary` match, filtered BEFORE `LIMIT`.
    pub primary_scope_only: bool,
    /// Optional exclusive descending cursor `(lamport_ts, event_id)`.
    pub cursor: Option<EventCursor>,
    /// Page size (`1..=100`; `0` or `> 100` returns `ERR_INVALID_INPUT`).
    pub limit: usize,
}

/// Page returned by `Kernel::list_events`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventPage {
    /// Visible Events ordered by `(lamport_ts DESC, id DESC)`.
    pub events: Vec<EventRecord>,
    /// Exclusive cursor to pass to the next call; `Some` only when `has_more == true`.
    pub next_cursor: Option<EventCursor>,
    /// True if at least one more visible matching Event exists after this page.
    pub has_more: bool,
}

/// Request for `Kernel::get_events` (`CON-06`, `PRV-06`).
#[derive(Clone, Debug)]
pub struct GetEventsRequest {
    /// Transport-bound caller identity.
    pub ctx: RequestContext,
    /// Scope chain to query (must narrow `ctx.binding`).
    pub scope_chain: ScopeChainRequest,
    /// Event IDs to fetch (`<= 128`; `> 128` returns `ERR_INVALID_INPUT`).
    pub event_ids: Vec<EventId>,
}

/// Request for `Kernel::list_items` (`CON-06`, `PRV-06`).
#[derive(Clone, Debug)]
pub struct ListItemsRequest {
    /// Transport-bound caller identity.
    pub ctx: RequestContext,
    /// Scope chain to query (must narrow `ctx.binding`).
    pub scope_chain: ScopeChainRequest,
    /// Optional exact `kind` filter applied before `LIMIT`.
    pub kind: Option<String>,
    /// Optional pin filter (`Some(true)` for Zone 1 pins, `Some(false)` for unpinned, `None` for all).
    pub pinned: Option<bool>,
    /// Optional exclusive keyset cursor taken from the previous page's `ItemPage::next_cursor`.
    pub cursor: Option<ItemCursor>,
    /// Page size (`1..=500`; `0` or `> 500` returns `ERR_INVALID_INPUT`).
    pub limit: usize,
    /// Bi-Temporal read time (`STO-11`); `None` = current truth.
    pub as_of: Option<EpochMs>,
    /// With `as_of = None`, also list Items whose validity window already closed (`STO-11`).
    pub include_historical: bool,
}

/// Exclusive keyset cursor over `(scope_depth ASC, updated_at DESC, id ASC)` for `Kernel::list_items`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemCursor {
    /// Resolved Scope Chain depth of the last returned Item (`0` = primary Scope).
    pub scope_depth: usize,
    /// `updated_at` of the last returned Item.
    pub updated_at: EpochMs,
    /// ItemId tie-breaker of the last returned Item.
    pub item_id: ItemId,
}

/// Page returned by `Kernel::list_items`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemPage {
    /// Visible Items ordered by `(scope_depth ASC, updated_at DESC, id ASC)`.
    pub items: Vec<ItemRecord>,
    /// Exclusive cursor for the next call; `Some` iff more matching Items remain.
    pub next_cursor: Option<ItemCursor>,
}

/// Per-Scope visible counts and top tokens, exactly as the v3 Zone 1 Memory Map derives them (`CON-06`, `PRV-06`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeStats {
    /// Scope identifier.
    pub scope_id: ScopeId,
    /// Depth in the resolved Scope Chain (`0` = primary).
    pub depth: usize,
    /// Exact count of visible rows in `scoped_items` for `scope_id`.
    pub item_count: usize,
    /// Exact count of visible rows in `scoped_events` for `scope_id`.
    pub event_count: usize,
    /// Up to 5 top lowercase tokens (`len >= 2` UTF-8 bytes), ordered by `(count DESC, token ASC)`.
    pub top_tokens: Vec<String>,
}

/// Resolved scope statistics plus deterministic `scope_chain_hash` (`ZON-01`, `ZON-02`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeStatsReport {
    /// Per-scope summaries in resolved depth order (`0..N`).
    pub scopes: Vec<ScopeStats>,
    /// Deterministic SHA-256 of the full resolved `(scope_id, depth)` chain.
    pub scope_chain_hash: Sha256Hex,
}
