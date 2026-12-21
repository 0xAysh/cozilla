//! Zero-cost per-Item outcome counters (`TRC-02b`, `CON-06`, `M4b`).

use serde::{Deserialize, Serialize};

use super::ids::{EpochMs, ItemId};

/// `item_utility` counters for one visible Item (all zero / `None` when never shown or cited).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemUtility {
    /// Item identifier.
    pub item_id: ItemId,
    /// Gate turns that emitted this Item (`commit_recall`).
    pub shown_count: u64,
    /// Traces whose assistant turn cited this Item (`record_turn_outcome` / `finalize_turn`).
    pub cited_count: u64,
    /// Traces citing or emitting this Item that received `helped` feedback.
    pub helped_count: u64,
    /// Traces citing or emitting this Item that received `hurt` feedback.
    pub hurt_count: u64,
    /// Last time a Gate turn emitted this Item.
    pub last_shown_at: Option<EpochMs>,
    /// Last time this Item was newly cited or marked `helped`.
    pub last_useful_at: Option<EpochMs>,
}
