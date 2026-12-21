//! `item_utility` outcome counters (`TRC-02b`, `M4b`): atomic in-transaction updates from Gate
//! commits, citation checks, and operator feedback, plus the scoped `get_item_utility` read.
//!
//! Only `ItemId`s that still exist and carry no Tombstone are counted, so a purged or forgotten
//! Item never regains a row (`STO-09`). Every adjustment is a delta against the Trace's previous
//! state, so repeating the same call on the same Trace never double-counts.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Transaction, params, params_from_iter};

use crate::error::KernelError;
use crate::kernel::Kernel;
use crate::sandbox::TrustedSql;
use crate::seams::{Clock, Entropy, WorkspaceFs};
use crate::types::{
    EpochMs, ItemId, ItemUtility, RequestContext, ScopeChainRequest, TraceFeedback,
};

/// Maximum Item IDs per `get_item_utility` call (`CON-13`).
const MAX_UTILITY_IDS: usize = 500;
/// IDs per statement under `SQLITE_LIMIT_VARIABLE_NUMBER = 64` (`SBX-01`).
const UTILITY_CHUNK: usize = 60;

/// Which counter one adjustment touches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Counter {
    Shown,
    Cited,
    Helped,
    Hurt,
}

impl Counter {
    const fn column(self) -> &'static str {
        match self {
            Self::Shown => "shown_count",
            Self::Cited => "cited_count",
            Self::Helped => "helped_count",
            Self::Hurt => "hurt_count",
        }
    }

    /// The timestamp an increment refreshes (`last_useful_at` only for useful outcomes).
    const fn stamp(self) -> Option<&'static str> {
        match self {
            Self::Shown => Some("last_shown_at"),
            Self::Cited | Self::Helped => Some("last_useful_at"),
            Self::Hurt => None,
        }
    }
}

impl From<TraceFeedback> for Counter {
    fn from(feedback: TraceFeedback) -> Self {
        match feedback {
            TraceFeedback::Helped => Self::Helped,
            TraceFeedback::Hurt => Self::Hurt,
        }
    }
}

/// Distinct well-formed `ItemId`s among trace IDs (Events and malformed strings are skipped).
pub(crate) fn item_ids_of<'a>(ids: impl IntoIterator<Item = &'a String>) -> BTreeSet<&'a str> {
    ids.into_iter()
        .map(String::as_str)
        .filter(|id| ItemId::parse(*id).is_ok())
        .collect()
}

/// `+1` on `counter` for each existing, non-tombstoned Item, creating its row on first use.
fn increment(
    tx: &Transaction<'_>,
    counter: Counter,
    item_ids: &BTreeSet<&str>,
    now_ms: EpochMs,
) -> Result<(), KernelError> {
    if item_ids.is_empty() {
        return Ok(());
    }
    let column = counter.column();
    let (stamp_insert_col, stamp_insert_val, stamp_update) = match counter.stamp() {
        Some(stamp) => (
            format!(", {stamp}"),
            ", ?2".to_owned(),
            format!(", {stamp} = ?2"),
        ),
        None => (String::new(), String::new(), String::new()),
    };
    // Compile-time column names only; values are bound.
    let mut stmt = tx.prepare(&format!(
        "INSERT INTO item_utility(item_id, {column}{stamp_insert_col})
         SELECT ?1, 1{stamp_insert_val}
         WHERE EXISTS (SELECT 1 FROM items WHERE id = ?1)
           AND NOT EXISTS (SELECT 1 FROM tombstones WHERE target_id = ?1)
         ON CONFLICT(item_id) DO UPDATE SET {column} = {column} + 1{stamp_update}"
    ))?;
    for id in item_ids {
        if counter.stamp().is_some() {
            stmt.execute(params![id, now_ms.0])?;
        } else {
            stmt.execute(params![id])?;
        }
    }
    Ok(())
}

/// `-1` (floored at `0`) on `counter` for each Item that already has a row.
fn decrement(
    tx: &Transaction<'_>,
    counter: Counter,
    item_ids: &BTreeSet<&str>,
) -> Result<(), KernelError> {
    let column = counter.column();
    let mut stmt = tx.prepare(&format!(
        "UPDATE item_utility SET {column} = MAX({column} - 1, 0) WHERE item_id = ?1"
    ))?;
    for id in item_ids {
        stmt.execute(params![id])?;
    }
    Ok(())
}

/// `commit_recall`: every emitted Item was shown once more (`TRC-02b`).
pub(crate) fn record_shown_in_tx(
    tx: &Transaction<'_>,
    emitted_ids: &[String],
    now_ms: EpochMs,
) -> Result<(), KernelError> {
    increment(tx, Counter::Shown, &item_ids_of(emitted_ids), now_ms)
}

/// `record_turn_outcome` / `finalize_turn`: move `cited_count` from the Trace's previous cited set
/// to its new one, so re-evaluating the same Trace is idempotent (`TRC-02b`).
pub(crate) fn record_cited_delta_in_tx(
    tx: &Transaction<'_>,
    previous: &[String],
    current: &[String],
    now_ms: EpochMs,
) -> Result<(), KernelError> {
    let before = item_ids_of(previous);
    let after = item_ids_of(current);
    let newly: BTreeSet<&str> = after.difference(&before).copied().collect();
    let dropped: BTreeSet<&str> = before.difference(&after).copied().collect();
    increment(tx, Counter::Cited, &newly, now_ms)?;
    decrement(tx, Counter::Cited, &dropped)
}

/// `record_feedback`: credit `helped` / `hurt` to the Trace's cited Items (or its emitted Items when
/// none were cited), undoing a previous different verdict; identical feedback is a no-op.
pub(crate) fn record_feedback_delta_in_tx(
    tx: &Transaction<'_>,
    targets: &[String],
    previous: Option<TraceFeedback>,
    feedback: TraceFeedback,
    now_ms: EpochMs,
) -> Result<(), KernelError> {
    if previous == Some(feedback) {
        return Ok(());
    }
    let items = item_ids_of(targets);
    if let Some(old) = previous {
        decrement(tx, Counter::from(old), &items)?;
    }
    increment(tx, Counter::from(feedback), &items, now_ms)
}

/// Move an already-recorded `feedback` verdict when `record_turn_outcome` / `finalize_turn` changes
/// the Trace's cited set (`TRC-02b`), keeping feedback counters aligned with current feedback targets
/// so a subsequent feedback reassignment can never strand stale counts on uncited Items.
pub(crate) fn reconcile_feedback_targets_in_tx(
    tx: &Transaction<'_>,
    previous_targets: &[String],
    current_targets: &[String],
    feedback: TraceFeedback,
    now_ms: EpochMs,
) -> Result<(), KernelError> {
    let before = item_ids_of(previous_targets);
    let after = item_ids_of(current_targets);
    let dropped: BTreeSet<&str> = before.difference(&after).copied().collect();
    let added: BTreeSet<&str> = after.difference(&before).copied().collect();
    if !dropped.is_empty() {
        decrement(tx, Counter::from(feedback), &dropped)?;
    }
    if !added.is_empty() {
        increment(tx, Counter::from(feedback), &added, now_ms)?;
    }
    Ok(())
}

/// `?1..?60` Item IDs (NULL padded): visible Items LEFT JOIN their counters.
const SQL_ITEM_UTILITY: &str =
    "SELECT i.id, COALESCE(u.shown_count, 0), COALESCE(u.cited_count, 0),
        COALESCE(u.helped_count, 0), COALESCE(u.hurt_count, 0), u.last_shown_at, u.last_useful_at
 FROM scoped_items i
 LEFT JOIN item_utility u ON u.item_id = i.id
 WHERE i.id IN (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,
                ?24,?25,?26,?27,?28,?29,?30,?31,?32,?33,?34,?35,?36,?37,?38,?39,?40,?41,?42,?43,
                ?44,?45,?46,?47,?48,?49,?50,?51,?52,?53,?54,?55,?56,?57,?58,?59,?60)";

fn count(raw: i64) -> u64 {
    u64::try_from(raw).unwrap_or(0)
}

impl<C: Clock, F: WorkspaceFs, E: Entropy> Kernel<C, F, E> {
    /// Read `item_utility` counters for the visible subset of `<= 500` `item_ids` (`TRC-02b`).
    ///
    /// Joins through `scoped_items` on a `SandboxedReadHandle` (current truth), so quarantined,
    /// tombstoned, shadowed, out-of-scope, and nonexistent IDs are omitted identically (zero
    /// existence oracle); a visible Item never shown or cited maps to all-zero counters.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for more than 500 IDs; `PrivilegeViolation` when `scope_chain` does not narrow
    /// `ctx.binding()` (checked even for an empty list).
    pub fn get_item_utility(
        &self,
        ctx: &RequestContext,
        scope_chain: &ScopeChainRequest,
        item_ids: &[ItemId],
    ) -> Result<BTreeMap<ItemId, ItemUtility>, KernelError> {
        if item_ids.len() > MAX_UTILITY_IDS {
            return Err(KernelError::InvalidInput(format!(
                "get_item_utility accepts at most {MAX_UTILITY_IDS} item ids"
            )));
        }
        let (handle, _resolved) = self.open_read_handle(scope_chain, ctx.binding())?;
        let ids: Vec<&str> = item_ids
            .iter()
            .map(ItemId::as_str)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        handle.read_snapshot(|| {
            let mut out = BTreeMap::new();
            let mut stmt = handle.prepare_trusted(TrustedSql(SQL_ITEM_UTILITY))?;
            for chunk in ids.chunks(UTILITY_CHUNK) {
                let mut binds: Vec<Option<&str>> = chunk.iter().copied().map(Some).collect();
                binds.resize(UTILITY_CHUNK, None);
                let mut rows = stmt.query(params_from_iter(binds))?;
                while let Some(row) = rows.next()? {
                    let item_id = ItemId::parse(row.get::<_, String>(0)?)?;
                    out.insert(
                        item_id.clone(),
                        ItemUtility {
                            item_id,
                            shown_count: count(row.get(1)?),
                            cited_count: count(row.get(2)?),
                            helped_count: count(row.get(3)?),
                            hurt_count: count(row.get(4)?),
                            last_shown_at: row.get::<_, Option<i64>>(5)?.map(EpochMs),
                            last_useful_at: row.get::<_, Option<i64>>(6)?.map(EpochMs),
                        },
                    );
                }
            }
            Ok(out)
        })
    }
}
