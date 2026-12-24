//! Scoped curation reads, watermarks, and the durable cost ledger (CON-06a, CUR-01..CUR-04).

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{
    Connection, OptionalExtension, Statement, Transaction, TransactionBehavior, params,
    params_from_iter,
};

use crate::diff::{row_to_event_record, row_to_item_record, scoped_events_sql};
use crate::error::KernelError;
use crate::items::{prepare_item, save_item_in_tx};
use crate::kernel::Kernel;
use crate::links::validate_links;
use crate::sandbox::{SandboxedReadHandle, TrustedSql, WriterVisibility};
use crate::scopes::{resolve_and_validate_narrowing, validate_scope_in_binding};
use crate::seams::{Clock, Entropy, WorkspaceFs};
use crate::sessions::is_session_tainted_in_tx;
use crate::types::{
    AdvanceSurpriseWatermarkRequest, CurationApplication, CurationBudgetSummary,
    CurationCommitReceipt, CurationCursors, CurationEventsRequest, CurationItemsRequest,
    CurationRunId, CurationSettlement, CurationState, CurationTier, CurationUsage, EpochMs,
    EventRecord, ItemId, ItemRecord, ItemStatus, LamportTs, LinkInput, RecordCurationRunRequest,
    RequestContext, ReserveCurationRunRequest, ScopeChainRequest, ScopeId, ScopeRecord, SessionId,
    SettleCurationRunRequest, TrustTier, UpsertLinksRequest, encode_ulid,
};

const MAX_EVENTS: usize = 100;
const MAX_ITEMS: usize = 200;
const MAX_ORIGIN_ROOT_IDS: usize = 500;
const MAX_PROVENANCE_DEPTH: usize = 64;
/// Bind parameters per `IN (...)` batch; `SandboxedReadHandle` caps `SQLITE_LIMIT_VARIABLE_NUMBER` at 64.
const ORIGIN_CHUNK: usize = 60;
const ROLLING_WINDOW_MS: i64 = 24 * 60 * 60 * 1_000;

fn to_i64(value: u64, field: &str) -> Result<i64, KernelError> {
    i64::try_from(value)
        .map_err(|_| KernelError::InvalidInput(format!("{field} exceeds the storable range")))
}

fn to_u64(value: i64, field: &str) -> Result<u64, KernelError> {
    u64::try_from(value)
        .map_err(|_| KernelError::Storage(format!("negative {field} in curation tables")))
}

fn scope_exists(conn: &Connection, scope_id: &ScopeId) -> Result<bool, KernelError> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM scopes WHERE id = ?1",
            params![scope_id.as_str()],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// `curation_state` columns after `scope_id`, in table order.
type StateRow = (i64, Option<i64>, Option<i64>, i64, i64);

fn read_state(conn: &Connection, scope_id: &ScopeId) -> Result<Option<CurationState>, KernelError> {
    let row: Option<StateRow> = conn
        .query_row(
            "SELECT last_curated_lamport_ts, last_curated_at, last_rem_at,
                    surprise_watermark_ts, updated_at
             FROM curation_state WHERE scope_id = ?1",
            params![scope_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    row.map(|(curated, curated_at, rem_at, surprise, updated)| {
        Ok(CurationState {
            scope_id: scope_id.clone(),
            last_curated_lamport_ts: LamportTs(to_u64(curated, "last_curated_lamport_ts")?),
            last_curated_at: curated_at.map(EpochMs),
            last_rem_at: rem_at.map(EpochMs),
            surprise_watermark_ts: LamportTs(to_u64(surprise, "surprise_watermark_ts")?),
            updated_at: EpochMs(updated),
        })
    })
    .transpose()
}

fn advance_state(
    tx: &Transaction<'_>,
    scope: &ScopeId,
    tier: CurationTier,
    curated: LamportTs,
    surprise: LamportTs,
    now_ms: EpochMs,
) -> Result<bool, KernelError> {
    let prior = read_state(tx, scope)?;
    let (prior_curated, prior_curated_at, prior_rem_at, prior_surprise) =
        prior.map_or((0, None, None, 0), |s| {
            (
                s.last_curated_lamport_ts.0,
                s.last_curated_at,
                s.last_rem_at,
                s.surprise_watermark_ts.0,
            )
        });
    // Watermarks only move forward; `last_curated_at` follows the curated cursor.
    let new_curated = to_i64(curated.0.max(prior_curated), "last_curated_lamport_ts")?;
    let curated_advanced = curated.0 > prior_curated;
    let new_curated_at = if curated_advanced {
        Some(now_ms)
    } else {
        prior_curated_at
    };
    let new_surprise = to_i64(surprise.0.max(prior_surprise), "surprise_watermark_ts")?;
    let new_rem_at = if tier == CurationTier::RemSynthesis {
        Some(now_ms)
    } else {
        prior_rem_at
    };

    tx.execute(
        "INSERT INTO curation_state(scope_id, last_curated_lamport_ts, last_curated_at,
                                    last_rem_at, surprise_watermark_ts, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(scope_id) DO UPDATE SET
           last_curated_lamport_ts = excluded.last_curated_lamport_ts,
           last_curated_at = excluded.last_curated_at,
           last_rem_at = excluded.last_rem_at,
           surprise_watermark_ts = excluded.surprise_watermark_ts,
           updated_at = excluded.updated_at",
        params![
            scope.as_str(),
            new_curated,
            new_curated_at.map(|t| t.0),
            new_rem_at.map(|t| t.0),
            new_surprise,
            now_ms.0
        ],
    )?;
    Ok(curated_advanced)
}

fn verify_cursors(
    tx: &Transaction<'_>,
    scope: &ScopeId,
    expected: CurationCursors,
) -> Result<(), KernelError> {
    let current = read_state(tx, scope)?
        .as_ref()
        .map(CurationCursors::from)
        .unwrap_or_default();
    if current != expected {
        return Err(KernelError::Conflict(
            "curation cursors changed since planning".to_owned(),
        ));
    }
    Ok(())
}

fn new_ledger_key(now_ms: EpochMs, entropy: &dyn Entropy) -> String {
    let mut payload = [0; 10];
    entropy.fill(&mut payload);
    encode_ulid(now_ms, payload)
}

// Disjoint namespaces in the fixed v6 ID column. Renaming a pending row records settlement
// even when both the estimate and the actual cost are zero and no deltas applied.
enum ReceiptState {
    Pending,
    Applied,
    Failed,
}

impl CurationRunId {
    fn row_id(&self, state: ReceiptState) -> String {
        let prefix = match state {
            ReceiptState::Pending => "cp",
            ReceiptState::Applied => "cr",
            ReceiptState::Failed => "cf",
        };
        format!("{prefix}_{}", self.0)
    }
}

type StoredUsage = (i64, i64, i64, i64);

fn stored_usage(usage: CurationUsage) -> Result<StoredUsage, KernelError> {
    if usage.cached_input_tokens > usage.input_tokens {
        return Err(KernelError::InvalidInput(
            "cached tokens exceed input tokens".to_owned(),
        ));
    }
    Ok((
        to_i64(usage.input_tokens, "input_tokens")?,
        to_i64(usage.cached_input_tokens, "cached_input_tokens")?,
        to_i64(usage.output_tokens, "output_tokens")?,
        to_i64(usage.estimated_cost_micros, "estimated_cost_micros")?,
    ))
}

fn usage_summary(
    (input, cached, output, cost): StoredUsage,
) -> Result<CurationBudgetSummary, KernelError> {
    Ok(CurationBudgetSummary {
        run_count: 1,
        total_input_tokens: to_u64(input, "input_tokens")?,
        total_cached_input_tokens: to_u64(cached, "cached_input_tokens")?,
        total_output_tokens: to_u64(output, "output_tokens")?,
        total_cost_micros: to_u64(cost, "estimated_cost_micros")?,
    })
}

struct LedgerRun<'a> {
    scope: &'a ScopeId,
    tier: CurationTier,
    model_id: &'a str,
    reasoning_effort: Option<&'a str>,
}

impl LedgerRun<'_> {
    fn insert(
        &self,
        tx: &Transaction<'_>,
        id: &str,
        (input, cached, output, cost): StoredUsage,
        deltas: u32,
        now_ms: EpochMs,
    ) -> Result<(), KernelError> {
        if self.model_id.trim().is_empty() {
            return Err(KernelError::InvalidInput(
                "curation run model_id must not be empty".to_owned(),
            ));
        }
        tx.execute(
            "INSERT INTO curation_budget_log(
               id, scope_id, tier, model_id, reasoning_effort, input_tokens, cached_input_tokens,
               output_tokens, estimated_cost_micros, deltas_applied, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                id,
                self.scope.as_str(),
                self.tier.as_db_str(),
                self.model_id,
                self.reasoning_effort,
                input,
                cached,
                output,
                cost,
                i64::from(deltas),
                now_ms.0
            ],
        )?;
        Ok(())
    }
}

struct Reservation {
    pending: bool,
    scope: ScopeId,
    tier: CurationTier,
    upper_bound: StoredUsage,
}

fn find_reservation(
    tx: &Transaction<'_>,
    run_id: &CurationRunId,
    ctx: &RequestContext,
) -> Result<Reservation, KernelError> {
    let pending_id = run_id.row_id(ReceiptState::Pending);
    let reservation = tx
        .query_row(
            "SELECT id, scope_id, tier, input_tokens, cached_input_tokens, output_tokens,
                    estimated_cost_micros FROM curation_budget_log WHERE id IN (?1, ?2, ?3)",
            params![
                pending_id,
                run_id.row_id(ReceiptState::Applied),
                run_id.row_id(ReceiptState::Failed)
            ],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    (r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?),
                ))
            },
        )
        .optional()?
        .ok_or_else(|| KernelError::InvalidInput("unknown curation receipt".to_owned()))?;
    let (id, scope, tier, upper_bound) = reservation;
    let scope = ScopeId::parse(scope)?;
    validate_scope_in_binding(tx, &scope, ctx.binding())?;
    Ok(Reservation {
        pending: id == pending_id,
        scope,
        tier: CurationTier::parse_db(&tier)?,
        upper_bound,
    })
}

fn check_rolling_cap(
    tx: &Transaction<'_>,
    now_ms: EpochMs,
    mut remaining: i64,
) -> Result<(), KernelError> {
    let mut stmt =
        tx.prepare("SELECT estimated_cost_micros FROM curation_budget_log WHERE created_at >= ?1")?;
    let costs = stmt.query_map([now_ms.0.saturating_sub(ROLLING_WINDOW_MS)], |row| {
        row.get::<_, i64>(0)
    })?;
    for cost in costs {
        remaining -= cost?;
        if remaining < 0 {
            return Err(KernelError::BudgetExceeded(
                "rolling curation cost cap exceeded".to_owned(),
            ));
        }
    }
    Ok(())
}

impl<C: Clock, F: WorkspaceFs, E: Entropy> Kernel<C, F, E> {
    /// Read one Scope's continual-learning watermarks (`CON-06a`).
    ///
    /// `Ok(None)` means the Scope exists but has never been curated.
    ///
    /// # Errors
    ///
    /// `ScopeNotFound` for an unknown Scope; storage errors.
    pub fn read_curation_state(
        &self,
        scope_id: &ScopeId,
    ) -> Result<Option<CurationState>, KernelError> {
        let conn = self.lock_writer()?;
        if !scope_exists(&conn, scope_id)? {
            return Err(KernelError::ScopeNotFound(format!(
                "scope '{scope_id}' does not exist"
            )));
        }
        read_state(&conn, scope_id)
    }

    /// Latest applied PostMortem at or before the Scope's curated watermark time.
    /// Pending reservations and failed runs never consume a feedback trigger.
    ///
    /// # Errors
    ///
    /// `ScopeNotFound` for an unknown Scope; storage errors.
    pub fn last_applied_post_mortem_at(
        &self,
        scope_id: &ScopeId,
    ) -> Result<Option<EpochMs>, KernelError> {
        let conn = self.lock_writer()?;
        if !scope_exists(&conn, scope_id)? {
            return Err(KernelError::ScopeNotFound(format!(
                "scope '{scope_id}' does not exist"
            )));
        }
        let ts: Option<i64> = conn.query_row(
            "SELECT MAX(l.created_at)
             FROM curation_budget_log l
             JOIN curation_state s ON s.scope_id = l.scope_id
             WHERE l.scope_id = ?1
               AND l.tier = ?2
               AND substr(l.id, 1, 3) IN ('cb_', 'cr_')
               AND s.last_curated_at IS NOT NULL
               AND l.created_at <= s.last_curated_at",
            params![scope_id.as_str(), CurationTier::PostMortem.as_db_str()],
            |r| r.get(0),
        )?;
        Ok(ts.map(EpochMs))
    }

    /// Atomically advance the monotone cursors and append one Clock-stamped ledger row inside a
    /// single `BEGIN IMMEDIATE` (`CON-06a`, `CUR-04`).
    ///
    /// A cursor below the stored one is ignored, so a paid run whose deltas failed to apply can be
    /// logged with the previous curated cursor. Only `RemSynthesis` sets `last_rem_at`. Returns
    /// the summary of the run just appended.
    ///
    /// # Errors
    ///
    /// `ScopeNotFound` for an unknown Scope; `InvalidInput` for an empty `model_id` or a count
    /// outside the storable range; storage errors. Nothing is written on error.
    pub fn record_curation_run(
        &self,
        req: RecordCurationRunRequest,
    ) -> Result<CurationBudgetSummary, KernelError> {
        let usage = stored_usage(CurationUsage {
            input_tokens: req.input_tokens,
            cached_input_tokens: req.cached_input_tokens,
            output_tokens: req.output_tokens,
            estimated_cost_micros: req.estimated_cost_micros,
        })?;
        let mut conn = self.lock_writer()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !scope_exists(&tx, &req.scope_id)? {
            return Err(KernelError::ScopeNotFound(format!(
                "scope '{}' does not exist",
                req.scope_id
            )));
        }
        let now_ms = self.clock().now_ms();
        let advanced = advance_state(
            &tx,
            &req.scope_id,
            req.tier,
            req.last_curated_lamport_ts,
            req.surprise_watermark_ts,
            now_ms,
        )?;
        let prefix = if req.tier == CurationTier::PostMortem && req.deltas_applied == 0 && !advanced
        {
            // Keep append IDs distinct from reservations even for an identical ledger key.
            "cf_cb"
        } else {
            "cb"
        };
        let ledger_id = format!("{prefix}_{}", new_ledger_key(now_ms, self.entropy()));
        LedgerRun {
            scope: &req.scope_id,
            tier: req.tier,
            model_id: &req.model_id,
            reasoning_effort: req.reasoning_effort.as_deref(),
        }
        .insert(&tx, &ledger_id, usage, req.deltas_applied, now_ms)?;
        tx.commit()?;
        usage_summary(usage)
    }

    /// Sum every Scope's logged runs with `created_at >= since_ms` (inclusive cutoff, `CUR-04`).
    ///
    /// # Errors
    ///
    /// Storage errors.
    pub fn curation_spend_since(
        &self,
        since_ms: EpochMs,
    ) -> Result<CurationBudgetSummary, KernelError> {
        let conn = self.lock_writer()?;
        let (runs, input, cached, output, cost): (i64, i64, i64, i64, i64) = conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(input_tokens), 0), COALESCE(SUM(cached_input_tokens), 0),
                    COALESCE(SUM(output_tokens), 0), COALESCE(SUM(estimated_cost_micros), 0)
             FROM curation_budget_log WHERE created_at >= ?1",
            params![since_ms.0],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;
        Ok(CurationBudgetSummary {
            run_count: to_u64(runs, "run_count")?,
            total_input_tokens: to_u64(input, "input_tokens")?,
            total_cached_input_tokens: to_u64(cached, "cached_input_tokens")?,
            total_output_tokens: to_u64(output, "output_tokens")?,
            total_cost_micros: to_u64(cost, "estimated_cost_micros")?,
        })
    }

    /// Direct children of `parent` that lie inside `ctx.binding()`, ordered by Scope ID
    /// (`CON-06a`, `CUR-05`).
    ///
    /// # Errors
    ///
    /// `PrivilegeViolation` when `parent` is not within the caller's binding (siblings are never
    /// disclosed, and an unbound parent's existence is not revealed); `ScopeNotFound` when the
    /// binding itself names a missing Scope; storage errors.
    pub fn list_child_scopes(
        &self,
        ctx: &RequestContext,
        parent: &ScopeId,
    ) -> Result<Vec<ScopeRecord>, KernelError> {
        let conn = self.lock_writer()?;
        crate::scopes::list_bound_child_scopes(&conn, ctx.binding(), parent)
    }
}

macro_rules! clean_event_session {
    () => {
        "NOT EXISTS (
            SELECT 1 FROM session_state s WHERE s.session_id = scoped_events.session_id
                                         AND s.tainted = 1
         )"
    };
}

/// `?1..?60` Item IDs (NULL padded): caller-visible starting Items in `scoped_items`.
const SQL_VISIBLE_ITEM_IDS: &str = "SELECT id FROM scoped_items WHERE id IN (
  ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,
  ?21,?22,?23,?24,?25,?26,?27,?28,?29,?30,?31,?32,?33,?34,?35,?36,?37,?38,?39,?40,
  ?41,?42,?43,?44,?45,?46,?47,?48,?49,?50,?51,?52,?53,?54,?55,?56,?57,?58,?59,?60
)";

/// Stored Item provenance including superseded and corrected ancestors, while still enforcing
/// scope chain membership, Tombstones, Trust Tier, and `active` status (no quarantined/retired).
const SQL_STORED_ITEM_ORIGIN: &str = "SELECT i.root_id, i.source_ids
 FROM items i
 JOIN _ctx_scopes s ON s.scope_id = i.scope_id
 LEFT JOIN tombstones t ON t.target_id = i.id
 WHERE i.id = ?1
   AND t.target_id IS NULL
   AND i.trust_tier != 'tainted'
   AND i.status = 'active'";

const SQL_STORED_EVENT_ORIGIN: &str = concat!(
    "SELECT root_id FROM scoped_events WHERE id = ?1 AND ",
    clean_event_session!()
);

struct OriginRootWalker<'a> {
    item_stmt: Statement<'a>,
    event_stmt: Statement<'a>,
    /// Memoized `(resolved_roots, max_depth_below)` per Item ID.
    item_memo: BTreeMap<String, (BTreeSet<String>, usize)>,
    /// Memoized clean Event `root_id` per Event ID (`None` if hidden/missing/tainted).
    event_memo: BTreeMap<String, Option<String>>,
}

impl<'a> OriginRootWalker<'a> {
    fn new(handle: &'a SandboxedReadHandle) -> Result<Self, KernelError> {
        Ok(Self {
            item_stmt: handle.prepare_trusted(TrustedSql(SQL_STORED_ITEM_ORIGIN))?,
            event_stmt: handle.prepare_trusted(TrustedSql(SQL_STORED_EVENT_ORIGIN))?,
            item_memo: BTreeMap::new(),
            event_memo: BTreeMap::new(),
        })
    }

    fn resolve_event(&mut self, id: &str) -> Result<Option<String>, KernelError> {
        if let Some(cached) = self.event_memo.get(id) {
            return Ok(cached.clone());
        }
        let root: Option<String> = self
            .event_stmt
            .query_row([id], |row| row.get(0))
            .optional()?;
        self.event_memo.insert(id.to_owned(), root.clone());
        Ok(root)
    }

    fn resolve_item(
        &mut self,
        id: &str,
        depth: usize,
        visiting: &mut BTreeSet<String>,
    ) -> Result<(BTreeSet<String>, usize), KernelError> {
        if depth > MAX_PROVENANCE_DEPTH {
            return Err(KernelError::InvalidInput(
                "origin provenance depth exceeded 64".to_owned(),
            ));
        }
        if !visiting.insert(id.to_owned()) {
            return Err(KernelError::InvalidInput(
                "origin provenance cycle detected".to_owned(),
            ));
        }
        let result = (|| {
            if let Some((roots, height)) = self.item_memo.get(id) {
                if depth.saturating_add(*height) > MAX_PROVENANCE_DEPTH {
                    return Err(KernelError::InvalidInput(
                        "origin provenance depth exceeded 64".to_owned(),
                    ));
                }
                return Ok((roots.clone(), *height));
            }
            let row: Option<(String, String)> = self
                .item_stmt
                .query_row([id], |row| Ok((row.get(0)?, row.get(1)?)))
                .optional()?;
            let Some((root_id, raw_sources)) = row else {
                // Missing, erased, quarantined, tainted, or outside the caller's Scope Chain.
                self.item_memo.insert(id.to_owned(), (BTreeSet::new(), 0));
                return Ok((BTreeSet::new(), 0));
            };

            let mut roots = BTreeSet::new();
            let mut height = 0usize;
            if root_id == id {
                let sources = serde_json::from_str::<Vec<String>>(&raw_sources).unwrap_or_default();
                let mut has_provenance_source = false;
                for source in sources {
                    if source.starts_with("ev_") {
                        has_provenance_source = true;
                        if depth + 1 > MAX_PROVENANCE_DEPTH {
                            return Err(KernelError::InvalidInput(
                                "origin provenance depth exceeded 64".to_owned(),
                            ));
                        }
                        height = height.max(1);
                        if let Some(ev_root) = self.resolve_event(&source)? {
                            roots.insert(ev_root);
                        }
                    } else if source.starts_with("it_") {
                        has_provenance_source = true;
                        let (child_roots, child_height) =
                            self.resolve_item(&source, depth + 1, visiting)?;
                        height = height.max(child_height.saturating_add(1));
                        roots.extend(child_roots);
                    }
                }
                if !has_provenance_source {
                    roots.insert(id.to_owned());
                }
            } else if root_id.starts_with("it_") {
                let (child_roots, child_height) =
                    self.resolve_item(&root_id, depth + 1, visiting)?;
                height = child_height.saturating_add(1);
                roots.extend(child_roots);
            } else {
                roots.insert(root_id);
            }

            self.item_memo
                .insert(id.to_owned(), (roots.clone(), height));
            Ok((roots, height))
        })();
        visiting.remove(id);
        result
    }
}

impl<C: Clock, F: WorkspaceFs, E: Entropy> Kernel<C, F, E> {
    /// Resolve `Origin Root` strings for the caller-visible subset of `<= 500` `item_ids` in one
    /// WAL snapshot, following stored provenance through superseded and corrected ancestors.
    ///
    /// Invisible starting Items get no entry. Missing, erased, quarantined, tainted, or
    /// out-of-chain ancestors contribute nothing and are never replaced by a citing Item's ID.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for more than 500 IDs, a provenance cycle, or depth exceeding 64;
    /// `PrivilegeViolation` when `scope_chain` does not narrow `ctx.binding()`.
    pub fn origin_roots_for_items(
        &self,
        ctx: &RequestContext,
        scope_chain: &ScopeChainRequest,
        item_ids: &[ItemId],
    ) -> Result<BTreeMap<ItemId, BTreeSet<String>>, KernelError> {
        if item_ids.len() > MAX_ORIGIN_ROOT_IDS {
            return Err(KernelError::InvalidInput(format!(
                "origin_roots_for_items accepts at most {MAX_ORIGIN_ROOT_IDS} item ids"
            )));
        }
        let (handle, _resolved) = self.open_read_handle(scope_chain, ctx.binding())?;
        if item_ids.is_empty() {
            return Ok(BTreeMap::new());
        }
        let unique: Vec<&str> = item_ids
            .iter()
            .map(ItemId::as_str)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        handle.read_snapshot(|| {
            let mut visible = BTreeSet::new();
            {
                let mut stmt = handle.prepare_trusted(TrustedSql(SQL_VISIBLE_ITEM_IDS))?;
                for chunk in unique.chunks(ORIGIN_CHUNK) {
                    let mut binds: Vec<Option<&str>> = chunk.iter().copied().map(Some).collect();
                    binds.resize(ORIGIN_CHUNK, None);
                    let mut rows = stmt.query(params_from_iter(binds))?;
                    while let Some(row) = rows.next()? {
                        visible.insert(row.get::<_, String>(0)?);
                    }
                }
            }
            if visible.is_empty() {
                return Ok(BTreeMap::new());
            }
            let mut walker = OriginRootWalker::new(&handle)?;
            let mut out = BTreeMap::new();
            for id in visible {
                let mut visiting = BTreeSet::new();
                let (roots, _height) = walker.resolve_item(id.as_str(), 0, &mut visiting)?;
                out.insert(ItemId::parse(id)?, roots);
            }
            Ok(out)
        })
    }
}

macro_rules! clean_event_slice {
    () => {
        concat!(
            "WHERE scope_id = ?1 AND lamport_ts > ?2 AND ",
            clean_event_session!(),
            " ORDER BY lamport_ts ASC LIMIT ?3"
        )
    };
}

const CLEAN_ITEMS: &str =
    "SELECT id, scope_id, kind, pinned, status, trust_tier, root_id, title, body, tags,
            supersedes_id, corrects_id, source_ids, meta_json, updated_at, valid_from, valid_to
     FROM scoped_items WHERE pinned = 0 ORDER BY scope_depth ASC, updated_at DESC, id ASC";

fn page_size(limit: usize, max: usize) -> Result<i64, KernelError> {
    if !(1..=max).contains(&limit) {
        return Err(KernelError::InvalidInput(format!(
            "curation read limit must be in 1..={max}"
        )));
    }
    Ok(i64::try_from(limit).unwrap_or(i64::MAX))
}

/// Validate the ancestry of L1 provenance in one scoped snapshot. Each branch must lead
/// to a visible, untainted Event. Cache verdicts across Items and reject cycles.
struct CleanProvenance<'a> {
    event: Statement<'a>,
    item: Statement<'a>,
    clean: BTreeMap<String, bool>,
}

impl<'a> CleanProvenance<'a> {
    fn new(handle: &'a SandboxedReadHandle) -> Result<Self, KernelError> {
        Ok(Self {
            event: handle.prepare_trusted(TrustedSql(concat!(
                "SELECT 1 FROM scoped_events WHERE id = ?1 AND ",
                clean_event_session!()
            )))?,
            item: handle.prepare_trusted(TrustedSql(
                "SELECT source_ids FROM scoped_items WHERE id = ?1 AND pinned = 0",
            ))?,
            clean: BTreeMap::new(),
        })
    }

    fn is_clean(&mut self, id: &str, depth: usize) -> Result<bool, KernelError> {
        if depth > 64 {
            return Ok(false);
        }
        if let Some(verdict) = self.clean.get(id) {
            return Ok(*verdict);
        }
        let clean = if id.starts_with("ev_") {
            self.event.exists([id])?
        } else if id.starts_with("it_") {
            let raw: Option<String> = self.item.query_row([id], |row| row.get(0)).optional()?;
            let sources = raw
                .as_deref()
                .and_then(|raw| serde_json::from_str::<Vec<String>>(raw).ok())
                .unwrap_or_default();
            self.clean.insert(id.to_owned(), false);
            let mut supported = !sources.is_empty();
            for source in sources {
                if !self.is_clean(&source, depth + 1)? {
                    supported = false;
                    break;
                }
            }
            supported
        } else {
            false
        };
        self.clean.insert(id.to_owned(), clean);
        Ok(clean)
    }
}

impl<C: Clock, F: WorkspaceFs, E: Entropy> Kernel<C, F, E> {
    /// Read oldest clean Events strictly after the cursor in the primary Scope (CUR-01).
    /// Session Taint is filtered before the limit, including Events written before taint.
    pub fn list_curation_events(
        &self,
        req: CurationEventsRequest,
    ) -> Result<Vec<EventRecord>, KernelError> {
        let limit = page_size(req.limit, MAX_EVENTS)?;
        let since = to_i64(req.since_lamport_ts.0, "since_lamport_ts")?;
        let (handle, _) = self.open_read_handle(&req.scope_chain, req.ctx.binding())?;
        handle.read_snapshot(|| {
            let mut stmt =
                handle.prepare_trusted(TrustedSql(scoped_events_sql!(clean_event_slice!())))?;
            let rows = stmt.query_map(
                params![req.scope_chain.primary.as_str(), since, limit],
                row_to_event_record,
            )?;
            rows.map(|row| row?).collect()
        })
    }

    /// Read clean REM inputs through the scoped Item and Event views without emitting Traces.
    pub fn list_curation_items(
        &self,
        req: CurationItemsRequest,
    ) -> Result<Vec<ItemRecord>, KernelError> {
        page_size(req.limit, MAX_ITEMS)?;
        let (handle, _) = self.open_read_handle(&req.scope_chain, req.ctx.binding())?;
        handle.read_snapshot(|| {
            let mut provenance = CleanProvenance::new(&handle)?;
            let mut stmt = handle.prepare_trusted(TrustedSql(CLEAN_ITEMS))?;
            let rows = stmt.query_map([], row_to_item_record)?;
            let mut out = Vec::new();
            for row in rows {
                let item = row??;
                if provenance.is_clean(item.id.as_str(), 0)? {
                    out.push(item);
                    if out.len() == req.limit {
                        break;
                    }
                }
            }
            Ok(out)
        })
    }

    /// Advance only the surprise cursor for an unpaid skip (CUR-04).
    /// A stale expected snapshot is a Conflict. An equal or older cursor is a no-op.
    pub fn advance_surprise_watermark(
        &self,
        req: AdvanceSurpriseWatermarkRequest,
    ) -> Result<(), KernelError> {
        let surprise = to_i64(req.surprise_watermark_ts.0, "surprise_watermark_ts")?;
        let mut conn = self.lock_writer()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        validate_scope_in_binding(&tx, &req.scope_id, req.ctx.binding())?;
        verify_cursors(&tx, &req.scope_id, req.expected_cursors)?;
        if req.surprise_watermark_ts > req.expected_cursors.surprise_watermark_ts {
            tx.execute(
                "INSERT INTO curation_state(scope_id, surprise_watermark_ts, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(scope_id) DO UPDATE SET surprise_watermark_ts = excluded.surprise_watermark_ts,
                                                     updated_at = excluded.updated_at",
                params![req.scope_id.as_str(), surprise, self.clock().now_ms().0],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Refuse curation when the bound Session is missing, not a Provisional curator, or tainted.
    pub fn ensure_clean_curator(&self, ctx: &RequestContext) -> Result<(), KernelError> {
        let mut conn = self.lock_writer()?;
        let tx = conn.transaction()?;
        self.ensure_clean_curator_in_tx(&tx, ctx)?;
        Ok(())
    }

    fn ensure_clean_curator_in_tx<'a>(
        &self,
        tx: &Transaction<'_>,
        ctx: &'a RequestContext,
    ) -> Result<&'a SessionId, KernelError> {
        let Some(session) = ctx.session_id() else {
            return Err(KernelError::PrivilegeViolation(
                "curation requires a bound Session".to_owned(),
            ));
        };
        if ctx.channel().as_str() != "curator"
            || self
                .config()
                .channel_trust
                .classify(ctx.channel(), ctx.author_id())
                != TrustTier::Provisional
        {
            return Err(KernelError::PrivilegeViolation(
                "curation requires a clean Provisional curator".to_owned(),
            ));
        }
        if is_session_tainted_in_tx(tx, session)? {
            return Err(KernelError::PrivilegeViolation(
                "bound Session is tainted; run mem curate from a clean Session".to_owned(),
            ));
        }
        Ok(session)
    }

    /// Admit one call under both caps and durably charge its estimate before returning (CUR-04).
    /// The transaction releases the writer before any transport can start.
    pub fn reserve_curation_run(
        &self,
        req: ReserveCurationRunRequest,
    ) -> Result<CurationRunId, KernelError> {
        let budget_error =
            || KernelError::BudgetExceeded("invalid or exceeded curation cost cap".to_owned());
        let per_run = i64::try_from(req.per_run_cap_micros).map_err(|_| budget_error())?;
        let rolling = i64::try_from(req.rolling_24h_cap_micros).map_err(|_| budget_error())?;
        let usage = stored_usage(req.upper_bound).map_err(|_| budget_error())?;
        if usage.3 > per_run || usage.3 > rolling {
            return Err(budget_error());
        }
        let mut conn = self.lock_writer()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        validate_scope_in_binding(&tx, &req.scope_id, req.ctx.binding())?;
        if let Some(session) = req.ctx.session_id()
            && is_session_tainted_in_tx(&tx, session)?
        {
            return Err(KernelError::PrivilegeViolation(
                "bound Session is tainted; run mem curate from a clean Session".to_owned(),
            ));
        }
        let now_ms = self.clock().now_ms();
        check_rolling_cap(&tx, now_ms, rolling - usage.3)?;
        let run_id = CurationRunId(new_ledger_key(now_ms, self.entropy()));
        let pending_id = run_id.row_id(ReceiptState::Pending);
        if tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM curation_budget_log WHERE id IN (?1, ?2, ?3))",
            params![
                pending_id,
                run_id.row_id(ReceiptState::Applied),
                run_id.row_id(ReceiptState::Failed)
            ],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(KernelError::Conflict(
                "curation receipt already exists".to_owned(),
            ));
        }
        LedgerRun {
            scope: &req.scope_id,
            tier: req.tier,
            model_id: &req.model_id,
            reasoning_effort: req.reasoning_effort.as_deref(),
        }
        .insert(&tx, &pending_id, usage, 0, now_ms)?;
        tx.commit()?;
        Ok(run_id)
    }

    /// Release an estimate when the caller knows that transmission never started.
    /// Returns false for an already settled receipt. An unknown receipt is an error.
    pub fn release_unsent_curation_run(
        &self,
        ctx: &RequestContext,
        run_id: &CurationRunId,
    ) -> Result<bool, KernelError> {
        let mut conn = self.lock_writer()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let reservation = find_reservation(&tx, run_id, ctx)?;
        if reservation.pending {
            tx.execute(
                "DELETE FROM curation_budget_log WHERE id = ?1",
                [run_id.row_id(ReceiptState::Pending)],
            )?;
        }
        tx.commit()?;
        Ok(reservation.pending)
    }

    /// Settle an estimate, optionally applying a result in the same writer transaction.
    ///
    /// If application fails, the savepoint rolls back all effects while the outer transaction
    /// settles the charge. An already settled receipt is a no-op. A storage failure settling
    /// the charge leaves the estimate in place for recovery.
    pub fn settle_curation_run(
        &self,
        req: SettleCurationRunRequest,
    ) -> Result<CurationSettlement, KernelError> {
        let mut conn = self.lock_writer()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let reservation = find_reservation(&tx, &req.run_id, &req.ctx)?;
        if !reservation.pending {
            return Ok(CurationSettlement::AlreadySettled);
        }
        let usage = req.usage.map(stored_usage).transpose();
        let charged = match usage {
            Ok(Some(reported)) => reported,
            _ => reservation.upper_bound,
        };
        let summary = usage_summary(charged)?;
        let mut deltas_applied = 0_u32;

        let result = match (usage, req.application) {
            (Err(error), _) => CurationSettlement::Rejected {
                error,
                usage: summary,
            },
            (Ok(_), None) => CurationSettlement::CostOnly(summary),
            (Ok(_), Some(application)) => {
                tx.execute_batch("SAVEPOINT curation_application")?;
                match self.apply_reserved_run(&tx, &req.ctx, &reservation, application) {
                    Ok(mut receipt) => {
                        tx.execute_batch("RELEASE curation_application")?;
                        deltas_applied = u32::try_from(receipt.items.len()).map_err(|_| {
                            KernelError::InvariantViolation(
                                "curation delta count overflow".to_owned(),
                            )
                        })?;
                        receipt.usage = summary;
                        CurationSettlement::Applied(receipt)
                    }
                    Err(error) => {
                        tx.execute_batch(
                            "ROLLBACK TO curation_application; RELEASE curation_application",
                        )?;
                        CurationSettlement::Rejected {
                            error,
                            usage: summary,
                        }
                    }
                }
            }
        };
        let (input, cached, output, cost) = charged;
        let updated = tx.execute(
            "UPDATE curation_budget_log
             SET id = ?1, input_tokens = ?2, cached_input_tokens = ?3, output_tokens = ?4,
                 estimated_cost_micros = ?5, deltas_applied = ?6
             WHERE id = ?7",
            params![
                req.run_id
                    .row_id(if matches!(result, CurationSettlement::Applied(_)) {
                        ReceiptState::Applied
                    } else {
                        ReceiptState::Failed
                    }),
                input,
                cached,
                output,
                cost,
                deltas_applied,
                req.run_id.row_id(ReceiptState::Pending)
            ],
        )?;
        if updated != 1 {
            return Err(KernelError::InvariantViolation(
                "pending curation receipt disappeared".to_owned(),
            ));
        }
        tx.commit()?;
        Ok(result)
    }
}

fn check_clean_event(
    tx: &Transaction<'_>,
    visibility: &mut WriterVisibility<'_>,
    id: &str,
) -> Result<(), KernelError> {
    let event = visibility
        .event(id)?
        .ok_or_else(|| KernelError::EventNotFound(id.to_owned()))?;
    if let Some(session) = event.session_id
        && is_session_tainted_in_tx(tx, &SessionId::parse_stored(session)?)?
    {
        return Err(KernelError::PrivilegeViolation(
            "curation evidence Session is tainted".to_owned(),
        ));
    }
    Ok(())
}

fn latest_slice_event(
    handle: &SandboxedReadHandle,
    tier: CurationTier,
    application: &CurationApplication,
) -> Result<LamportTs, KernelError> {
    let cursors = application.expected_cursors;
    let start = application.since_lamport_ts;
    let in_skipped_window = tier == CurationTier::PostMortem
        && start >= cursors.last_curated_lamport_ts
        && start <= cursors.surprise_watermark_ts;
    if !in_skipped_window
        && start != cursors.last_curated_lamport_ts
        && (tier == CurationTier::Digest
            || start
                != cursors
                    .last_curated_lamport_ts
                    .max(cursors.surprise_watermark_ts))
    {
        return Err(KernelError::InvalidInput(
            "invalid curation slice start".to_owned(),
        ));
    }
    let mut stmt = handle.prepare_trusted(TrustedSql(concat!(
        "SELECT id, lamport_ts FROM scoped_events ",
        clean_event_slice!()
    )))?;
    let mut rows = stmt.query(params![
        application.scope_chain.primary.as_str(),
        to_i64(start.0, "since_lamport_ts")?,
        page_size(application.event_ids.len(), MAX_EVENTS)?,
    ])?;
    let mut newest = start;
    for expected in &application.event_ids {
        let Some(row) = rows.next()? else {
            return Err(KernelError::Conflict(
                "curation Event slice changed".to_owned(),
            ));
        };
        let id: String = row.get(0)?;
        if id != expected.as_str() {
            return Err(KernelError::Conflict(
                "curation Event slice changed".to_owned(),
            ));
        }
        newest = LamportTs(to_u64(row.get(1)?, "lamport_ts")?);
    }
    Ok(newest)
}

impl<C: Clock, F: WorkspaceFs, E: Entropy> Kernel<C, F, E> {
    fn apply_reserved_run(
        &self,
        tx: &Transaction<'_>,
        ctx: &RequestContext,
        reservation: &Reservation,
        application: CurationApplication,
    ) -> Result<CurationCommitReceipt, KernelError> {
        let scope = &reservation.scope;
        if &application.scope_chain.primary != scope {
            return Err(KernelError::PrivilegeViolation(
                "curation result belongs to another Scope".to_owned(),
            ));
        }
        verify_cursors(tx, scope, application.expected_cursors)?;
        let resolved = resolve_and_validate_narrowing(tx, &application.scope_chain, ctx.binding())?;
        let session = self.ensure_clean_curator_in_tx(tx, ctx)?;

        let is_rem = reservation.tier == CurationTier::RemSynthesis;
        let delta_limit = if is_rem { 24 } else { 12 };
        if application.saves.len() > delta_limit
            || application.event_ids.len() > MAX_EVENTS
            || application.item_ids.len() > MAX_ITEMS
            || (application.event_ids.is_empty() && (!is_rem || application.item_ids.is_empty()))
        {
            return Err(KernelError::InvalidInput(
                "invalid curation evidence or delta count".to_owned(),
            ));
        }

        let now_ms = self.clock().now_ms();
        let mut visibility = WriterVisibility::bind(tx, &resolved, now_ms)?;
        // The writer transaction prevents concurrent writes before and during these scoped reads.
        let (handle, _) = self.open_read_handle(&application.scope_chain, ctx.binding())?;
        let mut provenance = CleanProvenance::new(&handle)?;
        let mut source_ids = BTreeSet::new();
        let mut target_ids = BTreeSet::new();
        for id in &application.event_ids {
            check_clean_event(tx, &mut visibility, id.as_str())?;
            if !source_ids.insert(id.as_str()) {
                return Err(KernelError::InvalidInput(
                    "duplicate curation Event evidence".to_owned(),
                ));
            }
        }
        for id in &application.item_ids {
            let Some(item) = visibility.item(id.as_str())? else {
                return Err(KernelError::ItemNotFound(id.to_string()));
            };
            if !target_ids.insert(id.as_str()) {
                return Err(KernelError::InvalidInput(
                    "duplicate curation Item evidence".to_owned(),
                ));
            }
            if is_rem && !item.pinned && provenance.is_clean(id.as_str(), 0)? {
                source_ids.insert(id.as_str());
            } else if is_rem {
                return Err(KernelError::InvalidInput(
                    "REM Item lacks clean L2 evidence".to_owned(),
                ));
            }
        }
        visibility.release()?;

        let cursors = application.expected_cursors;
        let newest = if is_rem {
            cursors.last_curated_lamport_ts
        } else {
            latest_slice_event(&handle, reservation.tier, &application)?
        };
        let surprise = if is_rem {
            cursors.surprise_watermark_ts
        } else {
            cursors.surprise_watermark_ts.max(newest)
        };
        let scoped_ctx = RequestContext::new(
            Some(session.clone()),
            ctx.author_id().clone(),
            ctx.channel().clone(),
            application.scope_chain.clone(),
            ctx.workspace_root().cloned(),
        );

        let env = self.save_item_context();
        let mut replaced = BTreeSet::new();
        let mut receipt = CurationCommitReceipt {
            items: Vec::with_capacity(application.saves.len()),
            links: Vec::new(),
            usage: CurationBudgetSummary::default(),
        };
        for mut save in application.saves {
            if save.item.ctx != *ctx || save.item.approval.is_some() {
                return Err(KernelError::PrivilegeViolation(
                    "curation cannot change write identity or use approval".to_owned(),
                ));
            }
            if save.item.source_ids.is_empty()
                || save
                    .item
                    .source_ids
                    .iter()
                    .any(|id| !source_ids.contains(id.as_str()))
            {
                return Err(KernelError::InvalidInput(
                    "curation delta lacks valid input evidence".to_owned(),
                ));
            }
            if let Some(target) = save
                .item
                .supersedes_id
                .as_ref()
                .or(save.item.corrects_id.as_ref())
                && (!target_ids.contains(target.as_str()) || !replaced.insert(target.clone()))
            {
                return Err(KernelError::InvalidInput(
                    "curation lineage target was absent or repeated".to_owned(),
                ));
            }
            if save
                .item
                .relies_on
                .iter()
                .any(|id| !target_ids.contains(id.as_str()))
            {
                return Err(KernelError::InvalidInput(
                    "curation dependency was absent from the input".to_owned(),
                ));
            }

            save.item.ctx = scoped_ctx.clone();
            let prepared = prepare_item(tx, &env, &save.item, save.review_only)?;
            let saved = save_item_in_tx(tx, &env, &save.item, prepared, now_ms)?;
            if receipt.items.iter().any(|earlier| {
                earlier.item.scope_id == saved.item.scope_id
                    && earlier.item.kind == saved.item.kind
                    && earlier.item.title == saved.item.title
                    && earlier.item.body == saved.item.body
            }) {
                return Err(KernelError::InvalidInput(
                    "duplicate curation Item proposal".to_owned(),
                ));
            }
            let mut link_keys = BTreeSet::new();
            let link_req = UpsertLinksRequest {
                ctx: scoped_ctx.clone(),
                scope_id: saved.item.scope_id.clone(),
                links: save
                    .links
                    .into_iter()
                    .map(|link| LinkInput {
                        src_id: saved.item.id.to_string(),
                        rel: link.rel,
                        dst_id: link.dst_id,
                        weight: link.weight,
                        meta: link.meta,
                    })
                    .collect(),
            };
            for link in &link_req.links {
                let dst = link.dst_id.as_str();
                if (!dst.starts_with("entity:")
                    && !source_ids.contains(dst)
                    && !target_ids.contains(dst))
                    || !link_keys.insert((link.rel.as_str(), dst))
                {
                    return Err(KernelError::InvalidInput(
                        "curation Link target was absent or repeated".to_owned(),
                    ));
                }
            }
            let links = validate_links(&link_req.links, self.echo())?;
            if saved.item.status == ItemStatus::Active && !links.is_empty() {
                receipt
                    .links
                    .extend(self.upsert_links_in_tx(tx, &link_req, links, now_ms)?);
            }
            receipt.items.push(saved);
        }
        advance_state(tx, scope, reservation.tier, newest, surprise, now_ms)?;
        Ok(receipt)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Barrier;
    use std::thread;

    use serde_json::json;
    use tempfile::TempDir;

    use super::*;
    use crate::os_adapters::{OsClock, OsEntropy, OsWorkspaceFs};
    use crate::types::{
        AuthorId, ChannelName, CurationLink, CurationSave, EnsureScopeRequest, ForgetMode,
        HumanApproval, IngestReceipt, IngestRequest, KernelConfig, SaveItemRequest,
        TombstoneTarget,
    };

    type TestKernel = Kernel<OsClock, OsWorkspaceFs, OsEntropy>;

    const SCOPE: &str = "repo:curation";

    fn open(dir: &TempDir) -> TestKernel {
        let config = KernelConfig::for_db(dir.path().join("store.db"));
        Kernel::open(config, OsClock::new(), OsWorkspaceFs, OsEntropy).unwrap()
    }

    fn ensure_scope(kernel: &TestKernel, scope: &str, parent: Option<&str>, protected: bool) {
        kernel
            .ensure_scope(EnsureScopeRequest {
                id: ScopeId::parse(scope).unwrap(),
                parent_id: parent.map(|id| ScopeId::parse(id).unwrap()),
                ephemeral: false,
                protected,
            })
            .unwrap();
    }

    fn setup() -> (TempDir, TestKernel, RequestContext) {
        let dir = tempfile::tempdir().unwrap();
        let kernel = open(&dir);
        ensure_scope(&kernel, SCOPE, None, false);
        let ctx = RequestContext::new(
            Some(SessionId::parse("curation-session").unwrap()),
            AuthorId::parse("curation-author").unwrap(),
            ChannelName::parse("curator").unwrap(),
            ScopeChainRequest::single(ScopeId::parse(SCOPE).unwrap()),
            None,
        );
        (dir, kernel, ctx)
    }

    fn event_request(ctx: &RequestContext, session: &str) -> IngestRequest {
        let session = SessionId::parse(session).unwrap();
        IngestRequest {
            scope: ctx.binding().primary.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: EpochMs(1),
            author: ctx.author_id().clone(),
            session_id: Some(session.clone()),
            bound_session_id: Some(session),
            external_ref: None,
            entities: String::new(),
            title: "session turn".to_owned(),
            body: "observed outcome".to_owned(),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta: json!({}),
        }
    }

    fn ingest(kernel: &TestKernel, ctx: &RequestContext) -> IngestReceipt {
        kernel
            .ingest(vec![event_request(ctx, "evidence-session")])
            .unwrap()
            .remove(0)
    }

    fn taint(kernel: &TestKernel, ctx: &RequestContext, session: &str) {
        kernel
            .mark_session_tainted(
                &SessionId::parse(session).unwrap(),
                &ctx.binding().primary,
                ctx.author_id(),
                "test taint",
            )
            .unwrap();
    }

    fn reservation(
        ctx: &RequestContext,
        tier: CurationTier,
        cost: u64,
    ) -> ReserveCurationRunRequest {
        ReserveCurationRunRequest {
            ctx: ctx.clone(),
            scope_id: ctx.binding().primary.clone(),
            tier,
            model_id: "fixture".to_owned(),
            reasoning_effort: Some("medium".to_owned()),
            upper_bound: CurationUsage {
                input_tokens: 17,
                cached_input_tokens: 0,
                output_tokens: 32,
                estimated_cost_micros: cost,
            },
            per_run_cap_micros: 10,
            rolling_24h_cap_micros: 10,
        }
    }

    fn item(ctx: &RequestContext, title: &str, sources: Vec<String>) -> SaveItemRequest {
        SaveItemRequest {
            ctx: ctx.clone(),
            scope: ctx.binding().primary.clone(),
            kind: "fact".to_owned(),
            title: title.to_owned(),
            body: "learned from test outcomes".to_owned(),
            tags: String::new(),
            pinned: false,
            supersedes_id: None,
            corrects_id: None,
            source_ids: sources,
            relies_on: vec![],
            root_id: None,
            anchors: vec![],
            meta: json!({}),
            approval: None,
            valid_from: None,
            valid_to: None,
        }
    }

    #[test]
    fn propose_item_requires_separate_approval_and_preserves_taint_and_pin_intent() {
        let (_dir, kernel, ctx) = setup();
        let approval =
            || HumanApproval::from_explicit_human(ctx.author_id().clone(), "review").unwrap();
        let mut req = item(&ctx, "review me", vec![]);
        req.meta = json!({"requested_pinned": true, "pending_approval": false});
        let saved = kernel.propose_item(req.clone()).unwrap();
        assert!(saved.requires_human_approval);
        assert_eq!(saved.item.status, ItemStatus::Quarantined);
        assert_eq!(saved.item.trust_tier, TrustTier::Provisional);
        assert!(!saved.item.pinned);
        assert_eq!(saved.item.meta["pending_approval"], true);
        assert_eq!(saved.item.meta["requested_pinned"], false);
        let approved = kernel
            .approve_item(&saved.item.id, false, approval())
            .unwrap();
        assert_eq!(approved.status, ItemStatus::Active);
        assert!(!approved.pinned);

        req.approval = Some(approval());
        assert!(matches!(
            kernel.propose_item(req.clone()),
            Err(KernelError::PrivilegeViolation(_))
        ));
        req.approval = None;
        req.pinned = true;
        taint(&kernel, &ctx, ctx.session_id().unwrap().as_str());
        let tainted = kernel.propose_item(req).unwrap();
        assert!(tainted.quarantined_by_taint);
        assert_eq!(tainted.item.status, ItemStatus::Quarantined);
        assert_eq!(tainted.item.trust_tier, TrustTier::Tainted);
        assert!(!tainted.item.pinned);
        assert_eq!(tainted.item.meta["requested_pinned"], true);
    }

    fn link(entity: &str) -> CurationLink {
        CurationLink {
            rel: "about".to_owned(),
            dst_id: format!("entity:{entity}"),
            weight: 1.0,
            meta: json!({}),
        }
    }

    fn result(
        ctx: &RequestContext,
        run_id: CurationRunId,
        input: &IngestReceipt,
    ) -> SettleCurationRunRequest {
        let id = input.event_id.clone().unwrap();
        SettleCurationRunRequest {
            ctx: ctx.clone(),
            run_id,
            usage: Some(CurationUsage {
                input_tokens: 11,
                cached_input_tokens: 2,
                output_tokens: 7,
                estimated_cost_micros: 4,
            }),
            application: Some(CurationApplication {
                scope_chain: ctx.binding().clone(),
                expected_cursors: CurationCursors::default(),
                since_lamport_ts: LamportTs::ZERO,
                event_ids: vec![id.clone()],
                item_ids: vec![],
                saves: vec![CurationSave {
                    review_only: false,
                    item: item(ctx, "learned behavior", vec![id.to_string()]),
                    links: vec![link("behavior")],
                }],
            }),
        }
    }

    fn spend(kernel: &TestKernel) -> CurationBudgetSummary {
        kernel.curation_spend_since(EpochMs(0)).unwrap()
    }

    fn effects(kernel: &TestKernel) -> (i64, i64, i64, i64) {
        kernel
            .lock_writer()
            .unwrap()
            .query_row(
                "SELECT (SELECT COUNT(*) FROM items), (SELECT COUNT(*) FROM links),
                    (SELECT COUNT(*) FROM change_log),
                    (SELECT COUNT(*) FROM traces WHERE op_kind = 'save')",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap()
    }

    fn race<T: Send>(left: impl FnOnce() -> T + Send, right: impl FnOnce() -> T + Send) -> [T; 2] {
        let ready = Barrier::new(2);
        thread::scope(|threads| {
            let join = threads.spawn(|| {
                ready.wait();
                left()
            });
            ready.wait();
            let right = right();
            [join.join().unwrap(), right]
        })
    }

    fn assert_cost_only_on_rejection(
        kernel: &TestKernel,
        request: SettleCurationRunRequest,
        expected_error: &str,
    ) {
        let before = effects(kernel);
        let state = kernel
            .read_curation_state(&request.ctx.binding().primary)
            .unwrap();
        let result = kernel.settle_curation_run(request.clone()).unwrap();
        let CurationSettlement::Rejected { error, usage } = result else {
            unreachable!("expected rejection, got {result:?}");
        };
        assert_eq!(error.wire_code(), expected_error);
        assert_eq!(usage.run_count, 1);
        assert_eq!(usage.total_cost_micros, 4);
        assert_eq!(spend(kernel), usage);
        assert_eq!(effects(kernel), before);
        assert_eq!(
            kernel
                .read_curation_state(&request.ctx.binding().primary)
                .unwrap(),
            state
        );
        assert!(matches!(
            kernel.settle_curation_run(request).unwrap(),
            CurationSettlement::AlreadySettled
        ));
    }

    #[test]
    fn curation_filters_tainted_sessions_before_the_oldest_event_limit() {
        let (_dir, kernel, ctx) = setup();
        let mut requests = vec![event_request(&ctx, "later-tainted"); 101];
        requests.extend(vec![event_request(&ctx, "clean"); 102]);
        let written = kernel.ingest(requests).unwrap();
        taint(&kernel, &ctx, "later-tainted");

        let before = kernel
            .lock_writer()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM traces", [], |r| r.get::<_, i64>(0))
            .unwrap();
        let req = CurationEventsRequest {
            ctx: ctx.clone(),
            scope_chain: ctx.binding().clone(),
            since_lamport_ts: LamportTs::ZERO,
            limit: 100,
        };
        let first = kernel.list_curation_events(req.clone()).unwrap();
        assert_eq!(first.len(), 100);
        assert!(
            first
                .iter()
                .zip(&written[101..201])
                .all(|(ev, expected)| { Some(&ev.id) == expected.event_id.as_ref() })
        );
        let tail = kernel
            .list_curation_events(CurationEventsRequest {
                since_lamport_ts: first.last().unwrap().lamport_ts,
                ..req
            })
            .unwrap();
        assert_eq!(tail.len(), 2);
        assert_eq!(Some(&tail[0].id), written[201].event_id.as_ref());
        let after = kernel
            .lock_writer()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM traces", [], |r| r.get::<_, i64>(0))
            .unwrap();
        assert_eq!(before, after);
    }

    #[test]
    fn curation_skip_is_unpaid_and_stale_result_charges_without_progress() {
        let (_dir, kernel, ctx) = setup();
        let event = ingest(&kernel, &ctx);
        let scope = &ctx.binding().primary;
        let run_id = kernel
            .reserve_curation_run(reservation(&ctx, CurationTier::Digest, 6))
            .unwrap();
        let skip = AdvanceSurpriseWatermarkRequest {
            ctx: ctx.clone(),
            scope_id: scope.clone(),
            expected_cursors: CurationCursors::default(),
            surprise_watermark_ts: event.lamport_ts.unwrap(),
        };
        kernel.advance_surprise_watermark(skip).unwrap();
        let updated = kernel.read_curation_state(scope).unwrap().unwrap();
        assert_eq!(updated.last_curated_lamport_ts, LamportTs::ZERO);
        assert_eq!(updated.surprise_watermark_ts, event.lamport_ts.unwrap());
        assert_eq!(updated.last_curated_at, None);
        assert_eq!(updated.last_rem_at, None);
        assert_eq!(spend(&kernel).run_count, 1);
        assert_cost_only_on_rejection(&kernel, result(&ctx, run_id, &event), "ERR_CONFLICT");
    }

    #[test]
    fn curation_admission_serializes_competing_wal_writers_at_the_cap() {
        let (dir, first, ctx) = setup();
        let second = open(&dir);
        let req = reservation(&ctx, CurationTier::DeepDream, 6);
        let admissions = race(
            || first.reserve_curation_run(req.clone()),
            || second.reserve_curation_run(req.clone()),
        );
        assert_eq!(admissions.iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(
            admissions
                .iter()
                .filter(|r| matches!(r, Err(KernelError::BudgetExceeded(_))))
                .count(),
            1
        );
        assert_eq!(spend(&first).total_cost_micros, 6);
        assert_eq!(spend(&second).run_count, 1);
        assert!(
            first
                .read_curation_state(&ctx.binding().primary)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn curation_wal_collectors_share_one_receipt_even_if_acknowledgment_is_lost() {
        let (dir, first, ctx) = setup();
        let second = open(&dir);
        let event = ingest(&first, &ctx);
        let baseline = effects(&first);
        let run_id = first
            .reserve_curation_run(reservation(&ctx, CurationTier::DeepDream, 6))
            .unwrap();
        let request = result(&ctx, run_id, &event);
        let outcomes = race(
            || first.settle_curation_run(request.clone()).unwrap(),
            || second.settle_curation_run(request.clone()).unwrap(),
        );
        let [applied, replayed] = if matches!(&outcomes[0], CurationSettlement::Applied(_)) {
            outcomes
        } else {
            let [a, b] = outcomes;
            [b, a]
        };
        let CurationSettlement::Applied(receipt) = applied else {
            unreachable!("expected applied result, got {applied:?}");
        };
        assert_eq!(receipt.items.len(), 1);
        assert_eq!(receipt.links.len(), 1);
        assert!(matches!(replayed, CurationSettlement::AlreadySettled));
        drop(first);
        drop(second);
        let restarted = open(&dir);
        assert!(matches!(
            restarted.settle_curation_run(request).unwrap(),
            CurationSettlement::AlreadySettled
        ));
        assert_eq!(spend(&restarted), receipt.usage);
        assert_eq!(receipt.usage.run_count, 1);
        assert_eq!(receipt.usage.total_cost_micros, 4);
        assert_eq!(receipt.usage.total_cached_input_tokens, 2);
        let state = restarted
            .read_curation_state(&ctx.binding().primary)
            .unwrap()
            .unwrap();
        assert_eq!(state.last_curated_lamport_ts, event.lamport_ts.unwrap());
        assert_eq!(state.surprise_watermark_ts, state.last_curated_lamport_ts);
        assert!(state.last_curated_at.is_some());
        assert_eq!(
            effects(&restarted),
            (
                baseline.0 + 1,
                baseline.1 + 1,
                baseline.2 + 1,
                baseline.3 + 1
            )
        );
    }

    #[test]
    fn curation_late_session_taint_charges_without_applying() {
        for session in ["curation-session", "evidence-session"] {
            let (dir, kernel, ctx) = setup();
            let event = ingest(&kernel, &ctx);
            let run_id = kernel
                .reserve_curation_run(reservation(&ctx, CurationTier::DeepDream, 6))
                .unwrap();
            taint(&open(&dir), &ctx, session);
            assert_cost_only_on_rejection(
                &kernel,
                result(&ctx, run_id, &event),
                "ERR_PRIVILEGE_VIOLATION",
            );
        }
    }

    #[test]
    fn curation_forgotten_source_charges_without_applying() {
        let (dir, kernel, ctx) = setup();
        let event = ingest(&kernel, &ctx);
        let run_id = kernel
            .reserve_curation_run(reservation(&ctx, CurationTier::DeepDream, 6))
            .unwrap();
        open(&dir)
            .forget(
                TombstoneTarget::Event(event.event_id.clone().unwrap()),
                ForgetMode::Hide,
                "test erasure",
                HumanApproval::from_explicit_human(ctx.author_id().clone(), "test fixture")
                    .unwrap(),
            )
            .unwrap();
        assert_cost_only_on_rejection(&kernel, result(&ctx, run_id, &event), "ERR_NOT_FOUND");
    }

    #[test]
    fn curation_superseded_target_charges_without_applying() {
        let (dir, kernel, ctx) = setup();
        let event = ingest(&kernel, &ctx);
        let target = kernel
            .save_item(item(&ctx, "previous state", vec![]))
            .unwrap()
            .item
            .id;
        let run_id = kernel
            .reserve_curation_run(reservation(&ctx, CurationTier::DeepDream, 6))
            .unwrap();
        let mut request = result(&ctx, run_id, &event);
        let application = request.application.as_mut().unwrap();
        application.item_ids.push(target.clone());
        application.saves[0].item.supersedes_id = Some(target.clone());
        open(&dir)
            .save_item(SaveItemRequest {
                supersedes_id: Some(target),
                ..item(&ctx, "state advanced elsewhere", vec![])
            })
            .unwrap();
        assert_cost_only_on_rejection(&kernel, request, "ERR_NOT_FOUND");
    }

    #[test]
    fn curation_last_link_failure_rolls_back_items_links_change_log_and_save_traces() {
        let (_dir, kernel, ctx) = setup();
        let event = ingest(&kernel, &ctx);
        let run_id = kernel
            .reserve_curation_run(reservation(&ctx, CurationTier::DeepDream, 6))
            .unwrap();
        kernel
            .lock_writer()
            .unwrap()
            .execute_batch(
                "CREATE TEMP TRIGGER fail_last_link BEFORE INSERT ON main.links
             WHEN new.dst_id = 'entity:fail'
             BEGIN SELECT RAISE(ABORT, 'test injected Link write failure'); END;",
            )
            .unwrap();
        let mut request = result(&ctx, run_id, &event);
        request
            .application
            .as_mut()
            .unwrap()
            .saves
            .push(CurationSave {
                review_only: false,
                item: item(
                    &ctx,
                    "second learned behavior",
                    vec![event.event_id.unwrap().to_string()],
                ),
                links: vec![link("fail")],
            });
        assert_cost_only_on_rejection(&kernel, request, "ERR_STORAGE");
    }

    #[test]
    fn curation_rem_requires_live_l2_evidence_and_failed_rem_leaves_schedule_untouched() {
        let (dir, kernel, ctx) = setup();
        let event = ingest(&kernel, &ctx);
        let target = kernel
            .save_item(item(
                &ctx,
                "grounded Item",
                vec![event.event_id.clone().unwrap().to_string()],
            ))
            .unwrap()
            .item
            .id;
        let read = CurationItemsRequest {
            ctx: ctx.clone(),
            scope_chain: ctx.binding().clone(),
            limit: 200,
        };
        let items = kernel.list_curation_items(read.clone()).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, target);

        let rem = kernel
            .reserve_curation_run(reservation(&ctx, CurationTier::RemSynthesis, 6))
            .unwrap();
        taint(&open(&dir), &ctx, "evidence-session");
        assert!(kernel.list_curation_items(read).unwrap().is_empty());
        let mut request = result(&ctx, rem, &event);
        let application = request.application.as_mut().unwrap();
        application.event_ids.clear();
        application.item_ids.push(target.clone());
        application.saves[0].item.source_ids = vec![target.to_string()];
        assert_cost_only_on_rejection(&kernel, request, "ERR_INVALID_INPUT");
        assert!(
            kernel
                .read_curation_state(&ctx.binding().primary)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn curation_crash_after_reserve_preserves_charge_and_missing_usage_uses_the_estimate() {
        let (dir, kernel, ctx) = setup();
        let req = reservation(&ctx, CurationTier::RemSynthesis, 10);
        let id = kernel.reserve_curation_run(req.clone()).unwrap();
        let opaque = serde_json::to_string(&id).unwrap();
        drop(kernel);

        let kernel = open(&dir);
        assert!(matches!(
            kernel.reserve_curation_run(req),
            Err(KernelError::BudgetExceeded(_))
        ));
        let expected = spend(&kernel);
        assert_eq!(expected.total_cost_micros, 10);
        assert_eq!(expected.total_input_tokens, 17);
        let settled = kernel
            .settle_curation_run(SettleCurationRunRequest {
                ctx: ctx.clone(),
                run_id: serde_json::from_str(&opaque).unwrap(),
                usage: None,
                application: None,
            })
            .unwrap();
        assert!(matches!(settled, CurationSettlement::CostOnly(usage) if usage == expected));
        assert_eq!(spend(&kernel), expected);
        assert!(!kernel.release_unsent_curation_run(&ctx, &id).unwrap());
        assert!(
            kernel
                .read_curation_state(&ctx.binding().primary)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn curation_zero_cost_settlement_and_unsent_release_are_distinct_from_unknown() {
        let (_dir, kernel, ctx) = setup();
        let reserved = kernel
            .reserve_curation_run(reservation(&ctx, CurationTier::Digest, 10))
            .unwrap();
        assert!(kernel.release_unsent_curation_run(&ctx, &reserved).unwrap());
        assert_eq!(spend(&kernel), CurationBudgetSummary::default());
        assert!(matches!(
            kernel.release_unsent_curation_run(&ctx, &reserved),
            Err(KernelError::InvalidInput(_))
        ));
        let req = ReserveCurationRunRequest {
            per_run_cap_micros: 0,
            rolling_24h_cap_micros: 0,
            ..reservation(&ctx, CurationTier::Digest, 0)
        };
        let run_id = kernel.reserve_curation_run(req).unwrap();
        let request = SettleCurationRunRequest {
            ctx: ctx.clone(),
            run_id,
            usage: Some(CurationUsage::default()),
            application: None,
        };
        assert!(matches!(
            kernel.settle_curation_run(request.clone()).unwrap(),
            CurationSettlement::CostOnly(_)
        ));
        assert!(matches!(
            kernel.settle_curation_run(request).unwrap(),
            CurationSettlement::AlreadySettled
        ));
        assert_eq!(spend(&kernel).run_count, 1);
        assert_eq!(spend(&kernel).total_cost_micros, 0);
        assert!(
            kernel
                .read_curation_state(&ctx.binding().primary)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn curation_preserves_trusted_items_and_quarantines_pins_and_protected_saves() {
        let (_dir, kernel, mut ctx) = setup();
        let event = ingest(&kernel, &ctx);
        let trusted = kernel
            .save_item(item(
                &ctx.clone()
                    .with_channel(ChannelName::parse("human").unwrap()),
                "trusted state",
                vec![event.event_id.clone().unwrap().to_string()],
            ))
            .unwrap()
            .item
            .id;
        let protected = ScopeId::parse("org:protected").unwrap();
        ensure_scope(&kernel, protected.as_str(), None, true);
        ctx = RequestContext::new(
            ctx.session_id().cloned(),
            ctx.author_id().clone(),
            ctx.channel().clone(),
            ScopeChainRequest {
                primary: ctx.binding().primary.clone(),
                extra_roots: vec![protected.clone()],
            },
            None,
        );
        let run_id = kernel
            .reserve_curation_run(reservation(&ctx, CurationTier::DeepDream, 6))
            .unwrap();
        let mut request = result(&ctx, run_id, &event);
        let plan = request.application.as_mut().unwrap();
        plan.item_ids.push(trusted.clone());
        plan.saves[0].item.corrects_id = Some(trusted.clone());
        let sources = plan.saves[0].item.source_ids.clone();
        plan.saves.push(CurationSave {
            review_only: false,
            item: SaveItemRequest {
                pinned: true,
                ..item(&ctx, "proposed Pin", sources.clone())
            },
            links: vec![link("pin")],
        });
        plan.saves.push(CurationSave {
            review_only: false,
            item: SaveItemRequest {
                scope: protected,
                ..item(&ctx, "protected proposal", sources)
            },
            links: vec![link("promotion")],
        });
        let settled = kernel.settle_curation_run(request).unwrap();
        let CurationSettlement::Applied(receipt) = settled else {
            unreachable!("expected application, got {settled:?}");
        };
        assert_eq!(receipt.links.len(), 1);
        assert!(receipt.items[0].shadowing_blocked);
        assert_eq!(receipt.items[0].item.trust_tier, TrustTier::Provisional);
        for save in &receipt.items[1..] {
            assert_eq!(save.item.status, ItemStatus::Quarantined);
            assert!(!save.item.pinned);
            assert!(save.requires_human_approval);
        }
        let visible = kernel
            .list_curation_items(CurationItemsRequest {
                scope_chain: ctx.binding().clone(),
                ctx,
                limit: 200,
            })
            .unwrap();
        assert!(visible.iter().any(|item| item.id == trusted));
    }

    #[test]
    fn curation_duplicate_proposals_charge_without_applying() {
        let (_dir, kernel, ctx) = setup();
        let event = ingest(&kernel, &ctx);
        let run_id = kernel
            .reserve_curation_run(reservation(&ctx, CurationTier::DeepDream, 6))
            .unwrap();
        let mut request = result(&ctx, run_id, &event);
        let saves = &mut request.application.as_mut().unwrap().saves;
        saves.push(saves[0].clone());
        assert_cost_only_on_rejection(&kernel, request, "ERR_INVALID_INPUT");
    }

    #[test]
    fn curation_rem_success_sets_its_schedule_without_advancing_event_cursors() {
        let (_dir, kernel, ctx) = setup();
        let event = ingest(&kernel, &ctx);
        let target = kernel
            .save_item(item(
                &ctx,
                "grounded Item",
                vec![event.event_id.clone().unwrap().to_string()],
            ))
            .unwrap()
            .item
            .id;
        let run_id = kernel
            .reserve_curation_run(reservation(&ctx, CurationTier::RemSynthesis, 6))
            .unwrap();
        let mut request = result(&ctx, run_id, &event);
        let plan = request.application.as_mut().unwrap();
        plan.event_ids.clear();
        plan.item_ids.push(target.clone());
        plan.saves[0].item.source_ids = vec![target.to_string()];
        assert!(matches!(
            kernel.settle_curation_run(request).unwrap(),
            CurationSettlement::Applied(_)
        ));
        let state = kernel
            .read_curation_state(&ctx.binding().primary)
            .unwrap()
            .unwrap();
        assert!(state.last_rem_at.is_some());
        assert_eq!(state.last_curated_at, None);
        assert_eq!(state.last_curated_lamport_ts, LamportTs::ZERO);
        assert_eq!(state.surprise_watermark_ts, LamportTs::ZERO);
    }

    #[test]
    fn curation_reservations_age_out_from_submission_even_when_settled_late() {
        let (_dir, kernel, ctx) = setup();
        let req = reservation(&ctx, CurationTier::DeepDream, 10);
        let run_id = kernel.reserve_curation_run(req.clone()).unwrap();
        let now = kernel.clock().now_ms();
        kernel
            .lock_writer()
            .unwrap()
            .execute(
                "UPDATE curation_budget_log SET created_at = ?1 WHERE id = ?2",
                params![
                    now.0 - ROLLING_WINDOW_MS - 1,
                    run_id.row_id(ReceiptState::Pending)
                ],
            )
            .unwrap();
        let second = kernel.reserve_curation_run(req).unwrap();
        assert!(matches!(
            kernel
                .settle_curation_run(SettleCurationRunRequest {
                    ctx: ctx.clone(),
                    run_id,
                    usage: None,
                    application: None,
                })
                .unwrap(),
            CurationSettlement::CostOnly(_)
        ));
        let recent = kernel
            .curation_spend_since(EpochMs(now.0 - ROLLING_WINDOW_MS))
            .unwrap();
        assert_eq!(recent.run_count, 1);
        assert_eq!(recent.total_cost_micros, 10);
        assert!(kernel.release_unsent_curation_run(&ctx, &second).unwrap());
        assert_eq!(spend(&kernel).run_count, 1);
    }

    #[test]
    fn origin_roots_follow_superseded_ancestors_hide_ineligible_and_reject_cycles_and_depth() {
        let (_dir, kernel, _curation_ctx) = setup();
        let parent = "repo:origin-test";
        let child_a = "ws:origin-a";
        let child_b = "ws:origin-b";
        let foreign = "ws:origin-foreign";
        for (scope, owner) in [
            (parent, None),
            (child_a, Some(parent)),
            (child_b, Some(parent)),
            (foreign, None),
        ] {
            ensure_scope(&kernel, scope, owner, false);
        }

        let reader_ctx = RequestContext::new(
            Some(SessionId::parse("reader-sess").unwrap()),
            AuthorId::parse("alice:human").unwrap(),
            ChannelName::parse("curator").unwrap(),
            ScopeChainRequest {
                primary: ScopeId::parse(parent).unwrap(),
                extra_roots: vec![
                    ScopeId::parse(child_a).unwrap(),
                    ScopeId::parse(child_b).unwrap(),
                ],
            },
            None,
        );
        let read_chain = reader_ctx.binding().clone();
        let foreign_ctx = RequestContext::new(
            Some(SessionId::parse("foreign-sess").unwrap()),
            AuthorId::parse("alice:human").unwrap(),
            ChannelName::parse("curator").unwrap(),
            ScopeChainRequest::single(ScopeId::parse(foreign).unwrap()),
            None,
        );
        let child_a_ctx = RequestContext::new(
            Some(SessionId::parse("child-a-sess").unwrap()),
            AuthorId::parse("alice:human").unwrap(),
            ChannelName::parse("curator").unwrap(),
            ScopeChainRequest::single(ScopeId::parse(child_a).unwrap()),
            None,
        );

        // Enforce narrowing even on empty ID lists and reject > 500 IDs.
        assert!(matches!(
            kernel.origin_roots_for_items(&child_a_ctx, &read_chain, &[]),
            Err(KernelError::PrivilegeViolation(_))
        ));
        let dummy = kernel
            .save_item(item(&child_a_ctx, "self rooted", vec![]))
            .unwrap()
            .item
            .id;
        let too_many = vec![dummy.clone(); MAX_ORIGIN_ROOT_IDS + 1];
        assert!(matches!(
            kernel.origin_roots_for_items(&reader_ctx, &read_chain, &too_many),
            Err(KernelError::InvalidInput(_))
        ));

        // 1. Superseded ancestor via source_ids AND via root_id are both followed.
        let ev_a = kernel
            .ingest(vec![IngestRequest {
                scope: ScopeId::parse(child_a).unwrap(),
                root_id: Some("ev-root-shared".to_owned()),
                ..event_request(&child_a_ctx, "clean-ev-a")
            }])
            .unwrap()
            .remove(0)
            .event_id
            .unwrap();
        let a1 = kernel
            .save_item(item(&child_a_ctx, "a1", vec![ev_a.to_string()]))
            .unwrap()
            .item
            .id;
        let a2 = kernel
            .save_item(SaveItemRequest {
                supersedes_id: Some(a1.clone()),
                ..item(&child_a_ctx, "a2", vec![a1.to_string()])
            })
            .unwrap()
            .item
            .id;
        let pin_copy = kernel
            .save_item(SaveItemRequest {
                supersedes_id: Some(a2.clone()),
                root_id: Some(a1.to_string()),
                ..item(&child_a_ctx, "pin copy", vec![a2.to_string()])
            })
            .unwrap()
            .item
            .id;

        // 2. Invisible starting items (superseded a1, quarantined, foreign) are omitted.
        let foreign_item = kernel
            .save_item(item(&foreign_ctx, "foreign item", vec![]))
            .unwrap()
            .item
            .id;
        let quarantined = kernel
            .propose_item(item(&child_a_ctx, "quarantined item", vec![]))
            .unwrap()
            .item
            .id;
        let tainted_ctx = RequestContext::new(
            Some(SessionId::parse("tainted-sess").unwrap()),
            AuthorId::parse("alice:human").unwrap(),
            ChannelName::parse("curator").unwrap(),
            ScopeChainRequest::single(ScopeId::parse(child_a).unwrap()),
            None,
        );
        taint(&kernel, &child_a_ctx, "tainted-sess");
        let tainted_item = kernel
            .save_item(item(&tainted_ctx, "tainted item", vec![]))
            .unwrap()
            .item
            .id;

        // 3. Visible items whose only ancestor is out-of-chain, quarantined, or tainted
        //    must return an empty set (never the citing item's own id).
        let cites_foreign = kernel
            .save_item(item(&child_a_ctx, "cites foreign", vec![]))
            .unwrap()
            .item
            .id;
        let cites_quarantined = kernel
            .save_item(item(&child_a_ctx, "cites quarantined", vec![]))
            .unwrap()
            .item
            .id;
        let cites_tainted = kernel
            .save_item(item(&child_a_ctx, "cites tainted", vec![]))
            .unwrap()
            .item
            .id;
        let cites_erased = kernel
            .save_item(item(&child_a_ctx, "cites erased", vec![]))
            .unwrap()
            .item
            .id;
        let erased_target = kernel
            .save_item(item(&child_a_ctx, "erased target", vec![]))
            .unwrap()
            .item
            .id;
        kernel
            .forget(
                TombstoneTarget::Item(erased_target.clone()),
                ForgetMode::Hide,
                "erase ancestor",
                HumanApproval::from_explicit_human(reader_ctx.author_id().clone(), "test").unwrap(),
            )
            .unwrap();
        {
            let conn = kernel.lock_writer().unwrap();
            for (src, dst) in [
                (&cites_foreign, &foreign_item),
                (&cites_quarantined, &quarantined),
                (&cites_tainted, &tainted_item),
                (&cites_erased, &erased_target),
            ] {
                conn.execute(
                    "UPDATE items SET source_ids = ?1 WHERE id = ?2",
                    params![json!([dst.as_str()]).to_string(), src.as_str()],
                )
                .unwrap();
            }
        }

        let roots = kernel
            .origin_roots_for_items(
                &reader_ctx,
                &read_chain,
                &[
                    dummy.clone(),
                    pin_copy.clone(),
                    a1.clone(),
                    a2.clone(),
                    foreign_item.clone(),
                    quarantined.clone(),
                    tainted_item.clone(),
                    cites_foreign.clone(),
                    cites_quarantined.clone(),
                    cites_tainted.clone(),
                    cites_erased.clone(),
                ],
            )
            .unwrap();

        assert_eq!(
            roots.get(&dummy),
            Some(&BTreeSet::from([dummy.to_string()]))
        );
        assert_eq!(
            roots.get(&pin_copy),
            Some(&BTreeSet::from(["ev-root-shared".to_owned()]))
        );
        // Superseded, foreign, quarantined, and tainted starting items are not answered.
        for hidden in [&a1, &a2, &foreign_item, &quarantined, &tainted_item] {
            assert!(!roots.contains_key(hidden), "hidden item {hidden} leaked");
        }
        // Ineligible ancestors contribute nothing and are not replaced by citing IDs.
        for citing in [
            &cites_foreign,
            &cites_quarantined,
            &cites_tainted,
            &cites_erased,
        ] {
            assert_eq!(
                roots.get(citing),
                Some(&BTreeSet::new()),
                "ineligible ancestor replaced by {citing}"
            );
        }

        // 4. Cycles (via source_ids and via root_id) are rejected without looping or panicking.
        let cyc_a = kernel
            .save_item(item(&child_a_ctx, "cyc a", vec![]))
            .unwrap()
            .item
            .id;
        let cyc_b = kernel
            .save_item(item(&child_a_ctx, "cyc b", vec![]))
            .unwrap()
            .item
            .id;
        {
            let conn = kernel.lock_writer().unwrap();
            conn.execute(
                "UPDATE items SET source_ids = ?1 WHERE id = ?2",
                params![json!([cyc_b.as_str()]).to_string(), cyc_a.as_str()],
            )
            .unwrap();
            conn.execute(
                "UPDATE items SET source_ids = ?1 WHERE id = ?2",
                params![json!([cyc_a.as_str()]).to_string(), cyc_b.as_str()],
            )
            .unwrap();
        }
        assert!(matches!(
            kernel.origin_roots_for_items(&reader_ctx, &read_chain, std::slice::from_ref(&cyc_a)),
            Err(KernelError::InvalidInput(_))
        ));
        {
            let conn = kernel.lock_writer().unwrap();
            conn.execute(
                "UPDATE items SET source_ids = '[]', root_id = ?1 WHERE id = ?2",
                params![cyc_b.as_str(), cyc_a.as_str()],
            )
            .unwrap();
            conn.execute(
                "UPDATE items SET source_ids = '[]', root_id = ?1 WHERE id = ?2",
                params![cyc_a.as_str(), cyc_b.as_str()],
            )
            .unwrap();
        }
        assert!(matches!(
            kernel.origin_roots_for_items(&reader_ctx, &read_chain, &[cyc_a]),
            Err(KernelError::InvalidInput(_))
        ));

        // 5. Chain deeper than 64 is rejected without looping or panicking.
        let mut prev = kernel
            .save_item(item(&child_a_ctx, "chain-0", vec![]))
            .unwrap()
            .item
            .id;
        for step in 1..=65 {
            let next = kernel
                .save_item(item(&child_a_ctx, &format!("chain-{step}"), vec![]))
                .unwrap()
                .item
                .id;
            kernel
                .lock_writer()
                .unwrap()
                .execute(
                    "UPDATE items SET source_ids = ?1 WHERE id = ?2",
                    params![json!([prev.as_str()]).to_string(), next.as_str()],
                )
                .unwrap();
            prev = next;
        }
        assert!(matches!(
            kernel.origin_roots_for_items(&reader_ctx, &read_chain, &[prev]),
            Err(KernelError::InvalidInput(_))
        ));
    }

    #[test]
    fn tainted_session_is_refused_at_check_reserve_and_post_reserve_apply() {
        let (_dir, kernel, ctx) = setup();
        let evidence = ingest(&kernel, &ctx);

        // Clean curator passes check; reserving under another channel with a clean Session works.
        kernel.ensure_clean_curator(&ctx).unwrap();
        let other_channel_ctx = RequestContext::new(
            ctx.session_id().cloned(),
            ctx.author_id().clone(),
            ChannelName::parse("cli").unwrap(),
            ctx.binding().clone(),
            None,
        );
        assert!(matches!(
            kernel.ensure_clean_curator(&other_channel_ctx),
            Err(KernelError::PrivilegeViolation(_))
        ));
        let other_run = kernel
            .reserve_curation_run(reservation(&other_channel_ctx, CurationTier::Digest, 1))
            .unwrap();
        assert!(
            kernel
                .release_unsent_curation_run(&other_channel_ctx, &other_run)
                .unwrap()
        );
        assert_eq!(spend(&kernel).run_count, 0);

        // Reserve from a clean Session, then taint it before apply: apply must refuse with no writes.
        let run_id = kernel
            .reserve_curation_run(reservation(&ctx, CurationTier::Digest, 5))
            .unwrap();
        taint(&kernel, &ctx, ctx.session_id().unwrap().as_str());

        let err = kernel.ensure_clean_curator(&ctx).unwrap_err();
        assert!(matches!(err, KernelError::PrivilegeViolation(_)));
        assert!(err.to_string().contains("tainted"));
        assert!(err.to_string().contains("clean Session"));

        let before_effects = effects(&kernel);
        let settled = kernel
            .settle_curation_run(result(&ctx, run_id, &evidence))
            .unwrap();
        assert!(
            matches!(
                settled,
                CurationSettlement::Rejected {
                    error: KernelError::PrivilegeViolation(ref msg),
                    ref usage,
                } if msg.contains("tainted") && usage.total_cost_micros == 4
            ),
            "expected rejected settlement with taint violation, got {settled:?}"
        );
        assert_eq!(effects(&kernel), before_effects);
        assert!(
            kernel
                .read_curation_state(&ctx.binding().primary)
                .unwrap()
                .is_none()
        );

        // Reserving with an already tainted Session refuses before inserting a ledger row.
        let before = spend(&kernel);
        let err = kernel
            .reserve_curation_run(reservation(&ctx, CurationTier::Digest, 5))
            .unwrap_err();
        assert!(matches!(err, KernelError::PrivilegeViolation(_)));
        assert!(err.to_string().contains("tainted"));
        assert_eq!(spend(&kernel), before);
    }

    #[test]
    fn failed_post_mortems_remain_charged_and_unhandled() {
        let (_dir, kernel, ctx) = setup();
        let scope = &ctx.binding().primary;
        let run_id = kernel
            .reserve_curation_run(reservation(&ctx, CurationTier::PostMortem, 6))
            .unwrap();
        let settle = SettleCurationRunRequest {
            ctx: ctx.clone(),
            run_id: run_id.clone(),
            usage: None,
            application: None,
        };
        assert!(matches!(
            kernel.settle_curation_run(settle.clone()).unwrap(),
            CurationSettlement::CostOnly(_)
        ));
        assert!(matches!(
            kernel.settle_curation_run(settle).unwrap(),
            CurationSettlement::AlreadySettled
        ));
        assert!(!kernel.release_unsent_curation_run(&ctx, &run_id).unwrap());
        assert_eq!(
            (spend(&kernel).run_count, spend(&kernel).total_cost_micros),
            (1, 6)
        );
        assert!(matches!(
            kernel.reserve_curation_run(reservation(&ctx, CurationTier::Digest, 5)),
            Err(KernelError::BudgetExceeded(_))
        ));
        let record = |tier, cursor| {
            kernel
                .record_curation_run(RecordCurationRunRequest {
                    scope_id: scope.clone(),
                    tier,
                    last_curated_lamport_ts: LamportTs(cursor),
                    surprise_watermark_ts: LamportTs(cursor),
                    model_id: "fixture".into(),
                    reasoning_effort: None,
                    input_tokens: 1,
                    cached_input_tokens: 0,
                    output_tokens: 1,
                    estimated_cost_micros: 1,
                    deltas_applied: 0,
                })
                .unwrap()
        };
        record(CurationTier::Digest, 1);
        assert_eq!(kernel.last_applied_post_mortem_at(scope).unwrap(), None);
        record(CurationTier::PostMortem, 1);
        record(CurationTier::Digest, 2);
        assert_eq!(kernel.last_applied_post_mortem_at(scope).unwrap(), None);
        record(CurationTier::PostMortem, 3);
        assert_eq!(
            kernel.last_applied_post_mortem_at(scope).unwrap(),
            kernel
                .read_curation_state(scope)
                .unwrap()
                .unwrap()
                .last_curated_at
        );
        assert_eq!(
            (spend(&kernel).run_count, spend(&kernel).total_cost_micros),
            (5, 10)
        );
    }

    #[test]
    fn last_applied_post_mortem_at_excludes_pending_other_tiers_other_scopes_and_late_rows() {
        let (_dir, kernel, ctx) = setup();
        let scope = ScopeId::parse(SCOPE).unwrap();
        let other_scope = ScopeId::parse("repo:other-pm").unwrap();
        ensure_scope(&kernel, other_scope.as_str(), None, false);
        let missing = ScopeId::parse("repo:missing-pm").unwrap();

        assert!(matches!(
            kernel.last_applied_post_mortem_at(&missing),
            Err(KernelError::ScopeNotFound(_))
        ));
        assert_eq!(kernel.last_applied_post_mortem_at(&scope).unwrap(), None);

        let now = kernel.clock().now_ms().0;
        let t_digest = EpochMs(now - 5_000);
        let t_other_scope = EpochMs(now - 4_000);
        let t_applied_pm = EpochMs(now - 3_000);
        let t_curated = EpochMs(now - 2_000);
        let t_late_pm = EpochMs(now - 1_000);
        let t_pending_pm = EpochMs(now - 2_500);

        // No curation_state row yet -> None even if ledger rows exist.
        {
            let conn = kernel.lock_writer().unwrap();
            let insert_row = |id: &str, sc: &ScopeId, tier: CurationTier, ts: EpochMs| {
                conn.execute(
                    "INSERT INTO curation_budget_log(
                       id, scope_id, tier, model_id, reasoning_effort, input_tokens,
                       cached_input_tokens, output_tokens, estimated_cost_micros,
                       deltas_applied, created_at)
                     VALUES (?1, ?2, ?3, 'm', NULL, 1, 0, 1, 1, 0, ?4)",
                    params![id, sc.as_str(), tier.as_db_str(), ts.0],
                )
                .unwrap();
            };
            insert_row("cr_digest", &scope, CurationTier::Digest, t_digest);
            insert_row(
                "cr_dream",
                &scope,
                CurationTier::DeepDream,
                EpochMs(now - 2_200),
            );
            insert_row("cr_rem", &scope, CurationTier::RemSynthesis, t_curated);
            insert_row(
                "cr_other_scope",
                &other_scope,
                CurationTier::PostMortem,
                t_other_scope,
            );
            insert_row("cp_pending", &scope, CurationTier::PostMortem, t_pending_pm);
            insert_row("cr_late_pm", &scope, CurationTier::PostMortem, t_late_pm);
        }
        assert_eq!(kernel.last_applied_post_mortem_at(&scope).unwrap(), None);

        // Add curation_state with last_curated_at = t_curated (other tiers, other scopes, pending,
        // and rows strictly later than last_curated_at must still not count).
        {
            let conn = kernel.lock_writer().unwrap();
            conn.execute(
                "INSERT INTO curation_state(scope_id, last_curated_lamport_ts, last_curated_at,
                                            last_rem_at, surprise_watermark_ts, updated_at)
                 VALUES (?1, 1, ?2, NULL, 1, ?2)",
                params![scope.as_str(), t_curated.0],
            )
            .unwrap();
        }
        assert_eq!(kernel.last_applied_post_mortem_at(&scope).unwrap(), None);

        // Adding a settled post_mortem row at or before last_curated_at makes it visible.
        {
            let conn = kernel.lock_writer().unwrap();
            conn.execute(
                "INSERT INTO curation_budget_log(
                   id, scope_id, tier, model_id, reasoning_effort, input_tokens,
                   cached_input_tokens, output_tokens, estimated_cost_micros,
                   deltas_applied, created_at)
                 VALUES ('cr_applied_pm', ?1, ?2, 'm', NULL, 1, 0, 1, 1, 0, ?3)",
                params![
                    scope.as_str(),
                    CurationTier::PostMortem.as_db_str(),
                    t_applied_pm.0
                ],
            )
            .unwrap();
        }
        assert_eq!(
            kernel.last_applied_post_mortem_at(&scope).unwrap(),
            Some(t_applied_pm)
        );
        // Other scope has no curation_state, so it stays None.
        assert_eq!(
            kernel.last_applied_post_mortem_at(&other_scope).unwrap(),
            None
        );

        // A record_curation_run ('cb_' prefix) at exactly last_curated_at also counts as settled.
        let t_cb = t_curated;
        {
            let conn = kernel.lock_writer().unwrap();
            conn.execute(
                "INSERT INTO curation_budget_log(
                   id, scope_id, tier, model_id, reasoning_effort, input_tokens,
                   cached_input_tokens, output_tokens, estimated_cost_micros,
                   deltas_applied, created_at)
                 VALUES ('cb_applied_pm', ?1, ?2, 'm', NULL, 1, 0, 1, 1, 0, ?3)",
                params![scope.as_str(), CurationTier::PostMortem.as_db_str(), t_cb.0],
            )
            .unwrap();
        }
        assert_eq!(
            kernel.last_applied_post_mortem_at(&scope).unwrap(),
            Some(t_cb)
        );
        let _ = ctx;
    }
}
