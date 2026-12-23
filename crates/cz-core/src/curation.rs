//! Continual-learning watermarks and cost ledger (`CON-06a`, `CUR-02`..`CUR-04`, `M4c`).
//!
//! The Kernel only stores cursors and spend; it never calls an LLM. Callers read the rolling
//! spend with `curation_spend_since` to fail closed before any paid call, then log the run here.

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::error::KernelError;
use crate::kernel::Kernel;
use crate::seams::{Clock, Entropy, WorkspaceFs};
use crate::types::{
    CurationBudgetSummary, CurationState, CurationTier, EpochMs, LamportTs,
    RecordCurationRunRequest, RequestContext, ScopeId, ScopeRecord, encode_ulid,
};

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

/// Append one ledger row and fold its cursors into `curation_state` inside `tx`.
fn record_run_in_tx(
    tx: &Transaction<'_>,
    req: &RecordCurationRunRequest,
    now_ms: EpochMs,
    ledger_id: &str,
) -> Result<(), KernelError> {
    if req.model_id.trim().is_empty() {
        return Err(KernelError::InvalidInput(
            "curation run model_id must not be empty".to_owned(),
        ));
    }
    let curated = to_i64(req.last_curated_lamport_ts.0, "last_curated_lamport_ts")?;
    let surprise = to_i64(req.surprise_watermark_ts.0, "surprise_watermark_ts")?;
    let input = to_i64(req.input_tokens, "input_tokens")?;
    let cached = to_i64(req.cached_input_tokens, "cached_input_tokens")?;
    let output = to_i64(req.output_tokens, "output_tokens")?;
    let cost = to_i64(req.estimated_cost_micros, "estimated_cost_micros")?;
    if !scope_exists(tx, &req.scope_id)? {
        return Err(KernelError::ScopeNotFound(format!(
            "scope '{}' does not exist",
            req.scope_id
        )));
    }

    let prior = read_state(tx, &req.scope_id)?;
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
    let new_curated = curated.max(to_i64(prior_curated, "last_curated_lamport_ts")?);
    let curated_advanced = req.last_curated_lamport_ts.0 > prior_curated;
    let new_curated_at = if curated_advanced {
        Some(now_ms)
    } else {
        prior_curated_at
    };
    let new_surprise = surprise.max(to_i64(prior_surprise, "surprise_watermark_ts")?);
    let new_rem_at = if req.tier == CurationTier::RemSynthesis {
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
            req.scope_id.as_str(),
            new_curated,
            new_curated_at.map(|t| t.0),
            new_rem_at.map(|t| t.0),
            new_surprise,
            now_ms.0
        ],
    )?;
    tx.execute(
        "INSERT INTO curation_budget_log(
           id, scope_id, tier, model_id, reasoning_effort, input_tokens, cached_input_tokens,
           output_tokens, estimated_cost_micros, deltas_applied, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            ledger_id,
            req.scope_id.as_str(),
            req.tier.as_db_str(),
            req.model_id,
            req.reasoning_effort,
            input,
            cached,
            output,
            cost,
            i64::from(req.deltas_applied),
            now_ms.0
        ],
    )?;
    Ok(())
}

fn summarize_run(req: &RecordCurationRunRequest) -> CurationBudgetSummary {
    CurationBudgetSummary {
        run_count: 1,
        total_input_tokens: req.input_tokens,
        total_cached_input_tokens: req.cached_input_tokens,
        total_output_tokens: req.output_tokens,
        total_cost_micros: req.estimated_cost_micros,
    }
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
        let mut conn = self.lock_writer()?;
        let now_ms = self.clock().now_ms();
        let mut payload = [0u8; 10];
        self.entropy().fill(&mut payload);
        let ledger_id = format!("cb_{}", encode_ulid(now_ms, payload));
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        record_run_in_tx(&tx, &req, now_ms, &ledger_id)?;
        tx.commit()?;
        Ok(summarize_run(&req))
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
