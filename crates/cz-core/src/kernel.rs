//! Deep `Kernel<C, F, E>` implementation (`CON-06`, `STO-01`).

use std::collections::BTreeMap;
use std::sync::Mutex;

use rusqlite::{Connection, OpenFlags};

use crate::anchors;
use crate::diff;
use crate::doctor;
use crate::error::KernelError;
use crate::ingest::{Deduplication, IngestPipeline, persist_envelopes};
use crate::items;
use crate::os_adapters::{
    ensure_backup_target_safe, ensure_db_parent_dir, fallback_monotonic_reader,
    pre_migration_backup_path, publish_migration_backup, remove_file_best_effort, temp_backup_path,
};
use crate::query_sql;
use crate::recall::CommitBusyTimeout;
use crate::sandbox::SandboxedReadHandle;
use crate::sanitize::EchoStripper;
use crate::scopes::{ensure_scope_in_tx, gc_ephemeral_scopes_in_tx};
use crate::seams::{Clock, Entropy, WorkspaceFs};
use crate::search::{self, RetrieveOptions, query_has_aggregation_cue, select_mmr};
use crate::sessions;
use crate::slice;
use crate::tokenizer::extract_citation_tokens;
use crate::tombstones;
use crate::traces::{self, CommitReadTraceParams, ReadTracePayload};
use crate::types::{
    AnchorCacheEntry, AnchorCacheWrite, AnchorId, AnchorRecord, AuthorId, DiffReport, DoctorReport,
    EnsureScopeRequest, EpochMs, FeedbackReceipt, FinalizeTurnReceipt, FinalizeTurnRequest,
    ForgetMode, ForgetTargetPreview, GcReport, HumanApproval, InboxRequest, IngestReceipt,
    IngestRequest, ItemId, ItemRecord, KernelConfig, MmrMode, PruneReport, QuarantineReport,
    QuerySqlRequest, QuerySqlResponse, RecordOpTraceRequest, RequestContext, ResourceKey,
    SaveItemReceipt, SaveItemRequest, ScopeChainRequest, ScopeId, ScopeRecord, SearchRequest,
    SearchResponse, SearchSortOrder, SearchTraceCandidate, SessionId, SessionState, SessionTurn,
    SliceRequest, SliceResponse, TombstoneRecord, TombstoneTarget, TraceCitationEntry,
    TraceFeedback, TraceId, TraceOpKind, TraceRecord, TraceStats, TurnOutcomeReceipt,
    WorkspaceRoot,
};
use crate::verify_invariant;

const SCHEMA_SQL: &str = include_str!("schema.sql");
pub(crate) const CURRENT_SCHEMA_VERSION: i64 = 4;

/// One forward-only schema migration step (`STO-01`): `ddl`, then an optional data `backfill`
/// given the transaction's `clock.now_ms()`, both inside the migration's `BEGIN IMMEDIATE`.
struct Migration {
    version: i64,
    ddl: &'static str,
    backfill: Option<fn(&rusqlite::Transaction<'_>, i64) -> rusqlite::Result<()>>,
}

/// Ordered forward-only schema migrations applied sequentially from `user_version` (`STO-01`).
const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 2,
        ddl: "CREATE TABLE IF NOT EXISTS session_turns (
           session_id      TEXT PRIMARY KEY CHECK (length(session_id) BETWEEN 1 AND 128),
           turn_id         TEXT NOT NULL CHECK (length(turn_id) BETWEEN 1 AND 128),
           trace_ids_json  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(trace_ids_json)),
           cursor_json     TEXT CHECK (cursor_json IS NULL OR json_valid(cursor_json)),
           finalized       INTEGER NOT NULL DEFAULT 0 CHECK (finalized IN (0, 1)),
           updated_at      INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_session_turns_updated ON session_turns(updated_at);",
        backfill: None,
    },
    Migration {
        version: 3,
        ddl: "CREATE TABLE session_turns_v3 (
           session_id      TEXT NOT NULL CHECK (length(session_id) BETWEEN 1 AND 128),
           turn_id         TEXT NOT NULL CHECK (length(turn_id) BETWEEN 1 AND 128),
           trace_ids_json  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(trace_ids_json)),
           cursor_json     TEXT CHECK (cursor_json IS NULL OR json_valid(cursor_json)),
           finalized       INTEGER NOT NULL DEFAULT 0 CHECK (finalized IN (0, 1)),
           created_at      INTEGER NOT NULL,
           updated_at      INTEGER NOT NULL,
           PRIMARY KEY (session_id, turn_id)
         );
         INSERT INTO session_turns_v3(
           session_id, turn_id, trace_ids_json, cursor_json, finalized, created_at, updated_at
         )
         SELECT session_id, turn_id, trace_ids_json, cursor_json, finalized, updated_at, updated_at
         FROM session_turns;
         DROP TABLE session_turns;
         ALTER TABLE session_turns_v3 RENAME TO session_turns;
         CREATE INDEX IF NOT EXISTS idx_session_turns_updated ON session_turns(updated_at);
         CREATE INDEX IF NOT EXISTS idx_session_turns_session_active
           ON session_turns(session_id, finalized, created_at DESC);",
        backfill: None,
    },
    Migration {
        version: 4,
        ddl: "CREATE TABLE change_log (
           seq         INTEGER PRIMARY KEY AUTOINCREMENT,
           target_kind TEXT NOT NULL CHECK (target_kind IN ('event','item')),
           target_id   TEXT NOT NULL,
           scope_id    TEXT NOT NULL,
           op          TEXT NOT NULL CHECK (op IN ('upsert','tombstone','purge','quarantine','retire')),
           updated_at  INTEGER NOT NULL
         );
         CREATE INDEX idx_change_log_target ON change_log(target_id);",
        backfill: Some(backfill_change_log_v4),
    },
];

/// `v4` backfill: one `upsert` per existing Event, then per Item, in `rowid` order (`STO-10`).
/// Reject a negative bound or `since > until` before any read (`SRC-07`).
fn validate_search_window(
    since: Option<EpochMs>,
    until: Option<EpochMs>,
) -> Result<(), KernelError> {
    for bound in [since, until].into_iter().flatten() {
        if bound.0 < 0 {
            return Err(KernelError::InvalidInput(
                "search since/until must be >= 0".to_owned(),
            ));
        }
    }
    if let (Some(s), Some(u)) = (since, until)
        && s > u
    {
        return Err(KernelError::InvalidInput(
            "search since must be <= until".to_owned(),
        ));
    }
    Ok(())
}

fn backfill_change_log_v4(tx: &rusqlite::Transaction<'_>, now_ms: i64) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO change_log(target_kind, target_id, scope_id, op, updated_at)
         SELECT 'event', id, scope_id, 'upsert', ?1 FROM events ORDER BY rowid ASC",
        [now_ms],
    )?;
    tx.execute(
        "INSERT INTO change_log(target_kind, target_id, scope_id, op, updated_at)
         SELECT 'item', id, scope_id, 'upsert', ?1 FROM items ORDER BY rowid ASC",
        [now_ms],
    )?;
    Ok(())
}

/// Create `<db_path>.v<from_version>.bak` via `VACUUM INTO` before upgrading an existing store
/// (`STO-01`). Runs outside any transaction because SQLite forbids `VACUUM INTO` inside one.
fn snapshot_before_migration<E: Entropy>(
    conn: &Connection,
    db_path: &std::path::Path,
    from_version: i64,
    entropy: &E,
) -> Result<(), KernelError> {
    let Some(backup_path) = pre_migration_backup_path(db_path, from_version) else {
        return Ok(());
    };
    if ensure_backup_target_safe(&backup_path)? {
        return Ok(());
    }

    let mut nonce_bytes = [0u8; 8];
    entropy.fill(&mut nonce_bytes);
    let mut nonce_hex = String::with_capacity(16);
    for byte in nonce_bytes {
        use std::fmt::Write as _;
        let _ = write!(nonce_hex, "{byte:02x}");
    }
    let temp_path = temp_backup_path(&backup_path, &nonce_hex);
    let temp_str = temp_path.to_str().ok_or_else(|| {
        KernelError::Storage(format!(
            "migration backup path is not valid UTF-8: {}",
            temp_path.display()
        ))
    })?;

    if let Err(err) = conn.execute("VACUUM INTO ?1", [temp_str]) {
        remove_file_best_effort(&temp_path);
        return Err(KernelError::Storage(format!(
            "failed to create pre-migration backup {}: {err}",
            backup_path.display()
        )));
    }

    // Confirm a concurrent opener did not finish migrating right before VACUUM INTO ran.
    let snap_ver = Connection::open_with_flags(
        &temp_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .and_then(|snap| snap.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0)));
    match snap_ver {
        Ok(ver) if ver == from_version => publish_migration_backup(&temp_path, &backup_path),
        Ok(_) => {
            remove_file_best_effort(&temp_path);
            Ok(())
        }
        Err(err) => {
            remove_file_best_effort(&temp_path);
            Err(KernelError::Storage(format!(
                "failed to verify pre-migration backup {}: {err}",
                backup_path.display()
            )))
        }
    }
}

/// Deep embedded memory kernel (`CON-06`, ADR-0002).
pub struct Kernel<C: Clock, F: WorkspaceFs, E: Entropy> {
    writer: Mutex<Connection>,
    config: KernelConfig,
    echo: EchoStripper,
    clock: C,
    fs: F,
    entropy: E,
}

impl<C: Clock, F: WorkspaceFs, E: Entropy> Kernel<C, F, E> {
    /// Open or initialize the SQLite WAL database with verified PRAGMAs (`STO-01`).
    pub fn open(config: KernelConfig, clock: C, fs: F, entropy: E) -> Result<Self, KernelError> {
        config.scoring_profile.validate()?;
        let echo = EchoStripper::compile(&config.echo_markers)?;
        ensure_db_parent_dir(&config.db_path)?;

        let mut conn = Connection::open_with_flags(
            &config.db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )?;

        // STO-01 step 3: Apply busy_timeout first (prevents first-open WAL race), then WAL/synchronous/FK outside any tx.
        conn.execute_batch(&format!(
            "PRAGMA busy_timeout = {};\n\
             PRAGMA journal_mode = WAL;\n\
             PRAGMA synchronous = {};\n\
             PRAGMA foreign_keys = ON;",
            config.busy_timeout_ms,
            config.synchronous.as_sql(),
        ))?;

        let jm: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        if !jm.eq_ignore_ascii_case("wal") {
            return Err(KernelError::Storage(format!(
                "failed to enable WAL mode: got journal_mode='{jm}'"
            )));
        }
        let fk: i64 = conn.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?;
        if fk != 1 {
            return Err(KernelError::Storage(format!(
                "failed to enable foreign_keys: got {fk}"
            )));
        }

        // STO-01 step 4: Check user_version, snapshot existing stores before upgrading, and
        // initialize or migrate atomically inside BEGIN IMMEDIATE.
        let user_version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if !(0..=CURRENT_SCHEMA_VERSION).contains(&user_version) {
            return Err(KernelError::Storage(format!(
                "unsupported database schema version {user_version} (supported: 0..={CURRENT_SCHEMA_VERSION})"
            )));
        }
        if user_version > 0 && user_version < CURRENT_SCHEMA_VERSION {
            snapshot_before_migration(&conn, &config.db_path, user_version, &entropy)?;
        }
        if user_version < CURRENT_SCHEMA_VERSION {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let mut locked_ver: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
            if !(0..=CURRENT_SCHEMA_VERSION).contains(&locked_ver) {
                return Err(KernelError::Storage(format!(
                    "unsupported database schema version {locked_ver} (supported: 0..={CURRENT_SCHEMA_VERSION})"
                )));
            }
            if locked_ver == 0 {
                tx.execute_batch(SCHEMA_SQL)?;
                tx.execute_batch(&format!("PRAGMA user_version = {CURRENT_SCHEMA_VERSION};"))?;
            } else {
                for migration in MIGRATIONS {
                    if locked_ver < migration.version {
                        tx.execute_batch(migration.ddl)?;
                        if let Some(backfill) = migration.backfill {
                            backfill(&tx, clock.now_ms().0)?;
                        }
                        tx.execute_batch(&format!("PRAGMA user_version = {};", migration.version))?;
                        locked_ver = migration.version;
                    }
                }
            }
            tx.commit()?;
        }

        Ok(Self {
            writer: Mutex::new(conn),
            config,
            echo,
            clock,
            fs,
            entropy,
        })
    }

    /// Borrow kernel configuration.
    pub fn config(&self) -> &KernelConfig {
        &self.config
    }

    /// Borrow injected clock seam.
    pub fn clock(&self) -> &C {
        &self.clock
    }

    /// Borrow injected filesystem seam.
    pub fn fs(&self) -> &F {
        &self.fs
    }

    /// Borrow injected entropy seam.
    pub fn entropy(&self) -> &E {
        &self.entropy
    }

    pub(crate) fn lock_writer(&self) -> Result<std::sync::MutexGuard<'_, Connection>, KernelError> {
        self.writer
            .lock()
            .map_err(|_| KernelError::Storage("writer mutex poisoned".to_owned()))
    }

    /// Resolve a requested scope chain (validating narrowing against `binding`) and open a fresh `SandboxedReadHandle`.
    pub(crate) fn open_read_handle(
        &self,
        scope_chain: &ScopeChainRequest,
        binding: &ScopeChainRequest,
    ) -> Result<(SandboxedReadHandle, Vec<(ScopeId, usize)>), KernelError> {
        SandboxedReadHandle::open_scoped(
            &self.config.db_path,
            scope_chain,
            binding,
            self.config.busy_timeout_ms,
            &self.entropy,
        )
    }

    /// [`Self::open_read_handle`] for `search` / recall retrieval: carries the TEMP `fts5vocab`
    /// tables only when scope-local BM25 will read them (`SRC-06`).
    pub(crate) fn open_search_handle(
        &self,
        scope_chain: &ScopeChainRequest,
        binding: &ScopeChainRequest,
    ) -> Result<(SandboxedReadHandle, Vec<(ScopeId, usize)>), KernelError> {
        if !self.config.scoring_profile.use_scope_local_idf {
            return self.open_read_handle(scope_chain, binding);
        }
        SandboxedReadHandle::open_scoped_for_search(
            &self.config.db_path,
            scope_chain,
            binding,
            self.config.busy_timeout_ms,
            &self.entropy,
        )
    }

    // ------------------------------------------------------------------------
    // Scopes (STO-05..STO-07)
    // ------------------------------------------------------------------------

    /// Resolve `scope_chain` into its Scope IDs in depth order (`0` = primary), after the same
    /// narrowing check every scoped read runs against `ctx.binding()` (`CON-08`, `STO-06`).
    ///
    /// Read-only and cheap: one read-only connection, no `SandboxedReadHandle` TEMP views. The
    /// result is exactly the chain (and order) `search` and `retrieve_recall_candidates` scope to.
    ///
    /// # Errors
    ///
    /// `ERR_PRIVILEGE_VIOLATION` when `scope_chain` does not narrow `ctx.binding()`; storage
    /// errors, `ScopeNotFound`, `ScopeCycle`, or `InvalidInput` from chain resolution.
    pub fn resolve_scope_chain(
        &self,
        ctx: &RequestContext,
        scope_chain: &ScopeChainRequest,
    ) -> Result<Vec<ScopeId>, KernelError> {
        let resolved = SandboxedReadHandle::resolve_chain_only(
            &self.config.db_path,
            scope_chain,
            ctx.binding(),
            self.config.busy_timeout_ms,
        )?;
        Ok(resolved.into_iter().map(|(id, _)| id).collect())
    }

    /// Idempotently create or verify a Scope (`STO-05`).
    pub fn ensure_scope(&self, req: EnsureScopeRequest) -> Result<ScopeRecord, KernelError> {
        let mut conn = self.lock_writer()?;
        let now_ms = self.clock.now_ms();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let rec = ensure_scope_in_tx(&tx, &req, now_ms)?;
        tx.commit()?;
        Ok(rec)
    }

    /// Garbage-collect eligible ephemeral scopes without ever deleting `session_state` (`STO-07`).
    pub fn gc_ephemeral_scopes(&self, older_than_ms: EpochMs) -> Result<GcReport, KernelError> {
        let mut conn = self.lock_writer()?;
        let now_ms = self.clock.now_ms();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let report = gc_ephemeral_scopes_in_tx(&tx, older_than_ms, now_ms)?;
        tx.commit()?;
        Ok(report)
    }

    // ------------------------------------------------------------------------
    // Ingest & Session State (ING-01..ING-06, TNT-02, STO-07)
    // ------------------------------------------------------------------------

    /// Batch ingest with Scope-wide external references (`ING-05`).
    pub fn ingest(&self, reqs: Vec<IngestRequest>) -> Result<Vec<IngestReceipt>, KernelError> {
        self.ingest_batch(&reqs, Deduplication::Scope)
    }

    /// Ingest a Session-bound Event, optionally recognizing a former reference from the same source.
    pub fn ingest_session_event(
        &self,
        req: IngestRequest,
        previous_ref: Option<&str>,
    ) -> Result<IngestReceipt, KernelError> {
        if req.bound_session_id.is_none() {
            return Err(KernelError::PrivilegeViolation(
                "session event requires a bound session".to_owned(),
            ));
        }
        if let Some(previous) = previous_ref {
            if req.external_ref.is_none() {
                return Err(KernelError::InvalidInput(
                    "previous_ref requires an external_ref".to_owned(),
                ));
            }
            IngestPipeline::validate_external_ref(previous)?;
        }
        self.ingest_batch(&[req], Deduplication::Session { previous_ref })?
            .pop()
            .ok_or_else(|| KernelError::InvariantViolation("missing ingest receipt".to_owned()))
    }

    fn ingest_batch(
        &self,
        reqs: &[IngestRequest],
        deduplication: Deduplication<'_>,
    ) -> Result<Vec<IngestReceipt>, KernelError> {
        let mut validated = Vec::with_capacity(reqs.len());
        for req in reqs {
            validated.push(IngestPipeline::validate(req, &self.config, &self.echo)?);
        }
        let mut conn = self.lock_writer()?;
        let receipts = persist_envelopes(
            &mut conn,
            validated,
            deduplication,
            &self.clock,
            &self.entropy,
        )?;
        traces::purge_expired_traces(
            &mut conn,
            self.config.trace_retention_days,
            self.clock.now_ms(),
        )?;
        Ok(receipts)
    }

    /// Monotonically mark a session as tainted (`TNT-02`).
    pub fn mark_session_tainted(
        &self,
        session_id: &SessionId,
        scope_id: &ScopeId,
        author_id: &AuthorId,
        reason: &str,
    ) -> Result<SessionState, KernelError> {
        let mut conn = self.lock_writer()?;
        let now_ms = self.clock.now_ms();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        sessions::mark_session_tainted_in_tx(&tx, session_id, scope_id, author_id, reason, now_ms)?;
        let state = sessions::read_session_state(&tx, session_id)?;
        verify_invariant!(state.tainted, "mark_session_tainted must leave tainted = 1");
        tx.commit()?;
        Ok(state)
    }

    /// Clear session taint under explicit `HumanApproval` and record audit Event (`TNT-02`).
    pub fn clear_session_taint(
        &self,
        session_id: &SessionId,
        approval: HumanApproval,
    ) -> Result<SessionState, KernelError> {
        let mut conn = self.lock_writer()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let updated = sessions::clear_session_taint_in_tx(
            &tx,
            session_id,
            &approval,
            &self.clock,
            &self.entropy,
        )?;
        tx.commit()?;
        Ok(updated)
    }

    /// Record watched resources for a session (deduplicated, capped at 256; `WCH-02`).
    pub fn record_watched_resources(
        &self,
        session_id: &SessionId,
        scope_id: &ScopeId,
        author_id: &AuthorId,
        resources: &[ResourceKey],
    ) -> Result<SessionState, KernelError> {
        let mut conn = self.lock_writer()?;
        let now_ms = self.clock.now_ms();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let state = sessions::record_watched_resources_in_tx(
            &tx, session_id, scope_id, author_id, resources, now_ms,
        )?;
        tx.commit()?;
        Ok(state)
    }

    /// Human-approved deletion of old `session_state` rows and matching/orphan `session_turns` (`STO-07`).
    pub fn prune_sessions(
        &self,
        older_than_ms: EpochMs,
        include_tainted: bool,
        approval: HumanApproval,
    ) -> Result<PruneReport, KernelError> {
        let mut conn = self.lock_writer()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let report =
            sessions::prune_sessions_in_tx(&tx, older_than_ms, include_tainted, &approval)?;
        tx.commit()?;
        Ok(report)
    }

    /// Inspect a turn trace ledger row by `(session_id, turn_id)`, or the session's newest unfinalized
    /// (falling back to newest finalized) turn when `turn_id` is `None` (`CON-02`, Sidecar 5).
    pub fn get_turn(
        &self,
        session_id: &SessionId,
        turn_id: Option<&str>,
    ) -> Result<Option<SessionTurn>, KernelError> {
        let conn = self.lock_writer()?;
        sessions::read_turn(&conn, session_id, turn_id)
    }

    /// Atomically consume a session's target turn, backfill `model_id`, and run citation checks (`CON-02`, `TRC-02`).
    pub fn finalize_turn(
        &self,
        req: FinalizeTurnRequest,
    ) -> Result<FinalizeTurnReceipt, KernelError> {
        let mut conn = self.lock_writer()?;
        let now_ms = self.clock.now_ms();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let receipt = sessions::finalize_turn_in_tx(&tx, &req, now_ms)?;
        tx.commit()?;
        Ok(receipt)
    }

    // ------------------------------------------------------------------------
    // Items & Governance (TNT-03..TNT-07, STO-09)
    // ------------------------------------------------------------------------

    /// Save a curated L0/L1 Item (`TNT-03`..`TNT-06`) and atomically record an `op_kind = "save"` trace (`CON-02`).
    pub fn save_item(&self, req: SaveItemRequest) -> Result<SaveItemReceipt, KernelError> {
        let start_us = self.clock.monotonic_us();
        let mut conn = self.lock_writer()?;
        items::save_item(
            &mut conn,
            items::SaveItemContext {
                db_path: &self.config.db_path,
                config: &self.config,
                echo: &self.echo,
                clock: &self.clock,
                entropy: &self.entropy,
                start_us,
            },
            &req,
        )
    }

    /// List quarantined items for operator inbox review (`TNT-07`).
    pub fn list_quarantined(&self, req: InboxRequest) -> Result<Vec<ItemRecord>, KernelError> {
        let conn = self.lock_writer()?;
        items::list_quarantined(&conn, &req)
    }

    /// Promote a quarantined item under `HumanApproval` (`TNT-07`).
    pub fn approve_item(
        &self,
        item_id: &ItemId,
        pin: bool,
        approval: HumanApproval,
    ) -> Result<ItemRecord, KernelError> {
        let mut conn = self.lock_writer()?;
        items::approve_item(
            &mut conn,
            item_id,
            pin,
            &approval,
            &self.clock,
            &self.entropy,
        )
    }

    /// Quarantine an item and cascade to copies and relying dependents (`TNT-07`).
    pub fn quarantine_item(
        &self,
        item_id: &ItemId,
        reason: &str,
    ) -> Result<QuarantineReport, KernelError> {
        let mut conn = self.lock_writer()?;
        items::quarantine_item(&mut conn, item_id, reason, &self.clock)
    }

    /// Read-only inspection of an `Event` or `Item` target for `mem forget` dry-run previews (`CLI-02`).
    pub fn inspect_forget_target(
        &self,
        target: &TombstoneTarget,
    ) -> Result<ForgetTargetPreview, KernelError> {
        let conn = self.lock_writer()?;
        tombstones::inspect_forget_target(&conn, target)
    }

    /// Hide (`Tombstone`) or physically scrub (`Purge`) an Event or Item (`STO-09`, ADR-0007).
    pub fn forget(
        &self,
        target: TombstoneTarget,
        mode: ForgetMode,
        reason: &str,
        approval: HumanApproval,
    ) -> Result<TombstoneRecord, KernelError> {
        let mut conn = self.lock_writer()?;
        tombstones::forget_target(
            &mut conn,
            &target,
            mode,
            reason,
            &approval,
            &self.clock,
            &self.entropy,
        )
    }

    // ------------------------------------------------------------------------
    // Scoped search and slice (SRC-01..04)
    // ------------------------------------------------------------------------

    /// Execute 4-slot weighted FTS5 + Origin Root dedup + lexical MMR search (`SRC-01`..`SRC-04`).
    pub fn search(&self, req: SearchRequest) -> Result<SearchResponse, KernelError> {
        let start_us = self.clock.monotonic_us();
        let limit = req.limit.clamp(1, 25);
        search::validate_external_candidates(&req.external_candidates)?;
        validate_search_window(req.since, req.until)?;
        let (handle, resolved) = self.open_search_handle(&req.scope_chain, req.ctx.binding())?;

        let deduped = search::retrieve_scored_candidates(
            &handle,
            &RetrieveOptions {
                query: &req.query,
                kind: req.kind.as_deref(),
                include_events: req.include_events,
                include_items: req.include_items,
                compact: req.compact,
                exclude_session_id: None,
                exclude_pinned_items: false,
                scoring: &self.config.scoring_profile,
                external_candidates: &req.external_candidates,
                since: req.since,
                until: req.until,
            },
        )?;
        let total_candidates = deduped.len();
        let diversify = match req.mmr_mode {
            MmrMode::On => true,
            MmrMode::Off => false,
            MmrMode::Auto => {
                req.sort_by != SearchSortOrder::Chronological
                    && !query_has_aggregation_cue(&req.query)
            }
        };
        let mut selected = if diversify {
            select_mmr(&deduped, limit, self.config.scoring_profile.mmr_lambda)
        } else {
            deduped.into_iter().take(limit).collect()
        };
        if req.sort_by == SearchSortOrder::Chronological {
            selected.sort_by(|a, b| {
                (a.hit.timestamp_ms, &a.hit.id).cmp(&(b.hit.timestamp_ms, &b.hit.id))
            });
        }
        let trace_candidates: Vec<SearchTraceCandidate> = selected
            .iter()
            .map(|c| SearchTraceCandidate {
                id: c.hit.id.clone(),
                root_id: c.hit.root_id.clone(),
                source: c.hit.source,
                score: c.hit.score,
                bm25_norm: c.hit.bm25_norm,
                entity_boost: c.hit.entity_boost,
                scope_bonus: c.hit.scope_bonus,
                kind_bonus: c.hit.kind_bonus,
                trust_mult: c.hit.trust_mult,
                scope_depth: c.hit.scope_depth,
                has_exact_entity_hit: c.hit.has_exact_entity_hit,
                citation_tokens: c.citation_tokens.clone(),
            })
            .collect();
        let mut hits: Vec<_> = selected.into_iter().map(|c| c.hit).collect();
        let emitted_ids: Vec<String> = hits.iter().map(|h| h.id.clone()).collect();
        drop(handle);

        let primary_scope = resolved
            .first()
            .map(|(s, _)| s)
            .unwrap_or(&req.scope_chain.primary);
        let mut conn = self.lock_writer()?;
        let (trace_id, tombstoned) = traces::commit_read_trace(
            &mut conn,
            CommitReadTraceParams {
                scope_id: primary_scope,
                channel: req.ctx.channel(),
                model_id: &self.config.default_model_id,
                session_id: req.ctx.session_id(),
                emitted_ids,
                payload: ReadTracePayload::Search {
                    total_candidates,
                    candidates: trace_candidates,
                },
                start_us,
            },
            &self.clock,
            &self.entropy,
        )?;
        let adjusted_total = if !tombstoned.is_empty() {
            hits.retain(|h| !tombstoned.contains(&h.id));
            total_candidates.saturating_sub(tombstoned.len())
        } else {
            total_candidates
        };

        Ok(SearchResponse {
            hits,
            total_candidates: adjusted_total,
            trace_id,
        })
    }

    /// Execute scoped causal L2 Event slice (`CON-08`).
    pub fn slice_events(&self, req: SliceRequest) -> Result<SliceResponse, KernelError> {
        let start_us = self.clock.monotonic_us();
        let (handle, resolved) = self.open_read_handle(&req.scope_chain, req.ctx.binding())?;
        let mut events = slice::execute_slice(&handle, &req.event_id, req.window)?;
        let emitted_ids: Vec<String> = events.iter().map(|e| e.id.as_str().to_owned()).collect();
        let trace_candidates: Vec<TraceCitationEntry> = events
            .iter()
            .map(|e| TraceCitationEntry {
                id: e.id.as_str().to_owned(),
                root_id: e.root_id.clone(),
                citation_tokens: extract_citation_tokens(&e.title, &e.body, &e.entities),
            })
            .collect();
        drop(handle);

        let primary_scope = resolved
            .first()
            .map(|(s, _)| s)
            .unwrap_or(&req.scope_chain.primary);
        let mut conn = self.lock_writer()?;
        let (trace_id, tombstoned) = traces::commit_read_trace(
            &mut conn,
            CommitReadTraceParams {
                scope_id: primary_scope,
                channel: req.ctx.channel(),
                model_id: &self.config.default_model_id,
                session_id: req.ctx.session_id(),
                emitted_ids,
                payload: ReadTracePayload::Slice {
                    candidates: trace_candidates,
                },
                start_us,
            },
            &self.clock,
            &self.entropy,
        )?;
        if tombstoned.contains(req.event_id.as_str()) {
            return Err(KernelError::EventNotFound(req.event_id.to_string()));
        }
        if !tombstoned.is_empty() {
            events.retain(|e| !tombstoned.contains(e.id.as_str()));
        }

        Ok(SliceResponse {
            center_event_id: req.event_id,
            events,
            trace_id,
        })
    }

    /// Execute caller-supplied read-only SQL over `scoped_events` / `scoped_items` (`VS-06`).
    ///
    /// Runs exactly one statement on a fresh `SandboxedReadHandle` armed with the `SBX-02`
    /// default-deny authorizer and a `500 ms` progress-handler timeout driven by this Kernel's
    /// `Clock`; returns `<= 50` rows whose JSON array is `<= 16,384` UTF-8 bytes (`truncated`
    /// otherwise). The `TraceOpKind::Query` trace stores only `{row_count, truncated}`.
    ///
    /// # Errors
    ///
    /// `ERR_INVALID_INPUT` for empty, NUL-bearing, oversized, or malformed SQL;
    /// `ERR_PRIVILEGE_VIOLATION` when `scope_chain` widens `ctx.binding()`; `ERR_SANDBOX_DENIED`
    /// for any authorizer refusal, multi-statement SQL, `EXPLAIN`, or a non-read-only statement;
    /// `ERR_QUERY_TIMEOUT` past `500 ms`. No error string ever contains the view nonce.
    pub fn query_sql(&self, req: QuerySqlRequest) -> Result<QuerySqlResponse, KernelError> {
        let start_us = self.clock.monotonic_us();
        query_sql::validate_sql(&req.sql)?;
        let (handle, resolved) = self.open_read_handle(&req.scope_chain, req.ctx.binding())?;
        let monotonic = self
            .clock
            .monotonic_reader()
            .unwrap_or_else(fallback_monotonic_reader);
        let handle = handle.arm_for_query_sql(monotonic, query_sql::QUERY_TIMEOUT_MS)?;
        let output = query_sql::execute(&handle, &req.sql)?;
        drop(handle);
        let elapsed_ms = self.clock.monotonic_us().saturating_sub(start_us) as f64 / 1000.0;
        let row_count = output.rows.len();

        let primary_scope = resolved
            .first()
            .map(|(s, _)| s)
            .unwrap_or(&req.scope_chain.primary);
        let mut conn = self.lock_writer()?;
        let (trace_id, _) = traces::commit_read_trace(
            &mut conn,
            CommitReadTraceParams {
                scope_id: primary_scope,
                channel: req.ctx.channel(),
                model_id: &self.config.default_model_id,
                session_id: req.ctx.session_id(),
                emitted_ids: Vec::new(),
                payload: ReadTracePayload::Query {
                    row_count,
                    truncated: output.truncated,
                },
                start_us,
            },
            &self.clock,
            &self.entropy,
        )?;

        Ok(QuerySqlResponse {
            columns: output.columns,
            rows: output.rows,
            row_count,
            truncated: output.truncated,
            elapsed_ms,
            trace_id,
        })
    }

    // ------------------------------------------------------------------------
    // Anchors Storage Ops (CON-06, ANC-01..04, RT-37)
    // ------------------------------------------------------------------------

    /// List persisted `Anchor` records for the visible subset of `item_ids` (`CON-06`, `RT-37`).
    ///
    /// Validates `scope_chain` narrowing against `ctx.binding()` even when `item_ids` is empty.
    /// Every visible Item maps to its anchors (an empty `Vec` when unanchored); invisible,
    /// quarantined, tombstoned, shadowed, out-of-scope, or nonexistent IDs are omitted identically.
    /// Anchors for each visible Item are ordered by `(created_at ASC, id ASC)`.
    pub fn list_anchors_for_items(
        &self,
        ctx: &RequestContext,
        scope_chain: &ScopeChainRequest,
        item_ids: &[ItemId],
    ) -> Result<BTreeMap<ItemId, Vec<AnchorRecord>>, KernelError> {
        anchors::validate_list_anchors_count(item_ids.len())?;
        let (handle, _resolved) = self.open_read_handle(scope_chain, ctx.binding())?;
        anchors::list_anchors_for_items(&handle, item_ids)
    }

    /// Read per-worktree `anchor_cache` entries for `anchor_ids` at `root` (`CON-06`, `OPEN-03`).
    ///
    /// Validates `scope_chain` narrowing against `ctx.binding()` and returns only rows whose owning
    /// Item is visible to the caller (`INV-04`); other IDs are omitted identically.
    pub fn read_anchor_cache(
        &self,
        ctx: &RequestContext,
        scope_chain: &ScopeChainRequest,
        anchor_ids: &[AnchorId],
        root: &WorkspaceRoot,
    ) -> Result<BTreeMap<AnchorId, AnchorCacheEntry>, KernelError> {
        anchors::validate_cache_read_count(anchor_ids.len())?;
        let (handle, _resolved) = self.open_read_handle(scope_chain, ctx.binding())?;
        anchors::read_anchor_cache(&handle, anchor_ids, root)
    }

    /// Atomically upsert per-worktree `anchor_cache` entries (`CON-06`, `ANC-04`).
    ///
    /// Entries whose `anchor_id` no longer exists (e.g. purged concurrently) are silently skipped.
    /// Waits at most `min(25, config.busy_timeout_ms)` for the writer lock, returning `Busy`
    /// otherwise, so best-effort cache persistence never stalls a latency-bounded caller.
    pub fn upsert_anchor_cache(&self, entries: &[AnchorCacheWrite]) -> Result<(), KernelError> {
        let validated = anchors::upsert_anchor_cache_validate(entries)?;
        if validated.is_empty() {
            return Ok(());
        }
        let mut writer = self.lock_writer()?;
        let mut busy = CommitBusyTimeout::install(&mut writer, self.config.busy_timeout_ms)?;
        anchors::upsert_anchor_cache_in_conn(busy.conn(), &validated)
    }

    // ------------------------------------------------------------------------
    // Observability & Diagnostics (TRC-01..04, STO-04, CON-06)
    // ------------------------------------------------------------------------

    /// Record a vertical operation trace for `TraceOpKind::Resume` or `TraceOpKind::Verify` (`CON-06`, `TRC-01`).
    pub fn record_op_trace(&self, req: RecordOpTraceRequest) -> Result<TraceId, KernelError> {
        let mut conn = self.lock_writer()?;
        traces::record_op_trace(
            &mut conn,
            req,
            &self.config.default_model_id,
            self.config.trace_retention_days,
            &self.clock,
            &self.entropy,
        )
    }

    /// List recent `traces` (`CON-06`, `CON-11`).
    pub fn list_traces(
        &self,
        limit: usize,
        scope_id: Option<&ScopeId>,
    ) -> Result<Vec<TraceRecord>, KernelError> {
        let conn = self.lock_writer()?;
        traces::list_traces(&conn, limit, scope_id)
    }

    /// List recent `traces` filtered by optional `scope_id` and `op_kind` (`US-24`).
    pub fn list_traces_filtered(
        &self,
        limit: usize,
        scope_id: Option<&ScopeId>,
        op_kind: Option<TraceOpKind>,
    ) -> Result<Vec<TraceRecord>, KernelError> {
        let conn = self.lock_writer()?;
        traces::list_traces_filtered(&conn, limit, scope_id, op_kind)
    }

    /// Fetch a single `TraceRecord` by `TraceId` for detailed inspection (`US-24`).
    pub fn get_trace(&self, trace_id: &TraceId) -> Result<TraceRecord, KernelError> {
        let conn = self.lock_writer()?;
        traces::get_trace(&conn, trace_id)
    }

    /// Compute aggregate observability telemetry (silence rate, latency percentiles, citation rate, Zone 1 reuse).
    pub fn trace_stats(
        &self,
        last_n: usize,
        scope_id: Option<&ScopeId>,
        op_kind: Option<TraceOpKind>,
    ) -> Result<TraceStats, KernelError> {
        let conn = self.lock_writer()?;
        traces::compute_trace_stats(&conn, last_n, scope_id, op_kind)
    }

    /// Deterministic `$0` citation check inside `cz-core` (`TRC-02`).
    pub fn record_turn_outcome(
        &self,
        trace_id: &TraceId,
        assistant_text: &str,
    ) -> Result<TurnOutcomeReceipt, KernelError> {
        let mut conn = self.lock_writer()?;
        traces::record_turn_outcome(&mut conn, trace_id, assistant_text)
    }

    /// Backfill `traces.model_id` when a trace was recorded with `"unknown"` and the harness later
    /// reports the observed model ID (e.g. from Claude Code Stop/transcript metadata).
    pub fn update_trace_model_if_unknown(
        &self,
        trace_id: &TraceId,
        model_id: &str,
    ) -> Result<bool, KernelError> {
        let mut conn = self.lock_writer()?;
        traces::update_trace_model_if_unknown(&mut conn, trace_id, model_id)
    }

    /// Record explicit `helped` or `hurt` operator feedback on a trace (`TRC-03`).
    pub fn record_feedback(
        &self,
        trace_id: &TraceId,
        feedback: TraceFeedback,
    ) -> Result<FeedbackReceipt, KernelError> {
        let conn = self.lock_writer()?;
        traces::record_feedback(&conn, trace_id, feedback)
    }

    /// Show visible items, events, and tombstones changed at or after `since_ms` (`CON-06`).
    pub fn diff(
        &self,
        ctx: &RequestContext,
        scope_chain: &ScopeChainRequest,
        since_ms: EpochMs,
    ) -> Result<DiffReport, KernelError> {
        let (handle, _resolved) = self.open_read_handle(scope_chain, ctx.binding())?;
        diff::compute_diff(&handle, since_ms)
    }

    /// Run database, FTS5, and read-view integrity checks (`STO-04`).
    pub fn doctor(&self) -> Result<DoctorReport, KernelError> {
        let conn = self.lock_writer()?;
        doctor::run_doctor(
            &conn,
            &self.config.db_path,
            self.config.busy_timeout_ms,
            &self.entropy,
        )
    }
}
