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
use crate::migrations;
use crate::os_adapters::ensure_db_parent_dir;
use crate::query_sql;
use crate::recall::CommitBusyTimeout;
use crate::sandbox::{ItemTemporalFilter, SandboxedReadHandle};
use crate::sanitize::EchoStripper;
use crate::scopes::{ensure_scope_in_tx, gc_ephemeral_scopes_in_tx};
use crate::seams::{Clock, Entropy, WorkspaceFs};
use crate::search::{self, RecallReranker, RetrieveOptions, query_has_aggregation_cue, select_mmr};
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

/// Reject a negative Bi-Temporal `as_of` before any read (`STO-11`).
pub(crate) fn validate_as_of(as_of: Option<EpochMs>) -> Result<(), KernelError> {
    match as_of {
        Some(ts) if ts.0 < 0 => Err(KernelError::InvalidInput("as_of must be >= 0".to_owned())),
        _ => Ok(()),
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
        migrations::initialize_or_migrate(&mut conn, &config.db_path, &clock, &entropy)?;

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

    /// The compiled `ING-02` echo stripper shared by every write path.
    pub(crate) fn echo(&self) -> &EchoStripper {
        &self.echo
    }

    pub(crate) fn lock_writer(&self) -> Result<std::sync::MutexGuard<'_, Connection>, KernelError> {
        self.writer
            .lock()
            .map_err(|_| KernelError::Storage("writer mutex poisoned".to_owned()))
    }

    /// Resolve a requested scope chain (validating narrowing against `binding`) and open a fresh
    /// `SandboxedReadHandle` over current truth (`STO-11` default: closed windows hidden).
    pub(crate) fn open_read_handle(
        &self,
        scope_chain: &ScopeChainRequest,
        binding: &ScopeChainRequest,
    ) -> Result<(SandboxedReadHandle, Vec<(ScopeId, usize)>), KernelError> {
        self.open_read_handle_at(scope_chain, binding, self.current_truth())
    }

    /// [`Self::open_read_handle`] with an explicit Bi-Temporal Item filter (`STO-11`).
    pub(crate) fn open_read_handle_at(
        &self,
        scope_chain: &ScopeChainRequest,
        binding: &ScopeChainRequest,
        temporal: ItemTemporalFilter,
    ) -> Result<(SandboxedReadHandle, Vec<(ScopeId, usize)>), KernelError> {
        SandboxedReadHandle::open_scoped(
            &self.config.db_path,
            scope_chain,
            binding,
            temporal,
            self.config.busy_timeout_ms,
            &self.entropy,
        )
    }

    /// [`Self::open_read_handle_at`] for `search` / recall retrieval: carries the TEMP `fts5vocab`
    /// tables only when scope-local BM25 will read them (`SRC-06`).
    pub(crate) fn open_search_handle(
        &self,
        scope_chain: &ScopeChainRequest,
        binding: &ScopeChainRequest,
        temporal: ItemTemporalFilter,
    ) -> Result<(SandboxedReadHandle, Vec<(ScopeId, usize)>), KernelError> {
        if !self.config.scoring_profile.use_scope_local_idf {
            return self.open_read_handle_at(scope_chain, binding, temporal);
        }
        SandboxedReadHandle::open_scoped_for_search(
            &self.config.db_path,
            scope_chain,
            binding,
            temporal,
            self.config.busy_timeout_ms,
            &self.entropy,
        )
    }

    /// The default Bi-Temporal read filter: current truth at `clock.now_ms()` (`STO-11`).
    pub(crate) fn current_truth(&self) -> ItemTemporalFilter {
        ItemTemporalFilter::Current {
            now_ms: self.clock.now_ms(),
        }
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
        let env = self.save_item_context();
        let mut conn = self.lock_writer()?;
        items::save_item(&mut conn, env, &req, false)
    }

    /// Submit an Item for separate human review, even on an unprotected Scope without a Pin.
    pub fn propose_item(&self, req: SaveItemRequest) -> Result<SaveItemReceipt, KernelError> {
        let env = self.save_item_context();
        let mut conn = self.lock_writer()?;
        items::save_item(&mut conn, env, &req, true)
    }

    /// Save a proposal once per `(scope, meta.dedup_key)` inside the writer transaction.
    ///
    /// Returns `Ok(None)` without writing anything (including no trace) if any non-tainted row in
    /// the target Scope already carries the same `meta.dedup_key`, regardless of status (active,
    /// quarantined, retired, superseded, or tombstoned).
    pub fn save_proposal_once(
        &self,
        req: SaveItemRequest,
        review_only: bool,
    ) -> Result<Option<SaveItemReceipt>, KernelError> {
        let env = self.save_item_context();
        let mut conn = self.lock_writer()?;
        items::save_proposal_once(&mut conn, env, &req, review_only)
    }

    pub(crate) fn save_item_context(&self) -> items::SaveItemContext<'_> {
        items::SaveItemContext {
            db_path: &self.config.db_path,
            config: &self.config,
            echo: &self.echo,
            clock: &self.clock,
            entropy: &self.entropy,
            start_us: self.clock.monotonic_us(),
        }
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

    /// Execute 4-slot weighted FTS5 + Origin Root dedup + lexical MMR search (`SRC-01`..`SRC-04`)
    /// with hybrid RRF, Bi-Temporal filtering, and 1-hop `Links` expansion (`SRC-05`..`SRC-08a`).
    /// Equivalent to [`Self::search_with_reranker`] without a reranker.
    pub fn search(&self, req: SearchRequest) -> Result<SearchResponse, KernelError> {
        self.search_with_reranker(req, None)
    }

    /// [`Self::search`] with an optional [`RecallReranker`] (`SRC-08b`).
    ///
    /// The reranker sees at most `80` candidates strictly after `SandboxedReadHandle` revalidation
    /// (FTS5, external, and 1-hop graph candidates) and Origin Root dedup, and before MMR /
    /// `sort_by`; IDs it returns that were not offered are ignored. Without a reranker the
    /// `SRC-05b` lexical-exact floor keeps semantic-only hits below exact-identifier FTS5 hits.
    ///
    /// # Errors
    ///
    /// Request validation errors before any read, `PrivilegeViolation` for a widening chain, the
    /// reranker's own error, or `InvalidInput` for an out-of-range relevance it returns.
    pub fn search_with_reranker(
        &self,
        req: SearchRequest,
        reranker: Option<&dyn RecallReranker>,
    ) -> Result<SearchResponse, KernelError> {
        let start_us = self.clock.monotonic_us();
        let limit = req.limit.clamp(1, 25);
        search::validate_external_candidates(&req.external_candidates)?;
        validate_search_window(req.since, req.until)?;
        validate_as_of(req.as_of)?;
        let temporal =
            ItemTemporalFilter::for_request(req.as_of, req.include_historical, self.clock.now_ms());
        type SearchPool = (Vec<search::ScoredCandidate>, Vec<(ScopeId, usize)>);
        let retrieve_pool = |lexical_exact_floor: bool| -> Result<SearchPool, KernelError> {
            let (handle, resolved) =
                self.open_search_handle(&req.scope_chain, req.ctx.binding(), temporal)?;
            // Hold one WAL read snapshot across match streaming, scope-local vocab counts, top-40
            // row materialization, and external revalidation (`STO-02`, `SRC-06`, `SRC-07`).
            let deduped = handle.read_snapshot(|| {
                search::retrieve_scored_candidates(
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
                        expand_links: req.expand_links,
                        lexical_exact_floor,
                    },
                )
            })?;
            Ok((deduped, resolved))
        };

        let (mut deduped, mut resolved) = retrieve_pool(reranker.is_none())?;
        let mut total_candidates = deduped.len();
        let reranked = match reranker {
            Some(reranker) => search::apply_reranker(reranker, &req.query, &mut deduped)?,
            None => false,
        };
        // If a configured reranker returned no usable scores (e.g. fail-open timeout/error),
        // re-run retrieval with `lexical_exact_floor: true` BEFORE Origin Root dedup and graph
        // expansion so exact-identifier FTS5 hits are never lost or displaced on fallback (`SRC-05b`).
        if reranker.is_some() && !reranked {
            let (fallback_pool, fallback_resolved) = retrieve_pool(true)?;
            deduped = fallback_pool;
            resolved = fallback_resolved;
            total_candidates = deduped.len();
        }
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
            reranked,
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
    /// Runs one statement on a fresh `SandboxedReadHandle` armed with the `SBX-02` default-deny
    /// authorizer and a `500 ms` `Clock`-driven progress handler, enforcing `<= 50` rows and
    /// `<= 16,384` UTF-8 JSON bytes on the full response (`SBX-04`).
    pub fn query_sql(&self, req: QuerySqlRequest) -> Result<QuerySqlResponse, KernelError> {
        query_sql::run_query_sql(self, req)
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
        self.list_anchors_for_items_at(ctx, scope_chain, item_ids, None, false)
    }

    /// [`Self::list_anchors_for_items`] evaluated under an explicit Bi-Temporal Item filter
    /// (`STO-11`, `SRC-03`), so historical (`as_of` / `include_historical`) searches verify
    /// anchors on expired or superseded visible Items instead of treating them as unanchored.
    pub fn list_anchors_for_items_at(
        &self,
        ctx: &RequestContext,
        scope_chain: &ScopeChainRequest,
        item_ids: &[ItemId],
        as_of: Option<EpochMs>,
        include_historical: bool,
    ) -> Result<BTreeMap<ItemId, Vec<AnchorRecord>>, KernelError> {
        anchors::validate_list_anchors_count(item_ids.len())?;
        validate_as_of(as_of)?;
        let temporal =
            ItemTemporalFilter::for_request(as_of, include_historical, self.clock.now_ms());
        let (handle, _resolved) = self.open_read_handle_at(scope_chain, ctx.binding(), temporal)?;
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
        self.read_anchor_cache_at(ctx, scope_chain, anchor_ids, root, None, false)
    }

    /// [`Self::read_anchor_cache`] evaluated under an explicit Bi-Temporal Item filter (`STO-11`,
    /// `ANC-04`), so historical (`as_of` / `include_historical`) searches reuse cached freshness
    /// and shifted-span metadata for expired or superseded visible Items.
    pub fn read_anchor_cache_at(
        &self,
        ctx: &RequestContext,
        scope_chain: &ScopeChainRequest,
        anchor_ids: &[AnchorId],
        root: &WorkspaceRoot,
        as_of: Option<EpochMs>,
        include_historical: bool,
    ) -> Result<BTreeMap<AnchorId, AnchorCacheEntry>, KernelError> {
        anchors::validate_cache_read_count(anchor_ids.len())?;
        validate_as_of(as_of)?;
        let temporal =
            ItemTemporalFilter::for_request(as_of, include_historical, self.clock.now_ms());
        let (handle, _resolved) = self.open_read_handle_at(scope_chain, ctx.binding(), temporal)?;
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
        traces::record_turn_outcome(&mut conn, trace_id, assistant_text, self.clock.now_ms())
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
        let mut conn = self.lock_writer()?;
        traces::record_feedback(&mut conn, trace_id, feedback, self.clock.now_ms())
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
            self.current_truth(),
            &self.entropy,
        )
    }
}
