use std::collections::{HashMap, HashSet};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use cz_core::{
    ChangeOp, ChangeTargetKind, Clock, Entropy, ExternalCandidate, ForgetMode, Kernel, ScopeId,
    WorkspaceFs,
};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params, params_from_iter};

use crate::embedder::{check_batch, normalize, now, remaining, validate_model, validate_vector};
use crate::passage::{PassageConfig, split_passages};
use crate::quantized::{QuantizationMode, QuantizedScanCache};
use crate::{EmbedError, Embedder, VectorFault};

/// Default time budget for one production vector query (CON-13, SRC-05b).
pub const DEFAULT_QUERY_BUDGET: Duration = Duration::from_millis(50);
/// Hard upper cap on configurable production query budgets (CON-13, SRC-05b).
pub const MAX_QUERY_BUDGET: Duration = Duration::from_millis(500);
/// Default number of nearest neighbors a query returns (at most 64).
pub const DEFAULT_QUERY_K: usize = 32;
/// Default deadline for embedding one sync page.
pub const DEFAULT_SYNC_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a WAL truncation waits for concurrent vector readers.
const CHECKPOINT_WAIT: Duration = Duration::from_millis(500);
const MAX_K: usize = 64;
const MAX_SCOPES: usize = 32;
const PAGE_SIZE: usize = 500;
const SCHEMA: &str = "
    CREATE TABLE vectors(
        id TEXT PRIMARY KEY, target_kind TEXT NOT NULL, scope_id TEXT NOT NULL,
        model_id TEXT NOT NULL, dims INTEGER NOT NULL, vec BLOB NOT NULL,
        updated_at INTEGER NOT NULL
    );
    CREATE INDEX vectors_scope_idx ON vectors(scope_id);
    CREATE TABLE sync_state(
        id INTEGER PRIMARY KEY CHECK (id = 1), last_seq INTEGER NOT NULL,
        model_id TEXT NOT NULL, dims INTEGER NOT NULL
    );
    PRAGMA user_version = 1;
";
/// v2 binds the index to the store it was built from: its canonical path and, on Unix, the
/// device and inode of the file. A v1 index has no binding: it keeps working only while it is
/// still empty, otherwise it must be rebuilt.
const MIGRATE_V2: &str = "
    ALTER TABLE sync_state ADD COLUMN store_path BLOB;
    ALTER TABLE sync_state ADD COLUMN store_file TEXT;
    PRAGMA user_version = 2;
";
/// v3 drops the write-only `target_kind` and `updated_at` columns: no reader needs them. The
/// migration runs in place, keeping vectors, cursor, and store binding.
const MIGRATE_V3: &str = "
    ALTER TABLE vectors DROP COLUMN target_kind;
    ALTER TABLE vectors DROP COLUMN updated_at;
    PRAGMA user_version = 3;
";

/// Additive passage storage table created inside schema v3 indexes without altering
/// `PRAGMA user_version` or the `vectors` columns (SRC-05b).
const ENSURE_EVENT_PASSAGES: &str = "
    CREATE TABLE IF NOT EXISTS event_passages (
        parent_id TEXT NOT NULL,
        passage_idx INTEGER NOT NULL,
        scope_id TEXT NOT NULL,
        model_id TEXT NOT NULL,
        dims INTEGER NOT NULL,
        vec BLOB NOT NULL,
        PRIMARY KEY (parent_id, passage_idx)
    );
    CREATE INDEX IF NOT EXISTS event_passages_scope_idx ON event_passages(scope_id);
";

/// Local, derived index of whole Event/Item vectors and optional Event passages.
pub struct VectorIndex {
    path: PathBuf,
    conn: Connection,
    status: EmbedStatus,
    sync_timeout: Duration,
    passage_config: PassageConfig,
}

/// Read-only query handle for an existing index.
pub struct VectorReader {
    path: PathBuf,
    conn: Connection,
}

/// Changes committed by this synchronization call.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Watermark after the call: the last change-log sequence applied.
    pub last_seq: u64,
    /// Change-log entries consumed.
    pub entries: usize,
    /// Vectors written.
    pub upserted: usize,
    /// Vector rows removed.
    pub deleted: usize,
}

/// Observed state of a vector index.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EmbedStatus {
    /// Last change-log sequence applied.
    pub last_seq: u64,
    /// Vectors stored.
    pub vector_count: u64,
    /// Model the cursor was initialized with, if any.
    pub model_id: Option<String>,
    /// Dimensions the cursor was initialized with, if any.
    pub dims: Option<usize>,
    /// `Kernel::latest_change_seq()` minus `last_seq`, when measured against a Kernel.
    pub pending: Option<u64>,
}

/// One nearest vector.
#[derive(Debug, PartialEq)]
pub struct Neighbor {
    /// Event or Item ID; untrusted until the Kernel revalidates it.
    pub id: String,
    /// Cosine similarity clamped to `[0.0, 1.0]`.
    pub similarity: f64,
}

/// Result of a vector query.
#[derive(Debug, PartialEq)]
pub enum QueryOutcome {
    /// Neighbors in descending similarity, then ascending ID.
    Candidates(Vec<Neighbor>),
    /// No candidates, and why.
    Degraded(DegradeReason),
}

/// Why a query returned no candidates.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum DegradeReason {
    /// The deadline passed before the query finished.
    #[error("vector query exceeded its time budget")]
    Timeout,
    /// The query ran and no vector matched (including token-free query text).
    #[error("no vector candidates matched")]
    Empty,
    /// No vector file exists yet for this store.
    #[error("no vector index yet; run mem embed sync")]
    MissingIndex,
    /// The index belongs to another store or to an earlier store recreated at the same path.
    #[error("vector index belongs to a different or recreated store; run mem embed rebuild")]
    StoreMismatch,
    /// The index was built with another model ID or dimension than the configured embedder.
    #[error(
        "configured embedding model or dimensions differ from the vector index; run mem embed rebuild"
    )]
    ModelMismatch,
    /// Opening or reading the index, or embedding the query, failed.
    #[error("{0}")]
    Error(String),
}

impl DegradeReason {
    /// Whether an operator should be told: every reason except a query that ran and matched
    /// nothing, or an index that was never built.
    pub fn is_noteworthy(&self) -> bool {
        !matches!(self, Self::Empty | Self::MissingIndex)
    }
}

impl VectorIndex {
    /// Open or create a private SQLite WAL index at the given path.
    ///
    /// The file name must be `vectors.db` or `vectors-<12 lowercase hex digits>.db`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EmbedError> {
        let path = index_file(path.as_ref())?;
        prepare_file(&path)?;
        let mut conn = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        // No implicit SQLite wait on the query path.
        conn.busy_timeout(Duration::ZERO)?;
        let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        if mode != "wal" {
            return Err(EmbedError::Storage("could not enable WAL".to_owned()));
        }
        conn.pragma_update(None, "secure_delete", true)?;

        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: u32 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
        match version {
            0 | 1 => {
                if version == 0 {
                    tx.execute_batch(SCHEMA)?;
                }
                tx.execute_batch(MIGRATE_V2)?;
                tx.execute_batch(MIGRATE_V3)?;
            }
            2 => tx.execute_batch(MIGRATE_V3)?,
            3 => (),
            _ => {
                return Err(EmbedError::Storage(format!(
                    "unsupported vector schema {version}"
                )));
            }
        }
        tx.execute_batch(ENSURE_EVENT_PASSAGES)?;
        let status = read_status(&tx)?;
        tx.commit()?;
        Ok(Self {
            path,
            conn,
            status,
            sync_timeout: DEFAULT_SYNC_TIMEOUT,
            passage_config: PassageConfig::default(),
        })
    }

    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Last status observed by this handle when opening or committing a change.
    pub fn status(&self) -> EmbedStatus {
        self.status.clone()
    }

    /// Read current status and measure the sequence lag against the Kernel.
    pub fn status_with_kernel<C: Clock, F: WorkspaceFs, E: Entropy>(
        &self,
        kernel: &Kernel<C, F, E>,
    ) -> Result<EmbedStatus, EmbedError> {
        status_with_kernel(&self.conn, kernel)
    }

    /// Set the deadline each sync page gets for embedding (default [`DEFAULT_SYNC_TIMEOUT`]).
    pub fn set_sync_timeout(&mut self, timeout: Duration) {
        self.sync_timeout = timeout;
    }

    /// Configure optional long-Event passage indexing (disabled by default, `SRC-05b`).
    pub fn set_passage_config(&mut self, config: PassageConfig) -> Result<(), EmbedError> {
        config.validate()?;
        self.passage_config = config;
        Ok(())
    }

    /// Build and atomically write a sibling quantized scan cache (`.qcache`, mode `0600`).
    pub fn write_quantized_cache(&self, mode: QuantizationMode) -> Result<PathBuf, EmbedError> {
        let cache = QuantizedScanCache::build_from_index(self, mode)?;
        cache.save(&self.path)
    }

    /// Synchronize at most `max_entries` changes, committing a page at a time.
    ///
    /// Each page is embedded before the write lock is taken, under a deadline of the sync
    /// timeout. The page then commits only if the watermark and model are unchanged; when
    /// another handle moved them meanwhile, the page is discarded and the cursor re-read.
    pub fn sync<C: Clock, F: WorkspaceFs, E: Entropy>(
        &mut self,
        kernel: &Kernel<C, F, E>,
        embedder: &dyn Embedder,
        max_entries: usize,
    ) -> Result<SyncReport, EmbedError> {
        let model_id = embedder.model_id();
        let dims = embedder.dims();
        validate_model(model_id, dims)?;
        let store = store_identity(kernel)?;
        let mut report = SyncReport::default();
        loop {
            let status = read_status(&self.conn)?;
            check_store(&self.conn, kernel, &store)?;
            if let Some(current_model) = &status.model_id
                && (current_model != model_id || status.dims != Some(dims))
            {
                return Err(EmbedError::ModelMismatch);
            }
            let binding = read_binding(&self.conn)?;
            report.last_seq = status.last_seq;
            let limit = (max_entries - report.entries).min(PAGE_SIZE);
            if limit == 0 {
                self.status = status;
                return Ok(report);
            }

            let page = kernel.read_change_log(status.last_seq, limit)?;
            let Some(last) = page.last() else {
                self.status = status;
                // Retry any pending WAL truncation (e.g. after a reader previously blocked
                // checkpointing) and remove any stale/unreadable `.qcache` independently (`STO-09`).
                let wal_res = if wal_has_bytes(&self.path) {
                    checkpoint_truncate(&self.conn)
                } else {
                    Ok(())
                };
                let cache_res =
                    QuantizedScanCache::remove_if_stale_for_conn(&self.path, &self.conn);
                wal_res.and(cache_res)?;
                return Ok(report);
            };
            let mut seen = HashSet::new();
            let changes: Vec<_> = page
                .iter()
                .rev()
                .filter(|change| seen.insert(change.target_id.as_str()))
                .collect();
            let ids: Vec<_> = changes
                .iter()
                .rev()
                .filter(|change| change.op == ChangeOp::Upsert)
                .map(|change| change.target_id.clone())
                .collect();
            let mut records = kernel.read_untainted_index_records(&ids)?;
            // Blank whole-record text (for example a raw-only Event) is not embeddable. It is
            // handled like a record the Kernel did not return: any old vector is deleted.
            records.retain(|record| !record.text.trim().is_empty());
            let page_deadline = deadline_after(self.sync_timeout);
            let texts: Vec<_> = records.iter().map(|record| record.text.as_str()).collect();
            let vectors = embed_page(embedder, &texts, page_deadline)?;

            // When passage indexing is enabled, split long untainted Events and embed passages
            // outside the write lock using the same page deadline and per-item fallback.
            let mut passage_batches: HashMap<String, Vec<Vec<f32>>> = HashMap::new();
            if self.passage_config.enabled {
                let mut passage_owners: Vec<(String, usize)> = Vec::new();
                let mut passage_texts: Vec<&str> = Vec::new();
                for record in &records {
                    if record.target_kind == ChangeTargetKind::Event
                        && record.text.len() > self.passage_config.threshold_bytes
                    {
                        let slices = split_passages(&record.text, &self.passage_config);
                        if !slices.is_empty() {
                            passage_owners.push((record.id.clone(), slices.len()));
                            passage_texts.extend(slices);
                        }
                    }
                }
                if !passage_texts.is_empty() {
                    let embedded_passages = embed_page(embedder, &passage_texts, page_deadline)?;
                    let mut iter = embedded_passages.into_iter();
                    for (parent_id, count) in passage_owners {
                        let kept: Vec<Vec<f32>> = iter.by_ref().take(count).flatten().collect();
                        if !kept.is_empty() {
                            passage_batches.insert(parent_id, kept);
                        }
                    }
                }
            }

            let mut indexed = records.into_iter().zip(vectors).peekable();

            // Serialize cursor writes across handles, including rebuilds, only after embedding.
            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let current = read_status(&tx)?;
            if (current.last_seq, &current.model_id, current.dims)
                != (status.last_seq, &status.model_id, status.dims)
                || read_binding(&tx)? != binding
            {
                continue;
            }
            let deleted_before = report.deleted;
            let mut deleted_passages = 0usize;
            let sql_dims = sql_int(dims)?;
            for change in changes.into_iter().rev() {
                let record = indexed.next_if(|(record, _)| record.id == change.target_id);
                let removed_passages = tx.execute(
                    "DELETE FROM event_passages WHERE parent_id = ?1",
                    [&change.target_id],
                )?;
                if let Some((record, whole_vector)) = record {
                    let mut wrote_any = false;
                    if let Some(vector) = whole_vector {
                        let blob: Vec<u8> = vector
                            .iter()
                            .flat_map(|value| value.to_le_bytes())
                            .collect();
                        tx.execute(
                            "INSERT OR REPLACE INTO vectors (id, scope_id, model_id, dims, vec)
                             VALUES (?1, ?2, ?3, ?4, ?5)",
                            params![
                                record.id,
                                record.scope_id.as_str(),
                                model_id,
                                sql_dims,
                                blob
                            ],
                        )?;
                        wrote_any = true;
                    } else {
                        report.deleted +=
                            tx.execute("DELETE FROM vectors WHERE id = ?1", [&change.target_id])?;
                    }
                    if let Some(passages) = passage_batches.remove(&record.id) {
                        for (idx, pvec) in passages.into_iter().enumerate() {
                            let blob: Vec<u8> =
                                pvec.iter().flat_map(|value| value.to_le_bytes()).collect();
                            tx.execute(
                                "INSERT INTO event_passages
                                    (parent_id, passage_idx, scope_id, model_id, dims, vec)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                                params![
                                    record.id,
                                    sql_int(idx)?,
                                    record.scope_id.as_str(),
                                    model_id,
                                    sql_dims,
                                    blob
                                ],
                            )?;
                        }
                        wrote_any = true;
                    } else if removed_passages > 0 {
                        deleted_passages += removed_passages;
                    }
                    if wrote_any {
                        report.upserted += 1;
                    }
                } else {
                    let removed_whole =
                        tx.execute("DELETE FROM vectors WHERE id = ?1", [&change.target_id])?;
                    if removed_whole > 0 {
                        report.deleted += removed_whole;
                    } else if removed_passages > 0 {
                        deleted_passages += removed_passages;
                        report.deleted += 1;
                    }
                }
            }
            write_cursor(&tx, last.seq, model_id, dims, &store)?;
            let status = read_status(&tx)?;
            tx.commit()?;
            self.status = status;
            // Attempt WAL truncation (on deletions) and `.qcache` invalidation independently so
            // failure in one never skips cleanup in the other (`SRC-05`, `STO-09`).
            let wal_res = if report.deleted > deleted_before || deleted_passages > 0 {
                checkpoint_truncate(&self.conn)
            } else {
                Ok(())
            };
            let cache_res = QuantizedScanCache::remove_cache_file(&self.path);
            wal_res.and(cache_res)?;
            report.last_seq = last.seq;
            report.entries += page.len();
            if page.len() < limit || report.entries == max_entries {
                return Ok(report);
            }
        }
    }

    /// Delete one record's vector (and any passages) at once, after the Kernel committed its forget (SRC-05, US-09).
    ///
    /// Returns whether a vector or passage was deleted. The watermark is untouched: the next sync re-applies
    /// the deletion idempotently. With [`ForgetMode::Purge`] the deleted bytes are also
    /// checkpointed out of the WAL (`wal_checkpoint(TRUNCATE)`), mirroring STO-09 for the store;
    /// `secure_delete` is always on. An index bound to another store returns `StoreMismatch`
    /// without deleting anything.
    pub fn forget<C: Clock, F: WorkspaceFs, E: Entropy>(
        &mut self,
        kernel: &Kernel<C, F, E>,
        id: &str,
        mode: ForgetMode,
    ) -> Result<bool, EmbedError> {
        let store = store_identity(kernel)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        check_binding(&tx, &store)?;
        let deleted_whole = tx.execute("DELETE FROM vectors WHERE id = ?1", [id])? > 0;
        let deleted_passages =
            tx.execute("DELETE FROM event_passages WHERE parent_id = ?1", [id])? > 0;
        let deleted = deleted_whole || deleted_passages;
        let status = read_status(&tx)?;
        tx.commit()?;
        self.status = status;
        // Attempt WAL truncation (on Purge) and `.qcache` invalidation independently so failure in
        // either never skips cleanup in the other (`STO-09`).
        let wal_res = if mode == ForgetMode::Purge {
            checkpoint_truncate(&self.conn)
        } else {
            Ok(())
        };
        let cache_res = QuantizedScanCache::remove_cache_file(&self.path);
        wal_res.and(cache_res)?;
        Ok(deleted)
    }

    /// Reset the derived index, bind it to the Kernel's store, and replay from the beginning with
    /// the supplied model.
    pub fn rebuild<C: Clock, F: WorkspaceFs, E: Entropy>(
        &mut self,
        kernel: &Kernel<C, F, E>,
        embedder: &dyn Embedder,
    ) -> Result<SyncReport, EmbedError> {
        validate_model(embedder.model_id(), embedder.dims())?;
        let store = store_identity(kernel)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM vectors", [])?;
        tx.execute("DELETE FROM event_passages", [])?;
        write_cursor(&tx, 0, embedder.model_id(), embedder.dims(), &store)?;
        let status = read_status(&tx)?;
        tx.commit()?;
        self.status = status;
        let wal_res = checkpoint_truncate(&self.conn);
        let cache_res = QuantizedScanCache::remove_cache_file(&self.path);
        wal_res.and(cache_res)?;
        self.sync(kernel, embedder, usize::MAX)
    }

    /// Return ranked candidate IDs within exactly the requested budget.
    ///
    /// The budget is not capped here: production callers enforce [`MAX_QUERY_BUDGET`]
    /// (500 ms, CON-13 / SRC-05b), as [`crate::SemanticQuery`] does, while offline fixtures may
    /// grant more time.
    ///
    /// The query text is embedded on a detached worker thread. When the deadline passes first,
    /// this returns `Degraded(Timeout)` at once and the worker finishes in the background, so
    /// caller-observed latency never depends on the embedder honoring its deadline.
    ///
    /// An index bound to another store than the Kernel's, or to an earlier store recreated at
    /// the same path, yields `Degraded(StoreMismatch)` without embedding.
    pub fn query<C: Clock, F: WorkspaceFs, E: Entropy>(
        &self,
        kernel: &Kernel<C, F, E>,
        embedder: Arc<dyn Embedder>,
        text: &str,
        scope_ids: &[ScopeId],
        k: usize,
        budget: Duration,
    ) -> QueryOutcome {
        query(
            &self.conn,
            kernel,
            embedder,
            text,
            scope_ids,
            k,
            false,
            deadline_after(budget),
        )
    }
}

impl VectorReader {
    /// Open an existing regular vector file read-only, without initializing or migrating it.
    pub fn open_existing(path: impl AsRef<Path>) -> Result<Option<Self>, EmbedError> {
        let (parent, name) = index_location(path.as_ref())?;
        let path = match parent.canonicalize() {
            Ok(parent) => parent.join(name),
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        match path.symlink_metadata() {
            Ok(metadata) if metadata.is_file() => (),
            Ok(_) => {
                return Err(EmbedError::Storage(
                    "expected a regular vector file".to_owned(),
                ));
            }
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        }
        let conn = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        conn.busy_timeout(Duration::ZERO)?;
        Ok(Some(Self { path, conn }))
    }

    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Fail with `ModelMismatch` when the index was built with another model or dimension than
    /// `embedder`. `query` itself reports such an index as `Empty`, since it holds no vector of
    /// the requested model; [`crate::SemanticQuery`] calls this first to say why.
    pub(crate) fn check_model(&self, embedder: &dyn Embedder) -> Result<(), EmbedError> {
        check_model(&self.conn, embedder)
    }

    /// Read status and Kernel lag without taking any lock, so a running sync never fails it.
    pub fn status_with_kernel<C: Clock, F: WorkspaceFs, E: Entropy>(
        &self,
        kernel: &Kernel<C, F, E>,
    ) -> Result<EmbedStatus, EmbedError> {
        status_with_kernel(&self.conn, kernel)
    }

    /// Query existing vectors without a busy wait, up to exactly the supplied deadline.
    ///
    /// Embedding runs on a detached worker thread, and the store binding is checked, exactly as
    /// in [`VectorIndex::query`].
    pub fn query<C: Clock, F: WorkspaceFs, E: Entropy>(
        &mut self,
        kernel: &Kernel<C, F, E>,
        embedder: Arc<dyn Embedder>,
        text: &str,
        scope_ids: &[ScopeId],
        k: usize,
        deadline: Instant,
    ) -> QueryOutcome {
        self.query_filtered(kernel, embedder, text, scope_ids, k, false, deadline)
    }

    /// [`Self::query`] restricted to `Item` records (`it_*`) before top-`k` selection so high-scoring
    /// Events never crowd out matching Items during `similar_active` lookup (`CON-06`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn query_filtered<C: Clock, F: WorkspaceFs, E: Entropy>(
        &mut self,
        kernel: &Kernel<C, F, E>,
        embedder: Arc<dyn Embedder>,
        text: &str,
        scope_ids: &[ScopeId],
        k: usize,
        items_only: bool,
        deadline: Instant,
    ) -> QueryOutcome {
        if let Err(error) = self
            .conn
            .progress_handler(1000, Some(move || now() >= deadline))
        {
            return QueryOutcome::Degraded(DegradeReason::Error(error.to_string()));
        }
        query(
            &self.conn, kernel, embedder, text, scope_ids, k, items_only, deadline,
        )
    }

    /// Query using a validated sibling `.qcache` (or an in-memory quantized table built within
    /// `deadline`), folding passage matches back to parent `EventId`s.
    #[allow(clippy::too_many_arguments)]
    pub fn query_quantized<C: Clock, F: WorkspaceFs, E: Entropy>(
        &mut self,
        kernel: &Kernel<C, F, E>,
        embedder: Arc<dyn Embedder>,
        text: &str,
        scope_ids: &[ScopeId],
        k: usize,
        deadline: Instant,
        mode: QuantizationMode,
    ) -> QueryOutcome {
        self.query_quantized_filtered(kernel, embedder, text, scope_ids, k, false, deadline, mode)
    }

    /// [`Self::query_quantized`] with optional `items_only` filtering before top-`k` selection.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn query_quantized_filtered<C: Clock, F: WorkspaceFs, E: Entropy>(
        &mut self,
        kernel: &Kernel<C, F, E>,
        embedder: Arc<dyn Embedder>,
        text: &str,
        scope_ids: &[ScopeId],
        k: usize,
        items_only: bool,
        deadline: Instant,
        mode: QuantizationMode,
    ) -> QueryOutcome {
        if let Err(error) = self
            .conn
            .progress_handler(1000, Some(move || now() >= deadline))
        {
            return QueryOutcome::Degraded(DegradeReason::Error(error.to_string()));
        }
        let result = store_identity(kernel)
            .and_then(|store| check_binding(&self.conn, &store))
            .and_then(|_| {
                remaining(Some(deadline))?;
                if scope_ids.is_empty() || k == 0 || text.trim().is_empty() {
                    return Ok(Vec::new());
                }
                if scope_ids.len() > MAX_SCOPES {
                    return Err(EmbedError::Config(
                        "query accepts at most 32 Scopes".to_owned(),
                    ));
                }
                let model_id = embedder.model_id();
                let dims = embedder.dims();
                validate_model(model_id, dims)?;
                let cache = QuantizedScanCache::load_or_build_with_deadline(
                    &self.path,
                    self,
                    mode,
                    Some(deadline),
                )?;
                if cache.model_id() != model_id || cache.dims() != dims || cache.is_empty() {
                    return Ok(Vec::new());
                }
                let mut vectors = embed_before(embedder, text, deadline)?;
                check_batch(&vectors, 1)?;
                let vector = &mut vectors[0];
                validate_vector(vector, dims)?;
                if vector.iter().all(|&value| value == 0.0) {
                    return Ok(Vec::new());
                }
                normalize(vector, dims)?;
                cache.query_filtered(vector, scope_ids, k.min(MAX_K), items_only, Some(deadline))
            });
        if remaining(Some(deadline)).is_err() {
            return QueryOutcome::Degraded(DegradeReason::Timeout);
        }
        match result {
            Ok(neighbors) if neighbors.is_empty() => QueryOutcome::Degraded(DegradeReason::Empty),
            Ok(neighbors) => QueryOutcome::Candidates(neighbors),
            Err(EmbedError::Timeout) => QueryOutcome::Degraded(DegradeReason::Timeout),
            Err(EmbedError::StoreMismatch) => QueryOutcome::Degraded(DegradeReason::StoreMismatch),
            Err(error) => QueryOutcome::Degraded(DegradeReason::Error(error.to_string())),
        }
    }
}

fn status_with_kernel<C: Clock, F: WorkspaceFs, E: Entropy>(
    conn: &Connection,
    kernel: &Kernel<C, F, E>,
) -> Result<EmbedStatus, EmbedError> {
    read_status(conn)?.with_kernel_lag(kernel)
}

impl EmbedStatus {
    /// Set `pending` to the latest observed Kernel sequence minus `last_seq`.
    ///
    /// `EmbedStatus::default().with_kernel_lag(kernel)` describes an index that does not exist
    /// yet without creating it.
    pub fn with_kernel_lag<C: Clock, F: WorkspaceFs, E: Entropy>(
        mut self,
        kernel: &Kernel<C, F, E>,
    ) -> Result<Self, EmbedError> {
        let latest = kernel.latest_change_seq()?;
        self.pending = Some(latest.saturating_sub(self.last_seq));
        Ok(self)
    }
}

impl QueryOutcome {
    /// Convert similarity-ordered neighbors into untrusted, one-based RRF inputs.
    pub fn into_external_candidates(self) -> Vec<ExternalCandidate> {
        match self {
            Self::Candidates(neighbors) => (1..=u32::MAX)
                .zip(neighbors)
                .map(|(rank, Neighbor { id, similarity })| ExternalCandidate {
                    id,
                    rank,
                    similarity,
                })
                .collect(),
            Self::Degraded(_) => Vec::new(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn query<C: Clock, F: WorkspaceFs, E: Entropy>(
    conn: &Connection,
    kernel: &Kernel<C, F, E>,
    embedder: Arc<dyn Embedder>,
    text: &str,
    scope_ids: &[ScopeId],
    k: usize,
    items_only: bool,
    deadline: Instant,
) -> QueryOutcome {
    // Never hand out IDs of another store: they could collide with this store's records.
    // Only the binding is checked here: the watermark check needs a Kernel read, which costs
    // milliseconds of the query budget under load. Sync checks both.
    let result = store_identity(kernel)
        .and_then(|store| check_binding(conn, &store))
        .and_then(|_| {
            neighbors(
                conn,
                embedder,
                text,
                scope_ids,
                k.min(MAX_K),
                items_only,
                deadline,
            )
        });
    if remaining(Some(deadline)).is_err() {
        return QueryOutcome::Degraded(DegradeReason::Timeout);
    }
    match result {
        Ok(neighbors) if neighbors.is_empty() => QueryOutcome::Degraded(DegradeReason::Empty),
        Ok(neighbors) => QueryOutcome::Candidates(neighbors),
        Err(EmbedError::Timeout) => QueryOutcome::Degraded(DegradeReason::Timeout),
        Err(EmbedError::StoreMismatch) => QueryOutcome::Degraded(DegradeReason::StoreMismatch),
        Err(error) => QueryOutcome::Degraded(DegradeReason::Error(error.to_string())),
    }
}

pub(crate) fn has_event_passages(conn: &Connection) -> Result<bool, EmbedError> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'event_passages')",
        [],
        |row| row.get::<_, bool>(0),
    )?)
}

fn neighbors(
    conn: &Connection,
    embedder: Arc<dyn Embedder>,
    text: &str,
    scope_ids: &[ScopeId],
    k: usize,
    items_only: bool,
    deadline: Instant,
) -> Result<Vec<Neighbor>, EmbedError> {
    remaining(Some(deadline))?;
    if scope_ids.is_empty() || k == 0 || text.trim().is_empty() {
        return Ok(Vec::new());
    }
    if scope_ids.len() > MAX_SCOPES {
        return Err(EmbedError::Config(
            "query accepts at most 32 Scopes".to_owned(),
        ));
    }
    let model_id = embedder.model_id();
    let dims = embedder.dims();
    validate_model(model_id, dims)?;
    let placeholders = vec!["?"; scope_ids.len()].join(", ");
    let mut params = vec![
        rusqlite::types::Value::Text(model_id.to_owned()),
        rusqlite::types::Value::Integer(sql_int(dims)?),
    ];
    params.extend(
        scope_ids
            .iter()
            .map(|scope| scope.as_str().to_owned().into()),
    );

    let item_filter = if items_only {
        " AND id LIKE 'it\\_%' ESCAPE '\\'"
    } else {
        ""
    };
    let mut vec_stmt = conn.prepare(&format!(
        "SELECT id, vec FROM vectors WHERE model_id = ? AND dims = ? AND scope_id IN ({placeholders}){item_filter}"
    ))?;
    let mut vec_rows = vec_stmt.query(params_from_iter(params.clone()))?;
    let first_vec = vec_rows.next()?;

    let has_passages = if !items_only && has_event_passages(conn)? {
        conn.query_row(
            &format!(
                "SELECT EXISTS (SELECT 1 FROM event_passages WHERE model_id = ? AND dims = ? AND scope_id IN ({placeholders}))"
            ),
            params_from_iter(params.clone()),
            |row| row.get::<_, bool>(0),
        )?
    } else {
        false
    };

    if first_vec.is_none() && !has_passages {
        return Ok(Vec::new());
    }

    let mut vectors = embed_before(embedder, text, deadline)?;
    check_batch(&vectors, 1)?;
    let vector = &mut vectors[0];
    validate_vector(vector, dims)?;
    if vector.iter().all(|&value| value == 0.0) {
        // Token-free query text has no direction to compare.
        return Ok(Vec::new());
    }
    normalize(vector, dims)?;

    if !has_passages {
        // Fast path: no passages present for this query; keep direct top-k insertion.
        let mut neighbors: Vec<Neighbor> = Vec::with_capacity(k);
        let mut current = first_vec;
        while let Some(row) = current {
            remaining(Some(deadline))?;
            let id: String = row.get(0)?;
            let blob = row
                .get_ref(1)?
                .as_blob()
                .map_err(|error| EmbedError::Storage(error.to_string()))?;
            if blob.len() % 4 != 0 || blob.len() / 4 != dims {
                return Err(EmbedError::InvalidVector(VectorFault::Malformed(
                    "invalid stored vector length".to_owned(),
                )));
            }
            let similarity = dot(vector, blob)?;
            insert_neighbor(&mut neighbors, id, similarity, k);
            current = vec_rows.next()?;
        }
        return Ok(neighbors);
    }

    // Passage folding path: take max(whole_sim, max_passage_sim) per record ID before top-k.
    let mut best_by_id: HashMap<String, f64> = HashMap::new();
    let mut current_vec = first_vec;
    while let Some(row) = current_vec {
        remaining(Some(deadline))?;
        let id: String = row.get(0)?;
        let blob = row
            .get_ref(1)?
            .as_blob()
            .map_err(|error| EmbedError::Storage(error.to_string()))?;
        if blob.len() % 4 != 0 || blob.len() / 4 != dims {
            return Err(EmbedError::InvalidVector(VectorFault::Malformed(
                "invalid stored vector length".to_owned(),
            )));
        }
        let similarity = dot(vector, blob)?;
        best_by_id
            .entry(id)
            .and_modify(|best| {
                if similarity > *best {
                    *best = similarity;
                }
            })
            .or_insert(similarity);
        current_vec = vec_rows.next()?;
    }

    let mut passage_stmt = conn.prepare(&format!(
        "SELECT parent_id, vec FROM event_passages WHERE model_id = ? AND dims = ? AND scope_id IN ({placeholders})"
    ))?;
    let mut passage_rows = passage_stmt.query(params_from_iter(params))?;
    while let Some(row) = passage_rows.next()? {
        remaining(Some(deadline))?;
        let parent_id: String = row.get(0)?;
        let blob = row
            .get_ref(1)?
            .as_blob()
            .map_err(|error| EmbedError::Storage(error.to_string()))?;
        if blob.len() % 4 != 0 || blob.len() / 4 != dims {
            return Err(EmbedError::InvalidVector(VectorFault::Malformed(
                "invalid stored passage vector length".to_owned(),
            )));
        }
        let similarity = dot(vector, blob)?;
        best_by_id
            .entry(parent_id)
            .and_modify(|best| {
                if similarity > *best {
                    *best = similarity;
                }
            })
            .or_insert(similarity);
    }

    let mut neighbors: Vec<Neighbor> = Vec::with_capacity(k);
    for (id, similarity) in best_by_id {
        remaining(Some(deadline))?;
        insert_neighbor(&mut neighbors, id, similarity, k);
    }
    Ok(neighbors)
}

fn insert_neighbor(neighbors: &mut Vec<Neighbor>, id: String, similarity: f64, k: usize) {
    let position = neighbors.partition_point(|other| {
        other.similarity > similarity || (other.similarity == similarity && other.id < id)
    });
    if position < k {
        if neighbors.len() == k {
            neighbors.pop();
        }
        neighbors.insert(position, Neighbor { id, similarity });
    }
}

/// Embed one sync page, returning a normalized vector or `None` (not embeddable) per text.
///
/// A page-level `Unembeddable` or `InvalidVector` error, or a non-finite coordinate in the batch,
/// falls back to embedding each text alone. Per text, an `Unembeddable` error, a non-finite
/// vector, or an all-zero vector means not embeddable. A wrong vector count or dimension and
/// any other error (HTTP failure, timeout, unavailable model) fail the page for a retry.
fn embed_page(
    embedder: &dyn Embedder,
    texts: &[&str],
    deadline: Instant,
) -> Result<Vec<Option<Vec<f32>>>, EmbedError> {
    if texts.is_empty() {
        return Ok(Vec::new());
    }
    let dims = embedder.dims();
    match embedder.embed(texts, Some(deadline)) {
        Ok(vectors) => {
            check_batch(&vectors, texts.len())?;
            check_dims(&vectors, dims)?;
            if vectors.iter().flatten().all(|value| value.is_finite()) {
                return vectors
                    .into_iter()
                    .map(|vector| embeddable(vector, dims))
                    .collect();
            }
        }
        Err(EmbedError::Unembeddable(_) | EmbedError::InvalidVector(_)) => (),
        Err(error) => return Err(error),
    }
    texts
        .iter()
        .map(|&text| match embedder.embed(&[text], Some(deadline)) {
            Ok(vectors) => {
                check_batch(&vectors, 1)?;
                check_dims(&vectors, dims)?;
                vectors
                    .into_iter()
                    .next()
                    .filter(|vector| vector.iter().all(|value| value.is_finite()))
                    .map_or(Ok(None), |vector| embeddable(vector, dims))
            }
            // Deterministic for this one record: it gets no vector and the page advances.
            Err(
                EmbedError::Unembeddable(_)
                | EmbedError::InvalidVector(VectorFault::NonFinite | VectorFault::ZeroNorm),
            ) => Ok(None),
            Err(error) => Err(error),
        })
        .collect()
}

fn check_dims(vectors: &[Vec<f32>], dims: usize) -> Result<(), EmbedError> {
    if let Some(vector) = vectors.iter().find(|vector| vector.len() != dims) {
        return Err(EmbedError::InvalidVector(VectorFault::Dims {
            expected: dims,
            actual: vector.len(),
        }));
    }
    Ok(())
}

/// Normalize a finite vector of the right size; an all-zero vector has no direction.
fn embeddable(mut vector: Vec<f32>, dims: usize) -> Result<Option<Vec<f32>>, EmbedError> {
    if vector.iter().all(|&value| value == 0.0) {
        return Ok(None);
    }
    normalize(&mut vector, dims)?;
    Ok(Some(vector))
}

/// Absolute deadline `budget` from now, saturating far in the future instead of overflowing.
fn deadline_after(budget: Duration) -> Instant {
    let start = now();
    start
        .checked_add(budget)
        .or_else(|| start.checked_add(Duration::from_secs(86_400)))
        .unwrap_or(start)
}

/// Embed one query text on a detached worker thread and wait for it until `deadline` at most.
///
/// A late worker is abandoned rather than joined: it delivers into a channel nobody reads and
/// then exits. `HashEmbedder` work is bounded and `OllamaEmbedder` caps its HTTP timeout at the
/// same deadline, so abandoned workers end promptly instead of accumulating.
fn embed_before(
    embedder: Arc<dyn Embedder>,
    text: &str,
    deadline: Instant,
) -> Result<Vec<Vec<f32>>, EmbedError> {
    let wait = remaining(Some(deadline))?.unwrap_or_default();
    let text = text.to_owned();
    let (sender, receiver) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("cz-embed-query".to_owned())
        .spawn(move || {
            let result = embedder.embed(&[text.as_str()], Some(deadline));
            // A send error only means the caller already gave up at its deadline.
            sender.send(result).ok();
        })?;
    match receiver.recv_timeout(wait) {
        Ok(result) => result,
        Err(RecvTimeoutError::Timeout) => Err(EmbedError::Timeout),
        Err(RecvTimeoutError::Disconnected) => Err(EmbedError::InvalidVector(
            VectorFault::Malformed("embedding worker stopped without a result".to_owned()),
        )),
    }
}

/// Validate the index file name and resolve it inside its canonical parent directory.
fn index_file(path: &Path) -> Result<PathBuf, EmbedError> {
    let (parent, name) = index_location(path)?;
    Ok(parent.canonicalize()?.join(name))
}

/// Split an index path into its parent directory and validated file name.
fn index_location(path: &Path) -> Result<(&Path, &str), EmbedError> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| is_index_file_name(name))
        .ok_or_else(|| {
            EmbedError::Config("expected a path to vectors.db or vectors-<12 hex>.db".to_owned())
        })?;
    // SQLite NOFOLLOW also rejects symlinked parent directories (for example /tmp on macOS).
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok((parent, name))
}

fn is_index_file_name(name: &str) -> bool {
    name == "vectors.db"
        || name
            .strip_prefix("vectors-")
            .and_then(|rest| rest.strip_suffix(".db"))
            .is_some_and(|hex| {
                hex.len() == 12 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
}

/// The store an index is built from.
#[derive(Clone, Debug, PartialEq, Eq)]
struct StoreId {
    /// Canonical path of the store file, as bytes.
    path: Vec<u8>,
    /// `<device>:<inode>` of the store file on Unix, so a store recreated at the same path is
    /// usually told apart without a Kernel read. Inode reuse can hide a recreation from this
    /// check; sync's watermark check then still catches a smaller store.
    file: Option<String>,
}

fn store_identity<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
) -> Result<StoreId, EmbedError> {
    let path = kernel.config().db_path.canonicalize()?;
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::MetadataExt;
        let metadata = path.metadata()?;
        Ok(StoreId {
            path: path.as_os_str().as_bytes().to_vec(),
            file: Some(format!("{}:{}", metadata.dev(), metadata.ino())),
        })
    }
    #[cfg(not(unix))]
    {
        Ok(StoreId {
            path: path.to_string_lossy().into_owned().into_bytes(),
            file: None,
        })
    }
}

/// Fail with `StoreMismatch` unless the index is bound to `store`, or is unbound and still empty
/// (a fresh or v1 index). Returns the watermark.
fn check_binding(conn: &Connection, store: &StoreId) -> Result<u64, EmbedError> {
    let (binding, last_seq, has_vectors): (Option<StoreId>, i64, bool) = conn.query_row(
        "SELECT s.store_path, s.store_file, coalesce(s.last_seq, 0), EXISTS (SELECT 1 FROM vectors)
         FROM (SELECT 1 AS id) LEFT JOIN sync_state AS s USING (id)",
        [],
        |row| {
            let binding = row
                .get::<_, Option<Vec<u8>>>(0)?
                .map(|path| -> rusqlite::Result<StoreId> {
                    Ok(StoreId {
                        path,
                        file: row.get(1)?,
                    })
                })
                .transpose()?;
            Ok((binding, row.get(2)?, row.get(3)?))
        },
    )?;
    let last_seq: u64 = from_sql_int(last_seq)?;
    match binding {
        Some(binding) if binding == *store => Ok(last_seq),
        None if last_seq == 0 && !has_vectors => Ok(last_seq),
        _ => Err(EmbedError::StoreMismatch),
    }
}

/// [`check_binding`], plus the watermark must not exceed the store's latest change-log sequence.
///
/// `change_log.seq` is `AUTOINCREMENT` and never deleted, so a store at the same path whose log
/// is shorter than the watermark is a recreated one. A recreated store that already outgrew the
/// old watermark and reuses the old inode is not detected.
fn check_store<C: Clock, F: WorkspaceFs, E: Entropy>(
    conn: &Connection,
    kernel: &Kernel<C, F, E>,
    store: &StoreId,
) -> Result<(), EmbedError> {
    let last_seq = check_binding(conn, store)?;
    if last_seq > kernel.latest_change_seq()? {
        return Err(EmbedError::StoreMismatch);
    }
    Ok(())
}

/// Fail with `ModelMismatch` when the index cursor was initialized with another model or dimension.
fn check_model(conn: &Connection, embedder: &dyn Embedder) -> Result<(), EmbedError> {
    let status = read_status(conn)?;
    match status.model_id {
        Some(model_id)
            if model_id != embedder.model_id() || status.dims != Some(embedder.dims()) =>
        {
            Err(EmbedError::ModelMismatch)
        }
        _ => Ok(()),
    }
}

#[allow(clippy::disallowed_methods)]
fn wal_has_bytes(db_path: &Path) -> bool {
    let mut wal = db_path.as_os_str().to_os_string();
    wal.push("-wal");
    std::fs::metadata(wal).is_ok_and(|meta| meta.len() > 0)
}

/// Move every WAL frame into the database file and truncate the WAL to zero bytes.
///
/// Waits up to [`CHECKPOINT_WAIT`] for concurrent readers (queries hold a read transaction for at
/// most their 12 ms budget), then fails rather than leave the deleted bytes in the WAL silently.
fn checkpoint_truncate(conn: &Connection) -> Result<(), EmbedError> {
    conn.busy_timeout(CHECKPOINT_WAIT)?;
    let busy = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
        row.get::<_, i64>(0)
    });
    conn.busy_timeout(Duration::ZERO)?;
    if busy? != 0 {
        return Err(EmbedError::Storage(
            "wal_checkpoint(TRUNCATE) blocked by an active vector reader; retry".to_owned(),
        ));
    }
    Ok(())
}

fn read_binding(conn: &Connection) -> Result<(Option<Vec<u8>>, Option<String>), EmbedError> {
    Ok(conn.query_row(
        "SELECT s.store_path, s.store_file FROM (SELECT 1 AS id) LEFT JOIN sync_state AS s USING (id)",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?)
}

fn dot(vector: &[f32], blob: &[u8]) -> Result<f64, EmbedError> {
    let mut sum = 0.0;
    for (&value, &bytes) in vector.iter().zip(blob.as_chunks::<4>().0) {
        let stored = f32::from_le_bytes(bytes);
        sum += f64::from(value) * f64::from(stored);
    }
    if !sum.is_finite() {
        return Err(EmbedError::InvalidVector(VectorFault::Malformed(
            "non-finite stored vector".to_owned(),
        )));
    }
    Ok(sum.clamp(0.0, 1.0))
}

fn read_status(conn: &Connection) -> Result<EmbedStatus, EmbedError> {
    // Fetch count and cursor in one snapshot, including before the model is initialized.
    let (vector_count, last_seq, model_id, dims): (i64, Option<i64>, Option<String>, Option<i64>) =
        conn.query_row(
            "SELECT (SELECT count(*) FROM vectors), s.last_seq, s.model_id, s.dims
             FROM (SELECT 1 AS id) LEFT JOIN sync_state AS s USING (id)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;
    Ok(EmbedStatus {
        vector_count: from_sql_int(vector_count)?,
        last_seq: from_sql_int(last_seq.unwrap_or(0))?,
        model_id,
        dims: dims.map(from_sql_int).transpose()?,
        pending: None,
    })
}

/// Convert a count or size for SQLite, failing instead of wrapping.
fn sql_int<T: TryInto<i64>>(value: T) -> Result<i64, EmbedError> {
    value
        .try_into()
        .map_err(|_| EmbedError::Storage("integer out of SQLite range".to_owned()))
}

/// Convert a SQLite integer to a count or size, failing on negative or oversized values.
fn from_sql_int<T: TryFrom<i64>>(value: i64) -> Result<T, EmbedError> {
    T::try_from(value).map_err(|_| EmbedError::Storage(format!("invalid stored integer {value}")))
}

fn write_cursor(
    conn: &Connection,
    seq: u64,
    model_id: &str,
    dims: usize,
    store: &StoreId,
) -> Result<(), EmbedError> {
    conn.execute(
        "INSERT OR REPLACE INTO sync_state (id, last_seq, model_id, dims, store_path, store_file)
         VALUES (1, ?1, ?2, ?3, ?4, ?5)",
        params![
            sql_int(seq)?,
            model_id,
            sql_int(dims)?,
            store.path,
            store.file
        ],
    )?;
    Ok(())
}

// File creation and permissions belong to the Layer 3 sidecar.
#[allow(clippy::disallowed_methods)]
fn prepare_file(path: &Path) -> Result<(), EmbedError> {
    use std::fs::{self, OpenOptions};
    use std::io::ErrorKind;

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            let metadata = fs::symlink_metadata(path)?;
            if !metadata.is_file() {
                return Err(EmbedError::Storage(
                    "expected a regular vector file".to_owned(),
                ));
            }
            OpenOptions::new().read(true).write(true).open(path)?
        }
        Err(error) => return Err(error.into()),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let metadata = file.metadata()?;
        if metadata.nlink() != 1 {
            return Err(EmbedError::Storage(
                "vector file must have one link".to_owned(),
            ));
        }
        if metadata.mode() & 0o7777 != 0o600 {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod reader_tests {
    #![allow(clippy::unwrap_used)]

    use cz_core::KernelConfig;
    use cz_testkit::kernel_fixtures::temp_sim_kernel;

    use super::{VectorIndex, VectorReader};

    #[test]
    fn open_existing_leaves_missing_index_absent() {
        let (dir, _) = temp_sim_kernel(KernelConfig::for_db);
        let path = dir.path().join("vectors.db");
        assert!(VectorReader::open_existing(&path).unwrap().is_none());
        assert!(!path.exists());

        let writer = VectorIndex::open(&path).unwrap();
        assert!(VectorReader::open_existing(&path).unwrap().is_some());
        assert_eq!(writer.status().vector_count, 0);
    }
}
