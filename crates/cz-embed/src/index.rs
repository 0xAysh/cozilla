use std::collections::HashSet;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use cz_core::{
    ChangeOp, ChangeTargetKind, Clock, Entropy, ExternalCandidate, Kernel, ScopeId, WorkspaceFs,
};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params, params_from_iter};

use crate::embedder::{check_batch, normalize, now, remaining, validate_model, validate_vector};
use crate::{EmbedError, Embedder};

pub const DEFAULT_QUERY_BUDGET: Duration = Duration::from_millis(12);
pub const DEFAULT_QUERY_K: usize = 32;
/// Default deadline for embedding one sync page.
pub const DEFAULT_SYNC_TIMEOUT: Duration = Duration::from_secs(30);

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

/// Local, derived index of whole Event and Item vectors.
pub struct VectorIndex {
    conn: Connection,
    status: EmbedStatus,
    sync_timeout: Duration,
}

/// Read-only query handle for an existing index.
pub struct VectorReader {
    conn: Connection,
}

/// Changes committed by this synchronization call.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    pub last_seq: u64,
    pub entries: usize,
    pub upserted: usize,
    pub deleted: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EmbedStatus {
    pub last_seq: u64,
    pub vector_count: u64,
    pub model_id: Option<String>,
    pub dims: Option<usize>,
    pub pending: Option<u64>,
}

#[derive(Debug, PartialEq)]
pub struct Neighbor {
    pub id: String,
    pub similarity: f64,
}

#[derive(Debug, PartialEq)]
pub enum QueryOutcome {
    Candidates(Vec<Neighbor>),
    Degraded(DegradeReason),
}

#[derive(Debug, PartialEq, Eq)]
pub enum DegradeReason {
    Disabled,
    Timeout,
    Empty,
    Error(String),
}

impl VectorIndex {
    /// Open or create a private SQLite WAL index at the given path.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EmbedError> {
        let path = index_parent(path.as_ref())?
            .canonicalize()?
            .join("vectors.db");
        prepare_file(&path)?;
        let mut conn = Connection::open_with_flags(
            path,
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
            0 => tx.execute_batch(SCHEMA)?,
            1 => (),
            _ => {
                return Err(EmbedError::Storage(format!(
                    "unsupported vector schema {version}"
                )));
            }
        }
        let status = read_status(&tx)?;
        tx.commit()?;
        Ok(Self {
            conn,
            status,
            sync_timeout: DEFAULT_SYNC_TIMEOUT,
        })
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
        let mut report = SyncReport::default();
        loop {
            let status = read_status(&self.conn)?;
            if let Some(current_model) = &status.model_id
                && (current_model != model_id || status.dims != Some(dims))
            {
                return Err(EmbedError::ModelMismatch);
            }
            report.last_seq = status.last_seq;
            let limit = (max_entries - report.entries).min(PAGE_SIZE);
            if limit == 0 {
                self.status = status;
                return Ok(report);
            }

            let page = kernel.read_change_log(status.last_seq, limit)?;
            let Some(last) = page.last() else {
                self.status = status;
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
            let texts: Vec<_> = records.iter().map(|record| record.text.as_str()).collect();
            let vectors = embed_page(embedder, &texts, deadline_after(self.sync_timeout))?;
            let mut indexed = records
                .into_iter()
                .zip(vectors)
                .filter_map(|(record, vector)| vector.map(|vector| (record, vector)))
                .peekable();

            // Serialize cursor writes across handles, including rebuilds, only after embedding.
            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let current = read_status(&tx)?;
            if (current.last_seq, &current.model_id, current.dims)
                != (status.last_seq, &status.model_id, status.dims)
            {
                continue;
            }
            for change in changes.into_iter().rev() {
                let record = indexed.next_if(|(record, _)| record.id == change.target_id);
                if let Some((record, vector)) = record {
                    let blob: Vec<u8> = vector
                        .iter()
                        .flat_map(|value| value.to_le_bytes())
                        .collect();
                    let target_kind = match record.target_kind {
                        ChangeTargetKind::Event => "event",
                        ChangeTargetKind::Item => "item",
                    };
                    tx.execute(
                        "INSERT OR REPLACE INTO vectors
                         (id, target_kind, scope_id, model_id, dims, vec, updated_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                        params![
                            record.id,
                            target_kind,
                            record.scope_id.as_str(),
                            model_id,
                            dims as i64,
                            blob,
                            record.updated_at.0
                        ],
                    )?;
                    report.upserted += 1;
                } else {
                    report.deleted +=
                        tx.execute("DELETE FROM vectors WHERE id = ?1", [&change.target_id])?;
                }
            }
            write_cursor(&tx, last.seq, model_id, dims)?;
            let status = read_status(&tx)?;
            tx.commit()?;
            self.status = status;
            report.last_seq = last.seq;
            report.entries += page.len();
            if page.len() < limit || report.entries == max_entries {
                return Ok(report);
            }
        }
    }

    /// Reset the derived index and replay from the beginning with the supplied model.
    pub fn rebuild<C: Clock, F: WorkspaceFs, E: Entropy>(
        &mut self,
        kernel: &Kernel<C, F, E>,
        embedder: &dyn Embedder,
    ) -> Result<SyncReport, EmbedError> {
        validate_model(embedder.model_id(), embedder.dims())?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM vectors", [])?;
        write_cursor(&tx, 0, embedder.model_id(), embedder.dims())?;
        let status = read_status(&tx)?;
        tx.commit()?;
        self.status = status;
        self.sync(kernel, embedder, usize::MAX)
    }

    /// Return ranked candidate IDs within exactly the requested budget.
    ///
    /// The budget is not capped here: production callers enforce the 12 ms cap (CON-13), as
    /// [`crate::SemanticQuery`] does, while offline fixtures may grant more time.
    ///
    /// The query text is embedded on a detached worker thread. When the deadline passes first,
    /// this returns `Degraded(Timeout)` at once and the worker finishes in the background, so
    /// caller-observed latency never depends on the embedder honoring its deadline.
    pub fn query(
        &self,
        embedder: Arc<dyn Embedder>,
        text: &str,
        scope_ids: &[ScopeId],
        k: usize,
        budget: Duration,
    ) -> QueryOutcome {
        query(
            &self.conn,
            embedder,
            text,
            scope_ids,
            k,
            deadline_after(budget),
        )
    }
}

impl VectorReader {
    /// Open an existing regular vector file read-only, without initializing or migrating it.
    pub fn open_existing(path: impl AsRef<Path>) -> Result<Option<Self>, EmbedError> {
        let path = match index_parent(path.as_ref())?.canonicalize() {
            Ok(parent) => parent.join("vectors.db"),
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
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        conn.busy_timeout(Duration::ZERO)?;
        Ok(Some(Self { conn }))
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
    /// Embedding runs on a detached worker thread exactly as in [`VectorIndex::query`].
    pub fn query(
        &mut self,
        embedder: Arc<dyn Embedder>,
        text: &str,
        scope_ids: &[ScopeId],
        k: usize,
        deadline: Instant,
    ) -> QueryOutcome {
        if let Err(error) = self
            .conn
            .progress_handler(1000, Some(move || now() >= deadline))
        {
            return QueryOutcome::Degraded(DegradeReason::Error(error.to_string()));
        }
        query(&self.conn, embedder, text, scope_ids, k, deadline)
    }
}

fn status_with_kernel<C: Clock, F: WorkspaceFs, E: Entropy>(
    conn: &Connection,
    kernel: &Kernel<C, F, E>,
) -> Result<EmbedStatus, EmbedError> {
    let mut status = read_status(conn)?;
    let mut seq = status.last_seq;
    loop {
        let page = kernel.read_change_log(seq, PAGE_SIZE)?;
        if let Some(last) = page.last() {
            seq = last.seq;
        }
        if page.len() < PAGE_SIZE {
            status.pending = Some(seq - status.last_seq);
            return Ok(status);
        }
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

fn query(
    conn: &Connection,
    embedder: Arc<dyn Embedder>,
    text: &str,
    scope_ids: &[ScopeId],
    k: usize,
    deadline: Instant,
) -> QueryOutcome {
    let result = neighbors(conn, embedder, text, scope_ids, k.min(MAX_K), deadline);
    if remaining(Some(deadline)).is_err() {
        return QueryOutcome::Degraded(DegradeReason::Timeout);
    }
    match result {
        Ok(neighbors) if neighbors.is_empty() => QueryOutcome::Degraded(DegradeReason::Empty),
        Ok(neighbors) => QueryOutcome::Candidates(neighbors),
        Err(EmbedError::Timeout) => QueryOutcome::Degraded(DegradeReason::Timeout),
        Err(error) => QueryOutcome::Degraded(DegradeReason::Error(error.to_string())),
    }
}

fn neighbors(
    conn: &Connection,
    embedder: Arc<dyn Embedder>,
    text: &str,
    scope_ids: &[ScopeId],
    k: usize,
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
    let mut stmt = conn.prepare(&format!(
            "SELECT id, vec FROM vectors WHERE model_id = ? AND dims = ? AND scope_id IN ({placeholders})"
        ))?;
    let mut params = vec![
        rusqlite::types::Value::Text(model_id.to_owned()),
        rusqlite::types::Value::Integer(dims as i64),
    ];
    params.extend(
        scope_ids
            .iter()
            .map(|scope| scope.as_str().to_owned().into()),
    );
    let mut rows = stmt.query(params_from_iter(params))?;
    let Some(mut row) = rows.next()? else {
        return Ok(Vec::new());
    };

    let mut vectors = embed_before(embedder, text, deadline)?;
    check_batch(&vectors, 1)?;
    let vector = &mut vectors[0];
    validate_vector(vector, dims)?;
    if vector.iter().all(|&value| value == 0.0) {
        // Token-free query text has no direction to compare.
        return Ok(Vec::new());
    }
    normalize(vector, dims)?;

    let mut neighbors: Vec<Neighbor> = Vec::with_capacity(k);
    loop {
        remaining(Some(deadline))?;
        let id: String = row.get(0)?;
        let blob = row
            .get_ref(1)?
            .as_blob()
            .map_err(|error| EmbedError::Storage(error.to_string()))?;
        if blob.len() % 4 != 0 || blob.len() / 4 != dims {
            return Err(EmbedError::InvalidVector(
                "invalid stored vector length".to_owned(),
            ));
        }
        let similarity = dot(vector, blob)?;
        let position = neighbors.partition_point(|other| {
            other.similarity > similarity || (other.similarity == similarity && other.id < id)
        });
        if position < k {
            if neighbors.len() == k {
                neighbors.pop();
            }
            neighbors.insert(position, Neighbor { id, similarity });
        }
        let Some(next) = rows.next()? else {
            break;
        };
        row = next;
    }
    Ok(neighbors)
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
            Err(EmbedError::Unembeddable(_)) => Ok(None),
            Err(error) => Err(error),
        })
        .collect()
}

fn check_dims(vectors: &[Vec<f32>], dims: usize) -> Result<(), EmbedError> {
    if vectors.iter().any(|vector| vector.len() != dims) {
        return Err(EmbedError::InvalidVector(format!(
            "expected {dims} coordinates per vector"
        )));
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
            "embedding worker stopped without a result".to_owned(),
        )),
    }
}

fn index_parent(path: &Path) -> Result<&Path, EmbedError> {
    if path.file_name().is_none_or(|name| name != "vectors.db") {
        return Err(EmbedError::Config(
            "expected a path to vectors.db".to_owned(),
        ));
    }
    // SQLite NOFOLLOW also rejects symlinked parent directories (for example /tmp on macOS).
    Ok(path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new(".")))
}

fn dot(vector: &[f32], blob: &[u8]) -> Result<f64, EmbedError> {
    let mut sum = 0.0;
    for (&value, &bytes) in vector.iter().zip(blob.as_chunks::<4>().0) {
        let stored = f32::from_le_bytes(bytes);
        sum += f64::from(value) * f64::from(stored);
    }
    if !sum.is_finite() {
        return Err(EmbedError::InvalidVector(
            "non-finite stored vector".to_owned(),
        ));
    }
    Ok(sum.clamp(0.0, 1.0))
}

fn read_status(conn: &Connection) -> Result<EmbedStatus, EmbedError> {
    // Fetch count and cursor in one snapshot, including before the model is initialized.
    Ok(conn.query_row(
        "SELECT (SELECT count(*) FROM vectors), s.last_seq, s.model_id, s.dims
         FROM (SELECT 1 AS id) LEFT JOIN sync_state AS s USING (id)",
        [],
        |row| {
            Ok(EmbedStatus {
                vector_count: row.get::<_, i64>(0)? as u64,
                last_seq: row.get::<_, Option<i64>>(1)?.unwrap_or(0) as u64,
                model_id: row.get(2)?,
                dims: row.get::<_, Option<i64>>(3)?.map(|dims| dims as usize),
                pending: None,
            })
        },
    )?)
}

fn write_cursor(
    conn: &Connection,
    seq: u64,
    model_id: &str,
    dims: usize,
) -> Result<(), EmbedError> {
    conn.execute(
        "INSERT OR REPLACE INTO sync_state (id, last_seq, model_id, dims) VALUES (1, ?1, ?2, ?3)",
        params![seq as i64, model_id, dims as i64],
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
