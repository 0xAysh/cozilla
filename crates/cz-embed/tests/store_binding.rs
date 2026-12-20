#![allow(clippy::unwrap_used, clippy::disallowed_methods, clippy::panic)]
//! Store binding of the vector index (SRC-05): one index never serves or skips another store.
//!
//! Kept apart from `index.rs` so these tests do not load the CPU while its 12 ms budget tests run.

use std::sync::Arc;
use std::time::{Duration, Instant};

use cz_core::{AuthorId, ChannelName, EpochMs, IngestRequest, KernelConfig, ScopeId};
use cz_embed::{DegradeReason, EmbedError, HASH_MODEL_ID, HashEmbedder, QueryOutcome, VectorIndex};
use cz_testkit::kernel_fixtures::{chain, ctx, ensure_scope, item_request, temp_sim_kernel};

fn event(scope: &ScopeId, external_ref: &str) -> IngestRequest {
    IngestRequest {
        scope: scope.clone(),
        parent_scope: None,
        auto_create_scope: false,
        channel: ChannelName::parse("cli").unwrap(),
        event_time: EpochMs(1234),
        author: AuthorId::parse("alice:human").unwrap(),
        session_id: None,
        bound_session_id: None,
        external_ref: Some(external_ref.to_owned()),
        entities: "ledger".to_owned(),
        title: "Retry policy".to_owned(),
        body: "Pool exhaustion under retries".to_owned(),
        raw: "Raw sentinel must stay in the Kernel".to_owned(),
        kind: "turn".to_owned(),
        root_id: None,
        meta: serde_json::json!({}),
    }
}

/// A Sim kernel on its own `store.db` holding one indexed Item. The directory lives while the
/// returned guard does.
fn ledger_kernel_with_item(
    _seed: u64,
) -> (
    impl AsRef<std::path::Path>,
    cz_testkit::kernel_fixtures::SimKernel,
) {
    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:ledger", None);
    let context = ctx(Some("session:ledger"), chain(scope.as_str(), &[]));
    kernel
        .save_item(item_request(&context, scope.as_str(), "Retry cap"))
        .unwrap();
    (dir, kernel)
}

fn retry_query<C: cz_core::Clock, F: cz_core::WorkspaceFs, E: cz_core::Entropy>(
    index: &VectorIndex,
    kernel: &cz_core::Kernel<C, F, E>,
) -> QueryOutcome {
    index.query(
        kernel,
        Arc::new(HashEmbedder::default()),
        "Retry cap",
        &[ScopeId::parse("repo:ledger").unwrap()],
        32,
        Duration::from_secs(10),
    )
}

#[test]
fn index_serves_only_the_store_it_was_built_from_until_rebuilt() {
    let (dir, first) = ledger_kernel_with_item(71);
    let dir = dir.as_ref();
    let (_other_dir, second) = ledger_kernel_with_item(72);
    let path = dir.join("vectors.db");
    let mut index = VectorIndex::open(&path).unwrap();
    let embedder = HashEmbedder::default();
    assert_eq!(index.sync(&first, &embedder, 500).unwrap().upserted, 1);

    // Another store's first changes are never skipped silently: sync refuses until rebuild.
    let error = index.sync(&second, &embedder, 500).unwrap_err();
    assert!(matches!(error, EmbedError::StoreMismatch), "{error:?}");
    assert!(error.to_string().contains("mem embed rebuild"));
    assert_eq!(
        retry_query(&index, &second),
        QueryOutcome::Degraded(DegradeReason::StoreMismatch)
    );
    let mut reader = cz_embed::VectorReader::open_existing(&path)
        .unwrap()
        .unwrap();
    assert_eq!(
        reader.query(
            &second,
            Arc::new(HashEmbedder::default()),
            "Retry cap",
            &[ScopeId::parse("repo:ledger").unwrap()],
            32,
            Instant::now() + Duration::from_secs(10),
        ),
        QueryOutcome::Degraded(DegradeReason::StoreMismatch)
    );
    assert!(matches!(
        retry_query(&index, &first),
        QueryOutcome::Candidates(_)
    ));

    // Rebuild rebinds the index to the other store.
    assert_eq!(index.rebuild(&second, &embedder).unwrap().upserted, 1);
    assert!(matches!(
        retry_query(&index, &second),
        QueryOutcome::Candidates(_)
    ));
    assert_eq!(
        retry_query(&index, &first),
        QueryOutcome::Degraded(DegradeReason::StoreMismatch)
    );
    assert!(matches!(
        index.sync(&first, &embedder, 500),
        Err(EmbedError::StoreMismatch)
    ));
}

#[test]
fn store_recreated_at_the_same_path_is_detected() {
    use cz_testkit::kernel_fixtures::{START_MS, open_sim_kernel};

    let (dir, kernel) = ledger_kernel_with_item(73);
    let dir = dir.as_ref();
    let scope = ScopeId::parse("repo:ledger").unwrap();
    kernel.ingest(vec![event(&scope, "test:old")]).unwrap();
    let store = dir.join("store.db");
    let path = dir.join("vectors.db");
    let mut index = VectorIndex::open(&path).unwrap();
    let embedder = HashEmbedder::default();
    assert_eq!(index.sync(&kernel, &embedder, 500).unwrap().last_seq, 2);
    drop(kernel);

    // Move the old store away (keeping its inode alive) and recreate a smaller one in its place.
    for suffix in ["", "-wal", "-shm"] {
        let from = dir.join(format!("store.db{suffix}"));
        if from.exists() {
            std::fs::rename(&from, dir.join(format!("old.db{suffix}"))).unwrap();
        }
    }
    let recreated = open_sim_kernel(KernelConfig::for_db(store.clone()), START_MS, 74);
    ensure_scope(&recreated, "repo:ledger", None);
    recreated.ingest(vec![event(&scope, "test:new")]).unwrap();
    assert_eq!(
        retry_query(&index, &recreated),
        QueryOutcome::Degraded(DegradeReason::StoreMismatch)
    );
    let error = index.sync(&recreated, &embedder, 500).unwrap_err();
    assert!(matches!(error, EmbedError::StoreMismatch), "{error:?}");
    assert_eq!(index.rebuild(&recreated, &embedder).unwrap().last_seq, 1);
}

#[test]
fn sync_detects_a_shorter_change_log_even_when_the_binding_matches() {
    use cz_testkit::kernel_fixtures::{START_MS, open_sim_kernel};

    let (dir, kernel) = ledger_kernel_with_item(75);
    let dir = dir.as_ref();
    let scope = ScopeId::parse("repo:ledger").unwrap();
    kernel.ingest(vec![event(&scope, "test:old")]).unwrap();
    let store = dir.join("store.db");
    let mut index = VectorIndex::open(dir.join("vectors.db")).unwrap();
    let embedder = HashEmbedder::default();
    assert_eq!(index.sync(&kernel, &embedder, 500).unwrap().last_seq, 2);
    drop(kernel);

    // Delete and recreate in place; the filesystem may or may not reuse the inode.
    for suffix in ["", "-wal", "-shm"] {
        let file = dir.join(format!("store.db{suffix}"));
        if file.exists() {
            std::fs::remove_file(file).unwrap();
        }
    }
    let recreated = open_sim_kernel(KernelConfig::for_db(store.clone()), START_MS, 76);
    ensure_scope(&recreated, "repo:ledger", None);
    recreated.ingest(vec![event(&scope, "test:new")]).unwrap();
    // Simulate inode reuse, so the binding alone cannot tell the stores apart.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::metadata(store.canonicalize().unwrap()).unwrap();
        rusqlite::Connection::open(dir.join("vectors.db"))
            .unwrap()
            .execute(
                "UPDATE sync_state SET store_file = ?1",
                [format!("{}:{}", metadata.dev(), metadata.ino())],
            )
            .unwrap();
    }
    assert!(matches!(
        index.sync(&recreated, &embedder, 500),
        Err(EmbedError::StoreMismatch)
    ));
}

#[test]
fn version_one_index_is_reused_only_while_empty() {
    let (dir, kernel) = ledger_kernel_with_item(77);
    let dir = dir.as_ref();
    let path = dir.join("vectors.db");
    let legacy = |seq: i64, vector: bool| {
        if path.exists() {
            std::fs::remove_file(&path).unwrap();
        }
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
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
             PRAGMA user_version = 1;",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO sync_state VALUES (1, ?1, ?2, 256)",
            rusqlite::params![seq, HASH_MODEL_ID],
        )
        .unwrap();
        if vector {
            conn.execute(
                "INSERT INTO vectors VALUES ('x', 'item', 'repo:ledger', ?1, 256, x'', 0)",
                [HASH_MODEL_ID],
            )
            .unwrap();
        }
    };
    let embedder = HashEmbedder::default();

    legacy(0, false);
    let mut index = VectorIndex::open(&path).unwrap();
    assert_eq!(index.sync(&kernel, &embedder, 500).unwrap().upserted, 1);
    drop(index);

    legacy(1, true);
    let mut index = VectorIndex::open(&path).unwrap();
    assert!(matches!(
        index.sync(&kernel, &embedder, 500),
        Err(EmbedError::StoreMismatch)
    ));
    assert_eq!(index.rebuild(&kernel, &embedder).unwrap().upserted, 1);
}

#[test]
fn per_store_index_file_names_are_accepted_and_others_rejected() {
    let (dir, kernel) = ledger_kernel_with_item(78);
    let dir = dir.as_ref();
    let mut index = VectorIndex::open(dir.join("vectors-0123456789ab.db")).unwrap();
    assert_eq!(
        index
            .sync(&kernel, &HashEmbedder::default(), 500)
            .unwrap()
            .upserted,
        1
    );
    assert!(
        cz_embed::VectorReader::open_existing(dir.join("vectors-0123456789ab.db"))
            .unwrap()
            .is_some()
    );
    for name in [
        "vectors-0123456789AB.db",
        "vectors-0123456789a.db",
        "vectors-0123456789abc.db",
        "vectors.sqlite",
        "store.db",
    ] {
        assert!(
            matches!(
                VectorIndex::open(dir.join(name)),
                Err(EmbedError::Config(_))
            ),
            "{name}"
        );
    }
}

#[test]
fn reader_status_works_while_another_connection_holds_the_write_lock() {
    let (dir, kernel) = ledger_kernel_with_item(79);
    let dir = dir.as_ref();
    let path = dir.join("vectors.db");
    let mut index = VectorIndex::open(&path).unwrap();
    index.sync(&kernel, &HashEmbedder::default(), 500).unwrap();
    let mut holder = rusqlite::Connection::open(&path).unwrap();
    let _lock = holder
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    assert!(VectorIndex::open(&path).is_err());
    let reader = cz_embed::VectorReader::open_existing(&path)
        .unwrap()
        .unwrap();
    let status = reader.status_with_kernel(&kernel).unwrap();
    assert_eq!((status.vector_count, status.pending), (1, Some(0)));
}
