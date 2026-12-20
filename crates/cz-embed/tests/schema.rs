#![allow(clippy::unwrap_used, clippy::disallowed_methods)]
//! Vector file schema versions (SRC-05): v3 drops the write-only `target_kind` and `updated_at`
//! columns in place, keeping vectors, cursor, and store binding.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use cz_core::{KernelConfig, ScopeId};
use cz_embed::{Embedder, HASH_DIMS, HASH_MODEL_ID, HashEmbedder, QueryOutcome, VectorIndex};
use cz_testkit::kernel_fixtures::{chain, ctx, ensure_scope, item_request, temp_sim_kernel};

fn columns(path: &Path) -> (u32, Vec<String>) {
    let conn = rusqlite::Connection::open(path).unwrap();
    let version = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    let mut stmt = conn
        .prepare("SELECT name FROM pragma_table_info('vectors')")
        .unwrap();
    let names = stmt
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    (version, names)
}

const V3_COLUMNS: [&str; 5] = ["id", "scope_id", "model_id", "dims", "vec"];

#[test]
fn new_vector_files_use_schema_v3_without_write_only_columns() {
    let (dir, _kernel) = temp_sim_kernel(KernelConfig::for_db);
    let path = dir.path().join("vectors.db");
    drop(VectorIndex::open(&path).unwrap());
    assert_eq!(columns(&path), (3, V3_COLUMNS.map(str::to_owned).to_vec()));
}

#[cfg(unix)]
#[test]
fn version_two_file_migrates_in_place_and_keeps_serving() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:ledger", None);
    let context = ctx(None, chain(scope.as_str(), &[]));
    let id = kernel
        .save_item(item_request(&context, scope.as_str(), "Retry cap"))
        .unwrap()
        .item
        .id;
    let store = kernel.config().db_path.canonicalize().unwrap();
    let metadata = store.metadata().unwrap();
    let vector = HashEmbedder::default()
        .embed(&["Retry cap"], None)
        .unwrap()
        .remove(0);
    let blob: Vec<u8> = vector
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect();

    // A v2 file as the previous release wrote it, bound to this store, holding one vector.
    let path = dir.path().join("vectors.db");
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
         ALTER TABLE sync_state ADD COLUMN store_path BLOB;
         ALTER TABLE sync_state ADD COLUMN store_file TEXT;
         PRAGMA user_version = 2;",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO sync_state VALUES (1, 1, ?1, ?2, ?3, ?4)",
        rusqlite::params![
            HASH_MODEL_ID,
            i64::try_from(HASH_DIMS).unwrap(),
            store.as_os_str().as_bytes(),
            format!("{}:{}", metadata.dev(), metadata.ino())
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO vectors VALUES (?1, 'item', ?2, ?3, ?4, ?5, 0)",
        rusqlite::params![
            id.as_str(),
            scope.as_str(),
            HASH_MODEL_ID,
            i64::try_from(HASH_DIMS).unwrap(),
            blob
        ],
    )
    .unwrap();
    drop(conn);

    let mut index = VectorIndex::open(&path).unwrap();
    let status = index.status();
    assert_eq!((status.last_seq, status.vector_count), (1, 1));
    let outcome = index.query(
        &kernel,
        Arc::new(HashEmbedder::default()),
        "Retry cap",
        &[ScopeId::parse(scope.as_str()).unwrap()],
        32,
        Duration::from_secs(10),
    );
    let QueryOutcome::Candidates(neighbors) = outcome else {
        unreachable!("{outcome:?}");
    };
    assert_eq!(neighbors[0].id, id.as_str());
    assert_eq!(
        index
            .sync(&kernel, &HashEmbedder::default(), 500)
            .unwrap()
            .entries,
        0
    );
    drop(index);
    assert_eq!(columns(&path), (3, V3_COLUMNS.map(str::to_owned).to_vec()));
}
