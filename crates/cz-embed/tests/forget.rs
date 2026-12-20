#![allow(clippy::unwrap_used, clippy::disallowed_methods)]
//! Immediate vector deletion after a Kernel forget, and WAL scrubbing (SRC-05, US-09, STO-09).
//!
//! Kept apart from `index.rs` so these tests do not load the CPU while its 12 ms budget tests run.

use std::path::Path;

use cz_core::{ForgetMode, KernelConfig, TombstoneTarget};
use cz_embed::{EmbedError, HashEmbedder, VectorIndex, VectorReader};
use cz_testkit::kernel_fixtures::{
    approval, chain, ctx, ensure_scope, item_request, temp_sim_kernel,
};

fn wal_len(path: &Path) -> u64 {
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    std::fs::metadata(wal).map_or(0, |metadata| metadata.len())
}

#[test]
fn forget_deletes_the_vector_at_once_and_purge_scrubs_the_wal() {
    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:ledger", None);
    let context = ctx(Some("session:ledger"), chain(scope.as_str(), &[]));
    let [hidden, purged] = ["Hidden fact", "Purged fact"].map(|title| {
        kernel
            .save_item(item_request(&context, scope.as_str(), title))
            .unwrap()
            .item
            .id
    });
    let path = dir.path().join("vectors.db");
    let mut index = VectorIndex::open(&path).unwrap();
    let embedder = HashEmbedder::default();
    assert_eq!(index.sync(&kernel, &embedder, 500).unwrap().upserted, 2);
    let watermark = index.status().last_seq;
    // An idle second connection keeps SQLite from removing the WAL when the writer closes.
    let _reader = VectorReader::open_existing(&path).unwrap().unwrap();

    for (id, mode) in [(&hidden, ForgetMode::Hide), (&purged, ForgetMode::Purge)] {
        kernel
            .forget(
                TombstoneTarget::Item(id.clone()),
                mode,
                "obsolete",
                approval(),
            )
            .unwrap();
        assert!(index.forget(&kernel, id.as_str(), mode).unwrap());
        // A repeat (or the next sync) deletes nothing more.
        assert!(!index.forget(&kernel, id.as_str(), mode).unwrap());
        let status = index.status_with_kernel(&kernel).unwrap();
        assert_eq!(status.last_seq, watermark, "the watermark is untouched");
        if mode == ForgetMode::Hide {
            assert_eq!(status.vector_count, 1);
            assert!(wal_len(&path) > 0, "hide needs no checkpoint");
        } else {
            assert_eq!(status.vector_count, 0);
            assert_eq!(wal_len(&path), 0, "purge truncates the WAL");
        }
    }

    // The next sync re-applies both deletions idempotently and advances the watermark.
    let report = index.sync(&kernel, &embedder, 500).unwrap();
    assert_eq!((report.deleted, report.upserted), (0, 1), "{report:?}");
    assert_eq!(index.status().vector_count, 1, "only the purge audit Event");
}

#[test]
fn sync_truncates_the_wal_after_a_page_that_deleted_vectors() {
    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:ledger", None);
    let context = ctx(Some("session:ledger"), chain(scope.as_str(), &[]));
    let id = kernel
        .save_item(item_request(&context, scope.as_str(), "Hidden fact"))
        .unwrap()
        .item
        .id;
    let path = dir.path().join("vectors.db");
    let mut index = VectorIndex::open(&path).unwrap();
    let embedder = HashEmbedder::default();
    index.sync(&kernel, &embedder, 500).unwrap();
    let _reader = VectorReader::open_existing(&path).unwrap().unwrap();
    assert!(wal_len(&path) > 0);

    kernel
        .forget(
            TombstoneTarget::Item(id),
            ForgetMode::Hide,
            "obsolete",
            approval(),
        )
        .unwrap();
    assert_eq!(index.sync(&kernel, &embedder, 500).unwrap().deleted, 1);
    assert_eq!(wal_len(&path), 0);
}

#[test]
fn forget_refuses_an_index_bound_to_another_store() {
    let (dir, first) = temp_sim_kernel(KernelConfig::for_db);
    let (_other, second) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&first, "repo:ledger", None);
    let context = ctx(Some("session:ledger"), chain(scope.as_str(), &[]));
    let id = first
        .save_item(item_request(&context, scope.as_str(), "Fact"))
        .unwrap()
        .item
        .id;
    let mut index = VectorIndex::open(dir.path().join("vectors.db")).unwrap();
    index.sync(&first, &HashEmbedder::default(), 500).unwrap();

    let error = index
        .forget(&second, id.as_str(), ForgetMode::Hide)
        .unwrap_err();
    assert!(matches!(error, EmbedError::StoreMismatch), "{error:?}");
    assert_eq!(index.status_with_kernel(&first).unwrap().vector_count, 1);
}
