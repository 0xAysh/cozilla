#![allow(clippy::unwrap_used, clippy::disallowed_methods)]
//! Observable degradation of the launch-bound `SemanticQuery` (SRC-05).
//!
//! Kept apart from `index.rs` so these tests do not load the CPU while its 12 ms budget tests run.

use std::time::Duration;

use cz_core::KernelConfig;
use cz_embed::{DegradeReason, HashEmbedder, SemanticQuery, VectorIndex};
use cz_testkit::kernel_fixtures::{chain, ctx, ensure_scope, item_request, temp_sim_kernel};

fn query(path: std::path::PathBuf, model_id: &str, dims: usize) -> SemanticQuery {
    let embedder = HashEmbedder::with_model_id(model_id.to_owned(), dims).unwrap();
    SemanticQuery::new(path, Box::new(embedder), Duration::from_millis(12))
}

#[test]
fn semantic_query_reports_why_it_returned_no_candidates() {
    let (dir, kernel) = temp_sim_kernel(KernelConfig::for_db);
    let scope = ensure_scope(&kernel, "repo:ledger", None);
    let context = ctx(None, chain(scope.as_str(), &[]));
    kernel
        .save_item(item_request(&context, scope.as_str(), "Retry cap"))
        .unwrap();
    let path = dir.path().join("vectors.db");
    let request = chain(scope.as_str(), &[]);

    // Never synced: not worth a warning.
    let missing = query(path.clone(), "hash-a", 256).candidates(&kernel, &context, &request, "x");
    assert_eq!(missing.degraded, Some(DegradeReason::MissingIndex));
    assert_eq!(missing.warning(), None);
    assert!(!path.exists(), "a query must leave an absent index absent");

    let mut index = VectorIndex::open(&path).unwrap();
    let embedder = HashEmbedder::with_model_id("hash-a".to_owned(), 256).unwrap();
    assert_eq!(index.sync(&kernel, &embedder, 500).unwrap().upserted, 1);
    drop(index);

    for (model_id, dims) in [("hash-b", 256), ("hash-a", 128)] {
        let mismatch =
            query(path.clone(), model_id, dims).candidates(&kernel, &context, &request, "Retry");
        assert!(mismatch.candidates.is_empty());
        assert_eq!(mismatch.degraded, Some(DegradeReason::ModelMismatch));
        let warning = mismatch.warning().unwrap().to_string();
        assert!(warning.contains("mem embed rebuild"), "{warning}");
    }

    let unrelated =
        query(path.clone(), "hash-a", 256).candidates(&kernel, &context, &request, "@@@");
    assert!(unrelated.candidates.is_empty());
    assert!(
        matches!(
            unrelated.degraded,
            Some(DegradeReason::Empty | DegradeReason::Timeout)
        ),
        "{unrelated:?}"
    );
    assert!(unrelated.degraded == Some(DegradeReason::Timeout) || unrelated.warning().is_none());

    std::fs::write(&path, b"corrupt vector index").unwrap();
    let corrupt = query(path, "hash-a", 256).candidates(&kernel, &context, &request, "Retry");
    assert!(
        matches!(corrupt.warning(), Some(DegradeReason::Error(_))),
        "{corrupt:?}"
    );
}
