//! Whole-record vector sidecar. Returned IDs require Kernel visibility revalidation.

mod embedder;
mod index;
mod ollama;
mod semantic_query;

pub use embedder::{Embedder, HASH_MAX_INPUT_BYTES, HASH_MAX_TOKEN_CHARS, HashEmbedder};
pub use index::{
    DEFAULT_QUERY_BUDGET, DEFAULT_QUERY_K, DEFAULT_SYNC_TIMEOUT, DegradeReason, EmbedStatus,
    Neighbor, QueryOutcome, SyncReport, VectorIndex, VectorReader,
};

pub use ollama::{EmbedConfig, OllamaEmbedder};
pub use semantic_query::{SemanticOutcome, SemanticQuery};

use cz_core::KernelError;
use thiserror::Error;

/// Failure while configuring, updating, or rebuilding the sidecar.
#[derive(Debug, Error)]
pub enum EmbedError {
    #[error("invalid embedding configuration: {0}")]
    Config(String),
    #[error("vector storage error: {0}")]
    Storage(String),
    #[error("embedding HTTP error: {0}")]
    Http(String),
    #[error("embedding model or dimensions changed, rebuild the vector index")]
    ModelMismatch,
    /// The index was built from another store, or from an earlier store recreated at this path.
    #[error(
        "vector index belongs to a different or recreated store, rebuild the vector index (mem embed rebuild)"
    )]
    StoreMismatch,
    #[error(transparent)]
    Kernel(#[from] KernelError),
    #[error("invalid embedding: {0}")]
    InvalidVector(String),
    #[error("embedding deadline exceeded")]
    Timeout,
    /// The backend deterministically cannot embed this input. Sync stores no vector for it.
    #[error("embedding backend cannot embed this input: {0}")]
    Unembeddable(String),
}

impl From<rusqlite::Error> for EmbedError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Storage(error.to_string())
    }
}

impl From<std::io::Error> for EmbedError {
    fn from(error: std::io::Error) -> Self {
        Self::Storage(error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use cz_core::ExternalCandidate;

    use super::{Neighbor, QueryOutcome};

    #[test]
    fn external_candidates_preserve_similarity_order_with_one_based_rank() {
        let neighbors = vec![
            Neighbor {
                id: "second".to_owned(),
                similarity: 0.9,
            },
            Neighbor {
                id: "first".to_owned(),
                similarity: 0.6,
            },
        ];
        assert_eq!(
            QueryOutcome::Candidates(neighbors).into_external_candidates(),
            vec![
                ExternalCandidate {
                    id: "second".to_owned(),
                    rank: 1,
                    similarity: 0.9
                },
                ExternalCandidate {
                    id: "first".to_owned(),
                    rank: 2,
                    similarity: 0.6
                },
            ]
        );
    }
}
