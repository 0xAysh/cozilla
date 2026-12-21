//! Local vector and cross-encoder reranker sidecar. Returned IDs require Kernel visibility revalidation.

#![deny(missing_docs)]

mod embedder;
mod http;
mod index;
mod ollama;
mod passage;
mod quantized;
mod quantized_codec;
mod rerank;
mod semantic_query;

pub use embedder::{
    Embedder, HASH_DIMS, HASH_MAX_INPUT_BYTES, HASH_MAX_TOKEN_CHARS, HASH_MODEL_ID, HashEmbedder,
};
pub use index::{
    DEFAULT_QUERY_BUDGET, DEFAULT_QUERY_K, DEFAULT_SYNC_TIMEOUT, DegradeReason, EmbedStatus,
    MAX_QUERY_BUDGET, Neighbor, QueryOutcome, SyncReport, VectorIndex, VectorReader,
};
pub use ollama::{
    DEFAULT_8K_OLLAMA_DIMS, DEFAULT_8K_OLLAMA_MODEL, ModelProfile, OllamaConfig, OllamaEmbedder,
    RECOMMENDED_8K_PROFILES,
};
pub use passage::{
    DEFAULT_MAX_PASSAGES, DEFAULT_PASSAGE_CHUNK_BYTES, DEFAULT_PASSAGE_OVERLAP_BYTES,
    DEFAULT_PASSAGE_THRESHOLD_BYTES, MAX_ALLOWED_PASSAGES, PassageConfig, split_passages,
};
pub use quantized::{QuantizationMode, QuantizedScanCache, f16_bits_to_f32, f32_to_f16_bits};
pub use rerank::{
    DEFAULT_RERANK_MODEL, DEFAULT_RERANK_TIMEOUT, EmbedReranker, HttpReranker, HttpRerankerConfig,
    LexicalReranker, MAX_RERANK_CANDIDATES, MAX_RERANK_TIMEOUT, Reranker,
};
pub use semantic_query::{
    DEFAULT_SIMILAR_ACTIVE_LIMIT, DEFAULT_SIMILAR_ACTIVE_THRESHOLD, SemanticOutcome, SemanticQuery,
    SimilarItemsOutcome,
};

use cz_core::KernelError;
use thiserror::Error;

/// Failure while configuring, updating, or rebuilding the sidecar.
#[derive(Debug, Error)]
pub enum EmbedError {
    /// Invalid model ID, dimensions, URL, or index path.
    #[error("invalid embedding configuration: {0}")]
    Config(String),
    /// The vector file could not be opened, read, or written.
    #[error("vector storage error: {0}")]
    Storage(String),
    /// The embedding backend failed transiently (connection, unexpected status).
    #[error("embedding HTTP error: {0}")]
    Http(String),
    /// The index was built with another model ID or dimension; rebuild it.
    #[error("embedding model or dimensions changed, rebuild the vector index")]
    ModelMismatch,
    /// The index was built from another store, or from an earlier store recreated at this path.
    #[error(
        "vector index belongs to a different or recreated store, rebuild the vector index (mem embed rebuild)"
    )]
    StoreMismatch,
    /// A Kernel read failed.
    #[error(transparent)]
    Kernel(#[from] KernelError),
    /// A vector returned by the backend, or stored in the index, is unusable.
    #[error("invalid embedding: {0}")]
    InvalidVector(VectorFault),
    /// The deadline passed before embedding finished.
    #[error("embedding deadline exceeded")]
    Timeout,
    /// The backend deterministically cannot embed this input. Sync stores no vector for it.
    #[error("embedding backend cannot embed this input: {0}")]
    Unembeddable(String),
}

/// What is wrong with a vector.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum VectorFault {
    /// The backend returned another number of vectors than inputs.
    #[error("expected {expected} vectors, got {actual}")]
    Count {
        /// Inputs sent.
        expected: usize,
        /// Vectors returned.
        actual: usize,
    },
    /// A vector does not have the configured number of coordinates (a configuration error).
    #[error("expected {expected} coordinates per vector, got {actual}")]
    Dims {
        /// Configured dimensions.
        expected: usize,
        /// Coordinates in the offending vector.
        actual: usize,
    },
    /// A coordinate is NaN or infinite, including a number outside the `f32` range.
    #[error("non-finite coordinate")]
    NonFinite,
    /// Every coordinate is zero, so the vector has no direction.
    #[error("zero norm")]
    ZeroNorm,
    /// The response or stored bytes could not be read as vectors.
    #[error("{0}")]
    Malformed(String),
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
