//! Whole-record vector sidecar. Returned IDs require Kernel visibility revalidation.

mod embedder;
mod index;
mod ollama;

pub use embedder::{Embedder, HashEmbedder};
pub use index::{
    DEFAULT_QUERY_BUDGET, DEFAULT_QUERY_K, DegradeReason, EmbedStatus, Neighbor, QueryOutcome,
    SyncReport, VectorIndex,
};

pub use ollama::{EmbedConfig, OllamaEmbedder};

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
    #[error(transparent)]
    Kernel(#[from] KernelError),
    #[error("invalid embedding: {0}")]
    InvalidVector(String),
    #[error("embedding deadline exceeded")]
    Timeout,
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
