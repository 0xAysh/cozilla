//! Launch configuration for the optional whole-record vector sidecar (SRC-05).

use std::time::Duration;

use cz_core::KernelError;
use cz_embed::{
    DEFAULT_QUERY_BUDGET, DEFAULT_SYNC_TIMEOUT, EmbedError, Embedder, HASH_DIMS, HASH_MODEL_ID,
    HashEmbedder, OllamaConfig, OllamaEmbedder,
};

/// Default Ollama model.
const DEFAULT_OLLAMA_MODEL: &str = "nomic-embed-text";
/// Default Ollama server, on loopback.
const DEFAULT_OLLAMA_URL: &str = "http://127.0.0.1:11434";
/// Default Ollama dimensions, matching [`DEFAULT_OLLAMA_MODEL`].
const DEFAULT_OLLAMA_DIMS: usize = 768;
/// Largest accepted `MEM_EMBED_DIMS`.
const MAX_OLLAMA_DIMS: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EmbeddingConfig {
    backend: Backend,
    pub(crate) timeout: Duration,
    /// Deadline for embedding one `mem embed sync` / `rebuild` page.
    pub(crate) sync_timeout: Duration,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Backend {
    Hash {
        model_id: String,
    },
    Ollama {
        base_url: String,
        model_id: String,
        dims: usize,
    },
}

impl EmbeddingConfig {
    pub(crate) fn from_lookup(
        get_env: &impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, KernelError> {
        let backend = get_env("MEM_EMBED_BACKEND");
        let default_model = match backend.as_deref() {
            None | Some("off") => return Ok(None),
            Some("hash") => HASH_MODEL_ID,
            Some("ollama") => DEFAULT_OLLAMA_MODEL,
            Some(_) => {
                return Err(KernelError::InvalidInput(
                    "MEM_EMBED_BACKEND must be off, hash, or ollama".to_owned(),
                ));
            }
        };
        let model_id = get_env("MEM_EMBED_MODEL").unwrap_or_else(|| default_model.to_owned());
        if model_id.trim().is_empty() || model_id.chars().any(char::is_control) {
            return Err(KernelError::InvalidInput(
                "MEM_EMBED_MODEL must be a nonempty model ID".to_owned(),
            ));
        }
        let backend = if backend.as_deref() == Some("hash") {
            Backend::Hash { model_id }
        } else {
            Backend::Ollama {
                base_url: get_env("MEM_EMBED_URL").unwrap_or_else(|| DEFAULT_OLLAMA_URL.to_owned()),
                model_id,
                dims: get_env("MEM_EMBED_DIMS")
                    .map(|raw| {
                        raw.parse::<usize>()
                            .ok()
                            .filter(|dims| (1..=MAX_OLLAMA_DIMS).contains(dims))
                            .ok_or_else(|| {
                                KernelError::InvalidInput(format!(
                                    "MEM_EMBED_DIMS must be an integer in 1..={MAX_OLLAMA_DIMS}"
                                ))
                            })
                    })
                    .transpose()?
                    .unwrap_or(DEFAULT_OLLAMA_DIMS),
            }
        };
        let timeout = get_env("MEM_EMBED_TIMEOUT_MS")
            .map(|raw| {
                raw.parse::<u64>()
                    .map(|ms| {
                        Duration::from_millis(ms)
                            .clamp(Duration::from_millis(1), DEFAULT_QUERY_BUDGET)
                    })
                    .map_err(|_| {
                        KernelError::InvalidInput(
                            "MEM_EMBED_TIMEOUT_MS must be an unsigned integer".to_owned(),
                        )
                    })
            })
            .transpose()?
            .unwrap_or(DEFAULT_QUERY_BUDGET);
        let sync_timeout = get_env("MEM_EMBED_SYNC_TIMEOUT_MS")
            .map(|raw| {
                raw.parse::<u64>()
                    .ok()
                    .filter(|&ms| ms > 0)
                    .map(Duration::from_millis)
                    .ok_or_else(|| {
                        KernelError::InvalidInput(
                            "MEM_EMBED_SYNC_TIMEOUT_MS must be a positive integer".to_owned(),
                        )
                    })
            })
            .transpose()?
            .unwrap_or(DEFAULT_SYNC_TIMEOUT);
        let config = Self {
            backend,
            timeout,
            sync_timeout,
        };
        // Validate the loopback URL at launch without contacting the backend.
        config.embedder()?;
        Ok(Some(config))
    }

    pub(crate) fn embedder(&self) -> Result<Box<dyn Embedder>, KernelError> {
        match &self.backend {
            Backend::Hash { model_id } => HashEmbedder::with_model_id(model_id.clone(), HASH_DIMS)
                .map(|embedder| Box::new(embedder) as Box<dyn Embedder>),
            Backend::Ollama {
                base_url,
                model_id,
                dims,
            } => OllamaEmbedder::new(OllamaConfig {
                base_url: base_url.clone(),
                model_id: model_id.clone(),
                dims: *dims,
            })
            .map(|embedder| Box::new(embedder) as Box<dyn Embedder>),
        }
        .map_err(embed_error)
    }
}

pub(crate) fn embed_error(error: EmbedError) -> KernelError {
    match error {
        EmbedError::Kernel(error) => error,
        EmbedError::Config(_) => KernelError::InvalidInput(error.to_string()),
        EmbedError::ModelMismatch | EmbedError::StoreMismatch => {
            KernelError::Conflict(error.to_string())
        }
        // Vectors of the wrong size or shape come from the configured model, not from storage.
        EmbedError::InvalidVector(_) => KernelError::InvalidInput(format!(
            "{error}; check that MEM_EMBED_MODEL produces MEM_EMBED_DIMS-dimensional vectors"
        )),
        EmbedError::Timeout => KernelError::QueryTimeout(error.to_string()),
        _ => KernelError::Storage(error.to_string()),
    }
}
