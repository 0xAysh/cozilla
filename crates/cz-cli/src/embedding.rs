//! Launch configuration for the optional whole-record vector sidecar (SRC-05).

use std::time::Duration;

use cz_core::KernelError;
use cz_embed::{
    DEFAULT_QUERY_BUDGET, EmbedConfig, EmbedError, Embedder, HashEmbedder, OllamaEmbedder,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EmbeddingConfig {
    backend: Backend,
    pub(crate) timeout: Duration,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Backend {
    Hash { model_id: String },
    Ollama { base_url: String, model_id: String },
}

impl EmbeddingConfig {
    pub(crate) fn from_lookup(
        get_env: &impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, KernelError> {
        let backend = get_env("MEM_EMBED_BACKEND");
        let default_model = match backend.as_deref() {
            None | Some("off") => return Ok(None),
            Some("hash") => "hash-256",
            Some("ollama") => "nomic-embed-text",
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
                base_url: get_env("MEM_EMBED_URL")
                    .unwrap_or_else(|| "http://127.0.0.1:11434".to_owned()),
                model_id,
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
        let config = Self { backend, timeout };
        // Validate the loopback URL at launch without contacting the backend.
        config.embedder()?;
        Ok(Some(config))
    }

    pub(crate) fn embedder(&self) -> Result<Box<dyn Embedder>, KernelError> {
        match &self.backend {
            Backend::Hash { model_id } => HashEmbedder::with_model_id(model_id.clone(), 256)
                .map(|embedder| Box::new(embedder) as Box<dyn Embedder>),
            Backend::Ollama { base_url, model_id } => OllamaEmbedder::new(EmbedConfig {
                base_url: base_url.clone(),
                model_id: model_id.clone(),
                dims: 768,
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
        EmbedError::ModelMismatch => KernelError::Conflict(error.to_string()),
        EmbedError::Timeout => KernelError::QueryTimeout(error.to_string()),
        _ => KernelError::Storage(error.to_string()),
    }
}
