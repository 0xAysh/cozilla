use std::time::Instant;

use serde::{Deserialize, Serialize};
use ureq::http::Uri;

use crate::embedder::{check_batch, remaining, validate_model, validate_vector};
use crate::http::{build_loopback_endpoint, post_json};
use crate::{EmbedError, Embedder, VectorFault};

/// Recommended 8K-context default Ollama embedding model (`SRC-05b`).
pub const DEFAULT_8K_OLLAMA_MODEL: &str = "nomic-embed-text-v1.5";
/// Vector dimension for [`DEFAULT_8K_OLLAMA_MODEL`].
pub const DEFAULT_8K_OLLAMA_DIMS: usize = 768;

/// Recommended local 8K+ context embedding model profile metadata (`SRC-05b`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModelProfile {
    /// Model name passed to the embedding backend and stored in `sync_state.model_id`.
    pub model_id: &'static str,
    /// Native output vector dimension.
    pub dims: usize,
    /// Maximum supported context window in tokens.
    pub context_tokens: usize,
}

/// Curated local embedding profiles with at least 8K-token context windows (`SRC-05b`).
pub const RECOMMENDED_8K_PROFILES: &[ModelProfile] = &[
    ModelProfile {
        model_id: DEFAULT_8K_OLLAMA_MODEL,
        dims: DEFAULT_8K_OLLAMA_DIMS,
        context_tokens: 8192,
    },
    ModelProfile {
        model_id: "Qwen3-Embedding-0.6B",
        dims: 1024,
        context_tokens: 32_768,
    },
    ModelProfile {
        model_id: "bge-m3",
        dims: 1024,
        context_tokens: 8192,
    },
];

/// Caller-supplied configuration for the local Ollama adapter.
#[derive(Debug, Clone)]
pub struct OllamaConfig {
    /// Plain HTTP loopback base URL, for example `http://127.0.0.1:11434`.
    pub base_url: String,
    /// Ollama model name, also the index's model ID.
    pub model_id: String,
    /// Dimensions the model produces.
    pub dims: usize,
}

/// Synchronous HTTP adapter that only connects to loopback addresses.
pub struct OllamaEmbedder {
    agent: ureq::Agent,
    endpoint: Uri,
    model_id: String,
    dims: usize,
}

#[derive(Serialize)]
struct Request<'a> {
    model: &'a str,
    input: &'a [&'a str],
}

#[derive(Deserialize)]
struct Response {
    /// Read as `f64` so a coordinate outside the `f32` range becomes a non-finite value for that
    /// one vector instead of failing the whole response.
    embeddings: Vec<Vec<f64>>,
}

impl OllamaEmbedder {
    /// Validate the configuration without contacting the server. Only loopback HTTP URLs are
    /// accepted; proxies and redirects are disabled.
    pub fn new(config: OllamaConfig) -> Result<Self, EmbedError> {
        validate_model(&config.model_id, config.dims)?;
        let (agent, endpoint) = build_loopback_endpoint(&config.base_url, "/api/embed", "Ollama")?;
        Ok(Self {
            agent,
            endpoint,
            model_id: config.model_id,
            dims: config.dims,
        })
    }
}

impl Embedder for OllamaEmbedder {
    fn model_id(&self) -> &str {
        &self.model_id
    }

    fn dims(&self) -> usize {
        self.dims
    }

    fn embed(
        &self,
        texts: &[&str],
        deadline: Option<Instant>,
    ) -> Result<Vec<Vec<f32>>, EmbedError> {
        remaining(deadline)?;
        if texts.is_empty() {
            return Ok(Vec::new());
        }
        // Ollama's batched /api/embed contract: https://github.com/ollama/ollama/blob/main/docs/api.md#generate-embeddings
        // Full texts are sent verbatim without client-side truncation so 8K+ models see the whole input.
        let body = serde_json::to_vec(&Request {
            model: &self.model_id,
            input: texts,
        })
        .map_err(|error| EmbedError::Http(error.to_string()))?;
        // Size the response limit to the requested batch and model. Each float has room for a
        // sign, decimal, exponent and separator, with additional room for Ollama metadata.
        let limit = (texts.len() as u64)
            .saturating_mul(self.dims as u64)
            .saturating_mul(32)
            .saturating_add(64 * 1024);
        let bytes = post_json(
            &self.agent,
            &self.endpoint,
            body,
            limit,
            deadline,
            status_error,
        )?;
        let response: Response = serde_json::from_slice(&bytes).map_err(|error| {
            EmbedError::InvalidVector(VectorFault::Malformed(error.to_string()))
        })?;
        // Narrowing is the intended conversion: out-of-range magnitudes become infinite.
        let embeddings: Vec<Vec<f32>> = response
            .embeddings
            .into_iter()
            .map(|vector| vector.into_iter().map(|value| value as f32).collect())
            .collect();
        check_batch(&embeddings, texts.len())?;
        for vector in &embeddings {
            validate_vector(vector, self.dims)?;
        }
        remaining(deadline)?;
        Ok(embeddings)
    }
}

/// Ollama answers malformed or oversized input with 400, 413, or 422. Those are deterministic for
/// the input, so sync stores no vector for it. Every other status (a missing model is 404) is
/// transient and the page is retried.
fn status_error(status: u16) -> EmbedError {
    match status {
        400 | 413 | 422 => EmbedError::Unembeddable(format!("http status {status}")),
        _ => EmbedError::Http(format!("unexpected status {status}")),
    }
}
