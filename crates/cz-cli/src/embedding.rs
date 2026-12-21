//! Launch configuration for the optional whole-record vector and reranker sidecar (`SRC-05`, `SRC-05b`, `SRC-08b`).

use std::sync::Arc;
use std::time::Duration;

use cz_core::KernelError;
use cz_embed::{
    DEFAULT_QUERY_BUDGET, DEFAULT_RERANK_MODEL, DEFAULT_RERANK_TIMEOUT, DEFAULT_SYNC_TIMEOUT,
    EmbedError, EmbedReranker, Embedder, HASH_DIMS, HASH_MODEL_ID, HashEmbedder, HttpReranker,
    HttpRerankerConfig, LexicalReranker, MAX_QUERY_BUDGET, MAX_RERANK_TIMEOUT, OllamaConfig,
    OllamaEmbedder, QuantizationMode, Reranker,
};

/// Default Ollama model.
const DEFAULT_OLLAMA_MODEL: &str = "nomic-embed-text";
/// Default Ollama server, on loopback.
const DEFAULT_OLLAMA_URL: &str = "http://127.0.0.1:11434";
/// Default Ollama dimensions, matching [`DEFAULT_OLLAMA_MODEL`].
const DEFAULT_OLLAMA_DIMS: usize = 768;
/// Largest accepted `MEM_EMBED_DIMS`.
const MAX_OLLAMA_DIMS: usize = 4096;
/// Default loopback HTTP reranker base URL.
const DEFAULT_RERANK_URL: &str = "http://127.0.0.1:8080";
/// Default loopback HTTP reranker endpoint path.
const DEFAULT_RERANK_ENDPOINT: &str = "/v1/rerank";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EmbeddingConfig {
    backend: Backend,
    pub(crate) timeout: Duration,
    /// Deadline for embedding one `mem embed sync` / `rebuild` page.
    pub(crate) sync_timeout: Duration,
    /// Enable long-Event passage indexing during `mem embed sync` / `rebuild`.
    pub(crate) passages: bool,
    /// Optional quantized scan mode (`none`, `int8`, `f16`).
    pub(crate) quantization: QuantizationMode,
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

/// Optional launch configuration for the local cross-encoder reranker (`SRC-08b`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RerankConfig {
    backend: RerankBackend,
    pub(crate) timeout: Duration,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RerankBackend {
    Lexical,
    Http {
        base_url: String,
        model_id: String,
        endpoint_path: String,
        normalize_logits: bool,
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
        let timeout = parse_clamped_timeout(
            get_env("MEM_EMBED_TIMEOUT_MS"),
            "MEM_EMBED_TIMEOUT_MS",
            DEFAULT_QUERY_BUDGET,
            MAX_QUERY_BUDGET,
        )?;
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
        let passages =
            parse_opt_bool(get_env("MEM_EMBED_PASSAGES"), "MEM_EMBED_PASSAGES")?.unwrap_or(false);
        let quantization = parse_quantization(get_env("MEM_EMBED_QUANTIZE"))?;
        let config = Self {
            backend,
            timeout,
            sync_timeout,
            passages,
            quantization,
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

impl RerankConfig {
    pub(crate) fn from_lookup(
        get_env: &impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, KernelError> {
        let backend_raw = get_env("MEM_RERANK_BACKEND");
        let is_http = match backend_raw.as_deref().map(str::trim) {
            None | Some("") | Some("off") => return Ok(None),
            Some("lexical") => false,
            Some("http") => true,
            Some(_) => {
                return Err(KernelError::InvalidInput(
                    "MEM_RERANK_BACKEND must be off, lexical, or http".to_owned(),
                ));
            }
        };
        let model_id =
            get_env("MEM_RERANK_MODEL").unwrap_or_else(|| DEFAULT_RERANK_MODEL.to_owned());
        if model_id.trim().is_empty() || model_id.chars().any(char::is_control) {
            return Err(KernelError::InvalidInput(
                "MEM_RERANK_MODEL must be a nonempty model ID".to_owned(),
            ));
        }
        let backend = if is_http {
            let base_url =
                get_env("MEM_RERANK_URL").unwrap_or_else(|| DEFAULT_RERANK_URL.to_owned());
            let endpoint_path = get_env("MEM_RERANK_ENDPOINT")
                .unwrap_or_else(|| DEFAULT_RERANK_ENDPOINT.to_owned());
            let normalize_logits = parse_opt_bool(
                get_env("MEM_RERANK_NORMALIZE_LOGITS"),
                "MEM_RERANK_NORMALIZE_LOGITS",
            )?
            .unwrap_or(false);
            RerankBackend::Http {
                base_url,
                model_id,
                endpoint_path,
                normalize_logits,
            }
        } else {
            RerankBackend::Lexical
        };
        let timeout = parse_clamped_timeout(
            get_env("MEM_RERANK_TIMEOUT_MS"),
            "MEM_RERANK_TIMEOUT_MS",
            DEFAULT_RERANK_TIMEOUT,
            MAX_RERANK_TIMEOUT,
        )?;
        let config = Self { backend, timeout };
        // Validate loopback URL at launch without contacting the reranker service.
        config.reranker()?;
        Ok(Some(config))
    }

    pub(crate) fn backend_name(&self) -> &'static str {
        match self.backend {
            RerankBackend::Lexical => "lexical",
            RerankBackend::Http { .. } => "http",
        }
    }

    pub(crate) fn model_id(&self) -> &str {
        match &self.backend {
            RerankBackend::Lexical => "lexical-overlap-v1",
            RerankBackend::Http { model_id, .. } => model_id.as_str(),
        }
    }

    pub(crate) fn reranker(&self) -> Result<Arc<EmbedReranker>, KernelError> {
        let inner: Arc<dyn Reranker> = match &self.backend {
            RerankBackend::Lexical => Arc::new(LexicalReranker),
            RerankBackend::Http {
                base_url,
                model_id,
                endpoint_path,
                normalize_logits,
            } => Arc::new(
                HttpReranker::new(HttpRerankerConfig {
                    base_url: base_url.clone(),
                    model_id: model_id.clone(),
                    endpoint_path: endpoint_path.clone(),
                    normalize_logits: *normalize_logits,
                })
                .map_err(embed_error)?,
            ),
        };
        Ok(Arc::new(EmbedReranker::new(inner, self.timeout)))
    }
}

fn parse_clamped_timeout(
    raw: Option<String>,
    env_name: &str,
    default: Duration,
    max: Duration,
) -> Result<Duration, KernelError> {
    raw.map(|value| {
        value
            .parse::<u64>()
            .map(|ms| Duration::from_millis(ms).clamp(Duration::from_millis(1), max))
            .map_err(|_| {
                KernelError::InvalidInput(format!("{env_name} must be an unsigned integer"))
            })
    })
    .transpose()
    .map(|opt| opt.unwrap_or(default))
}

fn parse_opt_bool(raw: Option<String>, env_name: &str) -> Result<Option<bool>, KernelError> {
    let Some(value) = raw else {
        return Ok(None);
    };
    let lower = value.trim().to_ascii_lowercase();
    match lower.as_str() {
        "1" | "true" | "on" => Ok(Some(true)),
        "0" | "false" | "off" => Ok(Some(false)),
        _ => Err(KernelError::InvalidInput(format!(
            "{env_name} must be 1/true/on or 0/false/off"
        ))),
    }
}

fn parse_quantization(raw: Option<String>) -> Result<QuantizationMode, KernelError> {
    let Some(value) = raw else {
        return Ok(QuantizationMode::None);
    };
    match value.trim().to_ascii_lowercase().as_str() {
        "none" => Ok(QuantizationMode::None),
        "int8" => Ok(QuantizationMode::Int8),
        "f16" => Ok(QuantizationMode::F16),
        _ => Err(KernelError::InvalidInput(
            "MEM_EMBED_QUANTIZE must be none, int8, or f16".to_owned(),
        )),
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
