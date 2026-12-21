use std::collections::HashSet;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use ureq::http::Uri;

use crate::embedder::remaining;
use crate::http::{build_loopback_endpoint, post_json};
use crate::{EmbedError, VectorFault};

/// Maximum number of candidate documents sent to a cross-encoder reranker (`SRC-08b`, `CON-13`).
pub const MAX_RERANK_CANDIDATES: usize = 80;
/// Default timeout for a local cross-encoder rerank request (`CON-13`).
pub const DEFAULT_RERANK_TIMEOUT: Duration = Duration::from_millis(250);
/// Default recommended local cross-encoder model (`SRC-08b`).
pub const DEFAULT_RERANK_MODEL: &str = "bge-reranker-v2-m3";

/// Synchronous local cross-encoder reranker scoring `(query, document)` pairs in `[0.0, 1.0]`.
pub trait Reranker: Send + Sync {
    /// Model identifier for observability and trace labeling.
    fn model_id(&self) -> &str;

    /// Score each document against `query`, returning one finite score in `[0.0, 1.0]` per input
    /// in the same order as `documents`.
    fn rerank_documents(
        &self,
        query: &str,
        documents: &[&str],
        deadline: Option<Instant>,
    ) -> Result<Vec<f64>, EmbedError>;
}

/// Configuration for [`HttpReranker`] talking to a loopback HTTP reranking service.
#[derive(Debug, Clone)]
pub struct HttpRerankerConfig {
    /// Plain HTTP loopback base URL, for example `http://127.0.0.1:8080`.
    pub base_url: String,
    /// Cross-encoder model name sent in the JSON request body.
    pub model_id: String,
    /// Endpoint path joined onto `base_url` (defaults to `"/v1/rerank"`).
    pub endpoint_path: String,
    /// When `true`, pass finite raw logit scores through sigmoid `1 / (1 + exp(-s))` to map them
    /// into `[0.0, 1.0]`. When `false`, out-of-range scores fail with [`EmbedError::InvalidVector`].
    pub normalize_logits: bool,
}

impl HttpRerankerConfig {
    /// Create a config targeting `<base_url>/v1/rerank` with `normalize_logits = false`.
    pub fn new(base_url: impl Into<String>, model_id: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            model_id: model_id.into(),
            endpoint_path: "/v1/rerank".to_owned(),
            normalize_logits: false,
        }
    }
}

/// Synchronous loopback HTTP cross-encoder adapter (proxies and redirects disabled).
pub struct HttpReranker {
    agent: ureq::Agent,
    endpoint: Uri,
    model_id: String,
    normalize_logits: bool,
}

#[derive(Serialize)]
struct RerankRequest<'a> {
    model: &'a str,
    query: &'a str,
    documents: &'a [&'a str],
}

#[derive(Deserialize)]
struct RerankResultItem {
    index: usize,
    relevance_score: f64,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RerankResponse {
    Results { results: Vec<RerankResultItem> },
    Scores { scores: Vec<f64> },
}

impl HttpReranker {
    /// Validate configuration without contacting the server. Only plain HTTP loopback URLs are
    /// accepted; proxies and redirects are disabled.
    pub fn new(config: HttpRerankerConfig) -> Result<Self, EmbedError> {
        if config.model_id.trim().is_empty() {
            return Err(EmbedError::Config(
                "reranker model_id must be non-empty".to_owned(),
            ));
        }
        let (agent, endpoint) =
            build_loopback_endpoint(&config.base_url, &config.endpoint_path, "Reranker")?;
        Ok(Self {
            agent,
            endpoint,
            model_id: config.model_id,
            normalize_logits: config.normalize_logits,
        })
    }

    fn normalize_score(&self, score: f64) -> Result<f64, EmbedError> {
        if !score.is_finite() {
            return Err(EmbedError::InvalidVector(VectorFault::NonFinite));
        }
        if self.normalize_logits {
            let sig = 1.0 / (1.0 + (-score).exp());
            if !sig.is_finite() {
                return Err(EmbedError::InvalidVector(VectorFault::NonFinite));
            }
            return Ok(sig.clamp(0.0, 1.0));
        }
        if !(0.0..=1.0).contains(&score) {
            return Err(EmbedError::InvalidVector(VectorFault::Malformed(format!(
                "rerank score {score} outside [0.0, 1.0]"
            ))));
        }
        Ok(score)
    }
}

impl Reranker for HttpReranker {
    fn model_id(&self) -> &str {
        &self.model_id
    }

    fn rerank_documents(
        &self,
        query: &str,
        documents: &[&str],
        deadline: Option<Instant>,
    ) -> Result<Vec<f64>, EmbedError> {
        remaining(deadline)?;
        if documents.is_empty() {
            return Ok(Vec::new());
        }
        if documents.len() > MAX_RERANK_CANDIDATES {
            return Err(EmbedError::Config(format!(
                "reranker accepts at most {MAX_RERANK_CANDIDATES} candidates"
            )));
        }
        let body = serde_json::to_vec(&RerankRequest {
            model: &self.model_id,
            query,
            documents,
        })
        .map_err(|error| EmbedError::Http(error.to_string()))?;
        let limit = (documents.len() as u64)
            .saturating_mul(64)
            .saturating_add(64 * 1024);
        let bytes = post_json(
            &self.agent,
            &self.endpoint,
            body,
            limit,
            deadline,
            |status| EmbedError::Http(format!("unexpected rerank status {status}")),
        )?;
        let parsed: RerankResponse = serde_json::from_slice(&bytes).map_err(|error| {
            EmbedError::InvalidVector(VectorFault::Malformed(error.to_string()))
        })?;
        let scores = match parsed {
            RerankResponse::Scores { scores } => {
                if scores.len() != documents.len() {
                    return Err(EmbedError::InvalidVector(VectorFault::Count {
                        expected: documents.len(),
                        actual: scores.len(),
                    }));
                }
                scores
                    .into_iter()
                    .map(|score| self.normalize_score(score))
                    .collect::<Result<Vec<_>, _>>()?
            }
            RerankResponse::Results { results } => {
                if results.len() != documents.len() {
                    return Err(EmbedError::InvalidVector(VectorFault::Count {
                        expected: documents.len(),
                        actual: results.len(),
                    }));
                }
                let mut ordered = vec![0.0_f64; documents.len()];
                let mut seen = vec![false; documents.len()];
                for item in results {
                    if item.index >= documents.len() {
                        return Err(EmbedError::InvalidVector(VectorFault::Malformed(format!(
                            "rerank result index {} out of range {}",
                            item.index,
                            documents.len()
                        ))));
                    }
                    if seen[item.index] {
                        return Err(EmbedError::InvalidVector(VectorFault::Malformed(format!(
                            "duplicate rerank result index {}",
                            item.index
                        ))));
                    }
                    seen[item.index] = true;
                    ordered[item.index] = self.normalize_score(item.relevance_score)?;
                }
                ordered
            }
        };
        remaining(deadline)?;
        Ok(scores)
    }
}

/// Deterministic offline token-overlap reranker for tests and zero-daemon smoke runs.
#[derive(Debug, Default)]
pub struct LexicalReranker;

impl Reranker for LexicalReranker {
    fn model_id(&self) -> &str {
        "lexical-overlap-v1"
    }

    fn rerank_documents(
        &self,
        query: &str,
        documents: &[&str],
        deadline: Option<Instant>,
    ) -> Result<Vec<f64>, EmbedError> {
        remaining(deadline)?;
        if documents.is_empty() {
            return Ok(Vec::new());
        }
        if documents.len() > MAX_RERANK_CANDIDATES {
            return Err(EmbedError::Config(format!(
                "reranker accepts at most {MAX_RERANK_CANDIDATES} candidates"
            )));
        }
        let query_tokens = tokenize(query);
        if query_tokens.is_empty() {
            return Ok(vec![0.0; documents.len()]);
        }
        let mut scores = Vec::with_capacity(documents.len());
        for doc in documents {
            remaining(deadline)?;
            let doc_tokens = tokenize(doc);
            if doc_tokens.is_empty() {
                scores.push(0.0);
                continue;
            }
            let overlap = query_tokens.intersection(&doc_tokens).count();
            let coverage = overlap as f64 / query_tokens.len() as f64;
            let union = query_tokens.len() + doc_tokens.len() - overlap;
            let jaccard = if union > 0 {
                overlap as f64 / union as f64
            } else {
                0.0
            };
            scores.push((0.75 * coverage + 0.25 * jaccard).clamp(0.0, 1.0));
        }
        Ok(scores)
    }
}

fn tokenize(text: &str) -> HashSet<String> {
    text.to_lowercase()
        .split(|ch: char| !ch.is_alphanumeric())
        .filter(|token| !token.is_empty())
        .map(str::to_owned)
        .collect()
}
