use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cz_core::{KernelError, RecallReranker, RerankCandidate, RerankScore};
use serde::{Deserialize, Serialize};
use ureq::http::Uri;

use crate::embedder::{now, remaining};
use crate::http::{build_loopback_endpoint, post_json};
use crate::{EmbedError, VectorFault};

/// Maximum number of candidate documents sent to a cross-encoder reranker (`SRC-08b`, `CON-13`).
pub const MAX_RERANK_CANDIDATES: usize = 80;
/// Default timeout for a local cross-encoder rerank request (`CON-13`).
pub const DEFAULT_RERANK_TIMEOUT: Duration = Duration::from_millis(250);
/// Hard upper cap for a single cross-encoder rerank request (`SRC-05b`, `CON-13`).
pub const MAX_RERANK_TIMEOUT: Duration = Duration::from_millis(500);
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

/// Fail-open [`RecallReranker`] bridge over any [`Reranker`] with a bounded timeout (`SRC-08b`).
///
/// If the underlying reranker times out or returns an error, this adapter records the reason for
/// optional stderr reporting (`take_last_degraded`) and returns an empty score list so
/// `Kernel::search_with_reranker` falls back cleanly to lexical+RRF+1-hop order (`reranked = false`).
pub struct EmbedReranker {
    reranker: Arc<dyn Reranker>,
    timeout: Duration,
    last_degraded: Mutex<Option<String>>,
}

impl EmbedReranker {
    /// Wrap `reranker` with a per-call timeout clamped to `1 ms..=MAX_RERANK_TIMEOUT`.
    pub fn new(reranker: Arc<dyn Reranker>, timeout: Duration) -> Self {
        Self {
            reranker,
            timeout: timeout.clamp(Duration::from_millis(1), MAX_RERANK_TIMEOUT),
            last_degraded: Mutex::new(None),
        }
    }

    /// Underlying cross-encoder model identifier.
    pub fn model_id(&self) -> &str {
        self.reranker.model_id()
    }

    /// Take and clear the most recent degradation message, if the last rerank fell back.
    pub fn take_last_degraded(&self) -> Option<String> {
        match self.last_degraded.lock() {
            Ok(mut guard) => guard.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        }
    }

    fn set_degraded(&self, reason: Option<String>) {
        match self.last_degraded.lock() {
            Ok(mut guard) => *guard = reason,
            Err(poisoned) => *poisoned.into_inner() = reason,
        }
    }
}

impl RecallReranker for EmbedReranker {
    fn rerank(
        &self,
        query: &str,
        candidates: &[RerankCandidate],
    ) -> Result<Vec<RerankScore>, KernelError> {
        self.set_degraded(None);
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        let slice = &candidates[..candidates.len().min(MAX_RERANK_CANDIDATES)];
        let docs: Vec<String> = slice
            .iter()
            .map(|cand| match (cand.title.is_empty(), cand.body.is_empty()) {
                (true, _) => cand.body.clone(),
                (_, true) => cand.title.clone(),
                (false, false) => format!("{}\n{}", cand.title, cand.body),
            })
            .collect();
        let doc_refs: Vec<&str> = docs.iter().map(String::as_str).collect();
        let deadline = now() + self.timeout;
        match self
            .reranker
            .rerank_documents(query, &doc_refs, Some(deadline))
        {
            Ok(scores) if scores.len() == slice.len() => Ok(slice
                .iter()
                .zip(scores)
                .map(|(cand, relevance)| RerankScore {
                    id: cand.id.clone(),
                    relevance,
                })
                .collect()),
            Ok(scores) => {
                self.set_degraded(Some(format!(
                    "expected {} rerank scores, got {}",
                    slice.len(),
                    scores.len()
                )));
                Ok(Vec::new())
            }
            Err(error) => {
                self.set_degraded(Some(error.to_string()));
                Ok(Vec::new())
            }
        }
    }
}

fn tokenize(text: &str) -> HashSet<String> {
    text.to_lowercase()
        .split(|ch: char| !ch.is_alphanumeric())
        .filter(|token| !token.is_empty())
        .map(str::to_owned)
        .collect()
}
