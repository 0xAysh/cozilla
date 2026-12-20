use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

use crate::embedder::{check_batch, remaining, validate_model, validate_vector};
use crate::{EmbedError, Embedder, VectorFault};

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

#[derive(Debug)]
struct LoopbackResolver(ResolvedSocketAddrs);

impl Resolver for LoopbackResolver {
    fn resolve(
        &self,
        _: &Uri,
        _: &Config,
        _: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        Ok(self.0.clone())
    }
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
        let invalid_url =
            || EmbedError::Config("Ollama requires a plain HTTP loopback URL".to_owned());
        let uri: Uri = config.base_url.parse().map_err(|_| invalid_url())?;
        let authority = uri.authority().ok_or_else(invalid_url)?;
        if uri.scheme_str() != Some("http")
            || uri.query().is_some()
            || authority.as_str().contains('@')
        {
            return Err(invalid_url());
        }

        // Resolve localhost to known loopback addresses without consulting DNS, even if local
        // resolver configuration is unusual. Proxies and redirects are disabled independently.
        let mut resolver = LoopbackResolver(ResolvedSocketAddrs::from_fn(|_| {
            SocketAddr::from((Ipv4Addr::LOCALHOST, 80))
        }));
        let host = authority.host();
        let port = authority.port_u16().unwrap_or(80);
        if host.eq_ignore_ascii_case("localhost") {
            resolver
                .0
                .push(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
            resolver
                .0
                .push(SocketAddr::from((Ipv6Addr::LOCALHOST, port)));
        } else {
            let ip: IpAddr = host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse()
                .map_err(|_| invalid_url())?;
            if !ip.is_loopback() {
                return Err(invalid_url());
            }
            resolver.0.push(SocketAddr::new(ip, port));
        }
        let endpoint = format!(
            "http://{}{}{}",
            authority,
            uri.path().trim_end_matches('/'),
            "/api/embed"
        )
        .parse()
        .map_err(|_| invalid_url())?;
        let http_config = Config::builder().proxy(None).max_redirects(0).build();
        let agent = ureq::Agent::with_parts(http_config, DefaultConnector::default(), resolver);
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
        let body = serde_json::to_vec(&Request {
            model: &self.model_id,
            input: texts,
        })
        .map_err(|error| EmbedError::Http(error.to_string()))?;
        let mut response = self
            .agent
            .post(self.endpoint.clone())
            .header("Content-Type", "application/json")
            .config()
            .timeout_global(remaining(deadline)?)
            .build()
            .send(body)
            .map_err(map_http_error)?;
        if !response.status().is_success() {
            return Err(status_error(response.status().as_u16()));
        }
        // Size the response limit to the requested batch and model. Each float has room for a
        // sign, decimal, exponent and separator, with additional room for Ollama metadata.
        let limit = (texts.len() as u64)
            .saturating_mul(self.dims as u64)
            .saturating_mul(32)
            .saturating_add(64 * 1024);
        let bytes = response
            .body_mut()
            .with_config()
            .limit(limit)
            .read_to_vec()
            .map_err(map_http_error)?;
        remaining(deadline)?;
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

fn map_http_error(error: ureq::Error) -> EmbedError {
    if let ureq::Error::StatusCode(status) = error {
        return status_error(status);
    }
    if matches!(error, ureq::Error::Timeout(_))
        || matches!(&error, ureq::Error::Io(io) if io.kind() == std::io::ErrorKind::TimedOut)
    {
        return EmbedError::Timeout;
    }
    EmbedError::Http(error.to_string())
}
