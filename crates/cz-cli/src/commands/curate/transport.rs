//! Synchronous and batch provider adapters. Only validated proposals and usage leave this module.

use std::io::ErrorKind;
use std::net::IpAddr;

use cz_coding::{
    CurationBatch, CurationProposal, default_reasoning_effort, default_tier_token_headroom,
    loopback_zero_usage, parse_curation_proposal,
};
use cz_core::{CurationUsage, KernelError};
use serde_json::{Value, json};
use ureq::http::{HeaderValue, Uri};

use crate::config::{CurationConfig, Provider};

const MAX_RESPONSE_BYTES: u64 = 1024 * 1024;
const MAX_REQUEST_BYTES: usize = 16 * 1024 * 1024;

pub(super) struct Transport<'a> {
    config: &'a CurationConfig,
    base: String,
    endpoint: Uri,
    auth: Option<(&'static str, HeaderValue)>,
}

pub(super) struct Response {
    pub usage: Option<CurationUsage>,
    pub proposal: Result<CurationProposal, KernelError>,
}

pub(super) enum BatchStatus {
    Pending,
    Failed,
    Completed(Response),
}

pub(super) enum Failure {
    Unsent(KernelError),
    PossiblyBilled(KernelError),
}

fn invalid_response() -> KernelError {
    KernelError::InvalidInput("invalid or incomplete curation provider response".into())
}

fn is_definite_refusal(status: u16) -> bool {
    matches!(status, 400 | 401 | 403 | 404 | 405 | 413 | 415 | 422 | 429)
}

fn http_error(error: ureq::Error) -> KernelError {
    if matches!(error, ureq::Error::Timeout(_))
        || matches!(&error, ureq::Error::Io(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock))
    {
        KernelError::QueryTimeout("curation provider timed out".into())
    } else {
        // Never include request headers, URI, provider error text, or raw response bytes.
        KernelError::InvalidInput("curation provider request failed".into())
    }
}

impl<'a> Transport<'a> {
    pub(super) fn new(config: &'a CurationConfig) -> Result<Self, KernelError> {
        let invalid = || {
            KernelError::InvalidInput(
                "MEM_CURATE_URL must be HTTPS or loopback HTTP (Ollama requires loopback)".into(),
            )
        };
        let base: Uri = config.url.parse().map_err(|_| invalid())?;
        let authority = base.authority().ok_or_else(invalid)?;
        let scheme = base.scheme_str().ok_or_else(invalid)?;
        let host = authority.host();
        let localhost = host.eq_ignore_ascii_case("localhost");
        let loopback = localhost
            || host
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        if host.is_empty()
            || authority.as_str().contains('@')
            || base.query().is_some()
            || config.url.contains('#')
            || (scheme != "https" && !(scheme == "http" && loopback))
            || (config.provider == Provider::Ollama && !loopback)
        {
            return Err(invalid());
        }
        // A loopback exception must never depend on DNS or an environment proxy.
        let authority = if localhost {
            format!("127.0.0.1{}", &authority.as_str()[host.len()..])
        } else {
            authority.to_string()
        };
        let path = match config.provider {
            Provider::OpenAi => "/v1/chat/completions".into(),
            Provider::Anthropic => "/v1/messages".into(),
            Provider::Gemini => format!("/v1beta/models/{}:generateContent", config.model),
            Provider::Ollama => "/api/chat".into(),
        };
        let base = format!(
            "{scheme}://{authority}{}",
            base.path().trim_end_matches('/')
        );
        let endpoint = format!("{base}{path}").parse().map_err(|_| invalid())?;
        let auth = match (config.provider, config.key.as_deref()) {
            (Provider::Ollama, _) => None,
            (_, None) if loopback => None,
            (_, None) => {
                return Err(KernelError::InvalidInput(
                    "MEM_CURATE_API_KEY required".into(),
                ));
            }
            (provider, Some(key)) => {
                let (name, raw) = match provider {
                    Provider::OpenAi => ("authorization", format!("Bearer {key}")),
                    Provider::Anthropic => ("x-api-key", key.to_owned()),
                    Provider::Gemini => ("x-goog-api-key", key.to_owned()),
                    Provider::Ollama => unreachable!(),
                };
                let mut value = HeaderValue::from_str(&raw)
                    .map_err(|_| KernelError::InvalidInput("invalid provider key".into()))?;
                value.set_sensitive(true);
                Some((name, value))
            }
        };
        Ok(Self {
            config,
            base,
            endpoint,
            auth,
        })
    }

    fn request_body(&self, batch: &CurationBatch) -> Value {
        let model = &self.config.model;
        let prompt = &batch.prompt_payload;
        let effort = default_reasoning_effort(batch.tier);
        let (output, reasoning) = default_tier_token_headroom(batch.tier);
        let max = output + reasoning;
        let messages = json!([{"role":"user","content":prompt}]);
        // OpenAI and Gemini cache matching prefixes automatically. Keep the harness's
        // stable instructions first, with no per-request nonce or timestamp.
        match self.config.provider {
            Provider::OpenAi => {
                let mut body = json!({"model":model,"messages":messages,"max_completion_tokens":max,
                    "response_format":{"type":"json_object"}});
                if let Some(effort) = effort {
                    body["reasoning_effort"] = json!(effort);
                }
                body
            }
            Provider::Anthropic => {
                let mut body = json!({"model":model,"messages":messages,"max_tokens":max,
                    "cache_control":{"type":"ephemeral"}});
                if let Some(effort) = effort {
                    body["thinking"] = json!({"type":"adaptive"});
                    body["output_config"] = json!({"effort":effort});
                }
                body
            }
            Provider::Gemini => {
                let mut generation =
                    json!({"maxOutputTokens":max,"responseMimeType":"application/json"});
                if let Some(effort) = effort {
                    generation["thinkingConfig"] =
                        json!({"thinkingLevel":effort.to_ascii_uppercase()});
                }
                json!({"contents":[{"role":"user","parts":[{"text":prompt}]}],"generationConfig":generation})
            }
            Provider::Ollama => {
                let num_ctx = (prompt.len() as u64).div_ceil(3).saturating_add(max);
                json!({
                    "model": model,
                    "messages": messages,
                    "stream": false,
                    "format": "json",
                    "think": effort.map_or(json!(false), Value::from),
                    "truncate": false,
                    "shift": false,
                    "options": {
                        "num_predict": max,
                        "num_ctx": num_ctx
                    }
                })
            }
        }
    }

    pub(super) fn prepare(
        &self,
        batch: &CurationBatch,
        discounted: bool,
    ) -> Result<(Vec<u8>, CurationUsage), KernelError> {
        let bytes = serde_json::to_vec(&self.request_body(batch))?;
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(KernelError::PayloadTooLarge(
                "curation request exceeds 16 MiB".into(),
            ));
        }
        // One token per serialized byte plus framing overhead. Never assume a cache hit.
        let input = bytes.len() as u64 + 256;
        let (output, reasoning) = default_tier_token_headroom(batch.tier);
        let bound = if self.config.provider == Provider::Ollama {
            // Transport::new verified loopback before this zero-cost path became available.
            loopback_zero_usage(input, 0, output + reasoning)?
        } else {
            let prices = self
                .config
                .cache_write_prices
                .or(self.config.prices)
                .ok_or_else(|| KernelError::BudgetExceeded("missing provider rates".into()))?;
            let mut bound = prices.upper_bound(input, output, reasoning, discounted)?;
            if self.config.cache_write_prices.is_some() {
                // Usage rounds cache creation separately, at most one extra micro-dollar.
                bound.estimated_cost_micros += 1;
            }
            bound
        };
        Ok((bytes, bound))
    }

    pub(super) fn send(&self, bytes: Vec<u8>) -> Result<Response, Failure> {
        self.request(self.endpoint.clone(), Some(("application/json", bytes)))
            .map(|raw| self.normalize(&raw, false))
    }

    fn request(&self, url: Uri, post: Option<(&str, Vec<u8>)>) -> Result<Value, Failure> {
        let agent = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_global(Some(self.config.timeout))
            .build()
            .new_agent();
        let mut request = ureq::http::Request::builder().uri(url);
        if let Some((name, value)) = &self.auth {
            request = request.header(*name, value.clone());
        }
        if self.config.provider == Provider::Anthropic {
            request = request.header("anthropic-version", "2023-06-01");
        }
        let invalid = |_| Failure::Unsent(invalid_response());
        let is_post = post.is_some();
        let result = match post {
            Some((content_type, bytes)) => agent.run(
                request
                    .method("POST")
                    .header("content-type", content_type)
                    .body(bytes)
                    .map_err(invalid)?,
            ),
            None => agent.run(request.method("GET").body(()).map_err(invalid)?),
        };
        let mut response = result.map_err(|error| {
            // With proxies and redirects disabled, these failures precede transmission.
            let unsent = match &error {
                ureq::Error::BadUri(_)
                | ureq::Error::HostNotFound
                | ureq::Error::ConnectionFailed
                | ureq::Error::Timeout(ureq::Timeout::Resolve | ureq::Timeout::Connect) => true,
                ureq::Error::Io(e) => e.kind() == ErrorKind::ConnectionRefused,
                ureq::Error::StatusCode(code) if is_post => is_definite_refusal(*code),
                _ => false,
            };
            if unsent {
                Failure::Unsent(http_error(error))
            } else {
                Failure::PossiblyBilled(http_error(error))
            }
        })?;
        if !response.status().is_success() {
            return Err(
                if is_post && is_definite_refusal(response.status().as_u16()) {
                    Failure::Unsent(invalid_response())
                } else {
                    Failure::PossiblyBilled(invalid_response())
                },
            );
        }
        let bytes = response
            .body_mut()
            .with_config()
            .limit(MAX_RESPONSE_BYTES)
            .read_to_vec()
            .map_err(|e| Failure::PossiblyBilled(http_error(e)))?;
        let raw: Value = serde_json::from_slice(&bytes)
            .map_err(|_| Failure::PossiblyBilled(invalid_response()))?;
        Ok(raw)
    }

    fn normalize(&self, raw: &Value, discounted: bool) -> Response {
        let usage = self.usage(raw, discounted);
        let proposal = self
            .text(raw)
            .and_then(|text| {
                let proposal = parse_curation_proposal(&text).ok()?;
                // Reject even a JSON-escaped credential echoed into a syntactically valid delta.
                if let Some(key) = &self.config.key
                    && (text.contains(key)
                        || contains_key(&serde_json::to_value(&proposal).ok()?, key))
                {
                    return None;
                }
                Some(proposal)
            })
            .ok_or_else(invalid_response);
        Response { usage, proposal }
    }

    fn text(&self, raw: &Value) -> Option<String> {
        let parts = |values: &Value| -> Option<String> {
            let mut text = String::new();
            for part in values.as_array()? {
                if part["thought"] != true
                    && part["type"] != "thinking"
                    && part["type"] != "redacted_thinking"
                {
                    text.push_str(part["text"].as_str()?);
                }
            }
            Some(text)
        };
        match self.config.provider {
            Provider::OpenAi => {
                let choice = &raw["choices"][0];
                if !choice["finish_reason"].is_null() && choice["finish_reason"] != "stop" {
                    return None;
                }
                Some(choice["message"]["content"].as_str()?.to_owned())
            }
            Provider::Anthropic => {
                if !raw["stop_reason"].is_null() && raw["stop_reason"] != "end_turn" {
                    return None;
                }
                parts(&raw["content"])
            }
            Provider::Gemini => {
                let candidate = &raw["candidates"][0];
                if !candidate["finishReason"].is_null() && candidate["finishReason"] != "STOP" {
                    return None;
                }
                parts(&candidate["content"]["parts"])
            }
            Provider::Ollama => {
                if raw["done"] == false || raw["done_reason"] == "length" {
                    return None;
                }
                Some(raw["message"]["content"].as_str()?.to_owned())
            }
        }
    }

    // Missing, inconsistent or overflowing counts retain the reservation. OpenAI and
    // Anthropic include reasoning in output; Gemini reports thoughts separately.
    fn usage(&self, raw: &Value, discounted: bool) -> Option<CurationUsage> {
        let u = &raw["usage"];
        let optional = |v: &Value| if v.is_null() { Some(0) } else { v.as_u64() };
        let (input, cached, output, writes) = match self.config.provider {
            Provider::OpenAi => (
                u["prompt_tokens"].as_u64()?,
                optional(&u["prompt_tokens_details"]["cached_tokens"])?,
                u["completion_tokens"].as_u64()?,
                0,
            ),
            Provider::Anthropic => {
                let cached = optional(&u["cache_read_input_tokens"])?;
                (
                    u["input_tokens"].as_u64()?.checked_add(cached)?,
                    cached,
                    u["output_tokens"].as_u64()?,
                    optional(&u["cache_creation_input_tokens"])?,
                )
            }
            Provider::Gemini => {
                let usage = &raw["usageMetadata"];
                (
                    usage["promptTokenCount"].as_u64()?,
                    optional(&usage["cachedContentTokenCount"])?,
                    usage["candidatesTokenCount"]
                        .as_u64()?
                        .checked_add(optional(&usage["thoughtsTokenCount"])?)?,
                    0,
                )
            }
            Provider::Ollama => {
                return loopback_zero_usage(
                    raw["prompt_eval_count"].as_u64()?,
                    0,
                    raw["eval_count"].as_u64()?,
                )
                .ok();
            }
        };
        if input == 0 && writes == 0 {
            // Every request carries a nonempty prompt. Keep the ceiling on placeholder counts.
            return None;
        }
        let mut usage = self
            .config
            .prices?
            .usage(input, cached, output, discounted)
            .ok()?;
        if writes > 0 {
            let creation = self
                .config
                .cache_write_prices?
                .usage(writes, 0, 0, discounted)
                .ok()?;
            usage.input_tokens = input.checked_add(writes)?;
            usage.estimated_cost_micros = usage
                .estimated_cost_micros
                .checked_add(creation.estimated_cost_micros)?;
        }
        Some(usage)
    }
}

fn contains_key(value: &Value, key: &str) -> bool {
    match value {
        Value::Array(items) => items.iter().any(|item| contains_key(item, key)),
        Value::Object(fields) => fields.values().any(|item| contains_key(item, key)),
        Value::String(text) => text.contains(key),
        _ => false,
    }
}

impl Failure {
    fn error(self) -> KernelError {
        match self {
            Self::Unsent(e) | Self::PossiblyBilled(e) => e,
        }
    }
}

impl Transport<'_> {
    // Never follow a provider-supplied URL or interpolate an arbitrary path into a
    // credentialed request. The same validation applies to IDs read from disk.
    fn id<'a>(&self, id: &'a str) -> Result<&'a str, KernelError> {
        if id.is_empty()
            || id.len() > 256
            || !id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
            || self.config.key.as_ref().is_some_and(|k| id.contains(k))
        {
            return Err(invalid_response());
        }
        Ok(id)
    }

    fn url(&self, path: &str) -> Result<Uri, KernelError> {
        format!("{}{path}", self.base)
            .parse()
            .map_err(|_| invalid_response())
    }

    fn get(&self, path: &str) -> Result<Value, KernelError> {
        self.request(self.url(path)?, None).map_err(Failure::error)
    }

    fn upload(&self, custom_id: &str, body: Value) -> Result<String, KernelError> {
        let line =
            json!({"custom_id":custom_id,"method":"POST","url":"/v1/chat/completions","body":body});
        // One JSONL record. JSON string newlines are escaped, so a multipart
        // delimiter at the beginning of a line cannot occur in the payload.
        let boundary = custom_id;
        let bytes = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"purpose\"\r\n\r\nbatch\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"batch.jsonl\"\r\n\
             Content-Type: application/jsonl\r\n\r\n{line}\n\r\n--{boundary}--\r\n"
        );
        let mime = format!("multipart/form-data; boundary={boundary}");
        let file = self
            .request(self.url("/v1/files")?, Some((&mime, bytes.into_bytes())))
            .map_err(Failure::error)?;
        self.id(file["id"].as_str().ok_or_else(invalid_response)?)
            .map(str::to_owned)
    }

    pub(super) fn submit(&self, custom_id: &str, bytes: &[u8]) -> Result<String, Failure> {
        let body =
            serde_json::from_slice(bytes).map_err(|_| Failure::Unsent(invalid_response()))?;
        let (path, creation) = match self.config.provider {
            Provider::OpenAi => {
                // Upload cannot start inference. Only creation below can incur the charge.
                let file = self.upload(custom_id, body).map_err(Failure::Unsent)?;
                (
                    "/v1/batches",
                    json!({"input_file_id":file,"endpoint":"/v1/chat/completions","completion_window":"24h"}),
                )
            }
            Provider::Anthropic => (
                "/v1/messages/batches",
                json!({"requests":[{"custom_id":custom_id,"params":body}]}),
            ),
            _ => return Err(Failure::Unsent(invalid_response())),
        };
        let url = self.url(path).map_err(Failure::Unsent)?;
        let created = self.request(
            url,
            Some(("application/json", creation.to_string().into_bytes())),
        )?;
        self.id(created["id"].as_str().unwrap_or_default())
            .map(str::to_owned)
            .map_err(Failure::PossiblyBilled)
    }

    pub(super) fn collect(
        &self,
        job_id: &str,
        custom_id: &str,
    ) -> Result<BatchStatus, KernelError> {
        let id = self.id(job_id)?;
        let openai = self.config.provider == Provider::OpenAi;
        let path = if openai {
            format!("/v1/batches/{id}")
        } else {
            format!("/v1/messages/batches/{id}")
        };
        let job = self.get(&path)?;
        if job["id"] != id {
            return Err(invalid_response());
        }
        let status = if openai {
            &job["status"]
        } else {
            &job["processing_status"]
        };
        match status.as_str() {
            Some("validating" | "in_progress" | "finalizing" | "cancelling" | "canceling") => {
                return Ok(BatchStatus::Pending);
            }
            Some("failed" | "expired" | "cancelled" | "canceled") => {
                return Ok(BatchStatus::Failed);
            }
            Some("completed") if openai => (),
            Some("ended") if !openai => {
                if ["errored", "canceled", "expired"]
                    .iter()
                    .any(|kind| job["request_counts"][*kind].as_u64().is_some_and(|n| n > 0))
                {
                    return Ok(BatchStatus::Failed);
                }
            }
            _ => return Err(invalid_response()),
        }
        // Exactly one request per job. serde_json rejects a second JSONL record.
        let record = if openai {
            let Some(file) = job["output_file_id"].as_str() else {
                return Ok(BatchStatus::Failed);
            };
            self.get(&format!("/v1/files/{}/content", self.id(file)?))?
        } else {
            self.get(&format!("{path}/results"))?
        };
        if record["custom_id"] != custom_id {
            return Err(invalid_response());
        }
        let raw = if openai {
            if !record["error"].is_null() || record["response"]["status_code"] != 200 {
                return Ok(BatchStatus::Failed);
            }
            &record["response"]["body"]
        } else {
            if record["result"]["type"] != "succeeded" {
                return Ok(BatchStatus::Failed);
            }
            &record["result"]["message"]
        };
        Ok(BatchStatus::Completed(self.normalize(raw, true)))
    }
}
