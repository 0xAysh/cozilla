//! Synchronous provider adapters. Only validated proposals and usage leave this module.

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
    endpoint: Uri,
    auth: Option<(&'static str, HeaderValue)>,
}

pub(super) struct Response {
    pub usage: Option<CurationUsage>,
    pub proposal: Result<CurationProposal, KernelError>,
}

pub(super) enum Failure {
    Unsent(KernelError),
    PossiblyBilled(KernelError),
}

fn invalid_response() -> KernelError {
    KernelError::InvalidInput("invalid or incomplete curation provider response".into())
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
        let endpoint = format!(
            "{scheme}://{authority}{}{path}",
            base.path().trim_end_matches('/')
        )
        .parse()
        .map_err(|_| invalid())?;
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
            endpoint,
            auth,
        })
    }

    pub(super) fn request_body(&self, batch: &CurationBatch) -> Value {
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
                json!({"model":model,"messages":messages,"stream":false,"format":"json",
                "think":effort.map_or(json!(false),Value::from),"options":{"num_predict":max}})
            }
        }
    }

    pub(super) fn prepare(
        &self,
        batch: &CurationBatch,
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
            let mut bound = prices.upper_bound(input, output, reasoning, false)?;
            if self.config.cache_write_prices.is_some() {
                // Usage rounds cache creation separately, at most one extra micro-dollar.
                bound.estimated_cost_micros += 1;
            }
            bound
        };
        Ok((bytes, bound))
    }

    pub(super) fn send(&self, bytes: Vec<u8>) -> Result<Response, Failure> {
        let agent = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .timeout_global(Some(self.config.timeout))
            .build()
            .new_agent();
        let mut request = agent
            .post(self.endpoint.clone())
            .header("content-type", "application/json");
        if let Some((name, value)) = &self.auth {
            request = request.header(*name, value.clone());
        }
        if self.config.provider == Provider::Anthropic {
            request = request.header("anthropic-version", "2023-06-01");
        }
        let mut response = request.send(bytes).map_err(|error| {
            // With proxies and redirects disabled, these failures precede transmission.
            let unsent = match &error {
                ureq::Error::BadUri(_)
                | ureq::Error::HostNotFound
                | ureq::Error::ConnectionFailed
                | ureq::Error::Timeout(ureq::Timeout::Resolve | ureq::Timeout::Connect) => true,
                ureq::Error::Io(e) => e.kind() == ErrorKind::ConnectionRefused,
                _ => false,
            };
            if unsent {
                Failure::Unsent(http_error(error))
            } else {
                Failure::PossiblyBilled(http_error(error))
            }
        })?;
        if !response.status().is_success() {
            return Err(Failure::PossiblyBilled(invalid_response()));
        }
        let bytes = response
            .body_mut()
            .with_config()
            .limit(MAX_RESPONSE_BYTES)
            .read_to_vec()
            .map_err(|e| Failure::PossiblyBilled(http_error(e)))?;
        let raw: Value = serde_json::from_slice(&bytes)
            .map_err(|_| Failure::PossiblyBilled(invalid_response()))?;
        Ok(self.normalize(&raw))
    }

    pub(super) fn normalize(&self, raw: &Value) -> Response {
        let usage = self.usage(raw);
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
    fn usage(&self, raw: &Value) -> Option<CurationUsage> {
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
            .usage(input, cached, output, false)
            .ok()?;
        if writes > 0 {
            let creation = self
                .config
                .cache_write_prices?
                .usage(writes, 0, 0, false)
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
