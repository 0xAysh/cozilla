//! Deterministic Gate scenarios for the v3 turn-ledger fixtures.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::Path;

use cz_coding::{CodingHarness, coding_kernel_config};
use cz_core::ScopeChainRequest;
use cz_testkit::kernel_fixtures::{SimKernel, ctx, open_sim_kernel};
use regex::Regex;
use serde_json::Value;

pub(crate) fn open(db: &Path, now_ms: i64, seed: u64) -> SimKernel {
    let mut config = coding_kernel_config(db);
    config.default_model_id = "claude-opus-5-5".to_owned();
    open_sim_kernel(config, now_ms, seed)
}

/// One scripted Gate turn.
#[derive(Clone, Debug)]
pub(crate) struct Turn {
    pub session: Option<String>,
    pub binding: ScopeChainRequest,
    pub chain: ScopeChainRequest,
    pub prompt: String,
    pub open_files: Vec<String>,
    pub force_cold_refresh: bool,
    pub turn_id: Option<String>,
    pub turn_cursor: Option<Value>,
}

/// Serialize a response for comparison with v3.
pub(crate) fn run_gate(kernel: &SimKernel, turn: &Turn) -> Value {
    let ctx = ctx(turn.session.as_deref(), turn.binding.clone());
    serde_json::to_value(
        CodingHarness::with_default_policy(kernel)
            .unwrap()
            .run_gate(cz_coding::GateRequest {
                ctx,
                scope_chain: turn.chain.clone(),
                prompt: turn.prompt.clone(),
                open_files: turn.open_files.clone(),
                active_resources: Vec::new(),
                force_cold_refresh: turn.force_cold_refresh,
                turn_id: turn.turn_id.clone(),
                turn_cursor: turn.turn_cursor.clone(),
                external_candidates: Vec::new(),
            })
            .unwrap(),
    )
    .unwrap()
}

/// Replaces every generated ULID-shaped id by `ID#n`, numbered by first appearance across all
/// values passed to one normalizer (so twin documents compare modulo generated ids only).
#[derive(Default)]
pub(crate) struct IdNormalizer {
    labels: BTreeMap<String, usize>,
}

impl IdNormalizer {
    pub(crate) fn normalize(&mut self, value: &Value) -> Value {
        let text = serde_json::to_string(value).unwrap();
        let re = Regex::new(r"(?:it|ev|tr|an)_[0-7][0-9A-HJKMNP-TV-Z]{25}").unwrap();
        let mut out = String::with_capacity(text.len());
        let mut last = 0usize;
        for m in re.find_iter(&text) {
            out.push_str(&text[last..m.start()]);
            let next = self.labels.len() + 1;
            let n = *self.labels.entry(m.as_str().to_owned()).or_insert(next);
            out.push_str(&format!("ID#{n}"));
            last = m.end();
        }
        out.push_str(&text[last..]);
        serde_json::from_str(&out).unwrap()
    }
}
