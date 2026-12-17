//! Shared twin-store helpers: drive the same Gate turn through `Kernel::run_gate` (v3 core path)
//! or `cz_coding::CodingHarness::run_gate` and compare serialized results.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::Path;

use cz_coding::{CodingHarness, coding_kernel_config};
use cz_core::{
    AuthorId, ChannelName, EnsureScopeRequest, HumanApproval, Kernel, KernelConfig, RequestContext,
    ScopeChainRequest, ScopeId, SessionId,
};
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use regex::Regex;
use serde_json::Value;

pub(crate) type SimKernel = Kernel<SimClock, SimWorkspaceFs, SimEntropy>;

pub(crate) const START_MS: i64 = 1_765_000_000_000;

/// Which Gate implementation a twin store is driven through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GatePath {
    /// v3 `Kernel::{run_gate, compile_zone1, replay_traces}` on `KernelConfig::for_db`.
    Core,
    /// `CodingHarness` on `coding_kernel_config`.
    Coding,
}

pub(crate) fn config(path: GatePath, db: &Path) -> KernelConfig {
    let mut config = match path {
        GatePath::Core => KernelConfig::for_db(db),
        GatePath::Coding => coding_kernel_config(db),
    };
    config.default_model_id = "claude-opus-5-5".to_owned();
    config
}

pub(crate) fn open(path: GatePath, db: &Path, now_ms: i64, seed: u64) -> SimKernel {
    Kernel::open(
        config(path, db),
        SimClock::new(now_ms),
        SimWorkspaceFs::new(),
        SimEntropy::new(seed),
    )
    .unwrap()
}

pub(crate) fn ensure_scope(kernel: &SimKernel, id: &str, parent: Option<&str>) {
    kernel.clock().advance_ms(2);
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: ScopeId::parse(id).unwrap(),
            parent_id: parent.map(|p| ScopeId::parse(p).unwrap()),
            ephemeral: false,
            protected: false,
        })
        .unwrap();
}

pub(crate) fn chain(primary: &str, extras: &[&str]) -> ScopeChainRequest {
    ScopeChainRequest {
        primary: ScopeId::parse(primary).unwrap(),
        extra_roots: extras.iter().map(|s| ScopeId::parse(*s).unwrap()).collect(),
    }
}

pub(crate) fn ctx(session: Option<&str>, binding: ScopeChainRequest) -> RequestContext {
    RequestContext::new(
        session.map(|s| SessionId::parse(s).unwrap()),
        AuthorId::parse("alice:human").unwrap(),
        ChannelName::parse("cli").unwrap(),
        binding,
        None,
    )
}

pub(crate) fn approval() -> HumanApproval {
    HumanApproval::from_explicit_human(AuthorId::parse("alice:human").unwrap(), "pv2a").unwrap()
}

/// One Gate turn, independent of which implementation runs it.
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

/// Run `turn` through `path` and return the serialized `GateResponse` (identical serde shape).
pub(crate) fn run_gate(path: GatePath, kernel: &SimKernel, turn: &Turn) -> Value {
    let ctx = ctx(turn.session.as_deref(), turn.binding.clone());
    match path {
        GatePath::Core => serde_json::to_value(
            kernel
                .run_gate(cz_core::GateRequest {
                    ctx,
                    scope_chain: turn.chain.clone(),
                    prompt: turn.prompt.clone(),
                    open_files: turn.open_files.clone(),
                    active_resources: Vec::new(),
                    force_cold_refresh: turn.force_cold_refresh,
                    turn_id: turn.turn_id.clone(),
                    turn_cursor: turn.turn_cursor.clone(),
                })
                .unwrap(),
        )
        .unwrap(),
        GatePath::Coding => serde_json::to_value(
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
                })
                .unwrap(),
        )
        .unwrap(),
    }
}

/// Serialized `compile_zone1` packet through `path`.
pub(crate) fn compile_zone1(
    path: GatePath,
    kernel: &SimKernel,
    session: Option<&str>,
    binding: ScopeChainRequest,
    chain: ScopeChainRequest,
    force: bool,
) -> Value {
    let ctx = ctx(session, binding);
    match path {
        GatePath::Core => serde_json::to_value(
            kernel
                .compile_zone1(cz_core::Zone1Request {
                    ctx,
                    scope_chain: chain,
                    force_cold_refresh: force,
                })
                .unwrap(),
        )
        .unwrap(),
        GatePath::Coding => serde_json::to_value(
            CodingHarness::with_default_policy(kernel)
                .unwrap()
                .compile_zone1(cz_coding::Zone1Request {
                    ctx,
                    scope_chain: chain,
                    force_cold_refresh: force,
                })
                .unwrap(),
        )
        .unwrap(),
    }
}

/// Serialized default-policy replay report through `path`.
pub(crate) fn replay(path: GatePath, kernel: &SimKernel, last_n: usize) -> Value {
    match path {
        GatePath::Core => serde_json::to_value(
            kernel
                .replay_traces(cz_core::ReplayRequest::new(
                    last_n,
                    cz_core::GatePolicy::default(),
                ))
                .unwrap(),
        )
        .unwrap(),
        GatePath::Coding => serde_json::to_value(
            CodingHarness::with_default_policy(kernel)
                .unwrap()
                .replay_traces(cz_coding::ReplayRequest::new(
                    last_n,
                    cz_coding::GatePolicy::default(),
                ))
                .unwrap(),
        )
        .unwrap(),
    }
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
