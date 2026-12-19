//! Read-only adapter for the v3 golden recorded at 02d493f.
#![allow(clippy::unwrap_used)]
use std::path::Path;

use cz_coding::{
    CodingHarness, GatePolicy, GateRequest, ReplayRequest, Zone1Request, coding_kernel_config,
};
use cz_core::{RequestContext, ScopeChainRequest};
use cz_testkit::{
    SimClock, SimEntropy, SimWorkspaceFs,
    parity::{self, CodingEntry, TestKernel, Turn},
};
use serde_json::{Value, json};

struct Coding {
    kernel: TestKernel,
    policy: GatePolicy,
}

fn policy(overrides: Value) -> GatePolicy {
    let mut value = json!(GatePolicy::default());
    for (key, setting) in overrides.as_object().unwrap() {
        assert!(value.get(key).is_some(), "unknown policy setting {key}");
        value[key] = setting.clone();
    }
    serde_json::from_value(value).unwrap()
}

impl Coding {
    fn harness(&self) -> CodingHarness<'_, SimClock, SimWorkspaceFs, SimEntropy> {
        CodingHarness::new(&self.kernel, self.policy.clone()).unwrap()
    }
}

impl CodingEntry for Coding {
    fn open(path: &Path, now_ms: i64, seed: u64, model: &str, overrides: Value) -> Self {
        let mut config = coding_kernel_config(path);
        config.default_model_id = model.to_owned();
        let kernel = TestKernel::open(
            config,
            SimClock::new(now_ms),
            SimWorkspaceFs::new(),
            SimEntropy::new(seed),
        )
        .unwrap();
        Self {
            kernel,
            policy: policy(overrides),
        }
    }
    fn kernel(&self) -> &TestKernel {
        &self.kernel
    }
    fn run_gate(&self, turn: &Turn) -> Value {
        json!(
            self.harness()
                .run_gate(GateRequest {
                    ctx: turn.context(),
                    scope_chain: turn.scopes(),
                    prompt: turn.prompt.to_owned(),
                    open_files: turn.open_files.iter().map(|s| (*s).to_owned()).collect(),
                    active_resources: Vec::new(),
                    force_cold_refresh: turn.force_cold,
                    turn_id: turn.turn_id.map(str::to_owned),
                    turn_cursor: turn.cursor.clone(),
                    external_candidates: Vec::new(),
                })
                .unwrap()
        )
    }
    fn compile_zone1(
        &self,
        ctx: RequestContext,
        scope_chain: ScopeChainRequest,
        force_cold_refresh: bool,
    ) -> Value {
        json!(
            self.harness()
                .compile_zone1(Zone1Request {
                    ctx,
                    scope_chain,
                    force_cold_refresh
                })
                .unwrap()
        )
    }
    fn replay(&self, last_n: usize, overrides: Value) -> Value {
        let policy = policy(overrides);
        let report = self
            .harness()
            .replay_traces(ReplayRequest::new(last_n, policy.clone()))
            .unwrap();
        json!({"policy":policy, "report":report})
    }
}

#[test]
fn pv2a_parity_golden_matches_v3_baseline() {
    parity::check::<Coding>(Path::new("tests/fixtures/pv2a_parity_golden.json"));
}
