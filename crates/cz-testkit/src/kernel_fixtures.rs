//! Shared Sim-kernel fixtures for integration tests: open a `Kernel` over the Sim adapters, create
//! Scopes, build `RequestContext`s and `SaveItemRequest`s.
//!
//! Coding-vertical configuration (`coding_kernel_config`) stays with the caller: `cz-testkit`
//! must not depend on `cz-coding`, so every opener takes the `KernelConfig` as a parameter.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use cz_core::{
    AuthorId, ChannelName, EnsureScopeRequest, HumanApproval, ItemId, Kernel, KernelConfig,
    RequestContext, SaveItemRequest, ScopeChainRequest, ScopeId, SessionId, WorkspaceRoot,
};
use tempfile::TempDir;

use crate::{SimClock, SimEntropy, SimWorkspaceFs};

/// A `Kernel` over the deterministic Sim adapters.
pub type SimKernel = Kernel<SimClock, SimWorkspaceFs, SimEntropy>;

/// The `SimClock` default start time (epoch ms).
pub const START_MS: i64 = 1_765_000_000_000;

const AUTHOR: &str = "alice:human";
const CHANNEL: &str = "cli";

/// Open a Sim kernel on `config` with an explicit clock start and entropy seed.
pub fn open_sim_kernel(config: KernelConfig, now_ms: i64, seed: u64) -> SimKernel {
    Kernel::open(
        config,
        SimClock::new(now_ms),
        SimWorkspaceFs::new(),
        SimEntropy::new(seed),
    )
    .unwrap()
}

/// Open a Sim kernel with default clock and entropy on `<tempdir>/store.db`; `config_for` builds
/// the `KernelConfig` for that path.
pub fn temp_sim_kernel(config_for: impl FnOnce(PathBuf) -> KernelConfig) -> (TempDir, SimKernel) {
    let dir = TempDir::new().unwrap();
    let config = config_for(dir.path().join("store.db"));
    let kernel = Kernel::open(
        config,
        SimClock::default(),
        SimWorkspaceFs::new(),
        SimEntropy::default(),
    )
    .unwrap();
    (dir, kernel)
}

/// Ensure a non-ephemeral, unprotected Scope and return its id.
pub fn ensure_scope(kernel: &SimKernel, id: &str, parent: Option<&str>) -> ScopeId {
    let scope = ScopeId::parse(id).unwrap();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope.clone(),
            parent_id: parent.map(|p| ScopeId::parse(p).unwrap()),
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    scope
}

/// [`ensure_scope`] after advancing the Sim clock by 2 ms, so generated ids sort by creation.
pub fn ensure_scope_ticking(kernel: &SimKernel, id: &str, parent: Option<&str>) -> ScopeId {
    kernel.clock().advance_ms(2);
    ensure_scope(kernel, id, parent)
}

/// Scope chain with `primary` and optional extra roots.
pub fn chain(primary: &str, extras: &[&str]) -> ScopeChainRequest {
    ScopeChainRequest {
        primary: ScopeId::parse(primary).unwrap(),
        extra_roots: extras.iter().map(|s| ScopeId::parse(*s).unwrap()).collect(),
    }
}

fn build_ctx(
    session: Option<&str>,
    channel: &str,
    binding: ScopeChainRequest,
    root: Option<&WorkspaceRoot>,
) -> RequestContext {
    RequestContext::new(
        session.map(|s| SessionId::parse(s).unwrap()),
        AuthorId::parse(AUTHOR).unwrap(),
        ChannelName::parse(channel).unwrap(),
        binding,
        root.cloned(),
    )
}

/// `alice:human` context on `channel`, with no workspace root.
pub fn ctx_on_channel(
    session: Option<&str>,
    channel: &str,
    binding: ScopeChainRequest,
) -> RequestContext {
    build_ctx(session, channel, binding, None)
}

/// `alice:human` context on the `cli` channel, with no workspace root.
pub fn ctx(session: Option<&str>, binding: ScopeChainRequest) -> RequestContext {
    build_ctx(session, CHANNEL, binding, None)
}

/// `alice:human` context on the `cli` channel with an optional `WorkspaceRoot`.
pub fn ctx_with_root(
    session: Option<&str>,
    binding: ScopeChainRequest,
    root: Option<&WorkspaceRoot>,
) -> RequestContext {
    build_ctx(session, CHANNEL, binding, root)
}

/// Explicit local `alice:human` approval.
pub fn approval() -> HumanApproval {
    HumanApproval::from_explicit_human(AuthorId::parse(AUTHOR).unwrap(), "test").unwrap()
}

/// A plain approved `decision` Item: body `Body for {title}`, tags `auth`, unpinned, no anchors.
/// Override fields with struct-update syntax.
pub fn item_request(ctx: &RequestContext, scope: &str, title: &str) -> SaveItemRequest {
    SaveItemRequest {
        ctx: ctx.clone(),
        scope: ScopeId::parse(scope).unwrap(),
        kind: "decision".to_owned(),
        title: title.to_owned(),
        body: format!("Body for {title}"),
        tags: "auth".to_owned(),
        pinned: false,
        supersedes_id: None,
        corrects_id: None,
        source_ids: Vec::new(),
        relies_on: Vec::new(),
        root_id: None,
        anchors: Vec::new(),
        meta: serde_json::json!({}),
        approval: Some(approval()),
        valid_from: None,
        valid_to: None,
    }
}

/// Advance the Sim clock by `tick_ms`, save `request`, and return the new Item id.
pub fn save_item_after(kernel: &SimKernel, tick_ms: u64, request: SaveItemRequest) -> ItemId {
    kernel.clock().advance_ms(tick_ms);
    kernel.save_item(request).unwrap().item.id
}
