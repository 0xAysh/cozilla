//! PV2-A parity against unmodified v3 (02d493f). Only the baseline adapter may write a fixture.
//! Each scenario has its own store. Comparisons span the entire document, including references
//! inside XML, Markdown, turn identifiers, Trace payloads and replay reports.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::disallowed_methods
)]

use crate::{SimClock, SimEntropy, SimWorkspaceFs};
use cz_core::{
    AuthorId, ChannelName, Clock, EnsureScopeRequest, FinalizeTurnRequest, ForgetMode,
    HumanApproval, IngestRequest, ItemId, Kernel, RequestContext, SaveItemRequest,
    ScopeChainRequest, ScopeId, SearchRequest, SessionId, SliceRequest, TombstoneTarget,
    TraceFeedback, TraceId, TraceOpKind,
};
use serde_json::{Map, Value, json};
use std::path::Path;

mod base;
mod golden;
mod ledger;
mod recall;
mod replay;
mod zone;

pub type TestKernel = Kernel<SimClock, SimWorkspaceFs, SimEntropy>;
const START_MS: i64 = 1_765_000_000_000;
const SEED: u64 = 0x5056_3241_0001;
const MODEL: &str = "claude-opus-5-5";

/// An open v3 Kernel or coding harness. Only adapters name the vertical's Rust types.
/// Policy overrides are applied to the implementation's own defaults.
pub trait CodingEntry {
    fn open(path: &Path, now_ms: i64, seed: u64, model: &str, overrides: Value) -> Self
    where
        Self: Sized;
    fn kernel(&self) -> &TestKernel;
    fn run_gate(&self, turn: &Turn) -> Value;
    fn compile_zone1(&self, ctx: RequestContext, chain: ScopeChainRequest, force: bool) -> Value;
    /// Return both the resolved policy and the report.
    fn replay(&self, last_n: usize, overrides: Value) -> Value;
}

/// Collect the complete document. The baseline generator and read-only test share this path.
pub fn scenario<E: CodingEntry>() -> Value {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    let fresh = |name, offset| E::open(&path(name), START_MS, SEED + offset, MODEL, json!({}));
    let doc = json!({
        "base": base::run(&fresh("base",0)),
        "restart": ledger::restart::<E>(&path("restart")),
        "retrieval": recall::retrieval(&fresh("retrieval",2)),
        "policy": recall::policy::<E>(&path("policy")),
        "zone1": zone::overflow(&fresh("zone1",4)),
        "replay": replay::run::<E>(dir.path()),
        "warm": recall::warm(&fresh("warm",6)),
        "ledger": ledger::citations(&E::open(&path("ledger"), START_MS, SEED+7,"unknown",json!({}))),
    });
    golden::normalize(doc)
}

/// The coding adapter cannot accidentally overwrite the v3 oracle, even with an update flag set.
pub fn check<E: CodingEntry>(fixture: &Path) {
    let expected = serde_json::from_slice(&std::fs::read(fixture).unwrap()).unwrap();
    let actual = scenario::<E>();
    let diffs = golden::compare_golden(&expected, &actual);
    if !diffs.is_empty() {
        let shown = diffs
            .iter()
            .take(30)
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        panic!(
            "{} parity differences against {}\n{}",
            diffs.len(),
            fixture.display(),
            shown.join("\n")
        );
    }
}
/// Advance the simulated clock so no two writes share a millisecond (stable ULID / created_at order).
fn tick(kernel: &TestKernel) {
    kernel.clock().advance_ms(2);
}

fn approval() -> HumanApproval {
    HumanApproval::from_explicit_human(AuthorId::parse("alice:human").unwrap(), "pv2a-baseline")
        .unwrap()
}

#[derive(Clone, Copy)]
struct Chain {
    primary: &'static str,
    extras: &'static [&'static str],
}

impl Chain {
    const fn single(primary: &'static str) -> Self {
        Self {
            primary,
            extras: &[],
        }
    }

    fn req(self) -> ScopeChainRequest {
        ScopeChainRequest {
            primary: ScopeId::parse(self.primary).unwrap(),
            extra_roots: self
                .extras
                .iter()
                .map(|s| ScopeId::parse(*s).unwrap())
                .collect(),
        }
    }

    fn to_json(self) -> Value {
        json!({ "primary": self.primary, "extra_roots": self.extras })
    }
}

fn make_ctx(session: Option<&str>, channel: &str, author: &str, binding: Chain) -> RequestContext {
    RequestContext::new(
        session.map(|s| SessionId::parse(s).unwrap()),
        AuthorId::parse(author).unwrap(),
        ChannelName::parse(channel).unwrap(),
        binding.req(),
        None,
    )
}

fn human_ctx(session: Option<&str>, binding: Chain) -> RequestContext {
    make_ctx(session, "cli", "alice:human", binding)
}

fn ensure_scope(kernel: &TestKernel, id: &str, parent: Option<&str>) {
    tick(kernel);
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: ScopeId::parse(id).unwrap(),
            parent_id: parent.map(|p| ScopeId::parse(p).unwrap()),
            ephemeral: false,
            protected: false,
        })
        .unwrap();
}

/// Registry of seeded ids: logical name <-> raw id.
#[derive(Default)]
struct Names {
    ids: std::collections::BTreeMap<String, String>,
    seen: std::collections::BTreeSet<String>,
}

impl Names {
    fn section(self, mut data: Value) -> Value {
        data["01_seeded_ids"] = json!(self.ids);
        data
    }

    fn register(&mut self, name: &str, raw: &str) {
        assert!(
            self.seen.insert(raw.to_owned()),
            "duplicate generated id {raw}"
        );
        assert!(
            self.ids.insert(name.to_owned(), raw.to_owned()).is_none(),
            "duplicate seeded name {name}"
        );
    }

    fn raw(&self, name: &str) -> &str {
        &self.ids[name]
    }

    fn item(&self, name: &str) -> ItemId {
        ItemId::parse(self.raw(name)).unwrap()
    }

    fn event(&self, name: &str) -> cz_core::EventId {
        cz_core::EventId::parse(self.raw(name)).unwrap()
    }
}

struct ItemSpec {
    name: String,
    scope: &'static str,
    kind: &'static str,
    title: String,
    body: String,
    tags: String,
    pinned: bool,
    supersedes: Option<ItemId>,
    source_ids: Vec<String>,
    root: Option<String>,
    channel: &'static str,
    approved: bool,
}

impl ItemSpec {
    fn new(
        name: &str,
        scope: &'static str,
        kind: &'static str,
        title: &str,
        body: &str,
        tags: &str,
    ) -> Self {
        Self {
            name: name.to_owned(),
            scope,
            kind,
            title: title.to_owned(),
            body: body.to_owned(),
            tags: tags.to_owned(),
            pinned: false,
            supersedes: None,
            source_ids: Vec::new(),
            root: None,
            channel: "cli",
            approved: true,
        }
    }

    fn pinned(mut self) -> Self {
        self.pinned = true;
        self
    }
}

fn save_item(kernel: &TestKernel, names: &mut Names, receipts: &mut Vec<Value>, spec: ItemSpec) {
    let name = spec.name.clone();
    receipts.push(json!({"name":name, "receipt":seed(kernel,names,spec)}));
}

fn seed(kernel: &TestKernel, names: &mut Names, spec: ItemSpec) -> cz_core::SaveItemReceipt {
    tick(kernel);
    let receipt = kernel
        .save_item(SaveItemRequest {
            ctx: make_ctx(
                Some("sess_seed"),
                spec.channel,
                "alice:human",
                Chain::single(spec.scope),
            ),
            scope: ScopeId::parse(spec.scope).unwrap(),
            kind: spec.kind.to_owned(),
            title: spec.title,
            body: spec.body,
            tags: spec.tags,
            pinned: spec.pinned,
            supersedes_id: spec.supersedes,
            corrects_id: None,
            source_ids: spec.source_ids,
            relies_on: Vec::new(),
            root_id: spec.root,
            anchors: Vec::new(),
            meta: json!({}),
            approval: if spec.approved {
                Some(approval())
            } else {
                None
            },
            valid_from: None,
            valid_to: None,
        })
        .unwrap();
    ItemId::parse(receipt.item.id.as_str()).unwrap();
    names.register(&spec.name, receipt.item.id.as_str());
    receipt
}

struct EventSpec {
    name: &'static str,
    scope: &'static str,
    session: Option<&'static str>,
    channel: &'static str,
    author: &'static str,
    kind: &'static str,
    entities: &'static str,
    title: &'static str,
    body: &'static str,
    meta: Value,
}

fn ingest_event(
    kernel: &TestKernel,
    names: &mut Names,
    receipts: &mut Vec<Value>,
    spec: EventSpec,
) {
    receipts.push(json!({"name":spec.name, "receipt":seed_event(kernel,names,spec)}));
}

fn seed_event(kernel: &TestKernel, names: &mut Names, spec: EventSpec) -> cz_core::IngestReceipt {
    tick(kernel);
    let session = spec.session.map(|s| SessionId::parse(s).unwrap());
    let receipt = kernel
        .ingest(vec![IngestRequest {
            scope: ScopeId::parse(spec.scope).unwrap(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse(spec.channel).unwrap(),
            event_time: kernel.clock().now_ms(),
            author: AuthorId::parse(spec.author).unwrap(),
            session_id: session.clone(),
            bound_session_id: session,
            external_ref: None,
            entities: spec.entities.to_owned(),
            title: spec.title.to_owned(),
            body: spec.body.to_owned(),
            raw: String::new(),
            kind: spec.kind.to_owned(),
            root_id: None,
            meta: spec.meta,
        }])
        .unwrap()
        .pop()
        .unwrap();
    if let Some(id) = receipt.event_id.as_ref() {
        cz_core::EventId::parse(id.as_str()).unwrap();
        names.register(spec.name, id.as_str());
    }
    receipt
}

fn simple_event(
    name: &'static str,
    scope: &'static str,
    kind: &'static str,
    entities: &'static str,
    title: &'static str,
    body: &'static str,
) -> EventSpec {
    EventSpec {
        name,
        scope,
        session: Some("sess_prior"),
        channel: "claude-code",
        author: "alice:claude",
        kind,
        entities,
        title,
        body,
        meta: json!({}),
    }
}

fn search_json(
    kernel: &TestKernel,
    ctx: RequestContext,
    chain: Chain,
    query: &str,
    kind: Option<&str>,
    limit: usize,
) -> Value {
    tick(kernel);
    let resp = kernel
        .search(SearchRequest {
            ctx,
            scope_chain: chain.req(),
            query: query.to_owned(),
            kind: kind.map(str::to_owned),
            limit,
            include_events: true,
            include_items: true,
            verify_anchors: false,
            since: None,
            until: None,
            sort_by: cz_core::SearchSortOrder::Relevance,
            mmr_mode: cz_core::MmrMode::Auto,
            compact: true,
            external_candidates: Vec::new(),
            as_of: None,
            include_historical: false,
            expand_links: false,
        })
        .unwrap();
    json!({
        "query": query,
        "kind": kind,
        "limit": limit,
        "chain": chain.to_json(),
        "response": serde_json::to_value(&resp).unwrap(),
    })
}

// ---------------------------------------------------------------------------------------------
// Gate turn driver
// ---------------------------------------------------------------------------------------------

pub struct Turn {
    label: &'static str,
    session: Option<&'static str>,
    binding: Chain,
    chain: Chain,
    pub turn_id: Option<&'static str>,
    pub prompt: &'static str,
    pub open_files: &'static [&'static str],
    pub force_cold: bool,
    pub cursor: Option<Value>,
    delay_ms: u64,
}

impl Turn {
    pub fn context(&self) -> RequestContext {
        human_ctx(self.session, self.binding)
    }
    pub fn scopes(&self) -> ScopeChainRequest {
        self.chain.req()
    }

    fn new(label: &'static str, prompt: &'static str, turn_id: &'static str) -> Self {
        Self {
            label,
            session: Some("sess_main"),
            binding: WIDE,
            chain: WIDE,
            turn_id: Some(turn_id),
            prompt,
            open_files: &[],
            force_cold: false,
            cursor: None,
            delay_ms: 30_000,
        }
    }
}

const WIDE: Chain = Chain {
    primary: "ws:feat-jwt",
    extras: &["user:private"],
};
const NARROW: Chain = Chain::single("ws:feat-jwt");

struct TurnOutcome {
    record: Value,
    response: Value,
    trace_id: TraceId,
}

fn run_turn(entry: &dyn CodingEntry, turn: &Turn) -> TurnOutcome {
    let kernel = entry.kernel();
    kernel.clock().advance_ms(turn.delay_ms);
    let response = entry.run_gate(turn);
    let trace_id = TraceId::parse(response["trace_id"].as_str().unwrap()).unwrap();
    let decision = kernel
        .get_trace(&trace_id)
        .unwrap()
        .gate_payload()
        .unwrap()
        .decision_reason;
    let session_turn = match (turn.session, response["turn_id"].as_str()) {
        (Some(sid), Some(tid)) => kernel
            .get_turn(&SessionId::parse(sid).unwrap(), Some(tid))
            .unwrap(),
        _ => None,
    };

    let record = json!({
        "label": turn.label,
        "request": {
            "session": turn.session,
            "binding": turn.binding.to_json(),
            "chain": turn.chain.to_json(),
            "turn_id": turn.turn_id,
            "prompt": turn.prompt,
            "open_files": turn.open_files,
            "force_cold_refresh": turn.force_cold,
            "turn_cursor": turn.cursor,
            "advance_ms": turn.delay_ms,
        },
        "decision": decision,
        "gate_response": response,
        "session_turn_after_gate": session_turn,
    });
    TurnOutcome {
        record,
        response,
        trace_id,
    }
}

fn finalize(kernel: &TestKernel, session: &str, turn_id: &str, text: &str) -> Value {
    tick(kernel);
    let receipt = kernel
        .finalize_turn(FinalizeTurnRequest {
            session_id: SessionId::parse(session).unwrap(),
            turn_id: Some(turn_id.to_owned()),
            assistant_text: text.to_owned(),
            observed_model: None,
        })
        .unwrap();
    let after = kernel
        .get_turn(&SessionId::parse(session).unwrap(), Some(turn_id))
        .unwrap();
    json!({
        "turn_id": turn_id,
        "assistant_text": text,
        "receipt": serde_json::to_value(&receipt).unwrap(),
        "session_turn_after_finalize": after,
    })
}

fn feedback(kernel: &TestKernel, trace_id: &TraceId, fb: TraceFeedback) -> Value {
    tick(kernel);
    serde_json::to_value(kernel.record_feedback(trace_id, fb).unwrap()).unwrap()
}

fn latest_unfinalized(kernel: &TestKernel, session: &str) -> Value {
    serde_json::to_value(
        kernel
            .get_turn(&SessionId::parse(session).unwrap(), None)
            .unwrap(),
    )
    .unwrap()
}

fn zone1_json(entry: &dyn CodingEntry, ctx: RequestContext, chain: Chain, force: bool) -> Value {
    tick(entry.kernel());
    entry.compile_zone1(ctx, chain.req(), force)
}
fn replay_json(entry: &dyn CodingEntry, name: &str, overrides: Value) -> Value {
    let mut result = entry.replay(200, overrides);
    result["name"] = json!(name);
    result
}

fn candidate_ids(kernel: &TestKernel, id: &TraceId) -> Vec<String> {
    let trace = kernel.get_trace(id).unwrap();
    trace
        .gate_payload()
        .unwrap()
        .candidates
        .into_iter()
        .map(|c| c.id)
        .collect()
}

fn assert_no_candidate(kernel: &TestKernel, trace: &TraceId, id: &str) {
    assert!(!candidate_ids(kernel, trace).iter().any(|c| c == id));
}

fn assert_has_candidate(kernel: &TestKernel, trace: &TraceId, id: &str) {
    assert!(candidate_ids(kernel, trace).iter().any(|c| c == id));
}

/// Only the traces whose stored row changed between two dumps (e.g. after a Purge scrub).
fn changed_traces(pre: &Value, post: &Value) -> Value {
    let pre = pre.as_array().unwrap();
    let post = post.as_array().unwrap();
    assert_eq!(pre.len(), post.len(), "purge must not delete trace rows");
    let changed: Vec<Value> = pre
        .iter()
        .zip(post)
        .enumerate()
        .filter(|(_, (a, b))| a != b)
        .map(|(i, (_, b))| json!({ "chronological_index": i, "trace": b }))
        .collect();
    json!({ "total_rows": post.len(), "changed": changed })
}

fn dump_traces(kernel: &TestKernel) -> Value {
    let mut traces = kernel.list_traces(1000, None).unwrap();
    traces.reverse();
    serde_json::to_value(&traces).unwrap()
}

const REPO: &str = "repo:parity";
const CHAIN: Chain = Chain::single(REPO);
const SESSION: &str = "sess_main";

fn turn(id: &'static str, prompt: &'static str) -> Turn {
    Turn {
        chain: CHAIN,
        binding: CHAIN,
        ..Turn::new(id, prompt, id)
    }
}

fn item(name: &str, title: &str, body: &str) -> ItemSpec {
    ItemSpec::new(name, REPO, "rule", title, body, "")
}

fn gate_traces(kernel: &TestKernel) -> Value {
    json!(
        kernel
            .list_traces_filtered(100, None, Some(TraceOpKind::Gate))
            .unwrap()
    )
}
