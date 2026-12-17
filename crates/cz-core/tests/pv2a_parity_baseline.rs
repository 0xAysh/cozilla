#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::disallowed_methods
)]

//! PV2-A Step 0: deterministic parity baseline for the coding vertical (Gate, Zone 1, replay).
//!
//! The scenario below runs against a simulated Kernel (`SimClock`, `SimEntropy`, `SimWorkspaceFs`)
//! and is compared byte-for-byte against `tests/fixtures/pv2a_parity_golden.json`, which was
//! generated from the unmodified v3 production code.
//!
//! Regenerate with `UPDATE_PV2A_GOLDEN=1 cargo test -p cz-core --test pv2a_parity_baseline`.
//!
//! The scenario is one function over a small [`CodingEntry`] trait so the same scenario can later
//! be driven through `cz_coding::CodingHarness` instead of `Kernel::{run_gate, compile_zone1,
//! replay_traces}`. Seeding, `forget`, `finalize_turn`, `record_feedback`, `trace_stats`, and
//! `list_traces` always go through `Kernel` directly.
//!
//! Id normalization: ids returned by seeding calls are replaced by their logical names
//! (`$it_anti`, `$ev_orig`, ...) and the raw ids are kept only in `01_seeded_ids` (so any drift in
//! seeding entropy consumption is still detected). Every other generated ULID-shaped id (traces,
//! tombstone audit events, ...) is replaced by `ID#n`, numbered by first appearance in the document.

use std::collections::BTreeMap;
use std::path::PathBuf;

use cz_core::{
    AuthorId, ChannelName, Clock, EnsureScopeRequest, FinalizeTurnRequest, ForgetMode, GatePolicy,
    GateRequest, GateResponse, HumanApproval, IngestRequest, ItemId, Kernel, KernelConfig,
    KernelError, ReplayReport, ReplayRequest, RequestContext, SaveItemRequest, ScopeChainRequest,
    ScopeId, SearchRequest, SessionId, SliceRequest, TombstoneTarget, TraceFeedback, TraceId,
    TraceOpKind, Zone1Packet, Zone1Request,
};
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use regex::Regex;
use serde_json::{Map, Value, json};
use tempfile::TempDir;

type TestKernel = Kernel<SimClock, SimWorkspaceFs, SimEntropy>;

const START_MS: i64 = 1_765_000_000_000;
const SEED: u64 = 0x5056_3241_0001;
const GOLDEN_RELATIVE: &str = "tests/fixtures/pv2a_parity_golden.json";

// ---------------------------------------------------------------------------------------------
// Entry-point seam: today `Kernel`, later `cz_coding::CodingHarness`.
// ---------------------------------------------------------------------------------------------

trait CodingEntry {
    fn run_gate(&self, req: GateRequest) -> Result<GateResponse, KernelError>;
    fn compile_zone1(&self, req: Zone1Request) -> Result<Zone1Packet, KernelError>;
    fn replay_traces(&self, req: ReplayRequest) -> Result<ReplayReport, KernelError>;
}

struct KernelEntry<'a> {
    kernel: &'a TestKernel,
}

impl CodingEntry for KernelEntry<'_> {
    fn run_gate(&self, req: GateRequest) -> Result<GateResponse, KernelError> {
        self.kernel.run_gate(req)
    }
    fn compile_zone1(&self, req: Zone1Request) -> Result<Zone1Packet, KernelError> {
        self.kernel.compile_zone1(req)
    }
    fn replay_traces(&self, req: ReplayRequest) -> Result<ReplayReport, KernelError> {
        self.kernel.replay_traces(req)
    }
}

fn open_kernel(dir: &TempDir) -> TestKernel {
    let mut config = KernelConfig::for_db(dir.path().join("store.db"));
    config.default_model_id = "claude-opus-5-5".to_owned();
    Kernel::open(
        config,
        SimClock::new(START_MS),
        SimWorkspaceFs::new(),
        SimEntropy::new(SEED),
    )
    .unwrap()
}

// ---------------------------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------------------------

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
    ordered: Vec<(String, String)>,
}

impl Names {
    fn register(&mut self, name: &str, raw: &str) {
        assert!(
            !self.ordered.iter().any(|(n, _)| n == name),
            "duplicate seeded name {name}"
        );
        self.ordered.push((name.to_owned(), raw.to_owned()));
    }

    fn raw(&self, name: &str) -> &str {
        self.ordered
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, r)| r.as_str())
            .unwrap()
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
            approved: true,
        }
    }

    fn pinned(mut self) -> Self {
        self.pinned = true;
        self
    }
}

fn save_item(kernel: &TestKernel, names: &mut Names, receipts: &mut Vec<Value>, spec: ItemSpec) {
    tick(kernel);
    let receipt = kernel
        .save_item(SaveItemRequest {
            ctx: human_ctx(Some("sess_seed"), Chain::single(spec.scope)),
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
            root_id: None,
            anchors: Vec::new(),
            meta: json!({}),
            approval: if spec.approved {
                Some(approval())
            } else {
                None
            },
        })
        .unwrap();
    names.register(&spec.name, receipt.item.id.as_str());
    receipts.push(json!({ "name": spec.name, "receipt": serde_json::to_value(&receipt).unwrap() }));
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
        names.register(spec.name, id.as_str());
    }
    receipts.push(json!({ "name": spec.name, "receipt": serde_json::to_value(&receipt).unwrap() }));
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
            compact: true,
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

struct Turn {
    label: &'static str,
    session: Option<&'static str>,
    binding: Chain,
    chain: Chain,
    turn_id: Option<&'static str>,
    prompt: &'static str,
    open_files: &'static [&'static str],
    force_cold: bool,
    cursor: Option<Value>,
}

impl Turn {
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
    response: GateResponse,
}

fn run_turn(kernel: &TestKernel, entry: &dyn CodingEntry, turn: &Turn) -> TurnOutcome {
    kernel.clock().advance_ms(30_000);
    let req = GateRequest {
        ctx: human_ctx(turn.session, turn.binding),
        scope_chain: turn.chain.req(),
        prompt: turn.prompt.to_owned(),
        open_files: turn.open_files.iter().map(|s| (*s).to_owned()).collect(),
        active_resources: Vec::new(),
        force_cold_refresh: turn.force_cold,
        turn_id: turn.turn_id.map(str::to_owned),
        turn_cursor: turn.cursor.clone(),
    };
    let response = entry.run_gate(req).unwrap();

    let trace = response
        .trace_id
        .as_ref()
        .map(|tid| kernel.get_trace(tid).unwrap());
    let decision = trace
        .as_ref()
        .and_then(|t| t.gate_payload())
        .and_then(|p| p.decision_reason)
        .map(|r| serde_json::to_value(&r).unwrap());
    let session_turn = match (turn.session, response.turn_id.as_deref()) {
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
        },
        "decision": decision,
        "gate_response": serde_json::to_value(&response).unwrap(),
        "session_turn_after_gate": session_turn,
    });
    TurnOutcome { record, response }
}

fn finalize(kernel: &TestKernel, session: &str, turn_id: &str, text: &str) -> Value {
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
    let pkt = entry
        .compile_zone1(Zone1Request {
            ctx,
            scope_chain: chain.req(),
            force_cold_refresh: force,
        })
        .unwrap();
    serde_json::to_value(&pkt).unwrap()
}

fn replay_json(entry: &dyn CodingEntry, name: &str, policy: GatePolicy) -> Value {
    let report = entry
        .replay_traces(ReplayRequest::new(200, policy.clone()))
        .unwrap();
    json!({
        "name": name,
        "policy": serde_json::to_value(&policy).unwrap(),
        "report": serde_json::to_value(&report).unwrap(),
    })
}

fn candidate_ids(kernel: &TestKernel, response: &GateResponse) -> Vec<String> {
    let trace = kernel
        .get_trace(response.trace_id.as_ref().unwrap())
        .unwrap();
    trace
        .gate_payload()
        .unwrap()
        .candidates
        .into_iter()
        .map(|c| c.id)
        .collect()
}

fn assert_no_candidate(kernel: &TestKernel, response: &GateResponse, id: &str) {
    assert!(!candidate_ids(kernel, response).iter().any(|c| c == id));
}

fn assert_has_candidate(kernel: &TestKernel, response: &GateResponse, id: &str) {
    assert!(candidate_ids(kernel, response).iter().any(|c| c == id));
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

// ---------------------------------------------------------------------------------------------
// The scenario
// ---------------------------------------------------------------------------------------------

fn run_scenario(kernel: &TestKernel, entry: &dyn CodingEntry) -> Value {
    let mut names = Names::default();
    let mut doc: Map<String, Value> = Map::new();

    doc.insert(
        "00_meta".to_owned(),
        json!({
            "scenario": "pv2a-parity-baseline-v1",
            "start_ms": START_MS,
            "seed": SEED,
            "default_model_id": "claude-opus-5-5",
        }),
    );

    // ---- Scopes ----
    ensure_scope(kernel, "org:acme", None);
    ensure_scope(kernel, "repo:payments", Some("org:acme"));
    ensure_scope(kernel, "ws:feat-jwt", Some("repo:payments"));
    ensure_scope(kernel, "repo:events-only", None);
    ensure_scope(kernel, "user:private", None);
    ensure_scope(kernel, "repo:sibling", None);
    ensure_scope(kernel, "repo:echo", None);
    ensure_scope(kernel, "ws:overflow", None);

    // ---- Events (seeded first so Items can cite them via source_ids) ----
    let mut event_receipts: Vec<Value> = Vec::new();
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        EventSpec {
            meta: json!({ "resources": ["file:src/auth/jwt.ts"] }),
            ..simple_event(
                "ev_orig",
                "ws:feat-jwt",
                "file_change",
                "src/auth/jwt.ts jwtSkewWindow",
                "Adjusted jwtSkewWindow in src/auth/jwt.ts",
                "Adjusted jwtSkewWindow to 30 seconds.",
            )
        },
    );
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        EventSpec {
            session: Some("sess_main"),
            ..simple_event(
                "ev_same_sess",
                "ws:feat-jwt",
                "file_change",
                "sameSessionEchoGuard",
                "Edit touching sameSessionEchoGuard",
                "Edited sameSessionEchoGuard in current session.",
            )
        },
    );
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        simple_event(
            "ev_outcome",
            "repo:payments",
            "outcome",
            "retryBackoffJitter",
            "Benchmark outcome for retryBackoffJitter",
            "Benchmark passed.",
        ),
    );
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        simple_event(
            "ev_hidden",
            "ws:feat-jwt",
            "note",
            "jwtSkewWindow hiddenLeakCanary",
            "Hidden note about jwtSkewWindow hiddenLeakCanary",
            "This event is tombstoned before any read.",
        ),
    );
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        EventSpec {
            session: None,
            channel: "web",
            author: "web:fetcher",
            ..simple_event(
                "ev_tainted",
                "ws:feat-jwt",
                "note",
                "jwtSkewWindow taintedLeakCanary",
                "Tainted web note about jwtSkewWindow taintedLeakCanary",
                "Untrusted web content must never be visible.",
            )
        },
    );
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        simple_event(
            "ev_sibling",
            "repo:sibling",
            "file_change",
            "jwtSkewWindow siblingLeakCanary",
            "Sibling repo change for jwtSkewWindow siblingLeakCanary",
            "Out-of-chain scope must never be visible.",
        ),
    );
    // Entity-fallback scope: zero Items, six Events with distinct entity slots.
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        simple_event(
            "ev_fb1",
            "repo:events-only",
            "note",
            "a httpClientRetryPool src/net/pool.rs",
            "Pool tuning",
            "Tuned the pool.",
        ),
    );
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        simple_event(
            "ev_fb2",
            "repo:events-only",
            "turn",
            "httpClientRetryPool connectionDrain",
            "Drain on shutdown",
            "Added drain on shutdown.",
        ),
    );
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        simple_event(
            "ev_fb3",
            "repo:events-only",
            "contract",
            "tlsHandshakeTimeout httpClientRetryPool",
            "Handshake timeout contract",
            "tlsHandshakeTimeout is 5 seconds.",
        ),
    );
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        simple_event(
            "ev_fb4",
            "repo:events-only",
            "note",
            "x7 y z httpClientRetryPool",
            "Digit and single-letter tokens",
            "Tokens x7 y z.",
        ),
    );
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        simple_event(
            "ev_fb5",
            "repo:events-only",
            "note",
            "alpha beta gamma delta epsilon zeta eta theta",
            "Greek letters",
            "More than five entity tokens in one slot.",
        ),
    );
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        simple_event(
            "ev_fb6",
            "repo:events-only",
            "turn",
            "connectionDrain tlsHandshakeTimeout",
            "Drain and handshake",
            "Combined drain and handshake note.",
        ),
    );
    // Echo-loop stripping coverage: every current echo marker, in title / body / entities.
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        simple_event(
            "ev_echo_mem",
            "repo:echo",
            "note",
            "echoSurvivorAlpha",
            "Echo note <MEM-RECALL op=\"gate\" scope=\"x\">[RECALL title leak]</mem-recall> kept",
            "before <mem-recall op=\"gate\" scope=\"ws:x\">\n[RECALL · it_LEAK] leaked line\n</mem-recall> after echoSurvivorAlpha <cozilla-recall v=\"1\">cz leak</cozilla-recall> mid <memkernel-recall>mk leak</memkernel-recall> and <debrief-recall x>db leak</debrief-recall> end",
        ),
    );
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        simple_event(
            "ev_echo_toc",
            "repo:echo",
            "note",
            "echoSurvivorBeta <mem-recall>entity leak</mem-recall>",
            "Toc echo",
            "head <!-- MEM L0 TOC (scope: x · hash: abc) -->\n## Hard Invariants\n- leak\n<!-- /MEM L0 TOC --> mid <!--  MEMKERNEL L0 TOC old header leak --> tail echoSurvivorBeta <!-- MEM L0 TOC unclosed stays -->",
        ),
    );
    ingest_event(
        kernel,
        &mut names,
        &mut event_receipts,
        simple_event(
            "ev_echo_only",
            "repo:echo",
            "note",
            "",
            "<mem-recall>only echo</mem-recall>",
            "<cozilla-recall>nothing else</cozilla-recall>",
        ),
    );
    tick(kernel);
    let hidden = kernel
        .forget(
            TombstoneTarget::Event(names.event("ev_hidden")),
            ForgetMode::Hide,
            "seed-time tombstone",
            approval(),
        )
        .unwrap();
    doc.insert(
        "01b_seed_forget_hide_event".to_owned(),
        serde_json::to_value(&hidden).unwrap(),
    );

    // ---- Items ----
    let mut item_receipts: Vec<Value> = Vec::new();
    save_item(
        kernel,
        &mut names,
        &mut item_receipts,
        ItemSpec::new(
            "pin_org",
            "org:acme",
            "rule",
            "Always verify TLS certificates for outbound calls",
            "Never disable certificate verification, not even in tests.",
            "security tls",
        )
        .pinned(),
    );
    save_item(
        kernel,
        &mut names,
        &mut item_receipts,
        ItemSpec::new(
            "pin_repo",
            "repo:payments",
            "rule",
            "Verify JWT audience on every request",
            "All payment endpoints must validate the audience claim before touching state.",
            "jwt auth",
        )
        .pinned(),
    );
    save_item(
        kernel,
        &mut names,
        &mut item_receipts,
        ItemSpec::new(
            "pin_ws",
            "ws:feat-jwt",
            "rule",
            "Retries must be idempotent",
            "Every retried call carries an idempotency key so replays are harmless.",
            "retry idempotency",
        )
        .pinned(),
    );
    save_item(
        kernel,
        &mut names,
        &mut item_receipts,
        ItemSpec::new(
            "pin_private",
            "user:private",
            "rule",
            "Personal reminder about commit hygiene",
            "Keep commits small and run the formatter before pushing.",
            "personal",
        )
        .pinned(),
    );
    {
        let mut spec = ItemSpec::new(
            "it_anti",
            "ws:feat-jwt",
            "anti_pattern",
            "Never skip jwtSkewWindow check in src/auth/jwt.ts",
            "Token verification fails across nodes unless jwtSkewWindow >= 30s.",
            "jwtSkewWindow src/auth/jwt.ts",
        );
        spec.source_ids = vec![names.raw("ev_orig").to_owned()];
        save_item(kernel, &mut names, &mut item_receipts, spec);
    }
    save_item(
        kernel,
        &mut names,
        &mut item_receipts,
        ItemSpec::new(
            "it_warn",
            "repo:payments",
            "warning",
            "Bound retryBackoffJitter in src/net/retry.rs",
            "Unbounded retryBackoffJitter triggers thundering herd.",
            "retryBackoffJitter src/net/retry.rs",
        ),
    );
    save_item(
        kernel,
        &mut names,
        &mut item_receipts,
        ItemSpec::new(
            "it_fact_a",
            "repo:payments",
            "fact",
            "cachePolicy for session store",
            "Session entries expire after 900 seconds; pgbouncer pool exhaustion is unrelated.",
            "cachePolicy",
        ),
    );
    save_item(
        kernel,
        &mut names,
        &mut item_receipts,
        ItemSpec::new(
            "it_fact_b",
            "repo:payments",
            "fact",
            "cachePolicy for thumbnail blobs",
            "Thumbnails evict least recently used blobs first.",
            "cachePolicy",
        ),
    );
    save_item(
        kernel,
        &mut names,
        &mut item_receipts,
        ItemSpec::new(
            "it_superseded_old",
            "ws:feat-jwt",
            "fact",
            "sessionCookieName is sid",
            "The session cookie is called sid and is set by the legacy middleware.",
            "sessionCookieName",
        ),
    );
    {
        let mut spec = ItemSpec::new(
            "it_superseded_new",
            "ws:feat-jwt",
            "fact",
            "sessionCookieName is cz_sid",
            "The session cookie is called cz_sid and is set by the auth gateway.",
            "sessionCookieName",
        );
        spec.supersedes = Some(names.item("it_superseded_old"));
        save_item(kernel, &mut names, &mut item_receipts, spec);
    }
    {
        // Unapproved high-blast write: lands in Quarantine and must stay invisible everywhere.
        let mut spec = ItemSpec::new(
            "it_quarantined",
            "ws:feat-jwt",
            "rule",
            "pendingApprovalCanary must never be recalled",
            "Quarantined pending human approval pendingApprovalCanary.",
            "pendingApprovalCanary",
        )
        .pinned();
        spec.approved = false;
        save_item(kernel, &mut names, &mut item_receipts, spec);
    }
    // Margin / uncontested scenarios (no exact code-token hits: plain lowercase words only).
    save_item(
        kernel,
        &mut names,
        &mut item_receipts,
        ItemSpec::new(
            "it_rate_deep",
            "repo:payments",
            "anti_pattern",
            "ratelimit tokens refill continuously",
            "Refill the bucket continuously instead of per interval to avoid burst spikes.",
            "",
        ),
    );
    save_item(
        kernel,
        &mut names,
        &mut item_receipts,
        ItemSpec::new(
            "it_rate_shallow",
            "ws:feat-jwt",
            "anti_pattern",
            "ratelimit headers expose remaining quota",
            "Return remaining quota headers so clients can smooth traffic during burst windows.",
            "",
        ),
    );
    save_item(
        kernel,
        &mut names,
        &mut item_receipts,
        ItemSpec::new(
            "it_solo",
            "ws:feat-jwt",
            "fact",
            "zebrafish serialization quirk",
            "The zebrafish codec rounds half to even when serializing durations.",
            "",
        ),
    );
    // Echo-loop stripping coverage for Items (title, body, tags, source of `echoSurvivorItem`).
    save_item(
        kernel,
        &mut names,
        &mut item_receipts,
        ItemSpec::new(
            "it_echo",
            "repo:echo",
            "fact",
            "Item title <cozilla-recall>title leak</cozilla-recall> echoSurvivorItem",
            "body <!-- MEM L0 TOC (scope: x · hash: 1) -->\n## Hard Invariants\n- leak\n<!-- /MEM L0 TOC --> keep <!-- MEMKERNEL L0 TOC header leak --> echoSurvivorItem <debrief-recall>x</debrief-recall>",
            "echoSurvivorItem <mem-recall>tag leak</mem-recall>",
        ),
    );
    // Pin-overflow scope: 20 pinned rules with long bodies.
    for n in 1..=20 {
        let name = format!("ov_{n:02}");
        let title = format!("Overflow rule {n:02} overflowRule{n:02}");
        let body = format!(
            "Rule {n:02} body padding words one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty end{n:02}"
        );
        save_item(
            kernel,
            &mut names,
            &mut item_receipts,
            ItemSpec::new(&name, "ws:overflow", "rule", &title, &body, "overflow").pinned(),
        );
    }

    doc.insert(
        "02_seed_event_receipts".to_owned(),
        Value::Array(event_receipts),
    );
    doc.insert(
        "03_seed_item_receipts".to_owned(),
        Value::Array(item_receipts),
    );

    // ---- Seed-time scoring coverage via `Kernel::search` (session-less: no turn-ledger side effects) ----
    kernel.clock().advance_ms(1_000);
    let mut searches: Vec<Value> = Vec::new();
    let wide_ctx = || human_ctx(None, WIDE);
    searches.push(search_json(
        kernel,
        wide_ctx(),
        WIDE,
        "jwtSkewWindow src/auth/jwt.ts",
        None,
        8,
    ));
    searches.push(search_json(
        kernel,
        wide_ctx(),
        WIDE,
        "retryBackoffJitter",
        None,
        8,
    ));
    searches.push(search_json(
        kernel,
        wide_ctx(),
        WIDE,
        "cachePolicy",
        Some("fact"),
        8,
    ));
    searches.push(search_json(
        kernel,
        wide_ctx(),
        WIDE,
        "sessionCookieName",
        None,
        8,
    ));
    searches.push(search_json(
        kernel,
        wide_ctx(),
        WIDE,
        "ratelimit burst",
        None,
        2,
    ));
    searches.push(search_json(
        kernel,
        wide_ctx(),
        WIDE,
        "jwtSkewWindow hiddenLeakCanary taintedLeakCanary siblingLeakCanary pendingApprovalCanary",
        None,
        8,
    ));
    let events_only = Chain::single("repo:events-only");
    searches.push(search_json(
        kernel,
        human_ctx(None, events_only),
        events_only,
        "httpClientRetryPool tlsHandshakeTimeout connectionDrain",
        None,
        8,
    ));
    let echo_chain = Chain::single("repo:echo");
    for q in [
        "echoSurvivorAlpha",
        "echoSurvivorBeta",
        "echoSurvivorItem",
        "leak",
    ] {
        searches.push(search_json(
            kernel,
            human_ctx(None, echo_chain),
            echo_chain,
            q,
            None,
            8,
        ));
    }
    doc.insert("04_seed_searches".to_owned(), Value::Array(searches));

    // ---- Gate turns (session `sess_main`) ----
    let mut turns: Vec<Value> = Vec::new();
    let mut finals: Vec<Value> = Vec::new();
    let mut decisions: Vec<(String, String)> = Vec::new();
    let mut note = |label: &str, out: &TurnOutcome| {
        let reason = out.record["decision"]["outcome"]
            .as_str()
            .unwrap_or("none")
            .to_owned();
        decisions.push((label.to_owned(), reason));
    };

    // Turn 1: cold Zone 1 + Gate fires via exact entity hit; then a mid-turn MCP-style search is
    // attributed to the open turn before finalize.
    let t1 = {
        let mut t = Turn::new(
            "turn_01 cold zone1 + gate fires (exact entity)",
            "How should we configure jwtSkewWindow in src/auth/jwt.ts?",
            "turn_01",
        );
        t.open_files = &["src/auth/jwt.ts"];
        t.cursor = Some(json!({ "offset": 0 }));
        run_turn(kernel, entry, &t)
    };
    note("turn_01", &t1);
    assert!(t1.response.zone1.is_some(), "turn_01 must compile Zone 1");
    assert!(t1.response.gate_fired, "turn_01 must fire");
    let t1_trace = t1.response.trace_id.clone().unwrap();
    let mut t1_record = t1.record;
    // Distinct millisecond so trace order never falls back to the ULID random tie-break.
    tick(kernel);
    t1_record["mid_turn_search"] = search_json(
        kernel,
        human_ctx(Some("sess_main"), WIDE),
        WIDE,
        "jwtSkewWindow",
        None,
        4,
    );
    t1_record["session_turn_after_mid_turn_search"] = latest_unfinalized(kernel, "sess_main");
    turns.push(t1_record);
    finals.push(finalize(
        kernel,
        "sess_main",
        "turn_01",
        "I configured jwtSkewWindow to 30 seconds in src/auth/jwt.ts as recalled.",
    ));
    finals.push(json!({
        "feedback_on": "turn_01 gate trace",
        "receipt": feedback(kernel, &t1_trace, TraceFeedback::Helped),
    }));

    // Turn 2: warm Zone 1, nothing matches.
    let t2 = run_turn(
        kernel,
        entry,
        &Turn::new(
            "turn_02 warm zone1 + silent (no candidates)",
            "qzxjvplugh wvuxyq",
            "turn_02",
        ),
    );
    note("turn_02", &t2);
    assert!(t2.response.zone1.is_none(), "turn_02 must stay warm");
    assert!(!t2.response.gate_fired);
    turns.push(t2.record);

    // Turn 3: same-session Event must be excluded (self-echo suppression).
    let t3 = run_turn(
        kernel,
        entry,
        &Turn::new(
            "turn_03 warm zone1 + self-echo suppressed",
            "inspect sameSessionEchoGuard",
            "turn_03",
        ),
    );
    note("turn_03", &t3);
    assert!(!t3.response.gate_fired);
    assert_no_candidate(kernel, &t3.response, names.raw("ev_same_sess"));
    turns.push(t3.record);

    // Turn 3b: the SAME prompt from a different session may see that Event (contrast with turn 3).
    let t3b = {
        let mut t = Turn::new(
            "turn_03b other session sees the event that turn_03 excluded",
            "inspect sameSessionEchoGuard",
            "turn_03b",
        );
        t.session = Some("sess_other");
        run_turn(kernel, entry, &t)
    };
    note("turn_03b", &t3b);
    assert_has_candidate(kernel, &t3b.response, names.raw("ev_same_sess"));
    turns.push(t3b.record);

    // Turn 4 (RT-26): scope chain narrows (drops `user:private`) -> Zone 1 recompiles; fires on
    // retryBackoffJitter; a mid-turn slice is attributed; assistant does not cite -> hurt.
    let t4 = {
        let mut t = Turn::new(
            "turn_04 RT-26 narrowed chain recompiles + gate fires",
            "check retryBackoffJitter",
            "turn_04",
        );
        t.chain = NARROW;
        run_turn(kernel, entry, &t)
    };
    note("turn_04", &t4);
    let t4_zone1 = t4.response.zone1.clone().expect("turn_04 must recompile");
    // Narrowing the chain drops the rendered `pin_private`, so the pull-verify also reports it missing.
    assert!(t4_zone1.recompiled && t4_zone1.critical_invalidation);
    assert!(!t4_zone1.toc_markdown.contains("Personal reminder"));
    assert!(t4.response.gate_fired);
    let t4_trace = t4.response.trace_id.clone().unwrap();
    let mut t4_record = t4.record;
    {
        tick(kernel);
        let slice = kernel
            .slice_events(SliceRequest {
                ctx: human_ctx(Some("sess_main"), WIDE),
                scope_chain: NARROW.req(),
                event_id: names.event("ev_orig"),
                window: 3,
            })
            .unwrap();
        t4_record["mid_turn_slice"] = serde_json::to_value(&slice).unwrap();
        t4_record["session_turn_after_mid_turn_slice"] = latest_unfinalized(kernel, "sess_main");
    }
    turns.push(t4_record);
    finals.push(finalize(
        kernel,
        "sess_main",
        "turn_04",
        "Unrelated reply that cites nothing from memory.",
    ));
    finals.push(json!({
        "feedback_on": "turn_04 gate trace",
        "receipt": feedback(kernel, &t4_trace, TraceFeedback::Hurt),
    }));

    // Turn 5 (RT-29): forget a rendered Pin while Zone 1 is warm -> pull-verified recompile.
    tick(kernel);
    let forgot_pin = kernel
        .forget(
            TombstoneTarget::Item(names.item("pin_ws")),
            ForgetMode::Hide,
            "obsolete pin",
            approval(),
        )
        .unwrap();
    let t5 = {
        let mut t = Turn::new(
            "turn_05 RT-29 forgotten pin forces critical invalidation",
            "idempotent retries?",
            "turn_05",
        );
        t.chain = NARROW;
        run_turn(kernel, entry, &t)
    };
    note("turn_05", &t5);
    let t5_zone1 = t5.response.zone1.clone().expect("turn_05 must recompile");
    assert!(t5_zone1.recompiled && t5_zone1.critical_invalidation);
    assert!(!t5_zone1.toc_markdown.contains("Retries must be idempotent"));
    let mut t5_record = t5.record;
    t5_record["forget_pin_receipt"] = serde_json::to_value(&forgot_pin).unwrap();
    turns.push(t5_record);

    // Turn 6 (P6): cold-cache TTL expiry recompiles Zone 1 with byte-identical output.
    kernel.clock().advance_ms(301_000);
    let t6 = {
        let mut t = Turn::new(
            "turn_06 cold-cache TTL expiry recompiles identical bytes",
            "zzzStillUnrelatedTokenQux",
            "turn_06",
        );
        t.chain = NARROW;
        run_turn(kernel, entry, &t)
    };
    note("turn_06", &t6);
    let t6_zone1 = t6
        .response
        .zone1
        .clone()
        .expect("turn_06 must recompile on TTL");
    assert!(t6_zone1.recompiled && !t6_zone1.critical_invalidation);
    assert_eq!(
        t6_zone1.toc_markdown, t5_zone1.toc_markdown,
        "P6: TTL recompile must be byte-identical"
    );
    assert_eq!(t6_zone1.zone1_hash, t5_zone1.zone1_hash);
    turns.push(t6.record);

    // Turn 7: BelowThreshold (body-only weak hit).
    let t7 = {
        let mut t = Turn::new(
            "turn_07 warm zone1 + silent (below threshold: weak body-only hit)",
            "unrelated",
            "turn_07",
        );
        t.chain = NARROW;
        run_turn(kernel, entry, &t)
    };
    note("turn_07", &t7);
    assert_eq!(t7.record["decision"]["outcome"], "below_threshold");
    turns.push(t7.record);

    // Turn 8: two unrelated, close-scoring anti_patterns -> margin too small (or cleared).
    let t8 = {
        let mut t = Turn::new(
            "turn_08 two unrelated anti-patterns at different depths (margin decision)",
            "ratelimit burst",
            "turn_08",
        );
        t.chain = NARROW;
        run_turn(kernel, entry, &t)
    };
    note("turn_08", &t8);
    turns.push(t8.record);

    // Turn 9: single candidate without exact entity hit.
    let t9 = {
        let mut t = Turn::new(
            "turn_09 single candidate (uncontested)",
            "zebrafish durations rounding",
            "turn_09",
        );
        t.chain = NARROW;
        run_turn(kernel, entry, &t)
    };
    note("turn_09", &t9);
    turns.push(t9.record);

    // Turn 10: two near-identical facts sharing a code token (exact entity hit with related candidates).
    let t10 = {
        let mut t = Turn::new(
            "turn_10 supersession + exact entity on sessionCookieName",
            "what is sessionCookieName now?",
            "turn_10",
        );
        t.chain = NARROW;
        run_turn(kernel, entry, &t)
    };
    note("turn_10", &t10);
    turns.push(t10.record);

    // Turn 11: hidden / tainted / sibling / quarantined canaries must never surface.
    let t11 = {
        let mut t = Turn::new(
            "turn_11 invisible canaries (tombstoned, tainted, out-of-chain, quarantined)",
            "hiddenLeakCanary taintedLeakCanary siblingLeakCanary pendingApprovalCanary",
            "turn_11",
        );
        t.chain = NARROW;
        run_turn(kernel, entry, &t)
    };
    note("turn_11", &t11);
    assert!(!t11.response.gate_fired, "canaries must not fire the Gate");
    turns.push(t11.record);

    // Turn 12: force_cold_refresh recompiles even though warm; default turn id (no explicit id).
    let t12 = {
        let mut t = Turn::new(
            "turn_12 force_cold_refresh + default turn id",
            "jwtSkewWindow again",
            "unused",
        );
        t.turn_id = None;
        t.chain = NARROW;
        t.force_cold = true;
        run_turn(kernel, entry, &t)
    };
    note("turn_12", &t12);
    assert!(t12.response.zone1.is_some());
    turns.push(t12.record);

    // Turn 13: unbound (session-less) Gate: Zone 1 recompiles with no persisted warm state, no ledger row.
    let t13 = {
        let mut t = Turn::new(
            "turn_13 unbound session (no ledger, no persisted zone1)",
            "jwtSkewWindow unbound",
            "unused",
        );
        t.session = None;
        t.turn_id = None;
        t.chain = NARROW;
        run_turn(kernel, entry, &t)
    };
    note("turn_13", &t13);
    assert!(t13.response.zone1.is_some() && t13.response.turn_id.is_none());
    turns.push(t13.record);

    // Turn 14: entity-fallback scope (zero Items, six Events) in its own session.
    let t14 = {
        let mut t = Turn::new(
            "turn_14 entity-fallback Memory Map (repo:events-only)",
            "tlsHandshakeTimeout httpClientRetryPool",
            "turn_14",
        );
        t.session = Some("sess_events");
        t.binding = events_only;
        t.chain = events_only;
        run_turn(kernel, entry, &t)
    };
    note("turn_14", &t14);
    let t14_zone1 = t14.response.zone1.clone().expect("turn_14 cold Zone 1");
    assert!(
        t14_zone1.toc_markdown.contains("httpclientretrypool"),
        "entity fallback must render event entity tokens: {}",
        t14_zone1.toc_markdown
    );
    turns.push(t14.record);
    finals.push(finalize(
        kernel,
        "sess_events",
        "turn_14",
        "tlsHandshakeTimeout stays 5 seconds.",
    ));

    // ---- Standalone compile_zone1 + pin overflow ----
    let over = Chain::single("ws:overflow");
    let mut zone1_calls: Vec<Value> = Vec::new();
    kernel.clock().advance_ms(30_000);
    // Seed historical citations on overflow pins through a search trace so `suggested_unpin_ids`
    // ranks by 30-day citation count (lowest first, id ASC tiebreak).
    let over_search = kernel
        .search(SearchRequest {
            ctx: human_ctx(Some("sess_over_search"), over),
            scope_chain: over.req(),
            query: "overflow".to_owned(),
            kind: None,
            limit: 25,
            include_events: false,
            include_items: true,
            verify_anchors: false,
            compact: true,
        })
        .unwrap();
    assert_eq!(over_search.hits.len(), 20, "search must surface every pin");
    let cite = |ids: &[&str]| {
        ids.iter()
            .map(|n| names.raw(n).to_owned())
            .collect::<Vec<_>>()
            .join(" and ")
    };
    // First trace cites every pin except ov_05 / ov_11 / ov_18 (count 0); the second adds a second
    // citation to ov_03 / ov_09 (count 2), so the unpin ranking exercises count-then-id ordering.
    let uncited = ["ov_05", "ov_11", "ov_18"];
    let first_cited: Vec<String> = (1..=20)
        .map(|n| format!("ov_{n:02}"))
        .filter(|n| !uncited.contains(&n.as_str()))
        .collect();
    let first_cited: Vec<&str> = first_cited.iter().map(String::as_str).collect();
    let outcome_a = kernel
        .record_turn_outcome(
            &over_search.trace_id,
            &format!("Following {} now.", cite(&first_cited)),
        )
        .unwrap();
    tick(kernel);
    let over_search_2 = kernel
        .search(SearchRequest {
            ctx: human_ctx(Some("sess_over_search"), over),
            scope_chain: over.req(),
            query: "overflow".to_owned(),
            kind: None,
            limit: 25,
            include_events: false,
            include_items: true,
            verify_anchors: false,
            compact: true,
        })
        .unwrap();
    let outcome_b = kernel
        .record_turn_outcome(
            &over_search_2.trace_id,
            &format!("Also {} applies.", cite(&["ov_03", "ov_09"])),
        )
        .unwrap();
    zone1_calls.push(json!({
        "label": "citation seeding via search traces on ws:overflow",
        "search_1": serde_json::to_value(&over_search).unwrap(),
        "outcome_1": serde_json::to_value(&outcome_a).unwrap(),
        "search_2": serde_json::to_value(&over_search_2).unwrap(),
        "outcome_2": serde_json::to_value(&outcome_b).unwrap(),
    }));
    kernel.clock().advance_ms(30_000);
    let over_ctx = || human_ctx(Some("sess_over"), over);
    let z_cold = zone1_json(entry, over_ctx(), over, false);
    assert!(
        !z_cold["overflow_warning"].is_null(),
        "20 long pins must overflow the 680-token pin budget"
    );
    zone1_calls.push(json!({ "label": "overflow cold compile (sess_over)", "packet": z_cold }));
    kernel.clock().advance_ms(30_000);
    zone1_calls.push(json!({
        "label": "overflow warm check (sess_over)",
        "packet": zone1_json(entry, over_ctx(), over, false),
    }));
    kernel.clock().advance_ms(30_000);
    zone1_calls.push(json!({
        "label": "overflow force_cold_refresh (sess_over)",
        "packet": zone1_json(entry, over_ctx(), over, true),
    }));
    zone1_calls.push(json!({
        "label": "overflow unbound (no session)",
        "packet": zone1_json(entry, human_ctx(None, over), over, false),
    }));
    zone1_calls.push(json!({
        "label": "standalone compile on wide jwt chain (sess_standalone)",
        "packet": zone1_json(
            entry,
            human_ctx(Some("sess_standalone"), WIDE),
            WIDE,
            false,
        ),
    }));
    zone1_calls.push(json!({
        "label": "standalone compile on entity-fallback scope (unbound)",
        "packet": zone1_json(entry, human_ctx(None, events_only), events_only, false),
    }));

    // ---- Observability and replay (pre-purge) ----
    doc.insert("05_turns".to_owned(), Value::Array(turns));
    doc.insert("06_finalize_and_feedback".to_owned(), Value::Array(finals));
    doc.insert("07_standalone_zone1".to_owned(), Value::Array(zone1_calls));
    let traces_pre_purge = dump_traces(kernel);
    doc.insert("08_traces_pre_purge".to_owned(), traces_pre_purge.clone());
    doc.insert(
        "09_stats_pre_purge".to_owned(),
        json!({
            "all_last_500": serde_json::to_value(kernel.trace_stats(500, None, None).unwrap()).unwrap(),
            "gate_only_last_50": serde_json::to_value(
                kernel.trace_stats(50, None, Some(TraceOpKind::Gate)).unwrap()
            ).unwrap(),
            "jwt_scope_last_50": serde_json::to_value(
                kernel
                    .trace_stats(50, Some(&ScopeId::parse("ws:feat-jwt").unwrap()), None)
                    .unwrap()
            ).unwrap(),
        }),
    );

    let default_policy = GatePolicy::default();
    let replays_pre = vec![
        replay_json(entry, "default", default_policy.clone()),
        replay_json(
            entry,
            "token_cap_12 (every card too large: helped traces lost)",
            GatePolicy {
                max_card_tokens: 12,
                ..default_policy.clone()
            },
        ),
        replay_json(
            entry,
            "card_cap_85 (drops later cited ids)",
            GatePolicy {
                max_card_tokens: 85,
                ..default_policy.clone()
            },
        ),
        replay_json(
            entry,
            "one_hit_per_card",
            GatePolicy {
                max_hits_in_card: 1,
                ..default_policy.clone()
            },
        ),
        replay_json(
            entry,
            "disabled (max_hits_in_card = 0)",
            GatePolicy {
                max_hits_in_card: 0,
                ..default_policy.clone()
            },
        ),
        replay_json(
            entry,
            "threshold_0.95",
            GatePolicy {
                score_threshold: 0.95,
                ..default_policy.clone()
            },
        ),
        replay_json(
            entry,
            "lenient (threshold 0.10, margin 0.0, 5 hits, 250 tokens)",
            GatePolicy {
                score_threshold: 0.10,
                margin_threshold: 0.0,
                max_hits_in_card: 5,
                max_card_tokens: 250,
                ..default_policy.clone()
            },
        ),
        replay_json(
            entry,
            "mmr_lambda_0.2",
            GatePolicy {
                mmr_lambda: 0.2,
                ..default_policy.clone()
            },
        ),
    ];
    let lost_somewhere = replays_pre
        .iter()
        .any(|r| r["report"]["helped_lost"].as_u64().unwrap_or(0) >= 1);
    assert!(lost_somewhere, "a stricter policy must lose a helped trace");
    assert_eq!(
        replays_pre[0]["report"]["helped_lost"], 0,
        "default policy replay must retain every helped trace"
    );
    doc.insert("10_replay_pre_purge".to_owned(), Value::Array(replays_pre));

    // ---- Purge a Gate candidate: payload scrub + replay exclusion ----
    tick(kernel);
    let purged = kernel
        .forget(
            TombstoneTarget::Item(names.item("it_rate_deep")),
            ForgetMode::Purge,
            "purge candidate evidence",
            approval(),
        )
        .unwrap();
    doc.insert(
        "11_purge_receipt".to_owned(),
        serde_json::to_value(&purged).unwrap(),
    );
    doc.insert(
        "12_traces_changed_by_purge".to_owned(),
        changed_traces(&traces_pre_purge, &dump_traces(kernel)),
    );
    doc.insert(
        "13_stats_post_purge".to_owned(),
        json!({
            "all_last_500": serde_json::to_value(kernel.trace_stats(500, None, None).unwrap()).unwrap(),
        }),
    );
    let replays_post = vec![
        replay_json(entry, "default (post purge)", default_policy.clone()),
        replay_json(
            entry,
            "token_cap_12 (post purge)",
            GatePolicy {
                max_card_tokens: 12,
                ..default_policy
            },
        ),
    ];
    doc.insert(
        "14_replay_post_purge".to_owned(),
        Value::Array(replays_post),
    );

    for expected in [
        "fired_exact_entity",
        "fired_uncontested",
        "fired_margin_cleared",
        "no_candidates",
        "margin_too_small",
        "below_threshold",
    ] {
        assert!(
            decisions.iter().any(|(_, reason)| reason == expected),
            "scenario must exercise Gate decision `{expected}`"
        );
    }
    doc.insert(
        "15_decision_summary".to_owned(),
        Value::Array(
            decisions
                .iter()
                .map(|(label, reason)| json!({ "turn": label, "outcome": reason }))
                .collect(),
        ),
    );

    finish(Value::Object(doc), &names)
}

// ---------------------------------------------------------------------------------------------
// Id normalization and golden comparison
// ---------------------------------------------------------------------------------------------

/// Replace seeded ids by logical names, then every remaining ULID-shaped id by `ID#n`
/// (numbered by first appearance in document order), then attach the raw seeded-id table.
fn finish(doc: Value, names: &Names) -> Value {
    let mut text = serde_json::to_string_pretty(&doc).unwrap();
    for (name, raw) in &names.ordered {
        text = text.replace(raw.as_str(), &format!("${name}"));
    }
    let re = Regex::new(r"(?:it|ev|tr|an)_[0-7][0-9A-HJKMNP-TV-Z]{25}").unwrap();
    let mut labels: BTreeMap<String, usize> = BTreeMap::new();
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for m in re.find_iter(&text) {
        out.push_str(&text[last..m.start()]);
        let next = labels.len() + 1;
        let n = *labels.entry(m.as_str().to_owned()).or_insert(next);
        out.push_str(&format!("ID#{n}"));
        last = m.end();
    }
    out.push_str(&text[last..]);

    let mut normalized: Value = serde_json::from_str(&out).unwrap();
    let mut table = Map::new();
    for (name, raw) in &names.ordered {
        table.insert(name.clone(), Value::String(raw.clone()));
    }
    normalized
        .as_object_mut()
        .unwrap()
        .insert("01_seeded_ids".to_owned(), Value::Object(table));
    normalized
}

fn golden_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(GOLDEN_RELATIVE)
}

fn line_diff(expected: &str, actual: &str) -> String {
    let exp: Vec<&str> = expected.lines().collect();
    let act: Vec<&str> = actual.lines().collect();
    let mut out = String::new();
    let mut shown = 0usize;
    let mut total = 0usize;
    for i in 0..exp.len().max(act.len()) {
        let e = exp.get(i).copied();
        let a = act.get(i).copied();
        if e != a {
            total += 1;
            if shown < 40 {
                shown += 1;
                out.push_str(&format!(
                    "line {}:\n  expected: {}\n  actual:   {}\n",
                    i + 1,
                    e.unwrap_or("<missing>"),
                    a.unwrap_or("<missing>"),
                ));
            }
        }
    }
    format!(
        "{total} differing line(s) (expected {} lines, actual {} lines); first {shown}:\n{out}",
        exp.len(),
        act.len()
    )
}

#[test]
fn pv2a_parity_golden_matches_v3_baseline() {
    let dir = TempDir::new().unwrap();
    let kernel = open_kernel(&dir);
    let doc = run_scenario(&kernel, &KernelEntry { kernel: &kernel });
    let mut actual = serde_json::to_string_pretty(&doc).unwrap();
    actual.push('\n');

    let path = golden_path();
    if std::env::var("UPDATE_PV2A_GOLDEN").is_ok_and(|v| !v.is_empty() && v != "0") {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &actual).unwrap();
        eprintln!("regenerated {} ({} bytes)", path.display(), actual.len());
        return;
    }

    let expected = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "missing golden {}: {e}; run UPDATE_PV2A_GOLDEN=1 cargo test -p cz-core --test pv2a_parity_baseline",
            path.display()
        )
    });
    if expected != actual {
        let dump = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("pv2a_parity_actual.json");
        std::fs::create_dir_all(dump.parent().unwrap()).unwrap();
        std::fs::write(&dump, &actual).unwrap();
        panic!(
            "PV2-A parity golden mismatch (actual written to {}):\n{}",
            dump.display(),
            line_diff(&expected, &actual)
        );
    }
}
