#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]
//! PV2-A typed recall seams: `inspect_zone1_state`, `retrieve_recall_candidates`, `commit_zone1`,
//! and `commit_recall` (`CON-06`, `PRV-04`, `RT-36`, `RT-40`, v3 turn-ledger parity).

use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use cz_core::{
    AuthorId, ChannelName, Clock, CommitRecallRequest, CommitZone1Request, EnsureScopeRequest,
    EventId, FinalizeTurnRequest, ForgetMode, GateCandidatesPayload, GateRequest, GateResponse,
    HitSource, HumanApproval, IngestRequest, ItemId, Kernel, KernelConfig, KernelError,
    RecallCandidatesRequest, RecallCandidatesResponse, RequestContext, SaveItemRequest,
    ScopeChainRequest, ScopeId, SearchRequest, SessionId, Sha256Hex, TokenCount, TombstoneTarget,
    TraceCandidateSummary, TraceOpKind, Zone1CommitUpdate, lexical_jaccard,
};
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};
use tempfile::TempDir;

type SimKernel = Kernel<SimClock, SimWorkspaceFs, SimEntropy>;

const SCOPE: &str = "repo:rc";
const SID: &str = "sess_rc";
const QUERY: &str = "frobnicate_widget crash handler";

fn open_at(path: &Path, busy_timeout_ms: u32) -> SimKernel {
    open_at_generation(path, busy_timeout_ms, 0)
}

/// Re-open a store as a later process: later clock and fresh entropy so new IDs never collide.
fn open_at_generation(path: &Path, busy_timeout_ms: u32, generation: u32) -> SimKernel {
    let mut config = KernelConfig::for_db(path.join("store.db"));
    config.busy_timeout_ms = busy_timeout_ms;
    let base = SimClock::default().now_ms().0;
    Kernel::open(
        config,
        SimClock::new(base + i64::from(generation) * 60_000),
        SimWorkspaceFs::new(),
        SimEntropy::new(0x000d_eb1e_f000_0001 + u64::from(generation)),
    )
    .unwrap()
}

fn scope() -> ScopeId {
    ScopeId::parse(SCOPE).unwrap()
}

fn chain() -> ScopeChainRequest {
    ScopeChainRequest::single(scope())
}

fn ctx_with(sid: Option<&str>) -> RequestContext {
    RequestContext::new(
        sid.map(|s| SessionId::parse(s).unwrap()),
        AuthorId::parse("alice:human").unwrap(),
        ChannelName::parse("cli").unwrap(),
        chain(),
        None,
    )
}

fn ctx() -> RequestContext {
    ctx_with(Some(SID))
}

fn approval() -> HumanApproval {
    HumanApproval::from_explicit_human(AuthorId::parse("alice:human").unwrap(), "test").unwrap()
}

fn item(kind: &str, title: &str, body: &str, tags: &str, pinned: bool) -> SaveItemRequest {
    SaveItemRequest {
        ctx: ctx(),
        scope: scope(),
        kind: kind.to_owned(),
        title: title.to_owned(),
        body: body.to_owned(),
        tags: tags.to_owned(),
        pinned,
        supersedes_id: None,
        corrects_id: None,
        source_ids: Vec::new(),
        relies_on: Vec::new(),
        root_id: None,
        anchors: Vec::new(),
        meta: json!({}),
        approval: Some(approval()),
    }
}

fn event(kernel: &SimKernel, sid: &str, entities: &str, title: &str, kind: &str) -> EventId {
    kernel
        .ingest(vec![IngestRequest {
            scope: scope(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("cli").unwrap(),
            event_time: kernel.clock().now_ms(),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: Some(SessionId::parse(sid).unwrap()),
            bound_session_id: None,
            external_ref: None,
            entities: entities.to_owned(),
            title: title.to_owned(),
            body: String::new(),
            raw: String::new(),
            kind: kind.to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap()
        .remove(0)
        .event_id
        .unwrap()
}

struct Seeded {
    pin_a: ItemId,
    pin_b: ItemId,
    top: ItemId,
    second: ItemId,
    ev_src: EventId,
    ev_peer: EventId,
    ev_self: EventId,
}

/// Deterministic store: identical call sequences on two kernels yield identical IDs.
fn seed(kernel: &SimKernel, fillers: usize) -> Seeded {
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: scope(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    let ev_src = event(
        kernel,
        "sess_other",
        "migration",
        "Ran db migration",
        "outcome",
    );
    let ev_peer = event(
        kernel,
        "sess_other",
        "frobnicate_widget",
        "frobnicate_widget crash seen by peer",
        "turn",
    );
    let ev_self = event(
        kernel,
        SID,
        "frobnicate_widget",
        "frobnicate_widget crash seen by me",
        "turn",
    );
    let pin_a = kernel
        .save_item(item(
            "rule",
            "Always run cargo fmt",
            "before commit",
            "fmt",
            true,
        ))
        .unwrap()
        .item
        .id;
    let pin_b = kernel
        .save_item(item(
            "rule",
            "Never commit secrets",
            "use the vault",
            "secrets",
            true,
        ))
        .unwrap()
        .item
        .id;
    let mut top_req = item(
        "anti_pattern",
        "Never call frobnicate_widget from the crash handler",
        "Deadlocks the reactor thread",
        "frobnicate_widget crash",
        false,
    );
    top_req.source_ids = vec![ev_src.as_str().to_owned()];
    let top = kernel.save_item(top_req).unwrap().item.id;
    let second = kernel
        .save_item(item(
            "fact",
            "Widget crash notes",
            "crash handler retries twice",
            "widget",
            false,
        ))
        .unwrap()
        .item
        .id;
    for i in 0..fillers {
        kernel
            .save_item(item(
                "fact",
                &format!("Crash handler note number {i}"),
                &format!("handler detail {i} about crash recovery"),
                &format!("note{i}"),
                false,
            ))
            .unwrap();
    }
    // Unrelated rows keep the matching terms below the >50% document-frequency drop (`SRC-01`).
    for i in 0..fillers * 2 {
        kernel
            .save_item(item(
                "fact",
                &format!("Unrelated topic {i}"),
                &format!("gardening tomatoes batch {i}"),
                &format!("garden{i}"),
                false,
            ))
            .unwrap();
    }
    Seeded {
        pin_a,
        pin_b,
        top,
        second,
        ev_src,
        ev_peer,
        ev_self,
    }
}

fn gate_request(sid: &str, turn_id: Option<&str>, cursor: Option<Value>) -> GateRequest {
    GateRequest {
        ctx: ctx_with(Some(sid)),
        scope_chain: chain(),
        prompt: QUERY.to_owned(),
        open_files: Vec::new(),
        active_resources: Vec::new(),
        force_cold_refresh: false,
        turn_id: turn_id.map(str::to_owned),
        turn_cursor: cursor,
    }
}

fn retrieve(kernel: &SimKernel, limit: usize) -> RecallCandidatesResponse {
    kernel
        .retrieve_recall_candidates(RecallCandidatesRequest {
            ctx: ctx(),
            scope_chain: chain(),
            query: QUERY.to_owned(),
            kind: None,
            include_events: true,
            include_items: true,
            compact: true,
            exclude_caller_session_events: true,
            exclude_pinned_items: true,
            limit,
        })
        .unwrap()
}

/// Build a Gate-shaped payload from retrieved candidates (summaries + upper-triangular Jaccard).
fn payload_from(resp: &RecallCandidatesResponse) -> GateCandidatesPayload {
    let cands = &resp.candidates;
    let mut pairwise = Vec::new();
    for i in 0..cands.len() {
        for j in (i + 1)..cands.len() {
            pairwise.push(lexical_jaccard(&cands[i].word_set, &cands[j].word_set));
        }
    }
    GateCandidatesPayload {
        candidates: cands
            .iter()
            .map(|c| TraceCandidateSummary {
                id: c.hit.id.clone(),
                source: c.hit.source,
                score: c.hit.score,
                raw_bm25: c.hit.raw_bm25,
                bm25_norm: c.hit.bm25_norm,
                entity_boost: c.hit.entity_boost,
                scope_bonus: c.hit.scope_bonus,
                kind_bonus: c.hit.kind_bonus,
                trust_mult: c.hit.trust_mult,
                anchor_mult: c.hit.anchor_mult,
                scope_depth: c.hit.scope_depth,
                anchor_status: c.hit.anchor_status,
                has_exact_entity_hit: c.hit.has_exact_entity_hit,
                token_cost: 10,
                byte_cost: Some(40),
                root_id: c.hit.root_id.clone(),
                citation_tokens: c.citation_tokens.clone(),
                pinned: c.hit.pinned,
            })
            .collect(),
        pairwise_jaccard: pairwise,
        card_overhead_tokens: 10,
        card_overhead_bytes: Some(40),
        decision_reason: None,
        trigger_candidate_id: None,
        zone1_recompiled: Some(true),
        zone1_critical_invalidation: Some(false),
        erasure_affected: false,
    }
}

fn hash(byte: u8) -> Sha256Hex {
    Sha256Hex::from_digest([byte; 32])
}

/// A firing Gate commit built purely from the new read seams (no SQL, no `run_gate`).
fn firing_request(kernel: &SimKernel, s: &Seeded, turn_id: &str) -> CommitRecallRequest {
    let resp = retrieve(kernel, 10);
    let top_hit = resp
        .candidates
        .iter()
        .find(|c| c.hit.id == s.top.as_str())
        .expect("top item is a candidate");
    assert_eq!(top_hit.hit.source_ids, vec![s.ev_src.as_str().to_owned()]);
    let status = kernel.inspect_zone1_state(&ctx(), &chain()).unwrap();
    CommitRecallRequest {
        ctx: ctx(),
        scope_chain: chain(),
        zone1_update: Some(Zone1CommitUpdate {
            zone1_hash: hash(9),
            pinned_ids: vec![s.pin_a.clone(), s.pin_b.clone()],
            scope_chain_hash: status.scope_chain_hash,
            compiled_at: kernel.clock().now_ms(),
            expected_prev_compiled_at: status.observed_zone1_compiled_at,
        }),
        rendered_pin_ids: vec![s.pin_a.clone(), s.pin_b.clone()],
        zone1_hash: hash(9),
        candidates_payload: payload_from(&resp),
        emitted_ids: vec![s.top.as_str().to_owned()],
        referenced_source_ids: top_hit.hit.source_ids.clone(),
        exclude_caller_session_events: true,
        exclude_pinned_items: true,
        gate_fired: true,
        injected_tokens: TokenCount(30),
        turn_id: Some(turn_id.to_owned()),
        turn_cursor: Some(json!({"offset": 1})),
        start_us: kernel.clock().monotonic_us(),
    }
}

/// Every durable side effect `commit_recall` may produce, read through a separate connection.
#[derive(Debug, PartialEq)]
struct WriteSnapshot {
    gate_traces: Vec<Vec<Value>>,
    session_state: Option<Vec<Value>>,
    session_turns: Vec<Vec<Value>>,
}

fn row_values(r: &rusqlite::Row<'_>, n: usize) -> rusqlite::Result<Vec<Value>> {
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let v: rusqlite::types::Value = r.get(i)?;
        out.push(match v {
            rusqlite::types::Value::Null => Value::Null,
            rusqlite::types::Value::Integer(x) => json!(x),
            rusqlite::types::Value::Real(x) => json!(x),
            rusqlite::types::Value::Text(t) => Value::String(t),
            rusqlite::types::Value::Blob(b) => json!(b),
        });
    }
    Ok(out)
}

/// Gate trace rows WITHOUT `trace_id` (generated) — every other column is compared verbatim.
const TRACE_COLS: &str = "scope_id, channel, model_id, op_kind, latency_ms, zone1_hash, gate_fired, \
     injected_tokens, emitted_ids_json, cited, cited_ids_json, candidates_json, feedback, created_at";

fn snapshot(kernel: &SimKernel, sid: &str) -> WriteSnapshot {
    let conn = Connection::open(&kernel.config().db_path).unwrap();
    let mut stmt = conn
        .prepare(&format!(
            "SELECT {TRACE_COLS} FROM traces WHERE op_kind = 'gate' ORDER BY rowid"
        ))
        .unwrap();
    let gate_traces = stmt
        .query_map([], |r| row_values(r, 14))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let session_state = conn
        .query_row(
            "SELECT zone1_hash, zone1_compiled_at, zone1_pinned_ids_json, scope_chain_hash,
                    last_turn_at, scope_id, author_id, tainted
             FROM session_state WHERE session_id = ?1",
            params![sid],
            |r| row_values(r, 8),
        )
        .optional()
        .unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT turn_id, json_array_length(trace_ids_json), cursor_json, finalized
             FROM session_turns WHERE session_id = ?1 ORDER BY turn_id",
        )
        .unwrap();
    let session_turns = stmt
        .query_map(params![sid], |r| row_values(r, 4))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    WriteSnapshot {
        gate_traces,
        session_state,
        session_turns,
    }
}

/// Assert the writer's `busy_timeout` is back at `configured`: a competing lock held for ~150 ms
/// must be waited out (a leaked 25 ms commit timeout would return `Busy`).
fn assert_writer_waits_out_contention(kernel: &SimKernel, db: &Path) {
    let (locked_tx, locked_rx) = mpsc::channel();
    let db = db.to_path_buf();
    let holder = std::thread::spawn(move || {
        let mut conn = Connection::open(db).unwrap();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        locked_tx.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(150));
        tx.commit().unwrap();
    });
    locked_rx.recv().unwrap();
    let started = Instant::now();
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: ScopeId::parse("repo:contention").unwrap(),
            parent_id: None,
            ephemeral: false,
            protected: false,
        })
        .unwrap();
    assert!(started.elapsed() >= Duration::from_millis(60));
    holder.join().unwrap();
}

// ============================================================================
// retrieve_recall_candidates / inspect_zone1_state
// ============================================================================

#[test]
fn retrieve_recall_candidates_reproduces_gate_trace_candidates() {
    let dir = TempDir::new().unwrap();
    let kernel = open_at(dir.path(), 5_000);
    let s = seed(&kernel, 14);

    let gate = kernel
        .run_gate(gate_request(SID, Some("t1"), None))
        .unwrap();
    let trace = kernel.get_trace(gate.trace_id.as_ref().unwrap()).unwrap();
    let stored = trace.gate_payload().unwrap();
    assert_eq!(
        stored.candidates.len(),
        10,
        "fixture must overflow the top-10"
    );

    let resp = retrieve(&kernel, 10);
    assert_eq!(resp.resolved_scopes, vec![(scope(), 0)]);
    assert_eq!(resp.candidates.len(), stored.candidates.len());
    for (got, want) in resp.candidates.iter().zip(&stored.candidates) {
        assert_eq!(got.hit.id, want.id);
        assert_eq!(got.hit.source, want.source);
        assert_eq!(got.hit.score.to_bits(), want.score.to_bits());
        assert_eq!(got.hit.raw_bm25.to_bits(), want.raw_bm25.to_bits());
        assert_eq!(got.hit.bm25_norm.to_bits(), want.bm25_norm.to_bits());
        assert_eq!(got.hit.entity_boost.to_bits(), want.entity_boost.to_bits());
        assert_eq!(got.hit.kind_bonus.to_bits(), want.kind_bonus.to_bits());
        assert_eq!(got.hit.scope_depth, want.scope_depth);
        assert_eq!(got.hit.root_id, want.root_id);
        assert_eq!(got.hit.pinned, want.pinned);
        assert_eq!(got.hit.has_exact_entity_hit, want.has_exact_entity_hit);
        assert_eq!(got.citation_tokens, want.citation_tokens);
    }
    // Pairwise Jaccard over the returned word sets equals the stored matrix bit-for-bit.
    assert_eq!(
        payload_from(&resp)
            .pairwise_jaccard
            .iter()
            .map(|f| f.to_bits())
            .collect::<Vec<_>>(),
        stored
            .pairwise_jaccard
            .iter()
            .map(|f| f.to_bits())
            .collect::<Vec<_>>()
    );
    // Same-session Events and Pins never surface; peer Events do.
    let ids: Vec<&str> = resp.candidates.iter().map(|c| c.hit.id.as_str()).collect();
    assert!(!ids.contains(&s.ev_self.as_str()));
    assert!(!ids.contains(&s.pin_a.as_str()) && !ids.contains(&s.pin_b.as_str()));
    assert_eq!(resp.candidates[0].hit.id, s.top.as_str());

    // `limit` only truncates: the top-10 is a prefix of a wider retrieval.
    let wide = retrieve(&kernel, 50);
    assert!(wide.candidates.len() > 10);
    let wide_ids: Vec<&str> = wide.candidates[..10]
        .iter()
        .map(|c| c.hit.id.as_str())
        .collect();
    assert_eq!(wide_ids, ids);

    // Retrieval is trace-free.
    assert_eq!(
        kernel
            .list_traces_filtered(100, None, Some(TraceOpKind::Search))
            .unwrap()
            .len(),
        0
    );

    for limit in [0, 51] {
        let err = kernel
            .retrieve_recall_candidates(RecallCandidatesRequest {
                ctx: ctx(),
                scope_chain: chain(),
                query: QUERY.to_owned(),
                kind: None,
                include_events: true,
                include_items: true,
                compact: true,
                exclude_caller_session_events: true,
                exclude_pinned_items: true,
                limit,
            })
            .unwrap_err();
        assert!(matches!(err, KernelError::InvalidInput(_)), "{err:?}");
    }
    // Scope widening is refused before any read.
    let err = kernel
        .retrieve_recall_candidates(RecallCandidatesRequest {
            ctx: ctx(),
            scope_chain: ScopeChainRequest::single(ScopeId::parse("user:secret").unwrap()),
            query: QUERY.to_owned(),
            kind: None,
            include_events: true,
            include_items: true,
            compact: true,
            exclude_caller_session_events: true,
            exclude_pinned_items: true,
            limit: 10,
        })
        .unwrap_err();
    assert!(matches!(err, KernelError::PrivilegeViolation(_)), "{err:?}");
}

#[test]
fn inspect_zone1_state_reports_warm_state_and_pulls_rendered_pins() {
    let dir = TempDir::new().unwrap();
    let kernel = open_at(dir.path(), 5_000);
    let s = seed(&kernel, 0);

    let cold = kernel.inspect_zone1_state(&ctx(), &chain()).unwrap();
    assert_eq!(cold.resolved_scopes, vec![(scope(), 0)]);
    assert!(cold.warm.is_none());
    assert!(cold.observed_zone1_compiled_at.is_none());
    assert!(!cold.any_rendered_pin_missing);

    let gate = kernel.run_gate(gate_request(SID, None, None)).unwrap();
    let z1 = gate.zone1.expect("first turn compiles Zone 1");
    let warm = kernel.inspect_zone1_state(&ctx(), &chain()).unwrap();
    assert_eq!(warm.scope_chain_hash, cold.scope_chain_hash);
    let w = warm.warm.clone().expect("warm state after a Gate turn");
    assert_eq!(w.zone1_hash, z1.zone1_hash);
    assert_eq!(w.pinned_ids, z1.pinned_ids);
    assert_eq!(w.scope_chain_hash, Some(warm.scope_chain_hash.clone()));
    assert_eq!(w.last_turn_at, Some(kernel.clock().now_ms()));
    assert_eq!(w.zone1_compiled_at, Some(kernel.clock().now_ms()));
    assert_eq!(warm.observed_zone1_compiled_at, w.zone1_compiled_at);
    assert!(!warm.any_rendered_pin_missing);

    // Unbound callers never see Session state.
    let unbound = kernel
        .inspect_zone1_state(&ctx_with(None), &chain())
        .unwrap();
    assert!(unbound.warm.is_none());

    kernel
        .forget(
            TombstoneTarget::Item(s.pin_b.clone()),
            ForgetMode::Hide,
            "obsolete",
            approval(),
        )
        .unwrap();
    let after = kernel.inspect_zone1_state(&ctx(), &chain()).unwrap();
    assert!(after.any_rendered_pin_missing);
    // ... exactly as v3's warm path decides: the next Gate turn recompiles with critical invalidation.
    let g2 = kernel.run_gate(gate_request(SID, None, None)).unwrap();
    assert!(g2.zone1.as_ref().unwrap().critical_invalidation);
    assert!(
        !kernel
            .inspect_zone1_state(&ctx(), &chain())
            .unwrap()
            .any_rendered_pin_missing
    );
    let _ = s.pin_a;
}

// ============================================================================
// commit_recall: v3 trace-row parity (happy path)
// ============================================================================

#[test]
fn commit_recall_happy_path_writes_the_same_rows_as_run_gate() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let a = open_at(dir_a.path(), 5_000);
    let b = open_at(dir_b.path(), 5_000);
    let sa = seed(&a, 3);
    let sb = seed(&b, 3);
    assert_eq!(sa.top, sb.top, "deterministic seeding yields identical IDs");

    let cursor = json!({"offset": 7});
    let gate: GateResponse = a
        .run_gate(gate_request(SID, Some("turn_1"), Some(cursor.clone())))
        .unwrap();
    assert!(gate.gate_fired, "fixture must make the Gate fire");
    let z1 = gate.zone1.clone().unwrap();
    let trace_a = a.get_trace(gate.trace_id.as_ref().unwrap()).unwrap();

    // Reproduce on B via the typed seams only.
    let status = b.inspect_zone1_state(&ctx(), &chain()).unwrap();
    assert!(status.warm.is_none());
    let resp_b = retrieve(&b, 10);
    let mut referenced = Vec::new();
    for id in &gate.emitted_ids {
        let c = resp_b.candidates.iter().find(|c| &c.hit.id == id).unwrap();
        referenced.extend(c.hit.source_ids.iter().take(1).cloned());
    }
    let receipt = b
        .commit_recall(CommitRecallRequest {
            ctx: ctx(),
            scope_chain: chain(),
            zone1_update: Some(Zone1CommitUpdate {
                zone1_hash: z1.zone1_hash.clone(),
                pinned_ids: z1.pinned_ids.clone(),
                scope_chain_hash: status.scope_chain_hash.clone(),
                compiled_at: b.clock().now_ms(),
                expected_prev_compiled_at: status.observed_zone1_compiled_at,
            }),
            rendered_pin_ids: z1.pinned_ids.clone(),
            zone1_hash: z1.zone1_hash.clone(),
            candidates_payload: trace_a.gate_payload().unwrap(),
            emitted_ids: gate.emitted_ids.clone(),
            referenced_source_ids: referenced,
            exclude_caller_session_events: true,
            exclude_pinned_items: true,
            gate_fired: gate.gate_fired,
            injected_tokens: gate.injected_tokens,
            turn_id: Some("turn_1".to_owned()),
            turn_cursor: Some(cursor.clone()),
            start_us: b.clock().monotonic_us(),
        })
        .unwrap();
    assert_eq!(receipt.turn_id.as_deref(), Some("turn_1"));
    assert_eq!(receipt.emitted_ids, gate.emitted_ids);

    let snap_a = snapshot(&a, SID);
    let snap_b = snapshot(&b, SID);
    assert_eq!(snap_a.gate_traces.len(), 1);
    assert_eq!(
        snap_a, snap_b,
        "trace row, session_state, and turn ledger are byte-identical"
    );

    let turn_a = a
        .get_turn(&SessionId::parse(SID).unwrap(), Some("turn_1"))
        .unwrap()
        .unwrap();
    let turn_b = b
        .get_turn(&SessionId::parse(SID).unwrap(), Some("turn_1"))
        .unwrap()
        .unwrap();
    assert_eq!(turn_b.trace_ids, vec![receipt.trace_id.clone()]);
    assert_eq!(turn_a.cursor, turn_b.cursor);
    assert_eq!(turn_a.finalized, turn_b.finalized);

    // Warm follow-up turn: no Zone 1 update, rendered warm pins revalidated, trace still matches.
    a.clock().advance_ms(1_000);
    b.clock().advance_ms(1_000);
    let gate2 = a.run_gate(gate_request(SID, Some("turn_2"), None)).unwrap();
    assert!(gate2.zone1.is_none());
    let trace_a2 = a.get_trace(gate2.trace_id.as_ref().unwrap()).unwrap();
    let warm = b
        .inspect_zone1_state(&ctx(), &chain())
        .unwrap()
        .warm
        .unwrap();
    b.commit_recall(CommitRecallRequest {
        ctx: ctx(),
        scope_chain: chain(),
        zone1_update: None,
        rendered_pin_ids: warm.pinned_ids,
        zone1_hash: warm.zone1_hash,
        candidates_payload: trace_a2.gate_payload().unwrap(),
        emitted_ids: gate2.emitted_ids.clone(),
        referenced_source_ids: Vec::new(),
        exclude_caller_session_events: true,
        exclude_pinned_items: true,
        gate_fired: gate2.gate_fired,
        injected_tokens: gate2.injected_tokens,
        turn_id: Some("turn_2".to_owned()),
        turn_cursor: None,
        start_us: b.clock().monotonic_us(),
    })
    .unwrap();
    assert_eq!(snapshot(&a, SID), snapshot(&b, SID));
}

#[test]
fn commit_zone1_persists_the_same_session_state_as_compile_zone1() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let a = open_at(dir_a.path(), 5_000);
    let b = open_at(dir_b.path(), 5_000);
    seed(&a, 0);
    seed(&b, 0);

    let pkt = a
        .compile_zone1(cz_core::Zone1Request {
            ctx: ctx(),
            scope_chain: chain(),
            force_cold_refresh: false,
        })
        .unwrap();
    let status = b.inspect_zone1_state(&ctx(), &chain()).unwrap();
    b.commit_zone1(CommitZone1Request {
        ctx: ctx(),
        scope_chain: chain(),
        update: Zone1CommitUpdate {
            zone1_hash: pkt.zone1_hash.clone(),
            pinned_ids: pkt.pinned_ids.clone(),
            scope_chain_hash: status.scope_chain_hash,
            compiled_at: b.clock().now_ms(),
            expected_prev_compiled_at: status.observed_zone1_compiled_at,
        },
    })
    .unwrap();
    assert_eq!(snapshot(&a, SID), snapshot(&b, SID));

    // Unbound callers cannot persist Session state.
    let err = b
        .commit_zone1(CommitZone1Request {
            ctx: ctx_with(None),
            scope_chain: chain(),
            update: Zone1CommitUpdate {
                zone1_hash: pkt.zone1_hash.clone(),
                pinned_ids: Vec::new(),
                scope_chain_hash: hash(1),
                compiled_at: b.clock().now_ms(),
                expected_prev_compiled_at: None,
            },
        })
        .unwrap_err();
    assert!(matches!(err, KernelError::InvalidInput(_)), "{err:?}");

    // A forgotten Pin conflicts and leaves session_state untouched.
    let before = snapshot(&b, SID);
    b.forget(
        TombstoneTarget::Item(pkt.pinned_ids[0].clone()),
        ForgetMode::Hide,
        "gone",
        approval(),
    )
    .unwrap();
    b.clock().advance_ms(10);
    let err = b
        .commit_zone1(CommitZone1Request {
            ctx: ctx(),
            scope_chain: chain(),
            update: Zone1CommitUpdate {
                zone1_hash: hash(3),
                pinned_ids: pkt.pinned_ids.clone(),
                scope_chain_hash: hash(4),
                compiled_at: b.clock().now_ms(),
                expected_prev_compiled_at: None,
            },
        })
        .unwrap_err();
    assert!(matches!(err, KernelError::Conflict(_)), "{err:?}");
    assert_eq!(snapshot(&b, SID), before);
}

// ============================================================================
// RT-36: failed ledger write, writer contention, concurrent invalidation
// ============================================================================

#[test]
fn rt36_failed_ledger_write_rolls_back_trace_zone1_and_last_turn_at() {
    let dir = TempDir::new().unwrap();
    let kernel = open_at(dir.path(), 2_000);
    let s = seed(&kernel, 0);
    kernel
        .run_gate(gate_request(SID, Some("t0"), None))
        .unwrap();
    kernel.clock().advance_ms(5_000);
    let before = snapshot(&kernel, SID);
    assert_eq!(before.gate_traces.len(), 1);

    let side = Connection::open(&kernel.config().db_path).unwrap();
    side.execute_batch(
        "CREATE TRIGGER fail_ledger BEFORE INSERT ON session_turns
         BEGIN SELECT RAISE(ABORT, 'injected_ledger_failure'); END;",
    )
    .unwrap();
    let err = kernel
        .commit_recall(firing_request(&kernel, &s, "t_fail"))
        .unwrap_err();
    assert!(matches!(err, KernelError::Storage(_)), "{err:?}");
    assert_eq!(snapshot(&kernel, SID), before, "zero partial writes");
    assert_writer_waits_out_contention(&kernel, dir.path().join("store.db").as_path());

    side.execute_batch("DROP TRIGGER fail_ledger;").unwrap();
    let receipt = kernel
        .commit_recall(firing_request(&kernel, &s, "t_fail"))
        .unwrap();
    assert_eq!(receipt.turn_id.as_deref(), Some("t_fail"));
    let after = snapshot(&kernel, SID);
    assert_eq!(after.gate_traces.len(), 2);
    assert_eq!(
        after.session_state.as_ref().unwrap()[0],
        json!(hash(9).as_str())
    );
    assert_eq!(
        after.session_state.as_ref().unwrap()[4],
        json!(kernel.clock().now_ms().0)
    );
}

#[test]
fn rt36_writer_contention_returns_busy_fast_and_restores_busy_timeout() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("store.db");
    let kernel = open_at(dir.path(), 2_000);
    let s = seed(&kernel, 0);
    let before = snapshot(&kernel, SID);

    let mut holder = Connection::open(&db).unwrap();
    let lock = holder
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    let req = firing_request(&kernel, &s, "t_busy");
    let started = Instant::now();
    let err = kernel.commit_recall(req).unwrap_err();
    assert!(matches!(err, KernelError::Busy(_)), "{err:?}");
    assert!(
        started.elapsed() < Duration::from_millis(250),
        "commit must honour the 25 ms budget, took {:?}",
        started.elapsed()
    );
    drop(lock);
    assert_eq!(snapshot(&kernel, SID), before);
    assert_writer_waits_out_contention(&kernel, &db);

    // After a Conflict exit, too.
    let mut stale = firing_request(&kernel, &s, "t_conflict");
    stale
        .rendered_pin_ids
        .push(ItemId::parse("it_00000000000000000000000000").unwrap());
    assert!(matches!(
        kernel.commit_recall(stale),
        Err(KernelError::Conflict(_))
    ));
    assert_writer_waits_out_contention(&kernel, &db);

    // After an Ok exit, too.
    kernel
        .commit_recall(firing_request(&kernel, &s, "t_ok"))
        .unwrap();
    assert_writer_waits_out_contention(&kernel, &db);
}

#[derive(Clone, Copy, Debug)]
enum Race {
    None,
    HideCandidateItem,
    PurgeCandidateItem,
    QuarantineCandidateItem,
    SupersedeCandidateItem,
    CorrectCandidateItem,
    TaintCandidateItem,
    PinCandidateItem,
    HideCandidateEvent,
    TaintCandidateEvent,
    HideRenderedPin,
    QuarantineRenderedPin,
    UnpinRenderedPin,
    HideReferencedSource,
    TaintReferencedSource,
    ForgedSameSessionEvent,
}

fn apply_race(kernel: &SimKernel, s: &Seeded, race: Race, req: &mut CommitRecallRequest) {
    let side = Connection::open(&kernel.config().db_path).unwrap();
    let sql = |stmt: &str, id: &str| {
        side.execute(stmt, params![id]).unwrap();
    };
    let forget = |target: TombstoneTarget, mode: ForgetMode| {
        kernel.forget(target, mode, "race", approval()).unwrap();
    };
    match race {
        Race::None => {}
        Race::HideCandidateItem => forget(TombstoneTarget::Item(s.top.clone()), ForgetMode::Hide),
        Race::PurgeCandidateItem => {
            forget(TombstoneTarget::Item(s.second.clone()), ForgetMode::Purge);
        }
        Race::QuarantineCandidateItem => {
            kernel.quarantine_item(&s.second, "race").unwrap();
        }
        Race::SupersedeCandidateItem | Race::CorrectCandidateItem => {
            let mut successor = item("fact", "Successor note", "replaces it", "successor", false);
            if matches!(race, Race::SupersedeCandidateItem) {
                successor.supersedes_id = Some(s.second.clone());
            } else {
                successor.corrects_id = Some(s.second.clone());
            }
            kernel.save_item(successor).unwrap();
        }
        Race::TaintCandidateItem => sql(
            "UPDATE items SET trust_tier = 'tainted' WHERE id = ?1",
            s.second.as_str(),
        ),
        Race::PinCandidateItem => sql(
            "UPDATE items SET pinned = 1 WHERE id = ?1",
            s.second.as_str(),
        ),
        Race::HideCandidateEvent => {
            forget(TombstoneTarget::Event(s.ev_peer.clone()), ForgetMode::Hide);
        }
        Race::TaintCandidateEvent => sql(
            "UPDATE events SET trust_tier = 'tainted' WHERE id = ?1",
            s.ev_peer.as_str(),
        ),
        Race::HideRenderedPin => forget(TombstoneTarget::Item(s.pin_a.clone()), ForgetMode::Hide),
        Race::QuarantineRenderedPin => {
            kernel.quarantine_item(&s.pin_b, "race").unwrap();
        }
        Race::UnpinRenderedPin => sql(
            "UPDATE items SET pinned = 0 WHERE id = ?1",
            s.pin_b.as_str(),
        ),
        Race::HideReferencedSource => {
            forget(TombstoneTarget::Event(s.ev_src.clone()), ForgetMode::Hide);
        }
        Race::TaintReferencedSource => sql(
            "UPDATE events SET trust_tier = 'tainted' WHERE id = ?1",
            s.ev_src.as_str(),
        ),
        Race::ForgedSameSessionEvent => {
            let mut forged = req.candidates_payload.candidates[0].clone();
            forged.id = s.ev_self.as_str().to_owned();
            forged.root_id = forged.id.clone();
            forged.source = HitSource::Event;
            req.candidates_payload.candidates.push(forged);
            let n = req.candidates_payload.candidates.len();
            req.candidates_payload.pairwise_jaccard =
                vec![0.0; GateCandidatesPayload::expected_pair_count(n)];
        }
    }
}

#[test]
fn rt36_rt40_invalidation_between_retrieval_and_commit_conflicts_with_zero_writes() {
    let races = [
        Race::None,
        Race::HideCandidateItem,
        Race::PurgeCandidateItem,
        Race::QuarantineCandidateItem,
        Race::SupersedeCandidateItem,
        Race::CorrectCandidateItem,
        Race::TaintCandidateItem,
        Race::PinCandidateItem,
        Race::HideCandidateEvent,
        Race::TaintCandidateEvent,
        Race::HideRenderedPin,
        Race::QuarantineRenderedPin,
        Race::UnpinRenderedPin,
        Race::HideReferencedSource,
        Race::TaintReferencedSource,
        Race::ForgedSameSessionEvent,
    ];
    for race in races {
        let dir = TempDir::new().unwrap();
        let kernel = open_at(dir.path(), 2_000);
        let s = seed(&kernel, 0);
        // Phase A (read-only) happens BEFORE the concurrent write.
        let mut req = firing_request(&kernel, &s, "t_race");
        let cand_ids: Vec<&str> = req
            .candidates_payload
            .candidates
            .iter()
            .map(|c| c.id.as_str())
            .collect();
        assert!(cand_ids.contains(&s.second.as_str()), "{race:?}");
        assert!(cand_ids.contains(&s.ev_peer.as_str()), "{race:?}");

        apply_race(&kernel, &s, race, &mut req);
        let before = snapshot(&kernel, SID);
        let res = kernel.commit_recall(req);
        if matches!(race, Race::None) {
            res.unwrap();
            assert_eq!(snapshot(&kernel, SID).gate_traces.len(), 1);
        } else {
            let err = res.unwrap_err();
            assert!(matches!(err, KernelError::Conflict(_)), "{race:?}: {err:?}");
            assert_eq!(snapshot(&kernel, SID), before, "{race:?}: zero writes");
            assert!(before.gate_traces.is_empty() && before.session_turns.is_empty());
        }
    }
}

#[test]
fn commit_recall_rejects_inconsistent_inputs_before_locking() {
    let dir = TempDir::new().unwrap();
    let kernel = open_at(dir.path(), 2_000);
    let s = seed(&kernel, 0);
    let base = firing_request(&kernel, &s, "t_inv");

    let mut cases: Vec<(&str, CommitRecallRequest)> = Vec::new();
    let mut r = base.clone();
    r.emitted_ids = vec![s.pin_a.as_str().to_owned()];
    cases.push(("emitted not a candidate", r));
    let mut r = base.clone();
    r.emitted_ids.push(r.emitted_ids[0].clone());
    cases.push(("duplicate emitted", r));
    let mut r = base.clone();
    r.gate_fired = false;
    cases.push(("fired but marked silent", r));
    let mut r = base.clone();
    r.emitted_ids.clear();
    cases.push(("silent but marked fired", r));
    let mut r = base.clone();
    r.turn_id = Some(" ".to_owned());
    cases.push(("blank turn id", r));
    let mut r = base.clone();
    r.turn_cursor = Some(json!([1, 2]));
    cases.push(("non-object cursor", r));
    let mut r = base.clone();
    r.candidates_payload.pairwise_jaccard.pop();
    cases.push(("ragged pairwise matrix", r));
    let mut r = base.clone();
    r.referenced_source_ids = vec!["tr_x".to_owned()];
    cases.push(("non record source id", r));
    let mut r = base.clone();
    r.zone1_hash = hash(1);
    cases.push(("zone1 hash mismatch", r));
    let mut r = base.clone();
    r.ctx = ctx_with(None);
    cases.push(("zone1 update without session", r));

    let mut holder = Connection::open(&kernel.config().db_path).unwrap();
    let _lock = holder
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    for (what, req) in cases {
        let err = kernel.commit_recall(req).unwrap_err();
        assert!(
            matches!(err, KernelError::InvalidInput(_)),
            "{what}: {err:?}"
        );
    }
}

// ============================================================================
// v3 turn-ledger parity (O-1, RT-39): commit_recall == run_gate's start_session_turn_in_tx
// ============================================================================

fn silent_commit(kernel: &SimKernel, sid: &str, turn_id: &str, cursor: Option<Value>) {
    kernel
        .commit_recall(CommitRecallRequest {
            ctx: ctx_with(Some(sid)),
            scope_chain: chain(),
            zone1_update: None,
            rendered_pin_ids: Vec::new(),
            zone1_hash: hash(5),
            candidates_payload: GateCandidatesPayload {
                candidates: Vec::new(),
                pairwise_jaccard: Vec::new(),
                card_overhead_tokens: 0,
                card_overhead_bytes: None,
                decision_reason: None,
                trigger_candidate_id: None,
                zone1_recompiled: None,
                zone1_critical_invalidation: None,
                erasure_affected: false,
            },
            emitted_ids: Vec::new(),
            referenced_source_ids: Vec::new(),
            exclude_caller_session_events: true,
            exclude_pinned_items: true,
            gate_fired: false,
            injected_tokens: TokenCount(0),
            turn_id: Some(turn_id.to_owned()),
            turn_cursor: cursor,
            start_us: 0,
        })
        .unwrap();
}

/// `(trace count, cursor, finalized)` per `(session, turn)` plus total Gate trace count.
type LedgerShape = (Vec<(String, String, usize, Option<Value>, bool)>, usize);

fn ledger_shape(kernel: &SimKernel) -> LedgerShape {
    let mut rows = Vec::new();
    for sid in ["sess_a", "sess_b"] {
        let session = SessionId::parse(sid).unwrap();
        for tid in ["shared_turn", "turn_restart"] {
            if let Some(t) = kernel.get_turn(&session, Some(tid)).unwrap() {
                rows.push((
                    sid.to_owned(),
                    tid.to_owned(),
                    t.trace_ids.len(),
                    t.cursor,
                    t.finalized,
                ));
            }
        }
    }
    let gates = kernel
        .list_traces_filtered(1_000, None, Some(TraceOpKind::Gate))
        .unwrap()
        .len();
    (rows, gates)
}

fn mid_turn_search(kernel: &SimKernel, sid: &str) {
    kernel
        .search(SearchRequest {
            ctx: ctx_with(Some(sid)),
            scope_chain: chain(),
            query: "crash".to_owned(),
            kind: None,
            limit: 5,
            include_events: true,
            include_items: true,
            verify_anchors: false,
            compact: true,
        })
        .unwrap();
}

fn finalize(kernel: &SimKernel, sid: &str, tid: &str) {
    kernel
        .finalize_turn(FinalizeTurnRequest {
            session_id: SessionId::parse(sid).unwrap(),
            turn_id: Some(tid.to_owned()),
            assistant_text: "done".to_owned(),
            observed_model: None,
        })
        .unwrap();
}

/// Runs the same ledger scenario through `run_gate` (v3) or `commit_recall` (PV2-A) and records
/// the ledger shape after every step, including across Kernel restarts.
fn ledger_scenario(dir: &Path, via_commit: bool) -> Vec<LedgerShape> {
    let turn = |k: &SimKernel, sid: &str, tid: &str, cursor: Option<Value>| {
        if via_commit {
            silent_commit(k, sid, tid, cursor);
        } else {
            k.run_gate(gate_request(sid, Some(tid), cursor)).unwrap();
        }
    };
    let mut shapes = Vec::new();
    {
        let k = open_at(dir, 2_000);
        seed(&k, 0);
        turn(&k, "sess_a", "turn_restart", Some(json!({"offset": 10})));
        mid_turn_search(&k, "sess_a");
        shapes.push(ledger_shape(&k));
    }
    {
        // Retry after a Kernel restart with the same (session, turn).
        let k = open_at_generation(dir, 2_000, 1);
        turn(&k, "sess_a", "turn_restart", Some(json!({"offset": 11})));
        shapes.push(ledger_shape(&k));
        finalize(&k, "sess_a", "turn_restart");
        shapes.push(ledger_shape(&k));
    }
    {
        // Retry after finalization: v3 re-opens the row.
        let k = open_at_generation(dir, 2_000, 2);
        turn(&k, "sess_a", "turn_restart", None);
        shapes.push(ledger_shape(&k));
        // Same turn_id in two Sessions stays isolated.
        turn(&k, "sess_a", "shared_turn", Some(json!({"a": 1})));
        turn(&k, "sess_b", "shared_turn", Some(json!({"b": 1})));
        mid_turn_search(&k, "sess_a");
        finalize(&k, "sess_a", "shared_turn");
        shapes.push(ledger_shape(&k));
    }
    shapes
}

#[test]
fn rt39_turn_ledger_semantics_match_v3_run_gate_exactly() {
    let dir_v3 = TempDir::new().unwrap();
    let dir_new = TempDir::new().unwrap();
    let v3 = ledger_scenario(dir_v3.path(), false);
    let new = ledger_scenario(dir_new.path(), true);
    assert_eq!(new, v3);

    // Pin down what v3 actually does (O-1): ON CONFLICT replaces trace_ids/cursor, resets finalized.
    let a = |sid: &str, tid: &str, n: usize, cursor: Option<Value>, fin: bool| {
        (sid.to_owned(), tid.to_owned(), n, cursor, fin)
    };
    assert_eq!(
        v3[0].0,
        vec![a(
            "sess_a",
            "turn_restart",
            2,
            Some(json!({"offset": 10})),
            false
        )]
    );
    assert_eq!(
        v3[1].0,
        vec![a(
            "sess_a",
            "turn_restart",
            1,
            Some(json!({"offset": 11})),
            false
        )]
    );
    assert_eq!(v3[1].1, 2);
    assert_eq!(v3[2].0, vec![a("sess_a", "turn_restart", 0, None, true)]);
    assert_eq!(v3[3].0, vec![a("sess_a", "turn_restart", 1, None, false)]);
    assert_eq!(
        v3[4].0,
        vec![
            a("sess_a", "shared_turn", 0, None, true),
            a("sess_a", "turn_restart", 1, None, false),
            a("sess_b", "shared_turn", 1, Some(json!({"b": 1})), false),
        ]
    );
    assert_eq!(v3[4].1, 5);
}
