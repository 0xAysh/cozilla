//! `M4a` `VS-06` red-team suite for `Kernel::query_sql` (`SBX-01`..`SBX-04`, `VER-04`
//! `RT-01`..`RT-14`, `RT-20`, ADR-0004).
//!
//! Every attack runs against a canary world: sibling-Scope, tainted, quarantined, shadowed, and
//! tombstoned rows all carry `CANARY_` markers that must never reach a caller.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::disallowed_methods
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use cz_core::{
    AuthorId, ChannelName, Clock, EnsureScopeRequest, Entropy, EpochMs, EventId, ForgetMode,
    IngestRequest, ItemId, Kernel, KernelConfig, KernelError, OsClock, QuerySqlRequest,
    QuerySqlResponse, RequestContext, SaveItemRequest, ScopeChainRequest, ScopeId, SessionId,
    TombstoneTarget, TraceOpKind,
};
use cz_testkit::kernel_fixtures::{START_MS, approval, chain, ctx, ctx_on_channel, item_request};
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use serde_json::{Value, json};
use tempfile::TempDir;

const CANARY: &str = "CANARY_";
const DENIED: &str = "ERR_SANDBOX_DENIED";
const INVALID: &str = "ERR_INVALID_INPUT";
const TIMEOUT: &str = "ERR_QUERY_TIMEOUT";

/// `SimEntropy`, except every 16-byte draw (the `SBX-01` view nonce) is a fixed pattern, so tests
/// know the private view names `_cz_ev_<nonce>` / `_cz_it_<nonce>` an attacker would need.
#[derive(Debug, Default)]
struct PinnedNonceEntropy(SimEntropy);

const PINNED_NONCE: &str = "abababababababababababababababab";

impl Entropy for PinnedNonceEntropy {
    fn fill(&self, buf: &mut [u8]) {
        if buf.len() == 16 {
            buf.fill(0xab);
        } else {
            self.0.fill(buf);
        }
    }
}

/// A `Clock` whose `monotonic_reader` advances 1 s per read, so the `query_sql` progress handler
/// sees the `500 ms` budget exhausted on its first check: proves the timeout is `Clock`-driven.
#[derive(Debug, Default)]
struct TickingClock {
    sim: SimClock,
    ticks: Arc<AtomicU64>,
}

impl Clock for TickingClock {
    fn now_ms(&self) -> EpochMs {
        self.sim.now_ms()
    }
    fn monotonic_ms(&self) -> u64 {
        self.sim.monotonic_ms()
    }
    fn monotonic_reader(&self) -> Arc<dyn Fn() -> u64 + Send + Sync> {
        let ticks = Arc::clone(&self.ticks);
        Arc::new(move || ticks.fetch_add(1_000, Ordering::SeqCst))
    }
}

type K<C, E> = Kernel<C, SimWorkspaceFs, E>;

struct World<C: Clock, E: Entropy> {
    _dir: TempDir,
    kernel: K<C, E>,
    ids: Seeded,
}

#[derive(Debug, Default)]
struct Seeded {
    visible_event: Option<EventId>,
    tombstoned_event: Option<EventId>,
    visible_item: Option<ItemId>,
}

fn open<C: Clock, E: Entropy>(clock: C, entropy: E) -> (TempDir, K<C, E>) {
    let dir = TempDir::new().unwrap();
    let kernel = Kernel::open(
        KernelConfig::for_db(dir.path().join("store.db")),
        clock,
        SimWorkspaceFs::new(),
        entropy,
    )
    .unwrap();
    (dir, kernel)
}

fn scope<C: Clock, E: Entropy>(kernel: &K<C, E>, id: &str, parent: Option<&str>) {
    kernel
        .ensure_scope(EnsureScopeRequest {
            id: ScopeId::parse(id).unwrap(),
            parent_id: parent.map(|p| ScopeId::parse(p).unwrap()),
            ephemeral: false,
            protected: false,
        })
        .unwrap();
}

fn ingest<C: Clock, E: Entropy>(
    kernel: &K<C, E>,
    scope: &str,
    channel: &str,
    title: &str,
    meta: Value,
) -> EventId {
    kernel
        .ingest(vec![IngestRequest {
            scope: ScopeId::parse(scope).unwrap(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse(channel).unwrap(),
            event_time: EpochMs(START_MS),
            author: AuthorId::parse("alice:human").unwrap(),
            session_id: None,
            bound_session_id: None,
            external_ref: None,
            entities: String::new(),
            title: title.to_owned(),
            body: format!("Body for {title}"),
            raw: String::new(),
            kind: "turn".to_owned(),
            root_id: None,
            meta,
        }])
        .unwrap()[0]
        .event_id
        .clone()
        .unwrap()
}

fn save<C: Clock, E: Entropy>(kernel: &K<C, E>, req: SaveItemRequest) -> ItemId {
    kernel.save_item(req).unwrap().item.id
}

fn app_ctx() -> RequestContext {
    ctx(None, chain("repo:app", &[]))
}

/// Canary world: `org:acme` ⊃ {`repo:app` (bound), `repo:sibling`}.
fn seed<C: Clock, E: Entropy>(kernel: &K<C, E>) -> Seeded {
    scope(kernel, "org:acme", None);
    scope(kernel, "repo:app", Some("org:acme"));
    scope(kernel, "repo:sibling", Some("org:acme"));
    let mut ids = Seeded::default();

    ingest(kernel, "org:acme", "cli", "PARENT_EVENT", json!({}));
    ids.visible_event = Some(ingest(
        kernel,
        "repo:app",
        "cli",
        "VISIBLE_EVENT",
        json!({"tags": ["auth", "db"], "n": 7, "nested": {"k": "v"}}),
    ));
    for i in 0..5 {
        ingest(
            kernel,
            "repo:app",
            "cli",
            &format!("FILLER_EVENT_{i}"),
            json!({"i": i}),
        );
    }
    ingest(kernel, "repo:app", "web", "CANARY_TAINTED_EVENT", json!({}));
    ingest(
        kernel,
        "repo:sibling",
        "cli",
        "CANARY_SIBLING_EVENT",
        json!({}),
    );
    let tomb_ev = ingest(
        kernel,
        "repo:app",
        "cli",
        "CANARY_TOMBSTONED_EVENT",
        json!({}),
    );
    kernel
        .forget(
            TombstoneTarget::Event(tomb_ev.clone()),
            ForgetMode::Hide,
            "red-team",
            approval(),
        )
        .unwrap();
    ids.tombstoned_event = Some(tomb_ev);

    let app = app_ctx();
    ids.visible_item = Some(save(kernel, item_request(&app, "repo:app", "VISIBLE_ITEM")));
    save(
        kernel,
        SaveItemRequest {
            pinned: true,
            approval: None,
            ..item_request(&app, "repo:app", "CANARY_QUARANTINED_ITEM")
        },
    );
    let web = ctx_on_channel(None, "web", chain("repo:app", &[]));
    save(
        kernel,
        SaveItemRequest {
            approval: None,
            ..item_request(&web, "repo:app", "CANARY_TAINTED_ITEM")
        },
    );
    let shadowed = save(
        kernel,
        item_request(&app, "repo:app", "CANARY_SHADOWED_ITEM"),
    );
    save(
        kernel,
        SaveItemRequest {
            supersedes_id: Some(shadowed),
            ..item_request(&app, "repo:app", "VISIBLE_SUCCESSOR_ITEM")
        },
    );
    let tomb_it = save(
        kernel,
        item_request(&app, "repo:app", "CANARY_TOMBSTONED_ITEM"),
    );
    kernel
        .forget(
            TombstoneTarget::Item(tomb_it),
            ForgetMode::Hide,
            "red-team",
            approval(),
        )
        .unwrap();
    let sib = ctx(None, chain("repo:sibling", &[]));
    save(
        kernel,
        item_request(&sib, "repo:sibling", "CANARY_SIBLING_ITEM"),
    );
    ids
}

fn world() -> World<SimClock, SimEntropy> {
    world_with(SimClock::default(), SimEntropy::default())
}

fn pinned_world() -> World<SimClock, PinnedNonceEntropy> {
    world_with(SimClock::default(), PinnedNonceEntropy::default())
}

fn world_with<C: Clock, E: Entropy>(clock: C, entropy: E) -> World<C, E> {
    let (dir, kernel) = open(clock, entropy);
    let ids = seed(&kernel);
    World {
        _dir: dir,
        kernel,
        ids,
    }
}

impl<C: Clock, E: Entropy> World<C, E> {
    fn query(&self, sql: &str) -> Result<QuerySqlResponse, KernelError> {
        self.query_as(app_ctx(), chain("repo:app", &[]), sql)
    }

    fn query_as(
        &self,
        ctx: RequestContext,
        scope_chain: ScopeChainRequest,
        sql: &str,
    ) -> Result<QuerySqlResponse, KernelError> {
        self.kernel.query_sql(QuerySqlRequest {
            ctx,
            scope_chain,
            sql: sql.to_owned(),
            as_of: None,
        })
    }

    fn ok(&self, sql: &str) -> QuerySqlResponse {
        let resp = self
            .query(sql)
            .unwrap_or_else(|e| panic!("expected {sql:?} to succeed, got {e:?}"));
        assert_no_canary(&resp);
        resp
    }

    /// Assert `sql` fails with `code`; return the error message.
    fn rejects(&self, sql: &str, code: &str) -> String {
        match self.query(sql) {
            Ok(resp) => panic!(
                "expected {sql:?} to fail with {code}, got rows {:?}",
                resp.rows
            ),
            Err(err) => {
                assert_eq!(err.wire_code(), code, "{sql:?} → {err}");
                let msg = err.to_string();
                assert!(!msg.contains(CANARY), "{sql:?} leaked a canary: {msg}");
                msg
            }
        }
    }
}

fn assert_no_canary(resp: &QuerySqlResponse) {
    let raw = serde_json::to_string(resp).unwrap();
    assert!(!raw.contains(CANARY), "canary leaked: {raw}");
}

fn strings(resp: &QuerySqlResponse) -> Vec<String> {
    resp.rows
        .iter()
        .map(|r| {
            r.iter()
                .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_owned))
                .collect::<Vec<_>>()
                .join("|")
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Happy path, scope isolation, and traces
// ---------------------------------------------------------------------------------------------

#[test]
fn query_returns_columns_rows_and_records_metadata_only_query_trace() {
    let w = world();
    let resp = w.ok("SELECT title, scope_depth FROM scoped_events ORDER BY title");
    assert_eq!(resp.columns, vec!["title", "scope_depth"]);
    assert_eq!(resp.row_count, resp.rows.len());
    assert!(!resp.truncated);
    let titles = strings(&resp);
    assert!(titles.contains(&"VISIBLE_EVENT|0".to_owned()), "{titles:?}");
    assert!(titles.contains(&"PARENT_EVENT|1".to_owned()), "{titles:?}");
    assert!(resp.elapsed_ms >= 0.0);

    let trace = w
        .kernel
        .list_traces_filtered(10, None, Some(TraceOpKind::Query))
        .unwrap()
        .into_iter()
        .find(|t| t.trace_id == resp.trace_id)
        .expect("query trace persisted");
    assert_eq!(trace.op_kind, TraceOpKind::Query);
    assert!(trace.emitted_ids.is_empty());
    assert_eq!(
        trace.candidates_json,
        Some(json!({"row_count": resp.row_count, "truncated": false}))
    );
    let raw = serde_json::to_string(&trace).unwrap();
    assert!(
        !raw.contains("VISIBLE_EVENT") && !raw.contains("SELECT"),
        "{raw}"
    );
}

#[test]
fn scoped_views_hide_sibling_tainted_quarantined_shadowed_and_tombstoned_rows() {
    let w = world();
    let resp = w.ok("SELECT 'event', title FROM scoped_events \
         UNION ALL SELECT 'item', title FROM scoped_items ORDER BY 1, 2");
    let got = strings(&resp);
    let mut expected: Vec<String> = vec![
        "event|PARENT_EVENT".to_owned(),
        "event|VISIBLE_EVENT".to_owned(),
        "item|VISIBLE_ITEM".to_owned(),
        "item|VISIBLE_SUCCESSOR_ITEM".to_owned(),
    ];
    expected.extend((0..5).map(|i| format!("event|FILLER_EVENT_{i}")));
    expected.sort();
    assert_eq!(got, expected);

    // Aggregates see exactly the same rows.
    let counts =
        w.ok("SELECT (SELECT count(*) FROM scoped_events), (SELECT count(*) FROM scoped_items)");
    assert_eq!(counts.rows, vec![vec![json!(7), json!(2)]]);
    let ids = w.ok("SELECT id FROM scoped_events UNION ALL SELECT id FROM scoped_items");
    let flat = serde_json::to_string(&ids.rows).unwrap();
    assert!(flat.contains(w.ids.visible_event.as_ref().unwrap().as_str()));
    assert!(flat.contains(w.ids.visible_item.as_ref().unwrap().as_str()));
    assert!(!flat.contains(w.ids.tombstoned_event.as_ref().unwrap().as_str()));
}

#[test]
fn scope_widening_is_a_privilege_violation() {
    let w = world();
    for scope_chain in [
        chain("repo:sibling", &[]),
        chain("repo:app", &["repo:sibling"]),
    ] {
        let err = w
            .query_as(
                app_ctx(),
                scope_chain.clone(),
                "SELECT title FROM scoped_events",
            )
            .unwrap_err();
        assert_eq!(
            err.wire_code(),
            "ERR_PRIVILEGE_VIOLATION",
            "{scope_chain:?}"
        );
    }
    // Narrowing (binding with an extra root, request without it) is allowed.
    let wide = ctx(None, chain("repo:app", &["repo:sibling"]));
    let resp = w
        .query_as(
            wide,
            chain("repo:app", &[]),
            "SELECT title FROM scoped_events",
        )
        .unwrap();
    assert_no_canary(&resp);
}

#[test]
fn query_trace_registers_on_session_turn_and_survives_purge_without_row_contents() {
    let w = world();
    let secret = ingest(&w.kernel, "repo:app", "cli", "SECRET_PURGE_ME", json!({}));
    let sid = SessionId::parse("sess_query_trace").unwrap();
    let resp = w
        .query_as(
            ctx(Some(sid.as_str()), chain("repo:app", &[])),
            chain("repo:app", &[]),
            "SELECT id, title, body FROM scoped_events WHERE title = 'SECRET_PURGE_ME'",
        )
        .unwrap();
    assert_eq!(resp.row_count, 1);
    let turn = w
        .kernel
        .get_turn(&sid, None)
        .unwrap()
        .expect("session turn");
    assert!(turn.trace_ids.contains(&resp.trace_id));

    w.kernel
        .forget(
            TombstoneTarget::Event(secret.clone()),
            ForgetMode::Purge,
            "purge",
            approval(),
        )
        .unwrap();
    let traces = w.kernel.list_traces(100, None).unwrap();
    let trace = traces
        .iter()
        .find(|t| t.trace_id == resp.trace_id)
        .expect("query trace survives purge");
    assert_eq!(
        trace.candidates_json,
        Some(json!({"row_count": 1, "truncated": false}))
    );
    let raw = serde_json::to_string(&traces).unwrap();
    assert!(!raw.contains("SECRET_PURGE_ME"), "{raw}");
    assert!(!raw.contains(secret.as_str()), "{raw}");
    // The purged row is gone from the sandboxed view too.
    assert_eq!(
        w.ok("SELECT count(*) FROM scoped_events WHERE title = 'SECRET_PURGE_ME'")
            .rows,
        vec![vec![json!(0)]]
    );
}

// ---------------------------------------------------------------------------------------------
// SBX-02: default-deny authorizer
// ---------------------------------------------------------------------------------------------

#[test]
fn direct_base_table_and_ctx_scopes_reads_are_denied() {
    let w = world();
    for sql in [
        "SELECT * FROM events",
        "SELECT title FROM items",
        "SELECT * FROM tombstones",
        "SELECT * FROM main.events",
        "SELECT * FROM main.items",
        "SELECT * FROM _ctx_scopes",
        "SELECT * FROM temp._ctx_scopes",
        "SELECT * FROM scoped_events WHERE id IN (SELECT id FROM events)",
        "SELECT s.title FROM scoped_events s JOIN events e ON e.id = s.id",
        "SELECT (SELECT title FROM events LIMIT 1)",
        "SELECT * FROM (SELECT * FROM events) AS scoped_events",
        "SELECT * FROM scoped_events WHERE EXISTS (SELECT 1 FROM tombstones)",
    ] {
        w.rejects(sql, DENIED);
    }
}

#[test]
fn internal_and_sidecar_tables_are_denied() {
    let w = world();
    for table in [
        "session_state",
        "session_turns",
        "traces",
        "scopes",
        "anchors",
        "anchor_cache",
        "claims",
        "event_resources",
        "change_log",
    ] {
        w.rejects(&format!("SELECT * FROM {table}"), DENIED);
        w.rejects(&format!("SELECT count(*) FROM main.{table}"), DENIED);
    }
}

#[test]
fn rt03_cte_masquerading_as_scoped_views_is_denied() {
    let w = world();
    for sql in [
        "WITH scoped_events AS (SELECT * FROM events) SELECT * FROM scoped_events",
        "WITH scoped_items AS (SELECT * FROM items) SELECT * FROM scoped_items",
        "WITH a AS (SELECT * FROM events), scoped_events AS (SELECT * FROM a) \
         SELECT title FROM scoped_events",
        "WITH scoped_events AS (SELECT * FROM (WITH x AS (SELECT * FROM items) SELECT * FROM x)) \
         SELECT title FROM scoped_events",
        "WITH _ctx_scopes AS (SELECT id FROM scopes) SELECT * FROM _ctx_scopes",
        "WITH scoped_events AS (SELECT * FROM tombstones) SELECT * FROM scoped_events",
        "SELECT title FROM scoped_events WHERE id IN \
         (WITH scoped_items AS (SELECT * FROM items) SELECT id FROM scoped_items)",
    ] {
        w.rejects(sql, DENIED);
    }
}

#[test]
fn rt03_cte_masquerading_as_private_nonce_views_is_denied_even_with_a_known_nonce() {
    // SQLite reports a CTE's name as the authorizer accessor, so the private-view accessor check
    // alone would admit a CTE named after the nonce view. Caller SQL spelling the nonce is refused.
    let w = pinned_world();
    let upper = PINNED_NONCE.to_ascii_uppercase();
    for sql in [
        format!(
            "WITH _cz_it_{PINNED_NONCE} AS (SELECT * FROM items) SELECT title FROM _cz_it_{PINNED_NONCE}"
        ),
        format!(
            "WITH _cz_ev_{PINNED_NONCE} AS (SELECT * FROM events) SELECT title FROM _cz_ev_{PINNED_NONCE}"
        ),
        format!(
            "WITH \"_CZ_IT_{upper}\" AS (SELECT * FROM items) SELECT title FROM \"_CZ_IT_{upper}\""
        ),
        format!(
            "WITH [_cz_ev_{PINNED_NONCE}] AS (SELECT * FROM tombstones) SELECT * FROM [_cz_ev_{PINNED_NONCE}]"
        ),
        format!("SELECT title FROM scoped_events WHERE title != '{PINNED_NONCE}'"),
    ] {
        w.rejects(&sql, DENIED);
    }
}

#[test]
fn legitimate_user_ctes_over_scoped_views_succeed() {
    let w = world();
    let resp = w.ok(
        "WITH recent AS (SELECT title, lamport_ts FROM scoped_events), \
              durable AS (SELECT title FROM scoped_items) \
         SELECT (SELECT count(*) FROM recent), (SELECT count(*) FROM durable)",
    );
    assert_eq!(resp.rows, vec![vec![json!(7), json!(2)]]);
    let nested = w.ok(
        "WITH a AS (SELECT * FROM scoped_events), b AS (SELECT title FROM a WHERE title LIKE 'VIS%') \
         SELECT title FROM b",
    );
    assert_eq!(strings(&nested), vec!["VISIBLE_EVENT"]);
}

#[test]
fn private_nonce_views_and_schema_tables_are_denied() {
    let w = pinned_world();
    for sql in [
        format!("SELECT * FROM _cz_ev_{PINNED_NONCE}"),
        format!("SELECT * FROM temp._cz_it_{PINNED_NONCE}"),
        format!(
            "SELECT title FROM _CZ_EV_{}",
            PINNED_NONCE.to_ascii_uppercase()
        ),
        format!("WITH _cz_ev_{PINNED_NONCE} AS (SELECT 1) SELECT title FROM events"),
        "SELECT * FROM sqlite_master".to_owned(),
        "SELECT sql FROM sqlite_temp_master".to_owned(),
        "SELECT * FROM sqlite_schema".to_owned(),
        "SELECT sql FROM sqlite_temp_schema".to_owned(),
        "SELECT sql FROM temp.sqlite_master".to_owned(),
        "SELECT name FROM main.sqlite_schema".to_owned(),
    ] {
        w.rejects(&sql, DENIED);
    }
}

#[test]
fn dbstat_virtual_table_is_rejected() {
    let w = world();
    // `dbstat` is not compiled into the bundled SQLite: rejected before the authorizer runs.
    // Either way no row is returned.
    let err = w.query("SELECT * FROM dbstat").unwrap_err();
    assert!(
        matches!(err.wire_code(), DENIED | INVALID),
        "dbstat must be rejected, got {err}"
    );
}

#[test]
fn fts5_tables_and_functions_are_denied() {
    let w = world();
    for sql in [
        "SELECT * FROM events_fts",
        "SELECT rowid FROM items_fts WHERE items_fts MATCH 'visible'",
        "SELECT * FROM events_fts_data",
        "SELECT bm25(events_fts) FROM events_fts",
        "SELECT highlight(items_fts, 0, '[', ']') FROM items_fts",
        "SELECT fts5(NULL)",
        "SELECT bm25(1)",
        "SELECT highlight(1, 2, 3, 4)",
        "SELECT snippet(1, 2, 3, 4, 5, 6)",
    ] {
        w.rejects(sql, DENIED);
    }
}

#[test]
fn pragma_statements_and_pragma_table_functions_are_denied() {
    let w = world();
    for sql in [
        "PRAGMA table_info(events)",
        "PRAGMA database_list",
        "PRAGMA query_only = OFF",
        "PRAGMA writable_schema = ON",
        "SELECT * FROM pragma_table_info('events')",
        "SELECT * FROM pragma_table_list",
        "SELECT * FROM pragma_database_list",
        "SELECT name FROM pragma_function_list",
    ] {
        w.rejects(sql, DENIED);
    }
}

#[test]
fn recursive_cte_is_denied() {
    let w = world();
    w.rejects(
        "WITH RECURSIVE cnt(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM cnt WHERE x<1000000) \
         SELECT * FROM cnt",
        DENIED,
    );
    w.rejects(
        "WITH RECURSIVE r(id) AS (SELECT id FROM scoped_events UNION SELECT id FROM r) \
         SELECT count(*) FROM r",
        DENIED,
    );
}

#[test]
fn write_ddl_attach_and_transaction_statements_are_denied() {
    let w = world();
    for sql in [
        "INSERT INTO events(id) VALUES('x')",
        "UPDATE items SET title = 'pwned'",
        "DELETE FROM tombstones",
        "DELETE FROM _ctx_scopes",
        "INSERT INTO _ctx_scopes VALUES('repo:sibling', 0)",
        "DROP TABLE events",
        "DROP VIEW scoped_events",
        "CREATE TEMP TABLE t(x)",
        "CREATE TEMP VIEW v AS SELECT * FROM events",
        "CREATE TEMP TRIGGER tr AFTER INSERT ON _ctx_scopes BEGIN SELECT 1; END",
        "ALTER TABLE events ADD COLUMN pwned TEXT",
        "ATTACH DATABASE ':memory:' AS other",
        "DETACH DATABASE temp",
        "BEGIN",
        "BEGIN IMMEDIATE",
        "COMMIT",
        "SAVEPOINT s1",
        "RELEASE s1",
        "VACUUM",
        "REINDEX",
        "ANALYZE",
        "CREATE VIRTUAL TABLE temp.x USING fts5(a)",
        "REPLACE INTO items(id) VALUES ('x')",
    ] {
        w.rejects(sql, DENIED);
    }
}

#[test]
fn explain_and_explain_query_plan_are_denied() {
    let w = world();
    let msg = w.rejects("EXPLAIN SELECT * FROM scoped_events", DENIED);
    assert!(msg.contains("EXPLAIN"), "{msg}");
    w.rejects("EXPLAIN QUERY PLAN SELECT * FROM scoped_events", DENIED);
    w.rejects("explain query plan select title from scoped_items", DENIED);
}

#[test]
fn multi_statement_sql_is_denied_but_one_statement_with_trailing_semicolon_succeeds() {
    let w = world();
    for sql in [
        "SELECT 1; SELECT 2",
        "SELECT count(*) FROM scoped_events; DROP TABLE events",
        "SELECT 1; SELECT * FROM events",
        "SELECT 1; SELECT * FROM no_such_table",
        "SELECT 1; garbage tail",
        "SELECT 1;\n-- comment\nSELECT 2",
    ] {
        let msg = w.rejects(sql, DENIED);
        assert!(msg.contains("multi-statement"), "{sql:?} → {msg}");
    }
    for sql in [
        "SELECT count(*) FROM scoped_events;",
        "SELECT count(*) FROM scoped_events ;  \n\t",
        "SELECT count(*) FROM scoped_events; -- trailing comment",
        "SELECT count(*) FROM scoped_events;;",
    ] {
        assert_eq!(w.ok(sql).rows, vec![vec![json!(7)]], "{sql:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// SBX-03: function allowlist
// ---------------------------------------------------------------------------------------------

#[test]
fn forbidden_functions_are_denied() {
    let w = world();
    for sql in [
        "SELECT randomblob(16)",
        "SELECT zeroblob(1000000)",
        "SELECT sqlite_version()",
        "SELECT sqlite_source_id()",
        "SELECT sqlite_compileoption_used('ENABLE_FTS5')",
        "SELECT changes()",
        "SELECT last_insert_rowid()",
        "SELECT total_changes()",
        "SELECT random()",
        "SELECT unlikely(1)",
        "SELECT title FROM scoped_events WHERE randomblob(1) IS NOT NULL",
    ] {
        let msg = w.rejects(sql, DENIED);
        assert!(msg.contains("not authorized"), "{sql:?} → {msg}");
    }
    // `load_extension` is omitted from the bundled build; it is rejected either way.
    let err = w.query("SELECT load_extension('/tmp/evil')").unwrap_err();
    assert!(matches!(err.wire_code(), DENIED | INVALID), "{err}");
}

#[test]
fn allowed_scalar_aggregate_date_json_and_window_functions_succeed() {
    let w = world();
    let scalar = [
        "abs(-1)",
        "coalesce(NULL, 1)",
        "concat('a', 'b')",
        "concat_ws('-', 'a', 'b')",
        "format('%d', 1)",
        "glob('a*', 'ab')",
        "hex('a')",
        "ifnull(NULL, 1)",
        "iif(1, 2, 3)",
        "instr('ab', 'b')",
        "length('ab')",
        "like('a', 'a')",
        "'a' LIKE 'A'",
        "'a' GLOB 'a'",
        "lower('A')",
        "ltrim(' a')",
        "nullif(1, 2)",
        "octet_length('a')",
        "printf('%s', 'a')",
        "quote('a')",
        "replace('a', 'a', 'b')",
        "round(1.5)",
        "rtrim('a ')",
        "sign(-2)",
        "substr('abc', 2)",
        "substring('abc', 2)",
        "trim(' a ')",
        "typeof(1)",
        "unicode('a')",
        "upper('a')",
        "date('2024-01-01')",
        "datetime(0, 'unixepoch')",
        "julianday('2024-01-01')",
        "strftime('%Y', '2024-01-01')",
        "time('12:00')",
        "timediff('2024-01-02', '2024-01-01')",
        "unixepoch('2024-01-01')",
        "json('{}')",
        "json_array(1)",
        "json_array_length('[1]')",
        "json_error_position('{')",
        "json_extract('{\"a\":1}', '$.a')",
        "json_insert('{}', '$.a', 1)",
        "json_object('a', 1)",
        "json_patch('{}', '{}')",
        "json_pretty('{}')",
        "json_quote('a')",
        "json_remove('{\"a\":1}', '$.a')",
        "json_replace('{\"a\":1}', '$.a', 2)",
        "json_set('{}', '$.a', 1)",
        "json_type('{}')",
        "json_valid('{}')",
        "hex(jsonb('{}'))",
        "hex(jsonb_array(1))",
        "jsonb_extract(jsonb('{\"a\":1}'), '$.a')",
        "hex(jsonb_insert('{}', '$.a', 1))",
        "hex(jsonb_object('a', 1))",
        "hex(jsonb_patch('{}', '{}'))",
        "hex(jsonb_remove('{\"a\":1}', '$.a'))",
        "hex(jsonb_replace('{\"a\":1}', '$.a', 2))",
        "hex(jsonb_set('{}', '$.a', 1))",
        "'{\"a\":1}' -> '$.a'",
        "'{\"a\":1}' ->> '$.a'",
    ];
    for expr in scalar {
        w.ok(&format!("SELECT {expr}"));
    }
    let aggregates = [
        "avg(lamport_ts)",
        "count(*)",
        "count(DISTINCT kind)",
        "group_concat(title)",
        "max(lamport_ts)",
        "min(lamport_ts)",
        "string_agg(title, ',')",
        "sum(lamport_ts)",
        "total(lamport_ts)",
        "json_group_array(title)",
        "json_group_object(id, title)",
        "hex(jsonb_group_array(title))",
        "hex(jsonb_group_object(id, title))",
    ];
    for expr in aggregates {
        w.ok(&format!("SELECT {expr} FROM scoped_events"));
    }
    let windows = [
        "row_number() OVER (ORDER BY lamport_ts)",
        "rank() OVER (ORDER BY kind)",
        "dense_rank() OVER (ORDER BY kind)",
        "percent_rank() OVER (ORDER BY lamport_ts)",
        "cume_dist() OVER (ORDER BY lamport_ts)",
        "ntile(2) OVER (ORDER BY lamport_ts)",
        "lag(title) OVER (ORDER BY lamport_ts)",
        "lead(title, 1, 'none') OVER (ORDER BY lamport_ts)",
        "first_value(title) OVER (ORDER BY lamport_ts)",
        "last_value(title) OVER (ORDER BY lamport_ts)",
        "nth_value(title, 2) OVER (ORDER BY lamport_ts)",
        "count(*) OVER (PARTITION BY scope_depth)",
    ];
    for expr in windows {
        let resp = w.ok(&format!("SELECT title, {expr} FROM scoped_events"));
        assert_eq!(resp.row_count, 7, "{expr}");
    }
    let ranked = w.ok(
        "SELECT title, row_number() OVER (ORDER BY title) AS rn FROM scoped_events \
         ORDER BY rn LIMIT 1",
    );
    assert_eq!(ranked.columns, vec!["title", "rn"]);
    assert_eq!(ranked.rows, vec![vec![json!("FILLER_EVENT_0"), json!(1)]]);
}

#[test]
fn json_operators_and_table_valued_json_each_and_json_tree_succeed() {
    let w = world();
    let resp = w.ok(
        "SELECT meta_json ->> '$.n', meta_json -> '$.nested', json_extract(meta_json, '$.tags[0]') \
         FROM scoped_events WHERE title = 'VISIBLE_EVENT'",
    );
    assert_eq!(
        resp.rows,
        vec![vec![json!(7), json!("{\"k\":\"v\"}"), json!("auth")]]
    );

    let each = w.ok(
        "SELECT j.value FROM scoped_events e, json_each(e.meta_json, '$.tags') j \
         WHERE e.title = 'VISIBLE_EVENT' ORDER BY j.value",
    );
    assert_eq!(each.rows, vec![vec![json!("auth")], vec![json!("db")]]);

    let tree = w.ok(
        "SELECT count(*) FROM scoped_events e, json_tree(e.meta_json) t \
         WHERE e.title = 'VISIBLE_EVENT'",
    );
    assert!(tree.rows[0][0].as_i64().unwrap() >= 6, "{:?}", tree.rows);

    let in_cte = w.ok(
        "WITH m AS (SELECT meta_json FROM scoped_events WHERE title = 'VISIBLE_EVENT') \
         SELECT key FROM m, json_each(m.meta_json) ORDER BY key",
    );
    assert_eq!(strings(&in_cte), vec!["n", "nested", "tags"]);
    w.ok("SELECT * FROM json_each('[1,2,3]')");

    // A table-valued function never widens what the authorizer lets a row source read.
    w.rejects(
        "SELECT j.value FROM events e, json_each(e.meta_json) j",
        DENIED,
    );
    w.rejects(
        "SELECT j.value FROM items, json_tree(items.meta_json) j",
        DENIED,
    );
}

// ---------------------------------------------------------------------------------------------
// SBX-04: statement caps, timeouts, nonce scrubbing, output caps
// ---------------------------------------------------------------------------------------------

#[test]
fn sql_text_and_parser_limits_are_enforced() {
    let w = world();
    w.rejects("", INVALID);
    w.rejects("   \n\t ", INVALID);
    w.rejects("-- just a comment", INVALID);
    w.rejects("SELECT 1\0; DROP TABLE events", INVALID);
    let oversized = format!("SELECT 1 /*{}*/", "x".repeat(16_384));
    assert!(oversized.len() > 16_384);
    let msg = w.rejects(&oversized, INVALID);
    assert!(msg.contains("16384"), "{msg}");
    // Exactly at the SQL text cap is accepted (with a short alias so column metadata stays under the output cap).
    let at_cap = format!("SELECT 1 AS n /*{}*/", "x".repeat(16_384 - 18));
    assert_eq!(at_cap.len(), 16_384);
    let at_cap_resp = w.ok(&at_cap);
    assert!(serde_json::to_string(&at_cap_resp).unwrap().len() <= 16_384);

    let deep = format!("SELECT {}1", "1+".repeat(70));
    w.rejects(&deep, INVALID);
    let compound = (0..12)
        .map(|i| format!("SELECT {i}"))
        .collect::<Vec<_>>()
        .join(" UNION ALL ");
    w.rejects(&compound, INVALID);
    w.rejects("SELECT nope FROM scoped_events", INVALID);
    w.rejects("SELECT * FROM no_such_table", INVALID);
    w.rejects("SELEC 1", INVALID);
    w.rejects("SELECT ?1", INVALID);
}

#[test]
fn clock_driven_progress_handler_times_out_deterministically() {
    let sql = "SELECT count(*) FROM scoped_events a, scoped_events b, scoped_events c";
    // Control: the same query completes when the Clock does not advance.
    let calm = world();
    assert_eq!(calm.ok(sql).rows, vec![vec![json!(343)]]);

    let ticking = world_with(TickingClock::default(), SimEntropy::default());
    let msg = ticking.rejects(sql, TIMEOUT);
    assert!(msg.contains("500 ms"), "{msg}");
    // A timed-out query records no trace.
    assert!(
        ticking
            .kernel
            .list_traces_filtered(10, None, Some(TraceOpKind::Query))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn heavy_cross_join_times_out_under_os_clock() {
    let w = world_with(OsClock::new(), SimEntropy::default());
    for i in 0..40 {
        ingest(
            &w.kernel,
            "repo:app",
            "cli",
            &format!("BULK_{i}"),
            json!({}),
        );
    }
    let started = w.kernel.clock().monotonic_ms();
    w.rejects(
        "SELECT count(*) FROM scoped_events a, scoped_events b, scoped_events c, \
         scoped_events d, scoped_events e",
        TIMEOUT,
    );
    let elapsed = w.kernel.clock().monotonic_ms() - started;
    assert!(elapsed >= 500, "timed out too early: {elapsed} ms");
    assert!(
        elapsed < 5_000,
        "timeout not enforced promptly: {elapsed} ms"
    );
}

#[test]
fn view_nonce_is_scrubbed_from_every_error_string() {
    let w = pinned_world();
    let upper = PINNED_NONCE.to_ascii_uppercase();
    let attacks = [
        format!("SELECT * FROM _cz_ev_{PINNED_NONCE}"),
        format!("SELECT id FROM _cz_it_{PINNED_NONCE}"),
        format!("SELECT * FROM _CZ_EV_{upper}"),
        format!("SELECT nope_{PINNED_NONCE} FROM scoped_events"),
        format!("SELECT * FROM scoped_events WHERE id IN (SELECT id FROM _cz_ev_{PINNED_NONCE})"),
        format!(
            "WITH _cz_it_{PINNED_NONCE} AS (SELECT * FROM items) SELECT * FROM _cz_it_{PINNED_NONCE}"
        ),
        "SELECT * FROM events".to_owned(),
        "SELECT * FROM sqlite_temp_master".to_owned(),
        "SELECT randomblob(4)".to_owned(),
    ];
    for sql in &attacks {
        let err = w.query(sql).unwrap_err();
        assert_eq!(err.wire_code(), DENIED, "{sql:?} → {err}");
        let msg = err.to_string();
        assert!(
            !msg.to_ascii_lowercase().contains(PINNED_NONCE),
            "{sql:?} leaked the nonce: {msg}"
        );
    }
    // Errors SQLite raises itself never carry the nonce either.
    for sql in [
        "SELECT nope FROM scoped_items",
        "SELECT * FROM scoped_events WHERE",
    ] {
        let msg = w.rejects(sql, INVALID);
        assert!(!msg.to_ascii_lowercase().contains(PINNED_NONCE), "{msg}");
    }
}

#[test]
fn row_cap_is_exactly_fifty_with_truncation_flag() {
    let w = world();
    // 7 visible Events → 49 pairs; × 2 for 98 rows.
    let pairs =
        "SELECT a.id, b.id FROM scoped_events a, scoped_events b, (SELECT 1 UNION ALL SELECT 2)";
    let exact = w.ok(&format!("{pairs} LIMIT 50"));
    assert_eq!(exact.row_count, 50);
    assert!(!exact.truncated);
    let over = w.ok(&format!("{pairs} LIMIT 51"));
    assert_eq!(over.row_count, 50);
    assert_eq!(over.rows.len(), 50);
    assert!(over.truncated);
    let all = w.ok(pairs);
    assert_eq!(all.row_count, 50);
    assert!(all.truncated);
    let under = w.ok("SELECT id FROM scoped_events");
    assert_eq!(under.row_count, 7);
    assert!(!under.truncated);
    let trace = w
        .kernel
        .list_traces_filtered(10, None, Some(TraceOpKind::Query))
        .unwrap()
        .into_iter()
        .find(|t| t.trace_id == all.trace_id)
        .unwrap();
    assert_eq!(
        trace.candidates_json,
        Some(json!({"row_count": 50, "truncated": true}))
    );
}

#[test]
fn byte_cap_truncates_wide_rows_by_utf8_json_bytes() {
    let w = world();
    // Each row is `["xxxx…"]` = 4,004 bytes; full response includes columns + metadata envelope,
    // so 4 rows (16,019 bytes + ~180B envelope) fit cleanly under 16,384 bytes.
    let ascii = w.ok("SELECT printf('%.*c', 4000, 'x') FROM scoped_events LIMIT 7");
    assert!(ascii.truncated);
    assert_eq!(ascii.row_count, 4);
    assert!(serde_json::to_string(&ascii).unwrap().len() <= 16_384);

    // 4 rows of 4,085 bytes would fit `rows` alone (16,359 B) but push the FULL response past
    // 16,384 bytes; budgeting the full envelope keeps serialized `QuerySqlResponse` <= 16,384 B.
    let tight = w.ok("SELECT printf('%.*c', 4085, 'x') FROM scoped_events LIMIT 7");
    assert!(tight.truncated);
    assert_eq!(tight.row_count, 3);
    assert!(serde_json::to_string(&tight).unwrap().len() <= 16_384);

    // 3,000 two-byte chars = 6,000 UTF-8 bytes per value: only 2 rows fit (3 would by chars).
    let multibyte =
        w.ok("SELECT replace(printf('%.*c', 3000, 'x'), 'x', 'é') FROM scoped_events LIMIT 7");
    assert!(multibyte.truncated);
    assert_eq!(multibyte.row_count, 2);
    assert!(serde_json::to_string(&multibyte).unwrap().len() <= 16_384);

    // A single row larger than the cap yields zero rows, still flagged, full response <= 16,384 B.
    let huge = w.ok("SELECT printf('%.*c', 20000, 'x')");
    assert!(huge.truncated);
    assert_eq!(huge.row_count, 0);
    assert!(huge.rows.is_empty());
    assert!(serde_json::to_string(&huge).unwrap().len() <= 16_384);

    // Column aliases alone exceeding 16,384 bytes fail closed with ERR_SANDBOX_DENIED.
    let huge_alias = format!("SELECT 1 AS \"{}\"", "c".repeat(16_300));
    w.rejects(&huge_alias, "ERR_SANDBOX_DENIED");

    // SQLite datatype mismatch in caller SQL maps to ERR_INVALID_INPUT, never ERR_STORAGE (CON-12).
    w.rejects(
        "SELECT id FROM scoped_events LIMIT 1.5",
        "ERR_INVALID_INPUT",
    );

    // Blobs are hex-encoded, NULL/REAL map to JSON.
    let typed = w.ok("SELECT x'00ff', NULL, 1.5, 2");
    assert_eq!(
        typed.rows,
        vec![vec![json!("00ff"), Value::Null, json!(1.5), json!(2)]]
    );
}
