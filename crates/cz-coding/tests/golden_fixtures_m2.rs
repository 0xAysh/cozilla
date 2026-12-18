#![allow(clippy::unwrap_used, clippy::expect_used)]

//! M2 Canonical Golden Fixtures (`VER-05`).
//!
//! Each fixture exercises the real `Kernel` + `CodingHarness` over deterministic `SimClock`,
//! `SimWorkspaceFs`, and `SimEntropy`, asserting spec invariants directly and locking golden
//! outputs with `insta`.

use std::collections::{BTreeMap, BTreeSet};

use std::path::Path;

use cz_coding::{CodingHarness, GatePolicy, GateRequest, ReplayRequest, coding_kernel_config};
use cz_core::{
    AuthorId, ChannelName, Clock, EnsureScopeRequest, EpochMs, FinalizeTurnRequest,
    GetEventsRequest, HumanApproval, IngestRequest, Kernel, KernelConfig, RequestContext,
    SaveItemRequest, ScopeChainRequest, ScopeId, SessionId,
};
use cz_testkit::{SimClock, SimEntropy, SimWorkspaceFs};
use regex::Regex;
use serde::Serialize;
use serde_json::json;
use tempfile::TempDir;

type SimKernel = Kernel<SimClock, SimWorkspaceFs, SimEntropy>;

const START_MS: i64 = 1_765_000_000_000;

fn config(db: &Path) -> KernelConfig {
    let mut config = coding_kernel_config(db);
    config.default_model_id = "claude-opus-5-5".to_owned();
    config
}

fn open(db: &Path, now_ms: i64, seed: u64) -> SimKernel {
    Kernel::open(
        config(db),
        SimClock::new(now_ms),
        SimWorkspaceFs::new(),
        SimEntropy::new(seed),
    )
    .unwrap()
}

fn ensure_scope(kernel: &SimKernel, id: &str, parent: Option<&str>) {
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

fn chain(primary: &str, extras: &[&str]) -> ScopeChainRequest {
    ScopeChainRequest {
        primary: ScopeId::parse(primary).unwrap(),
        extra_roots: extras.iter().map(|s| ScopeId::parse(*s).unwrap()).collect(),
    }
}

fn ctx(session: Option<&str>, binding: ScopeChainRequest) -> RequestContext {
    RequestContext::new(
        session.map(|s| SessionId::parse(s).unwrap()),
        AuthorId::parse("alice:human").unwrap(),
        ChannelName::parse("cli").unwrap(),
        binding,
        None,
    )
}

fn approval() -> HumanApproval {
    HumanApproval::from_explicit_human(AuthorId::parse("alice:human").unwrap(), "pv2a").unwrap()
}

const FIXTURE5_SEED: u64 = 0x0000_00F5_2026_0005;
const TURN_GAP_MS: i64 = 120_000; // 120 s < cold_cache_ttl_sec (300 s); 19 gaps = 2280 s > 300 s.
const TURN_REPLY_DELAY_MS: u64 = 5_000;

struct AliasMap {
    aliases: BTreeMap<String, String>,
}

impl AliasMap {
    fn new() -> Self {
        Self {
            aliases: BTreeMap::new(),
        }
    }

    fn register(&mut self, real_id: impl Into<String>, alias: &str) {
        self.aliases.insert(real_id.into(), alias.to_owned());
    }

    fn alias_id(&self, id: &str) -> String {
        self.aliases
            .get(id)
            .cloned()
            .unwrap_or_else(|| format!("<unmapped:{id}>"))
    }

    fn redact_text(&self, input: &str) -> String {
        let mut out = input.to_owned();
        for (real_id, alias) in &self.aliases {
            out = out.replace(real_id, alias);
        }
        let ulid_re = Regex::new(r"(?:it|ev|tr|an)_[0-7][0-9A-HJKMNP-TV-Z]{25}").unwrap();
        assert!(
            !ulid_re.is_match(&out),
            "unredacted ULID remained in golden snapshot text:\n{out}"
        );
        out
    }
}

struct SeededItemSpec<'a> {
    alias: &'a str,
    kind: &'a str,
    title: &'a str,
    body: &'a str,
    tags: &'a str,
    pinned: bool,
    source_ids: Vec<String>,
    root_id: Option<String>,
}

fn save_seeded_item(
    kernel: &SimKernel,
    req_ctx: &cz_core::RequestContext,
    scope: &ScopeId,
    spec: SeededItemSpec<'_>,
    aliases: &mut AliasMap,
) -> String {
    kernel.clock().advance_ms(10);
    let receipt = kernel
        .save_item(SaveItemRequest {
            ctx: req_ctx.clone(),
            scope: scope.clone(),
            kind: spec.kind.to_owned(),
            title: spec.title.to_owned(),
            body: spec.body.to_owned(),
            tags: spec.tags.to_owned(),
            pinned: spec.pinned,
            supersedes_id: None,
            corrects_id: None,
            source_ids: spec.source_ids,
            relies_on: Vec::new(),
            root_id: spec.root_id,
            anchors: Vec::new(),
            meta: json!({}),
            approval: Some(approval()),
        })
        .unwrap();
    let id = receipt.item.id.as_str().to_owned();
    aliases.register(id.clone(), spec.alias);
    id
}

struct SeededEventSpec<'a> {
    alias: &'a str,
    kind: &'a str,
    entities: &'a str,
    title: &'a str,
    body: &'a str,
    external_ref: &'a str,
}

fn ingest_historical_event(
    kernel: &SimKernel,
    scope: &ScopeId,
    spec: SeededEventSpec<'_>,
    aliases: &mut AliasMap,
) -> String {
    kernel.clock().advance_ms(10);
    let event_time = kernel.clock().now_ms();
    let receipts = kernel
        .ingest(vec![IngestRequest {
            scope: scope.clone(),
            parent_scope: None,
            auto_create_scope: false,
            channel: ChannelName::parse("claude-code").unwrap(),
            event_time,
            author: AuthorId::parse("alice:claude").unwrap(),
            session_id: Some(SessionId::parse("sess_prev_history").unwrap()),
            bound_session_id: Some(SessionId::parse("sess_prev_history").unwrap()),
            external_ref: Some(spec.external_ref.to_owned()),
            entities: spec.entities.to_owned(),
            title: spec.title.to_owned(),
            body: spec.body.to_owned(),
            raw: String::new(),
            kind: spec.kind.to_owned(),
            root_id: None,
            meta: json!({}),
        }])
        .unwrap();
    let id = receipts[0].event_id.as_ref().unwrap().as_str().to_owned();
    aliases.register(id.clone(), spec.alias);
    id
}

#[derive(Clone, Copy)]
enum TurnKind {
    Routine,
    HighSignal,
}

impl TurnKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Routine => "routine",
            Self::HighSignal => "high_signal",
        }
    }
}

struct ScriptedTurn<'a> {
    kind: TurnKind,
    prompt: &'a str,
    open_files: &'a [&'a str],
    expected_item_alias: Option<&'a str>,
    assistant_reply: &'a str,
}

#[derive(Serialize)]
struct TurnGoldenSummary {
    turn: usize,
    kind: String,
    zone1_recompiled: bool,
    gate_fired: bool,
    emitted_ids: Vec<String>,
    injected_tokens: u32,
}

/// Golden Fixture 5 (`VER-05`): 20-Turn KV-Cache Prefix Stability & Gate Silence.
///
/// Exercises 16 routine turns + 4 high-signal turns on one bound Session spanning longer than
/// `cold_cache_ttl_sec` (300 s) with per-turn gaps below TTL (120 s), quoting previously injected
/// recall cards on session-event ingest to prove echo stripping and zero self-echo.
#[test]
fn fixture5_20_turn_kv_stability_and_gate_silence() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("store.db");
    let kernel = open(&db_path, START_MS, FIXTURE5_SEED);

    let scope_str = "repo:fixture5";
    ensure_scope(&kernel, scope_str, None);
    let scope = ScopeId::parse(scope_str).unwrap();
    let scope_chain: ScopeChainRequest = chain(scope_str, &[]);
    let session_id = SessionId::parse("sess_fixture5").unwrap();
    let req_ctx = ctx(Some(session_id.as_str()), scope_chain.clone());

    let mut aliases = AliasMap::new();

    // 1. Seed historical L2 Events from a prior session (evidence for curated Items + routine repo history).
    let ev_pgbouncer = ingest_historical_event(
        &kernel,
        &scope,
        SeededEventSpec {
            alias: "<ev:pgbouncer_incident>",
            kind: "outcome",
            entities: "src/auth/session.ts PgBouncer",
            title: "Postmortem: JWT refresh retry storm saturated PgBouncer",
            body: "Incident 418 traced PgBouncer transaction pool exhaustion to unbounded auto-retries in src/auth/session.ts.",
            external_ref: "hist:incident-418",
        },
        &mut aliases,
    );
    let ev_webhook = ingest_historical_event(
        &kernel,
        &scope,
        SeededEventSpec {
            alias: "<ev:webhook_outage>",
            kind: "outcome",
            entities: "src/billing/webhook.ts StripeWebhookSignature",
            title: "Postmortem: JSON parser broke StripeWebhookSignature",
            body: "Middleware re-serialized request JSON before src/billing/webhook.ts verified StripeWebhookSignature HMAC bytes.",
            external_ref: "hist:incident-502",
        },
        &mut aliases,
    );
    let _ev_ci = ingest_historical_event(
        &kernel,
        &scope,
        SeededEventSpec {
            alias: "<ev:ci_workflow>",
            kind: "note",
            entities: "Makefile",
            title: "Workspace CI check targets",
            body: "Makefile check-fast runs fmt, clippy, unit suites, and boundary checks offline.",
            external_ref: "hist:ci-makefile",
        },
        &mut aliases,
    );
    let _ev_release = ingest_historical_event(
        &kernel,
        &scope,
        SeededEventSpec {
            alias: "<ev:release_notes>",
            kind: "note",
            entities: "CHANGELOG.md",
            title: "Weekly release tagging checklist",
            body: "Verify staging smoke checks before cutting a release tag in CHANGELOG.md.",
            external_ref: "hist:release-checklist",
        },
        &mut aliases,
    );

    // 2. Seed Pinned L0 Invariants (rules/principles saved with HumanApproval; rendered in Zone 1, excluded from Gate).
    let pinned_ids: BTreeSet<String> = [
        save_seeded_item(
            &kernel,
            &req_ctx,
            &scope,
            SeededItemSpec {
                alias: "<pin:scope_narrowing>",
                kind: "rule",
                title: "Enforce strict scope narrowing on every read",
                body: "Never widen Scope Binding from tool arguments; every read runs through SandboxedReadHandle.",
                tags: "security scope",
                pinned: true,
                source_ids: Vec::new(),
                root_id: None,
            },
            &mut aliases,
        ),
        save_seeded_item(
            &kernel,
            &req_ctx,
            &scope,
            SeededItemSpec {
                alias: "<pin:wal_writes>",
                kind: "principle",
                title: "Keep SQLite WAL writes bounded and atomic",
                body: "Run mutations inside BEGIN IMMEDIATE transactions without holding writer locks across disk scans.",
                tags: "storage wal",
                pinned: true,
                source_ids: Vec::new(),
                root_id: None,
            },
            &mut aliases,
        ),
        save_seeded_item(
            &kernel,
            &req_ctx,
            &scope,
            SeededItemSpec {
                alias: "<pin:no_secrets>",
                kind: "rule",
                title: "Never commit runtime secrets or .env files",
                body: "Keep credentials outside git-tracked paths and rely on deterministic ingest redaction.",
                tags: "security secrets",
                pinned: true,
                source_ids: Vec::new(),
                root_id: None,
            },
            &mut aliases,
        ),
    ]
    .into_iter()
    .collect();

    // 3. Seed curated non-pinned L1 Items with distinctive code tokens (4 targets + 2 background distractors).
    let it_jwt_retry = save_seeded_item(
        &kernel,
        &req_ctx,
        &scope,
        SeededItemSpec {
            alias: "<it:jwt_retry_rule>",
            kind: "anti_pattern",
            title: "Never add >2 auto-retries on JWT refresh in src/auth/session.ts",
            body: "Auto-retry storms in refreshSessionToken exhaust PgBouncer transaction pool slots under burst traffic.",
            tags: "src/auth/session.ts PgBouncer refreshSessionToken",
            pinned: false,
            source_ids: vec![ev_pgbouncer],
            root_id: Some("hist:incident-418".to_owned()),
        },
        &mut aliases,
    );
    let it_webhook_hmac = save_seeded_item(
        &kernel,
        &req_ctx,
        &scope,
        SeededItemSpec {
            alias: "<it:webhook_hmac_warning>",
            kind: "warning",
            title: "Verify StripeWebhookSignature over raw body in src/billing/webhook.ts",
            body: "Parsing JSON before HMAC verification alters formatting and breaks StripeWebhookSignature validation.",
            tags: "src/billing/webhook.ts StripeWebhookSignature",
            pinned: false,
            source_ids: vec![ev_webhook],
            root_id: Some("hist:incident-502".to_owned()),
        },
        &mut aliases,
    );
    let it_migration_lock = save_seeded_item(
        &kernel,
        &req_ctx,
        &scope,
        SeededItemSpec {
            alias: "<it:migration_lock_fact>",
            kind: "fact",
            title: "Use CREATE INDEX CONCURRENTLY in db/migrations/0042_orders_idx.sql",
            body: "Non-concurrent index builds take ACCESS EXCLUSIVE locks on orders_ledger and stall checkout.",
            tags: "db/migrations/0042_orders_idx.sql orders_ledger",
            pinned: false,
            source_ids: Vec::new(),
            root_id: None,
        },
        &mut aliases,
    );
    let it_cache_stampede = save_seeded_item(
        &kernel,
        &req_ctx,
        &scope,
        SeededItemSpec {
            alias: "<it:cache_stampede_rule>",
            kind: "anti_pattern",
            title: "Guard RedisCatalogCache misses with singleflight in src/catalog/cache.ts",
            body: "Unbounded RedisCatalogCache stampedes on cold TTL expiry spike upstream inventory queries by 20x.",
            tags: "src/catalog/cache.ts RedisCatalogCache",
            pinned: false,
            source_ids: Vec::new(),
            root_id: None,
        },
        &mut aliases,
    );
    let _it_grpc_deadline = save_seeded_item(
        &kernel,
        &req_ctx,
        &scope,
        SeededItemSpec {
            alias: "<it:grpc_deadline_fact>",
            kind: "fact",
            title: "Propagate grpc-timeout deadlines in src/rpc/interceptor.ts",
            body: "Set explicit outbound gRPC deadlines so cancelled upstream calls do not leak worker goroutines.",
            tags: "src/rpc/interceptor.ts grpc-timeout",
            pinned: false,
            source_ids: Vec::new(),
            root_id: None,
        },
        &mut aliases,
    );
    let _it_feature_flag = save_seeded_item(
        &kernel,
        &req_ctx,
        &scope,
        SeededItemSpec {
            alias: "<it:feature_flag_warning>",
            kind: "warning",
            title: "Never cache LaunchDarkly flags across tenants in src/flags/eval.ts",
            body: "Cross-tenant flag memoization leaks beta entitlements between organizations.",
            tags: "src/flags/eval.ts LaunchDarkly",
            pinned: false,
            source_ids: Vec::new(),
            root_id: None,
        },
        &mut aliases,
    );

    let expected_by_alias: BTreeMap<&str, &str> = BTreeMap::from([
        ("<it:jwt_retry_rule>", it_jwt_retry.as_str()),
        ("<it:webhook_hmac_warning>", it_webhook_hmac.as_str()),
        ("<it:migration_lock_fact>", it_migration_lock.as_str()),
        ("<it:cache_stampede_rule>", it_cache_stampede.as_str()),
    ]);

    // 4. Script 20 turns: 16 routine prompts + 4 high-signal prompts hitting exact entities.
    let turns: [ScriptedTurn<'_>; 20] = [
        ScriptedTurn {
            kind: TurnKind::Routine,
            prompt: "rename this local variable from tmp to elapsed",
            open_files: &[],
            expected_item_alias: None,
            assistant_reply: "Renamed local variable `tmp` to `elapsed`.",
        },
        ScriptedTurn {
            kind: TurnKind::Routine,
            prompt: "run the tests again",
            open_files: &[],
            expected_item_alias: None,
            assistant_reply: "Re-ran the test suite; all assertions passed.",
        },
        ScriptedTurn {
            kind: TurnKind::HighSignal,
            prompt: "add a retry to the JWT refresh in src/auth/session.ts",
            open_files: &["src/auth/session.ts"],
            expected_item_alias: Some("<it:jwt_retry_rule>"),
            assistant_reply: "Capped refreshSessionToken retries at 2 in src/auth/session.ts to avoid PgBouncer exhaustion.",
        },
        ScriptedTurn {
            kind: TurnKind::Routine,
            prompt: "format the file with rustfmt",
            open_files: &[],
            expected_item_alias: None,
            assistant_reply: "Formatted the file cleanly.",
        },
        ScriptedTurn {
            kind: TurnKind::Routine,
            prompt: "extract this helper into a private function",
            open_files: &[],
            expected_item_alias: None,
            assistant_reply: "Extracted helper function `computeElapsedDelta` into a private helper.",
        },
        ScriptedTurn {
            kind: TurnKind::Routine,
            prompt: "write doc comments for the struct fields",
            open_files: &[],
            expected_item_alias: None,
            assistant_reply: "Documented every struct field concisely.",
        },
        ScriptedTurn {
            kind: TurnKind::Routine,
            prompt: "sort the imports alphabetically",
            open_files: &[],
            expected_item_alias: None,
            assistant_reply: "Sorted the import block alphabetically.",
        },
        ScriptedTurn {
            kind: TurnKind::HighSignal,
            prompt: "debug why StripeWebhookSignature fails in src/billing/webhook.ts",
            open_files: &["src/billing/webhook.ts"],
            expected_item_alias: Some("<it:webhook_hmac_warning>"),
            assistant_reply: "Verified StripeWebhookSignature over the raw request buffer in src/billing/webhook.ts before JSON parsing.",
        },
        ScriptedTurn {
            kind: TurnKind::Routine,
            prompt: "inspect git diff for unintended edits",
            open_files: &[],
            expected_item_alias: None,
            assistant_reply: "Reviewed git diff; changes look minimal and focused.",
        },
        ScriptedTurn {
            kind: TurnKind::Routine,
            prompt: "inline computeElapsedDelta at both call sites",
            open_files: &[],
            expected_item_alias: None,
            assistant_reply: "Inlined `computeElapsedDelta` at both call sites.",
        },
        ScriptedTurn {
            kind: TurnKind::Routine,
            prompt: "replace the match with if let",
            open_files: &[],
            expected_item_alias: None,
            assistant_reply: "Replaced the single-arm match expression with `if let`.",
        },
        ScriptedTurn {
            kind: TurnKind::Routine,
            prompt: "remove the unused variable warning",
            open_files: &[],
            expected_item_alias: None,
            assistant_reply: "Removed the unused binding so compilation is warning-free.",
        },
        ScriptedTurn {
            kind: TurnKind::HighSignal,
            prompt: "write an index migration for orders_ledger in db/migrations/0042_orders_idx.sql",
            open_files: &["db/migrations/0042_orders_idx.sql"],
            expected_item_alias: Some("<it:migration_lock_fact>"),
            assistant_reply: "Updated db/migrations/0042_orders_idx.sql to use CREATE INDEX CONCURRENTLY on orders_ledger.",
        },
        ScriptedTurn {
            kind: TurnKind::Routine,
            prompt: "fix the typo on line 14 of the readme",
            open_files: &[],
            expected_item_alias: None,
            assistant_reply: "Fixed the spelling typo on line 14.",
        },
        ScriptedTurn {
            kind: TurnKind::Routine,
            prompt: "split this unit test into two smaller cases",
            open_files: &[],
            expected_item_alias: None,
            assistant_reply: "Split the unit test into two focused test cases.",
        },
        ScriptedTurn {
            kind: TurnKind::Routine,
            prompt: "print the summary table cleanly",
            open_files: &[],
            expected_item_alias: None,
            assistant_reply: "Aligned the summary table columns cleanly.",
        },
        ScriptedTurn {
            kind: TurnKind::Routine,
            prompt: "clean up trailing whitespace in the buffer",
            open_files: &[],
            expected_item_alias: None,
            assistant_reply: "Stripped trailing whitespace across the buffer.",
        },
        ScriptedTurn {
            kind: TurnKind::HighSignal,
            prompt: "fix the cold TTL spike in RedisCatalogCache inside src/catalog/cache.ts",
            open_files: &["src/catalog/cache.ts"],
            expected_item_alias: Some("<it:cache_stampede_rule>"),
            assistant_reply: "Wrapped RedisCatalogCache fetches in src/catalog/cache.ts with singleflight deduplication.",
        },
        ScriptedTurn {
            kind: TurnKind::Routine,
            prompt: "explain Rust lifetime elision on this signature",
            open_files: &[],
            expected_item_alias: None,
            assistant_reply: "Explained the three standard lifetime elision rules.",
        },
        ScriptedTurn {
            kind: TurnKind::Routine,
            prompt: "squash the last two commits into one",
            open_files: &[],
            expected_item_alias: None,
            assistant_reply: "Combined the two commits into one clean commit.",
        },
    ];

    let policy = GatePolicy::default();
    let harness = CodingHarness::new(&kernel, policy.clone()).unwrap();

    let mut baseline_zone1_hash = None;
    let mut first_turn_ms: Option<i64> = None;
    let mut prev_turn_ms: Option<i64> = None;
    let mut last_injected_card: Option<String> = None;
    let mut session_event_ids: BTreeSet<String> = BTreeSet::new();

    let mut routine_total = 0usize;
    let mut routine_silent = 0usize;
    let mut high_signal_total = 0usize;
    let mut high_signal_fired = 0usize;

    let mut summaries: Vec<TurnGoldenSummary> = Vec::with_capacity(turns.len());
    let mut fired_cards: Vec<String> = Vec::new();

    for (idx, turn) in turns.iter().enumerate() {
        // Advance SimClock by 120 s between consecutive Gate turns (< 300 s cold_cache_ttl_sec).
        if let Some(prev_ms) = prev_turn_ms {
            let gap_remaining = TURN_GAP_MS - (kernel.clock().now_ms().0 - prev_ms);
            assert!(gap_remaining > 0);
            kernel
                .clock()
                .advance_ms(u64::try_from(gap_remaining).unwrap());
        }
        let turn_ms = kernel.clock().now_ms().0;
        if let Some(prev_ms) = prev_turn_ms {
            let delta = turn_ms - prev_ms;
            assert!(
                delta < i64::try_from(policy.cold_cache_ttl_sec).unwrap() * 1000,
                "inter-turn gap {delta} ms must stay below cold_cache_ttl_sec"
            );
        } else {
            first_turn_ms = Some(turn_ms);
        }
        prev_turn_ms = Some(turn_ms);

        let turn_id = format!("turn_{idx:02}");
        let resp = harness
            .run_gate(GateRequest {
                ctx: req_ctx.clone(),
                scope_chain: scope_chain.clone(),
                prompt: turn.prompt.to_owned(),
                open_files: turn.open_files.iter().map(|s| (*s).to_owned()).collect(),
                active_resources: Vec::new(),
                force_cold_refresh: false,
                turn_id: Some(turn_id.clone()),
                turn_cursor: None,
            })
            .unwrap();

        let trace_id = resp
            .trace_id
            .as_ref()
            .expect("each Gate turn must commit a Trace");
        let trace = kernel.get_trace(trace_id).unwrap();

        // Zone 1 KV-cache prefix stability: only turn 0 compiles; turns 1..19 reuse warm Zone 1
        // and record the exact same zone1_hash.
        let zone1_recompiled = resp.zone1.is_some();
        if idx == 0 {
            let z1 = resp
                .zone1
                .as_ref()
                .expect("turn 0 must compile Zone 1 L0 TOC");
            assert!(z1.recompiled);
            assert!(!z1.critical_invalidation);
            assert!(z1.token_count.0 <= 800);
            assert_eq!(z1.pinned_ids.len(), 3);
            assert_eq!(trace.zone1_hash.as_deref(), Some(z1.zone1_hash.as_str()));
            baseline_zone1_hash = Some(z1.zone1_hash.clone());
        } else {
            assert!(
                resp.zone1.is_none(),
                "turn {idx} unexpectedly recompiled Zone 1 while warm"
            );
            assert_eq!(
                trace.zone1_hash.as_deref(),
                baseline_zone1_hash.as_ref().map(|h| h.as_str()),
                "turn {idx} zone1_hash drifted from turn 0"
            );
        }

        // Zero pinned items and zero caller-session Events may ever be emitted by Gate.
        for emitted in &resp.emitted_ids {
            assert!(
                !pinned_ids.contains(emitted),
                "turn {idx} emitted pinned item {emitted} in Zone 2"
            );
            assert!(
                !session_event_ids.contains(emitted),
                "turn {idx} self-echoed caller session Event {emitted}"
            );
        }
        if let Some(ref xml) = resp.zone2_xml {
            assert!(resp.injected_tokens.0 <= 250);
            for ev_id in &session_event_ids {
                assert!(
                    !xml.contains(ev_id),
                    "turn {idx} Zone 2 card referenced caller session Event {ev_id}"
                );
            }
        }

        match turn.kind {
            TurnKind::Routine => {
                routine_total += 1;
                if !resp.gate_fired {
                    assert_eq!(resp.injected_tokens.0, 0);
                    assert!(resp.zone2_xml.is_none());
                    assert!(resp.emitted_ids.is_empty());
                    routine_silent += 1;
                }
                if idx == 9 {
                    assert!(
                        !resp.gate_fired,
                        "turn 9 must not self-echo computeElapsedDelta ingested in turn 4"
                    );
                }
            }
            TurnKind::HighSignal => {
                high_signal_total += 1;
                assert!(
                    resp.gate_fired,
                    "high-signal turn {idx} ('{}') failed to fire Gate",
                    turn.prompt
                );
                assert!(resp.injected_tokens.0 > 0);
                let expected_alias = turn.expected_item_alias.unwrap();
                let expected_id = expected_by_alias[expected_alias];
                assert!(
                    resp.emitted_ids.iter().any(|id| id == expected_id),
                    "high-signal turn {idx} expected {expected_alias} ({expected_id}), got {:?}",
                    resp.emitted_ids
                );
                high_signal_fired += 1;
                let redacted_xml = aliases.redact_text(resp.zone2_xml.as_deref().unwrap());
                fired_cards.push(format!("=== turn {idx} ===\n{redacted_xml}"));
            }
        }

        summaries.push(TurnGoldenSummary {
            turn: idx,
            kind: turn.kind.as_str().to_owned(),
            zone1_recompiled,
            gate_fired: resp.gate_fired,
            emitted_ids: resp
                .emitted_ids
                .iter()
                .map(|id| aliases.alias_id(id))
                .collect(),
            injected_tokens: resp.injected_tokens.0,
        });

        // Simulate the Stop hook: quote previously injected Zone 1 / Zone 2 blocks in the turn
        // transcript so IngestPipeline echo-stripping (`ING-02`) is exercised on every turn,
        // ingest via `ingest_session_event`, and finalize the turn ledger via `finalize_turn`.
        if let Some(ref card) = resp.zone2_xml {
            last_injected_card = Some(card.clone());
        }
        let assistant_text = if let Some(expected_alias) = turn.expected_item_alias {
            let expected_id = expected_by_alias[expected_alias];
            format!("{} (cited {expected_id})", turn.assistant_reply)
        } else {
            turn.assistant_reply.to_owned()
        };
        let mut hook_transcript_body = String::new();
        if let Some(ref z1) = resp.zone1 {
            hook_transcript_body.push_str(&z1.toc_markdown);
            hook_transcript_body.push('\n');
        }
        if let Some(ref card) = last_injected_card {
            hook_transcript_body.push_str(card);
            hook_transcript_body.push('\n');
        }
        hook_transcript_body.push_str(&assistant_text);

        kernel.clock().advance_ms(TURN_REPLY_DELAY_MS);
        let ingest_receipt = kernel
            .ingest_session_event(
                IngestRequest {
                    scope: scope.clone(),
                    parent_scope: None,
                    auto_create_scope: false,
                    channel: ChannelName::parse("claude-code").unwrap(),
                    event_time: EpochMs(kernel.clock().now_ms().0),
                    author: AuthorId::parse("alice:claude").unwrap(),
                    session_id: Some(session_id.clone()),
                    bound_session_id: Some(session_id.clone()),
                    external_ref: Some(format!("hook:sess_fixture5:{turn_id}")),
                    entities: String::new(),
                    title: format!("Turn {idx:02} response"),
                    body: hook_transcript_body,
                    raw: String::new(),
                    kind: "turn".to_owned(),
                    root_id: None,
                    meta: json!({ "turn_id": turn_id }),
                },
                None,
            )
            .unwrap();
        let ev_id = ingest_receipt
            .event_id
            .expect("session turn with non-echo assistant reply must persist");
        session_event_ids.insert(ev_id.as_str().to_owned());

        // Verify echo stripping (`ING-02`): persisted Event body contains neither `<mem-recall`
        // nor `<!-- MEM L0 TOC`.
        let persisted = kernel
            .get_events(GetEventsRequest {
                ctx: req_ctx.clone(),
                scope_chain: scope_chain.clone(),
                event_ids: vec![ev_id],
            })
            .unwrap();
        assert_eq!(persisted.len(), 1);
        assert!(
            !persisted[0].body.contains("<mem-recall"),
            "turn {idx} persisted Event leaked <mem-recall> echo:\n{}",
            persisted[0].body
        );
        assert!(
            !persisted[0].body.contains("<!-- MEM L0 TOC"),
            "turn {idx} persisted Event leaked Zone 1 TOC echo:\n{}",
            persisted[0].body
        );

        let finalized = kernel
            .finalize_turn(FinalizeTurnRequest {
                session_id: session_id.clone(),
                turn_id: resp.turn_id,
                assistant_text,
                observed_model: Some("claude-opus-5-5".to_owned()),
            })
            .unwrap();
        assert!(finalized.finalized, "turn {idx} must finalize cleanly");
        if matches!(turn.kind, TurnKind::HighSignal) {
            assert_eq!(
                finalized.cited,
                Some(true),
                "high-signal turn {idx} citation should be recorded"
            );
        }
    }

    // 5. Verify total span exceeds cold_cache_ttl_sec (300 s) while Zone 1 stayed warm throughout.
    let total_span_ms = prev_turn_ms.unwrap() - first_turn_ms.unwrap();
    assert!(
        total_span_ms > i64::try_from(policy.cold_cache_ttl_sec).unwrap() * 1000,
        "20-turn span ({total_span_ms} ms) must exceed cold_cache_ttl_sec (300_000 ms)"
    );
    let warm_state = kernel.inspect_zone1_state(&req_ctx, &scope_chain).unwrap();
    assert_eq!(
        warm_state.warm.as_ref().map(|w| &w.zone1_hash),
        baseline_zone1_hash.as_ref()
    );

    // 6. Spec VER-05 Fixture 5 thresholds: >= 14/16 routine turns silent, 4/4 high-signal turns fire.
    assert_eq!(routine_total, 16);
    assert_eq!(high_signal_total, 4);
    assert!(
        routine_silent >= 14,
        "expected >= 14/16 routine turns silent, got {routine_silent}/16"
    );
    assert_eq!(
        high_signal_fired, 4,
        "expected 4/4 high-signal turns to fire, got {high_signal_fired}/4"
    );
    assert_eq!(session_event_ids.len(), 20);

    // 7. Offline non-regression replay (`TRC-03`) with default GatePolicy passes with zero drift.
    let replay = harness
        .replay_traces(ReplayRequest::new(50, policy))
        .unwrap();
    assert!(
        replay.passed_non_regression,
        "default GatePolicy replay must pass non-regression: {replay:?}"
    );
    assert_eq!(replay.total_traces, 20);
    assert_eq!(replay.unevaluable_traces, 0);
    assert_eq!(replay.erasure_excluded_traces, 0);
    assert_eq!(replay.baseline_fired, replay.candidate_fired);
    assert_eq!(replay.helped_retained, 4);
    assert_eq!(replay.helped_lost, 0);
    assert_eq!(replay.token_delta_total, 0);
    assert!(replay.newly_fired_ids.is_empty());
    assert!(replay.newly_silenced_ids.is_empty());
    assert!(replay.dropped_cited_trace_ids.is_empty());

    // 8. Lock deterministic golden snapshots with `insta`.
    let summary_json = serde_json::to_string_pretty(&summaries).unwrap();
    insta::assert_snapshot!("fixture5_turn_summary", summary_json);

    let fired_cards_text = fired_cards.join("\n\n");
    insta::assert_snapshot!("fixture5_fired_cards", fired_cards_text);
}

// ============================================================================
// Golden Fixture 3 (`VER-05`, M2 mode): Cross-Model Resume
// ============================================================================

const FIXTURE3_SEED: u64 = 0x0000_00F3_2026_0003;

fn fixture3_ctx(
    session: Option<&str>,
    binding: ScopeChainRequest,
    root: Option<&cz_core::WorkspaceRoot>,
) -> cz_core::RequestContext {
    cz_core::RequestContext::new(
        session.map(|s| SessionId::parse(s).unwrap()),
        AuthorId::parse("alice:codex").unwrap(),
        ChannelName::parse("cli").unwrap(),
        binding,
        root.cloned(),
    )
}

/// Golden Fixture 3 (`VER-05`, M2 mode): Cross-Model Resume on a seeded worktree with a verified
/// Checkpoint, anti-pattern, reported workspace status, and 2 L2 Events.
#[test]
fn fixture3_cross_model_resume_m2() {
    use cz_coding::{ResumeRequest, WorkspaceSource};
    use cz_core::{
        AnchorInput, AnchorStatus, TokenCount, TraceOpKind, WorkspaceRoot, WorkspaceSnapshot,
    };

    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), START_MS, FIXTURE3_SEED);

    ensure_scope(&kernel, "repo:payments", None);
    ensure_scope(&kernel, "ws:a1b2c3d4e5f6", Some("repo:payments"));

    let root = WorkspaceRoot::parse("/work/payments-jwt").unwrap();
    let session_ts = "\
export class RefreshMutex {\n\
  private inflight = new Map<string, Promise<SessionToken>>();\n\
  async refresh(userId: string): Promise<SessionToken> {\n\
    const existing = this.inflight.get(userId);\n\
    if (existing) return existing;\n\
    const task = this.executeBoundedRefresh(userId);\n\
    this.inflight.set(userId, task);\n\
    return task.finally(() => this.inflight.delete(userId));\n\
  }\n\
}\n";
    kernel.fs().write_file(
        &root,
        "src/auth/session.ts",
        session_ts.as_bytes(),
        START_MS - 10_000,
    );

    let sc = chain("ws:a1b2c3d4e5f6", &[]);
    let req_ctx = fixture3_ctx(Some("sess_fixture3"), sc.clone(), Some(&root));
    let repo_scope = ScopeId::parse("repo:payments").unwrap();
    let ws_scope = ScopeId::parse("ws:a1b2c3d4e5f6").unwrap();

    let mut aliases = AliasMap::new();
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();

    // Parent-scope postmortem event referenced by the anti-pattern.
    let ev_pgbouncer = ingest_historical_event(
        &kernel,
        &repo_scope,
        SeededEventSpec {
            alias: "<ev:pgbouncer_incident>",
            kind: "outcome",
            entities: "src/auth/session.ts PgBouncer",
            title: "Postmortem: unbounded JWT refresh retries saturated PgBouncer",
            body: "Auto-retry loops in refreshSessionToken exhausted transaction pool slots.",
            external_ref: "f3:incident-418",
        },
        &mut aliases,
    );

    // Two primary-worktree L2 events for drill-down (`memory_slice`).
    let ev_mutex_diff = ingest_historical_event(
        &kernel,
        &ws_scope,
        SeededEventSpec {
            alias: "<ev:mutex_diff>",
            kind: "diff",
            entities: "src/auth/session.ts RefreshMutex",
            title: "Added JWT refresh mutex in session.ts",
            body: "Serialized concurrent per-user refresh calls in RefreshMutex.refresh().",
            external_ref: "f3:diff-mutex",
        },
        &mut aliases,
    );
    let ev_timeout_turn = ingest_historical_event(
        &kernel,
        &ws_scope,
        SeededEventSpec {
            alias: "<ev:timeout_turn>",
            kind: "turn",
            entities: "src/auth/session.ts tests/auth/session.test.ts",
            title: "Verified mutex cleanup under upstream 503 timeout",
            body: "Confirmed inflight map clears in finally() when upstream returns 503.",
            external_ref: "f3:turn-timeout",
        },
        &mut aliases,
    );

    // Repo-level anti-pattern anchored to src/auth/session.ts.
    kernel.clock().advance_ms(10);
    let ap_receipt = kernel
        .save_item(SaveItemRequest {
            ctx: req_ctx.clone(),
            scope: repo_scope,
            kind: "anti_pattern".to_owned(),
            title: "Never add >2 auto-retries on JWT refresh".to_owned(),
            body: "More than two automatic refresh retries saturate PgBouncer pool slots under burst traffic.".to_owned(),
            tags: "src/auth/session.ts PgBouncer".to_owned(),
            pinned: false,
            supersedes_id: None,
            corrects_id: None,
            source_ids: vec![ev_pgbouncer],
            relies_on: Vec::new(),
            root_id: Some("f3:incident-418".to_owned()),
            anchors: vec![AnchorInput {
                verifier: "file_exists".to_owned(),
                ref_json: json!({"path": "src/auth/session.ts"}),
                fingerprint: None,
            }],
            meta: json!({"author_id": "alice:human"}),
            approval: Some(approval()),
        })
        .unwrap();
    aliases.register(ap_receipt.item.id.as_str(), "<it:jwt_retry_ap>");

    // Worktree Checkpoint with fingerprinted `code_span` anchor and realistic Goal/Progress/Ruled-Out/Next body.
    let cp_anchors = harness
        .fingerprint_anchors(
            &req_ctx,
            vec![AnchorInput {
                verifier: "code_span".to_owned(),
                ref_json: json!({"path": "src/auth/session.ts", "start_line": 1, "end_line": 10}),
                fingerprint: None,
            }],
        )
        .unwrap();
    kernel.clock().advance_ms(10);
    let cp_body = "\
Goal: Eliminate duplicate concurrent JWT refresh storms in src/auth/session.ts without blocking unrelated user sessions or leaking stale promises when the auth service times out.\n\
Done: Implemented per-user RefreshMutex in src/auth/session.ts, wired inflight map cleanup inside finally(), and added unit tests in tests/auth/session.test.ts covering concurrent callers, 503 upstream failures, and token expiry skew.\n\
Ruled-Out: Global process-wide mutex (serialized unrelated tenants and raised p99 login latency by 180ms); client-side blind backoff retries >2 (saturated PgBouncer transaction pool in incident 418).\n\
Open Risks: Clock skew >30s between edge workers and token issuer could trigger early refresh churn; verify leeway window stays pinned to 15s and does not re-enter RefreshMutex synchronously.\n\
Next: Wire RefreshMutex into src/auth/middleware.ts request guard, add a 5s deadline cancellation test for hung upstream sockets, and run the full integration suite before opening the PR for cross-model review.";
    let cp_receipt = kernel
        .save_item(SaveItemRequest {
            ctx: req_ctx.clone(),
            scope: ws_scope,
            kind: "checkpoint".to_owned(),
            title: "Fix JWT refresh mutex".to_owned(),
            body: cp_body.to_owned(),
            tags: "src/auth/session.ts RefreshMutex".to_owned(),
            pinned: false,
            supersedes_id: None,
            corrects_id: None,
            source_ids: vec![ev_mutex_diff.clone()],
            relies_on: Vec::new(),
            root_id: None,
            anchors: cp_anchors,
            meta: json!({"author_id": "alice:codex"}),
            approval: Some(approval()),
        })
        .unwrap();
    aliases.register(cp_receipt.item.id.as_str(), "<it:jwt_checkpoint>");

    // Advance simulated clock by exactly 4 minutes so relative age is "4m ago".
    kernel.clock().advance_ms(4 * 60_000);

    let reported_snapshot = WorkspaceSnapshot {
        branch: Some("feat-jwt".to_owned()),
        head_sha: Some("9f8e7d6c5b4a32109f8e7d6c5b4a32109f8e7d6c".to_owned()),
        status_lines: vec![
            "M src/auth/session.ts (+38/-11)".to_owned(),
            "M tests/auth/session.test.ts (+64/-4)".to_owned(),
        ],
        last_test_summary: Some("PASS (42/42 auth tests in 1.8s)".to_owned()),
    };

    let resp = harness
        .resume(ResumeRequest {
            ctx: req_ctx.clone(),
            scope_chain: sc.clone(),
            workspace_snapshot: Some(reported_snapshot.clone()),
        })
        .unwrap();

    assert_eq!(resp.token_count, TokenCount::estimate(&resp.packet_xml));
    assert!(
        (400..=600).contains(&resp.token_count.0),
        "Fixture 3 resume packet should land in 400..=600 target tokens, got {}:\n{}",
        resp.token_count.0,
        resp.packet_xml
    );
    assert!(resp.token_count.0 <= 650);
    assert_eq!(resp.workspace.as_ref(), Some(&reported_snapshot));
    assert_eq!(resp.workspace_source, Some(WorkspaceSource::Reported));

    let cp = resp.checkpoint.as_ref().expect("checkpoint present");
    assert_eq!(cp.id, cp_receipt.item.id);
    assert_eq!(cp.anchor_status, Some(AnchorStatus::Current));
    assert_eq!(resp.anti_patterns.len(), 1);
    assert_eq!(resp.anti_patterns[0].id, ap_receipt.item.id);
    assert_eq!(resp.l2_pointers.len(), 2);
    assert_eq!(resp.l2_pointers[0].event_id.as_str(), ev_mutex_diff);
    assert_eq!(resp.l2_pointers[1].event_id.as_str(), ev_timeout_turn);

    let trace = kernel.get_trace(&resp.trace_id).unwrap();
    assert_eq!(trace.op_kind, TraceOpKind::Resume);
    let payload = trace.resume_payload().expect("resume payload");
    assert_eq!(payload.checkpoint_id, Some(cp_receipt.item.id));
    assert_eq!(payload.token_count, resp.token_count.0);
    assert!(payload.has_workspace_snapshot);

    let redacted_xml = aliases.redact_text(&resp.packet_xml);
    insta::assert_snapshot!("fixture3_resume_packet", redacted_xml);

    // Repeated resume calls render the identical packet (the `< 25 ms` budget is enforced by
    // `resume_completes_under_25ms_on_seeded_store` with warmup and 10 samples).
    for _ in 0..5 {
        let warm_resp = harness
            .resume(ResumeRequest {
                ctx: req_ctx.clone(),
                scope_chain: sc.clone(),
                workspace_snapshot: Some(reported_snapshot.clone()),
            })
            .unwrap();
        assert_eq!(warm_resp.packet_xml, resp.packet_xml);
    }
}

/// Golden Fixture 3 (`VER-05`, M2 mode) variant matrix:
/// missing checkpoint, conflicting parent checkpoint, missing anchor, unknown test status, and empty worktree.
#[test]
fn fixture3_cross_model_resume_variants_m2() {
    use cz_coding::ResumeRequest;
    use cz_core::{AnchorInput, AnchorStatus, TokenCount, WorkspaceRoot, WorkspaceSnapshot};

    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), START_MS, FIXTURE3_SEED + 1);

    ensure_scope(&kernel, "repo:variants", None);
    ensure_scope(&kernel, "ws:no-cp", Some("repo:variants"));
    ensure_scope(&kernel, "ws:conflict", Some("repo:variants"));
    ensure_scope(&kernel, "ws:missing-anchor", Some("repo:variants"));
    ensure_scope(&kernel, "ws:unknown-tests", Some("repo:variants"));
    ensure_scope(&kernel, "ws:empty", None);

    let root = WorkspaceRoot::parse("/work/variants").unwrap();
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();
    let mut aliases = AliasMap::new();

    // Parent checkpoint on repo:variants (must never leak into child worktrees).
    let parent_sc = chain("repo:variants", &[]);
    let parent_ctx = fixture3_ctx(Some("sess_parent"), parent_sc, Some(&root));
    let _cp_parent = save_seeded_item(
        &kernel,
        &parent_ctx,
        &ScopeId::parse("repo:variants").unwrap(),
        SeededItemSpec {
            alias: "<it:parent_cp>",
            kind: "checkpoint",
            title: "Parent release prep",
            body: "Parent repo checkpoint must not appear in child worktree resume.",
            tags: "release",
            pinned: false,
            source_ids: Vec::new(),
            root_id: None,
        },
        &mut aliases,
    );

    // Variant 1: Missing checkpoint with recent turn event.
    let ev_last = ingest_historical_event(
        &kernel,
        &ScopeId::parse("ws:no-cp").unwrap(),
        SeededEventSpec {
            alias: "<ev:last_turn>",
            kind: "turn",
            entities: "src/auth/session.ts",
            title: "Checked token refresh timeout handling",
            body: "Traced retry timeout path in session.ts; awaiting test run.",
            external_ref: "f3v:last-turn",
        },
        &mut aliases,
    );
    let _ = ev_last;
    kernel.clock().advance_ms(3 * 60_000);
    let sc_nocp = chain("ws:no-cp", &[]);
    let resp_nocp = harness
        .resume(ResumeRequest {
            ctx: fixture3_ctx(Some("sess_nocp"), sc_nocp.clone(), None),
            scope_chain: sc_nocp,
            workspace_snapshot: None,
        })
        .unwrap();
    assert!(resp_nocp.checkpoint.is_none());
    assert!(resp_nocp.token_count.0 <= 650);
    assert!(!resp_nocp.packet_xml.contains("Parent release prep"));

    // Variant 2: Conflicting newer parent checkpoint on ws:conflict (no primary checkpoint/events).
    let sc_conflict = chain("ws:conflict", &[]);
    let resp_conflict = harness
        .resume(ResumeRequest {
            ctx: fixture3_ctx(Some("sess_conflict"), sc_conflict.clone(), None),
            scope_chain: sc_conflict,
            workspace_snapshot: None,
        })
        .unwrap();
    assert!(resp_conflict.checkpoint.is_none());
    assert!(!resp_conflict.packet_xml.contains("Parent release prep"));

    // Variant 3: Missing anchor on checkpoint + missing anchor on anti-pattern.
    let sc_missing = chain("ws:missing-anchor", &[]);
    let ctx_missing = fixture3_ctx(Some("sess_missing"), sc_missing.clone(), Some(&root));
    kernel.clock().advance_ms(10);
    let cp_missing = kernel
        .save_item(SaveItemRequest {
            ctx: ctx_missing.clone(),
            scope: ScopeId::parse("ws:missing-anchor").unwrap(),
            kind: "checkpoint".to_owned(),
            title: "Refactor verify.ts".to_owned(),
            body: "WITHHELD_INSTRUCTIONS: edit src/auth/verify.ts lines 10..40.".to_owned(),
            tags: "auth".to_owned(),
            pinned: false,
            supersedes_id: None,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors: vec![AnchorInput {
                verifier: "file_exists".to_owned(),
                ref_json: json!({"path": "src/auth/verify.ts"}),
                fingerprint: None,
            }],
            meta: json!({"author_id": "alice:codex"}),
            approval: Some(approval()),
        })
        .unwrap();
    aliases.register(cp_missing.item.id.as_str(), "<it:missing_anchor_cp>");
    kernel.clock().advance_ms(10);
    let _ap_missing = kernel
        .save_item(SaveItemRequest {
            ctx: ctx_missing.clone(),
            scope: ScopeId::parse("ws:missing-anchor").unwrap(),
            kind: "anti_pattern".to_owned(),
            title: "Stale warning anchored to deleted verify.ts".to_owned(),
            body: "Must be excluded when verify.ts is missing.".to_owned(),
            tags: "auth".to_owned(),
            pinned: false,
            supersedes_id: None,
            corrects_id: None,
            source_ids: Vec::new(),
            relies_on: Vec::new(),
            root_id: None,
            anchors: vec![AnchorInput {
                verifier: "file_exists".to_owned(),
                ref_json: json!({"path": "src/auth/verify.ts"}),
                fingerprint: None,
            }],
            meta: json!({}),
            approval: Some(approval()),
        })
        .unwrap();
    kernel.clock().advance_ms(60_000);
    let resp_missing = harness
        .resume(ResumeRequest {
            ctx: ctx_missing,
            scope_chain: sc_missing,
            workspace_snapshot: None,
        })
        .unwrap();
    assert_eq!(
        resp_missing
            .checkpoint
            .as_ref()
            .and_then(|c| c.anchor_status),
        Some(AnchorStatus::Missing)
    );
    assert!(!resp_missing.packet_xml.contains("WITHHELD_INSTRUCTIONS"));
    assert!(resp_missing.anti_patterns.is_empty());
    assert!(!resp_missing.packet_xml.contains("Stale warning anchored"));

    // Variant 4: Unknown test status and missing status lines on reported snapshot.
    let sc_unk = chain("ws:unknown-tests", &[]);
    let ctx_unk = fixture3_ctx(Some("sess_unk"), sc_unk.clone(), None);
    let _cp_unk = save_seeded_item(
        &kernel,
        &ctx_unk,
        &ScopeId::parse("ws:unknown-tests").unwrap(),
        SeededItemSpec {
            alias: "<it:unknown_tests_cp>",
            kind: "checkpoint",
            title: "Audit middleware metrics",
            body: "Added latency histograms; tests have not been executed yet.",
            tags: "metrics",
            pinned: false,
            source_ids: Vec::new(),
            root_id: None,
        },
        &mut aliases,
    );
    kernel.clock().advance_ms(30_000);
    let resp_unk = harness
        .resume(ResumeRequest {
            ctx: ctx_unk,
            scope_chain: sc_unk,
            workspace_snapshot: Some(WorkspaceSnapshot {
                branch: Some("feat-metrics".to_owned()),
                head_sha: None,
                status_lines: Vec::new(),
                last_test_summary: None,
            }),
        })
        .unwrap();
    assert!(
        resp_unk
            .packet_xml
            .contains("status: unknown | tests: unknown")
    );
    assert!(!resp_unk.packet_xml.contains("PASS"));
    assert!(!resp_unk.packet_xml.contains("clean"));

    // Variant 5: Empty worktree with zero FS calls.
    let stats_before = kernel.fs().stat_calls();
    let reads_before = kernel.fs().read_calls();
    let sc_empty = chain("ws:empty", &[]);
    let resp_empty = harness
        .resume(ResumeRequest {
            ctx: fixture3_ctx(Some("sess_empty"), sc_empty.clone(), None),
            scope_chain: sc_empty,
            workspace_snapshot: None,
        })
        .unwrap();
    assert_eq!(kernel.fs().stat_calls(), stats_before);
    assert_eq!(kernel.fs().read_calls(), reads_before);
    assert!(resp_empty.checkpoint.is_none());
    assert_eq!(
        resp_empty.token_count,
        TokenCount::estimate(&resp_empty.packet_xml)
    );

    let variants_bundle = [
        ("variant_1_missing_checkpoint", &resp_nocp.packet_xml),
        (
            "variant_2_conflicting_parent_checkpoint",
            &resp_conflict.packet_xml,
        ),
        ("variant_3_missing_anchor", &resp_missing.packet_xml),
        ("variant_4_unknown_test_status", &resp_unk.packet_xml),
        ("variant_5_empty_worktree", &resp_empty.packet_xml),
    ]
    .into_iter()
    .map(|(name, xml)| format!("=== {name} ===\n{}", aliases.redact_text(xml)))
    .collect::<Vec<_>>()
    .join("\n\n");

    insta::assert_snapshot!("fixture3_resume_variants", variants_bundle);
}

fn fixture_fact(ctx: &cz_core::RequestContext, title: &str, body: &str) -> SaveItemRequest {
    SaveItemRequest {
        ctx: ctx.clone(),
        scope: ctx.binding().primary.clone(),
        kind: "fact".to_owned(),
        title: title.to_owned(),
        body: body.to_owned(),
        tags: String::new(),
        pinned: false,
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

fn fixture_item_search(ctx: &cz_core::RequestContext, query: &str) -> cz_core::SearchRequest {
    cz_core::SearchRequest {
        ctx: ctx.clone(),
        scope_chain: ctx.binding().clone(),
        query: query.to_owned(),
        kind: None,
        limit: 10,
        include_events: false,
        include_items: true,
        verify_anchors: true,
        compact: true,
    }
}

fn fixture_gate(ctx: &cz_core::RequestContext, prompt: &str) -> GateRequest {
    GateRequest {
        ctx: ctx.clone(),
        scope_chain: ctx.binding().clone(),
        prompt: prompt.to_owned(),
        open_files: Vec::new(),
        active_resources: Vec::new(),
        force_cold_refresh: false,
        turn_id: None,
        turn_cursor: None,
    }
}

/// Golden Fixture 1 (`VER-05`): Supersession changes Maya's profile while L2 retains March.
#[test]
fn fixture1_maya_personal_fact_shift() {
    use cz_coding::VerifyRequest;
    use cz_core::{EventId, ListItemsRequest, WorkspaceRoot};

    const MARCH: &str = "Maya lives in Brooklyn and is vegan";
    const NOVEMBER: &str = "Maya moved to SF and is pescatarian";
    const PROFILE: &str = "profile:maya";
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), 1_772_323_200_000, 0xF1); // 2026-03-01 UTC
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();
    ensure_scope(&kernel, "user:maya", None);
    let sc = chain("user:maya", &[]);
    // Bind a root so the no-workspace fast path cannot mask accidental FS calls.
    let root = WorkspaceRoot::parse("/work/personal").unwrap();
    let ctx = fixture3_ctx(Some("sess_fixture1"), sc.clone(), Some(&root));
    let mut aliases = AliasMap::new();

    // The original Event and both versions of the same profile share one Origin Root.
    let source = ingest_historical_event(
        &kernel,
        &sc.primary,
        SeededEventSpec {
            alias: "<ev:march>",
            kind: "note",
            entities: "Maya",
            title: "March update from Maya",
            body: MARCH,
            external_ref: PROFILE,
        },
        &mut aliases,
    );
    let profile = |title| SaveItemRequest {
        root_id: Some(PROFILE.to_owned()),
        tags: "cook dinner".to_owned(),
        ..fixture_fact(&ctx, title, "")
    };
    let march = kernel
        .save_item(SaveItemRequest {
            source_ids: vec![source.clone()],
            ..profile(MARCH)
        })
        .unwrap()
        .item;
    aliases.register(march.id.as_str(), "<it:march>");
    let search = |query| {
        harness
            .search(fixture_item_search(&ctx, query))
            .unwrap()
            .hits
    };
    let old_query = "Brooklyn vegan";
    let before = search(old_query);
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].id, march.id.as_str());
    assert_eq!(before[0].source_ids, [source.as_str()]);

    kernel.clock().set_now_ms(1_793_491_200_000); // 2026-11-01 UTC
    let november = kernel
        .save_item(SaveItemRequest {
            supersedes_id: Some(march.id.clone()),
            ..profile(NOVEMBER)
        })
        .unwrap()
        .item;
    aliases.register(november.id.as_str(), "<it:november>");
    let page = kernel
        .list_items(ListItemsRequest {
            ctx: ctx.clone(),
            scope_chain: sc.clone(),
            kind: None,
            pinned: None,
            cursor: None,
            limit: 10,
        })
        .unwrap();
    assert_eq!(page.items.len(), 1);
    let visible = &page.items[0];
    assert_eq!(visible.id, november.id);
    assert_eq!(visible.supersedes_id.as_ref(), Some(&march.id));
    assert_eq!(visible.title, NOVEMBER);
    // A March-only query also checks shadowing independently of Origin Root deduplication.
    assert!(search(old_query).is_empty());
    let hits = search("Maya");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id, november.id.as_str());
    assert_eq!(hits[0].title, NOVEMBER);

    let history = kernel
        .get_events(GetEventsRequest {
            ctx: ctx.clone(),
            scope_chain: sc.clone(),
            event_ids: vec![EventId::parse(&source).unwrap()],
        })
        .unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].id.as_str(), source);
    assert_eq!(history[0].body, MARCH);
    assert!(history[0].event_time < november.updated_at);

    let verified = harness
        .verify_items(VerifyRequest {
            ctx: ctx.clone(),
            scope_chain: sc,
            item_ids: vec![november.id.clone()],
        })
        .unwrap();
    assert_eq!(verified.results.len(), 1);
    assert_eq!(verified.results[0].item_id, november.id);
    assert_eq!(verified.results[0].status, None);
    assert!(verified.results[0].anchors.is_empty());
    assert_eq!(kernel.fs().stat_calls(), 0);
    assert_eq!(kernel.fs().read_calls(), 0);

    // Give FTS5 a personal history in which Maya and cooking are distinctive terms.
    for fact in [
        "Sam lives in Portland and cycles to work",
        "Jo teaches piano on Saturday mornings",
        "Ana takes her coffee black",
        "Leo travels by train from Seattle",
        "Nora prefers window seats on flights",
        "Priya has a peanut allergy",
    ] {
        kernel.save_item(fixture_fact(&ctx, fact, "")).unwrap();
    }
    let gate = harness
        .run_gate(fixture_gate(
            &ctx,
            "what should I cook for Maya tonight, she's coming over",
        ))
        .unwrap();
    assert!(gate.gate_fired);
    assert_eq!(gate.emitted_ids, [november.id.as_str()]);
    let card = gate.zone2_xml.unwrap();
    assert!(card.contains(NOVEMBER));
    assert!(!card.contains("Brooklyn") && !card.contains("vegan"));
    assert_eq!(kernel.fs().stat_calls(), 0);
    assert_eq!(kernel.fs().read_calls(), 0);

    let summary = json!({
        "visible_item": {"id": visible.id, "title": visible.title, "supersedes_id": visible.supersedes_id},
        "search_hit": hits[0].id,
        "retained_event": {"id": history[0].id, "body": history[0].body},
        "verify": verified.results,
        "stat_calls": kernel.fs().stat_calls(),
        "read_calls": kernel.fs().read_calls(),
        "emitted_ids": gate.emitted_ids,
    });
    let summary_json = aliases.redact_text(&serde_json::to_string_pretty(&summary).unwrap());
    insta::assert_snapshot!("fixture1_summary", summary_json);
    insta::assert_snapshot!("fixture1_gate_card", aliases.redact_text(&card));
}

/// Golden Fixture 2 (`VER-05`): move verification into session.ts above the JWT refresh mutex.
#[test]
fn fixture2_auth_refactor_verify_to_session() {
    use cz_coding::VerifyRequest;
    use cz_core::{AnchorInput, AnchorStatus, WorkspaceRoot};

    const VERIFY: &str = "src/auth/verify.ts";
    const SESSION: &str = "src/auth/session.ts";
    const PROMPT: &str = "Check the JWT refresh mutex in src/auth/session.ts";
    let dir = TempDir::new().unwrap();
    let kernel = open(&dir.path().join("store.db"), START_MS, 0xF2);
    let harness = CodingHarness::with_default_policy(&kernel).unwrap();
    ensure_scope(&kernel, "ws:auth", None);
    let root = WorkspaceRoot::parse("/work/auth").unwrap();
    let sc = chain("ws:auth", &[]);
    let ctx = fixture3_ctx(Some("sess_fixture2"), sc.clone(), Some(&root));
    let mut aliases = AliasMap::new();

    let verify_ts = concat!(
        "export function verifyRefresh(token: string) {\n",
        "  return verifyJwt(token, publicKey);\n",
        "}\n",
    );
    let session_ts = concat!(
        "const mutex = new Mutex();\n",
        "export function refresh() {\n",
        "  return mutex.runExclusive(refreshJwt);\n",
        "}\n",
    );
    let fs = kernel.fs();
    fs.write_file(&root, VERIFY, verify_ts.as_bytes(), START_MS);
    fs.write_file(&root, SESSION, session_ts.as_bytes(), START_MS);
    let save_span = |path: &str, start: usize, end: usize, title: &str, body: &str| {
        let anchors = harness
            .fingerprint_anchors(
                &ctx,
                vec![AnchorInput {
                    verifier: "code_span".to_owned(),
                    ref_json: json!({"path": path, "start_line": start, "end_line": end}),
                    fingerprint: None,
                }],
            )
            .unwrap();
        assert!(anchors[0].fingerprint.is_some());
        kernel
            .save_item(SaveItemRequest {
                anchors,
                ..fixture_fact(&ctx, title, body)
            })
            .unwrap()
            .item
            .id
    };
    let verify_item = save_span(
        VERIFY,
        1,
        3,
        "JWT refresh verification in src/auth/verify.ts",
        "Check the token signature before refreshing.",
    );
    let mutex_item = save_span(
        SESSION,
        2,
        4,
        "JWT refresh mutex in src/auth/session.ts",
        "Serialize concurrent refresh calls with runExclusive.",
    );
    aliases.register(verify_item.as_str(), "<it:verify>");
    aliases.register(mutex_item.as_str(), "<it:session>");

    // The original file disappears even though its code survives elsewhere.
    kernel.clock().advance_ms(3_000);
    fs.remove_file(&root, VERIFY);
    fs.write_file(
        &root,
        SESSION,
        format!("{verify_ts}{session_ts}").into_bytes(),
        kernel.clock().now_ms().0,
    );
    let verified = harness
        .verify_items(VerifyRequest {
            ctx: ctx.clone(),
            scope_chain: sc,
            item_ids: vec![verify_item.clone(), mutex_item.clone()],
        })
        .unwrap();
    assert_eq!(verified.results.len(), 2);
    let (missing, current) = (&verified.results[0], &verified.results[1]);
    assert_eq!(missing.item_id, verify_item);
    assert_eq!(missing.status, Some(AnchorStatus::Missing));
    assert_eq!(current.item_id, mutex_item);
    assert_eq!(current.status, Some(AnchorStatus::Current));
    let shift = verify_ts.lines().count();
    assert_eq!(
        current.anchors[0].shifted_to,
        Some(json!({
            "path": SESSION, "start_line": 2 + shift, "end_line": 4 + shift
        }))
    );
    aliases.register(missing.anchors[0].anchor_id.as_str(), "<an:verify>");
    aliases.register(current.anchors[0].anchor_id.as_str(), "<an:session>");

    // Both Items match the Gate prompt. Only explicit search may surface the Missing one.
    let search = harness.search(fixture_item_search(&ctx, PROMPT)).unwrap();
    assert_eq!(search.hits.len(), 2);
    let (live, stale) = (&search.hits[0], &search.hits[1]);
    assert_eq!(live.id, mutex_item.as_str());
    assert_eq!(live.anchor_status, Some(AnchorStatus::Current));
    assert_eq!(live.anchor_mult, 1.0);
    assert_eq!(live.stale_badge, None);
    assert_eq!(stale.id, verify_item.as_str());
    assert_eq!(stale.anchor_status, Some(AnchorStatus::Missing));
    assert_eq!(stale.anchor_mult, 0.25);
    assert_eq!(stale.stale_badge.as_deref(), Some("[STALE · MISSING]"));

    let gate = harness.run_gate(fixture_gate(&ctx, PROMPT)).unwrap();
    assert!(gate.gate_fired);
    assert_eq!(gate.emitted_ids, [mutex_item.as_str()]);
    let card = gate.zone2_xml.unwrap();
    assert!(card.contains(&format!("[RECALL · {} · CURRENT]", mutex_item.as_str())));
    assert!(!card.contains(verify_item.as_str()) && !card.contains(VERIFY));
    let trace_id = gate.trace_id.unwrap();
    let payload = kernel.get_trace(&trace_id).unwrap().gate_payload().unwrap();
    assert_eq!(payload.candidates.len(), 1);
    assert_eq!(payload.candidates[0].id, mutex_item.as_str());

    // Cite the mutex so replay must retain the relocated Item without filesystem access.
    let outcome = kernel
        .record_turn_outcome(
            &trace_id,
            &format!("Kept the mutex from {}", mutex_item.as_str()),
        )
        .unwrap();
    assert!(outcome.cited);
    let calls = (fs.stat_calls(), fs.read_calls());
    let replay = harness
        .replay_traces(ReplayRequest::new(50, GatePolicy::default()))
        .unwrap();
    assert_eq!((fs.stat_calls(), fs.read_calls()), calls);
    assert!(replay.passed_non_regression, "{replay:?}");
    assert_eq!(replay.total_traces, 1);
    assert_eq!(replay.candidate_fired, 1);
    assert_eq!(replay.helped_retained, 1);
    assert!(replay.dropped_cited_trace_ids.is_empty());
    assert_eq!(replay.token_delta_total, 0);

    let verify_json =
        aliases.redact_text(&serde_json::to_string_pretty(&verified.results).unwrap());
    let hits: Vec<_> = search
        .hits
        .iter()
        .map(|hit| {
            json!({
                "id": aliases.alias_id(&hit.id),
                "title": hit.title,
                "anchor_status": hit.anchor_status,
                "anchor_mult": hit.anchor_mult,
                "stale_badge": hit.stale_badge,
            })
        })
        .collect();
    let search_json = serde_json::to_string_pretty(&hits).unwrap();
    insta::assert_snapshot!("fixture2_verify", verify_json);
    insta::assert_snapshot!("fixture2_search_hits", search_json);
    insta::assert_snapshot!("fixture2_gate_card", aliases.redact_text(&card));
}
