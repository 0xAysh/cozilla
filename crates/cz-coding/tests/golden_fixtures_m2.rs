#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)]

//! M2 Canonical Golden Fixtures (`VER-05`).
//!
//! Each fixture exercises the real `Kernel` + `CodingHarness` over deterministic `SimClock`,
//! `SimWorkspaceFs`, and `SimEntropy`, asserting spec invariants directly and locking golden
//! outputs with `insta`.

#[allow(dead_code)]
mod support;

use std::collections::{BTreeMap, BTreeSet};

use cz_coding::{CodingHarness, GatePolicy, GateRequest, ReplayRequest};
use cz_core::{
    AuthorId, ChannelName, Clock, EpochMs, FinalizeTurnRequest, GetEventsRequest, IngestRequest,
    SaveItemRequest, ScopeChainRequest, ScopeId, SessionId,
};
use regex::Regex;
use serde::Serialize;
use serde_json::json;
use tempfile::TempDir;

use support::{START_MS, SimKernel, approval, chain, ctx, ensure_scope, open};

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
