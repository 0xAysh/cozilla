# 09 — Coding continuity on the embedded Memory Kernel

The [ADR-0009 amendment](../docs/adr/0009-layered-memory-kernel-sdk-and-verticals.md#product-and-sequencing-amendment-2026-12-14-prv-00) separates internal extraction, verified handoff and external publication. The implementation is schema v3. `PV2-A` (v3 `cz-coding` extraction) is done; v3 maintenance and redacted evaluation remain active, while v4 DDL, `VS-02`+, and `PV2-B` remain blocked.

---

## Rules That Apply to Every Slice

- **Reading**: Every slice reads [CONTEXT.md](../CONTEXT.md), [00](00-INVARIANTS-AND-NON-GOALS.md), and [01](01-CONTRACTS.md), plus its own **Required Reading** list.
- **Decisions locked**: `OPEN-01`..`OPEN-04`, `OPEN-06`, and the 3-layer Core SDK + `cz-coding` split are accepted and recorded in [ADR-0007](../docs/adr/0007-erasure-hide-vs-purge.md), [ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md), [ADR-0009](../docs/adr/0009-layered-memory-kernel-sdk-and-verticals.md), and `00`–`08`. Only `OPEN-05` remains conditional on empirical benchmarking of `Fixture 6` against embedded SQLite WAL in `VS-04`.
- **Self-contained checks**: Every slice's Verification Commands and Completion Criteria test ONLY code and suites owned by that slice or earlier slices.
- **Contracts** — [01](01-CONTRACTS.md) defines shared contracts and proposed interfaces. Changes to contracts start there. The v4 DDL is blocked.
- **No dead code & zero SQL outside `cz-core`**: `dead_code = "deny"` (`ENG-02`) stays green, and `rusqlite` is forbidden outside `cz-core` (`ENG-01`).

---

## Execution Order

1. **VS-01 maintenance and trial (now).** Keep existing stores usable. Run `make check-fast` and the [CLI probes](../docs/pre-vs-02-validation.md#reproduce-the-cli-observations) with synthetic evidence. Check same-name clones, cross-Session turn IDs, retry after restart and purge, Quarantine, masked previews, audit redaction and scoped read-after-save. Do not promise isolation of ranking: SQLite's FTS5 corpus statistics still include invisible rows.
2. **PV2-A (done).** Extracted `cz-coding` from the embedded `cz-core` Kernel behind typed Rust interfaces while preserving v3 storage (`user_version = 3`) and `VS-01` behavior parity (with documented race/isolation hardening in the [PV2-A behavior-change ledger](#pv2-a-behavior-change-ledger)).
3. **VS-02 (blocked on PV2-A and reviewed storage contracts).** Deliver explicit, worktree-bound continuity. Run a small paired comparison before enabling any automatic handoff. Keep existing Gate policy unchanged unless `TRC-03` and applicable `VER-05` checks pass.
4. **VS-03 → VS-04 → VS-05.** Complete hardening, coordination and release evaluation. Safety tests for a primitive must ship with it, not wait for a later slice. `OPEN-05` remains a Fixture 6 decision. VS-06 stays post-v1.
5. **PV2-B (conditional, not a prerequisite for coding).** After VS-02, decide independently whether to support external builders. A coding win does not authorize publishing the protocol.

**Trial before extraction:** gather three redacted interruptions. On identical checkouts compare native resume plus a note, earlier Debrief, the best installed alternative, a one-line pointer and a manually verified Resume Packet. Record correct first actions, completion, time, setup and cost. Count wrong-Scope disclosures, stale instructions followed and newly failed tasks separately. Stop on privacy or integrity failures; keep the cheaper option on a tie. See the [paired evaluation](../docs/pre-vs-02-validation.md#how-to-earn-a-validation-claim) for the proposed 24-episode screen. A curated packet tests an upper bound, not automatic capture.

---

## `VS-01` *(Done & Verified)* — Dogfoodable Core Memory MVP

- **Original VS-01 baseline** (`73/73` tests green, `3.35 s` warm `make check-fast`, `check-boundary` green, E2E binary/hook/MCP smoke test green, `user_version = 3`).
- **Delivered**: Embedded WAL storage, scoped read views, ingest pipeline (`ING-01`..`ING-06`), curated items & Hide/Purge erasure, 4-slot FTS5 search, `<50 ms` Gate, Zone 1 compiler (`P5`, `P6`, `RT-26`, `RT-29`), traces & replay (`RT-30`), `mem inbox`/`approve`/`forget` CLI, 3-tool `mem mcp` (`RT-25`, `OPEN-06`), Claude Code hook, and CI workflow.

---

## Pre-VS-02 Replacement Packets

Do **not** execute [the combined packet](PRE-VS-02-CORE-SDK-AND-CLEANUP.md). The v4 DDL, `State Slots`/`Links`, `mem rpc`, `sdk/ts`, and `PV2-B` remain **blocked**. The v3 baseline was committed in `46f9903` before the rename.

### `PV2-A` *(Done & Verified)* — Extract `cz-coding` on v3 storage

- **Verification Summary**:
  - `23` commits on branch `pv2a/extract-cz-coding` (`7e3fa42`..tip, schema `user_version = 3`), including two independent review passes and their fixes.
  - Parity golden (`crates/cz-coding/tests/parity_golden.rs`) passes against the pre-`PV2-A` baseline (`02d493f`) across all 8 scenario groups (exact on XML, Markdown, `zone1_hash`, `pairwise_jaccard`, `seed_ulids`, and all non-BM25 fields; `1e-12` relative tolerance with floor `1.0` on BM25-derived floats; generated IDs normalized by first appearance).
  - `make check-fast` green on every commit (including `make check-boundary`); `ast-grep` rules verified via `npx @ast-grep/cli` at `766f7ab` and enforced in CI.
- **Depends on**: `VS-01` (`refs/pv2a/baseline`, `user_version = 3`) and the `cz-core/src/types/` module split.
- **Goal**: Extract the coding vertical (`Gate`, `Zone 1`, `Replay`, coding scoring/echo policy) from `cz-core` into `crates/cz-coding` (`CodingHarness` exposing `compile_zone1`, `run_gate`, and `replay_traces`, plus policy helpers) behind typed `cz-core` Rust interfaces with zero SQL outside `cz-core`, atomic recall commit (`PRV-04`), bounded scoped reads (`PRV-06`), launch-adapter PID ownership (`PRV-07`), and exact v3 behavior parity.
- **Required Reading**:
  - [01-CONTRACTS.md](01-CONTRACTS.md) (`CON-06`, `CON-06a`, `CON-13`)
  - [04-SEARCH-GATE-AND-ZONES.md](04-SEARCH-GATE-AND-ZONES.md) (`SRC-01`..`SRC-04`, `GAT-01`..`GAT-03`, `ZON-01`, `ZON-02`)
  - [07-ENGINEERING-STANDARDS.md](07-ENGINEERING-STANDARDS.md) (`ENG-01`, `ENG-02`, `ENG-04`)
  - [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) (`RT-26`, `RT-29`, `RT-30`, `RT-36`, `RT-39`..`RT-41`)
  - [docs/adr/0009-layered-memory-kernel-sdk-and-verticals.md](../docs/adr/0009-layered-memory-kernel-sdk-and-verticals.md)
- **Requirements Covered**: `CON-06` (`list_events`, `get_events`, `list_items`, `scope_stats`, `inspect_zone1_state`, `citation_counts_for_items`, `retrieve_recall_candidates`, `commit_zone1`, `commit_recall`), `PRV-04`, `PRV-06`, `PRV-07`, `PRV-18`, `PRV-19`, `PRV-21`, `PRV-23`, `PRV-27`, `RT-36`, `RT-39`, `RT-40`, `RT-41`.
- **Owned Paths**:
  - `Cargo.toml`, `Makefile`, `ast-grep/rules/{forbid-rusqlite-outside-core.yml,forbid-human-approval-in-coding.yml}`
  - `crates/cz-core/src/{reads.rs,recall.rs,items.rs,ingest.rs,sanitize.rs,sandbox.rs,search.rs,sessions.rs,traces.rs,tokenizer.rs,os_adapters.rs,kernel.rs,lib.rs}` and `crates/cz-core/src/types/{mod,ids,context,config,ops,reads,recall,records,trace}.rs` (deletes `gate.rs`, `zones.rs`, `replay.rs`, `types.rs`; retains `GateCandidatesPayload`, `TraceCandidateSummary`, `GateDecisionReason`, and `TraceRecord::gate_payload()` in `types/trace.rs` as v3 trace storage schema)
  - `crates/cz-core/tests/{recall_commit.rs,reads_rt41.rs,scoring_and_echo_config.rs,search_and_slice.rs,ingest_and_tokenizer.rs,observability.rs,storage_and_tombstones.rs}`
  - `crates/cz-coding/**` (including `crates/cz-coding/tests/fixtures/pv2a_parity_golden.json` and `crates/cz-coding/tests/parity_golden.rs`) and `crates/cz-testkit/src/parity*`
  - `crates/cz-mcp/src/server.rs`, `crates/cz-mcp/Cargo.toml`, `crates/cz-mcp/tests/mcp_surface.rs`
  - `crates/cz-cli/src/{lib.rs,config.rs,commands.rs,hooks.rs,mcp.rs,pid_session.rs}`, `crates/cz-cli/Cargo.toml`, `crates/cz-cli/tests/{cli_commands.rs,cli_hooks.rs}`
  - `specs/{01-CONTRACTS.md,04-SEARCH-GATE-AND-ZONES.md,08-VERIFICATION-AND-EVALS.md,09-WORK-PACKETS.md,PRE-VS-02-REVIEW.md}`, `docs/pre-vs-02.md`
- **Verification Commands**:
  - `make check-fast`
  - `make check-boundary`
  - `cargo tree -p cz-coding --depth 1 --locked` (must NOT list `rusqlite`)
  - `cargo test -p cz-core --test recall_commit --locked`
  - `cargo test -p cz-core --test reads_rt41 --locked`
  - `cargo test -p cz-core --test scoring_and_echo_config --locked`
  - `cargo test -p cz-coding --test parity_golden --locked`
  - `cargo test -p cz-coding --test pv2a_adversarial --locked`
  - `cargo test -p cz-coding --test gate_zones_replay --locked`
  - `cargo test -p cz-coding --test replay_and_pin_invalidation --locked`
  - `cargo test -p cz-coding --test zone1_reads --locked`
  - `cargo test -p cz-coding --test observability_coding --locked`
  - `cargo test -p cz-cli --locked`
  - `cargo test -p cz-mcp --locked`
- **Exhaustive Completion Criteria**:
  - Schema stays at `user_version = 3` (`schema.sql` and `MIGRATIONS` untouched); existing populated v1/v2/v3 stores open cleanly and pass `mem doctor`, preserving populated `anchors`, `event_resources`, `session_state`, and `session_turns`.
  - `crates/cz-coding` compiles with zero direct or source references to `rusqlite`, zero `HumanApproval` references in `crates/cz-coding/src` production code — only `tests.rs` test-module files may reference it (enforced by `Makefile` `check-boundary` and `ast-grep/rules/forbid-human-approval-in-coding.yml`), passes `cargo clippy --workspace --all-targets -- -D warnings` with `dead_code = "deny"`, and passes `make check-boundary` + `ast-grep scan --error`.
  - `crates/cz-core/src/` contains zero `<mem-recall>` / `L0 TOC` literals, zero coding `kind_bonus` literals, zero PID session-file helpers (moved to launch adapters), and no `gate.rs`, `zones.rs`, `replay.rs`, or `types/coding.rs`. `GateCandidatesPayload`, `TraceCandidateSummary`, `GateDecisionReason`, and `TraceRecord::gate_payload()` stay in `cz-core/src/types/trace.rs` as v3 trace storage schema.
  - `Kernel<C, F, E>` preserves ADR-0002 seams (`Clock`, `WorkspaceFs`, `Entropy`); `ScoringProfile` (without `default_anchor_mult`; `anchor_mult` stays a `1.00` constant in `cz-core`) and `EchoMarker`s (reproducing all 6 v3 echo regexes byte-for-byte) are supplied via `KernelConfig` by `cz-coding` and enforced in `cz-core`.
  - `CodingHarness<'a, C, F, E>` exposes only construction plus `compile_zone1`, `run_gate`, and `replay_traces`; `cz-cli` calls `get_turn`, `finalize_turn`, and `record_watched_resources` directly on `Kernel`.
  - Commit-time visibility revalidation in `commit_recall` and `commit_zone1` is generated from the same SQL source as `SandboxedReadHandle`'s `_cz_ev_*` / `_cz_it_*` views (`sandbox.rs`), proved by a randomized differential visibility test.
  - `crates/cz-coding/tests/parity_golden.rs` passes against the checked-in fixture at `crates/cz-coding/tests/fixtures/pv2a_parity_golden.json` (generated only from the pre-`PV2-A` baseline commit `02d493f`, with the shared driver in `crates/cz-testkit/src/parity*`): generated IDs are normalized (prefix-preserving, by first appearance, with raw `seed_ulids` retained exact), BM25-derived floats (`raw_bm25`, `bm25_norm`, `score`, `top_score`, `second_unrelated_score`, `margin`) compare within `1e-12` relative (with floor `1.0`), and everything else (Zone 1 Markdown + `zone1_hash`, `<mem-recall>` XML, `pairwise_jaccard`, policy constants, `TraceStats`, `ReplayReport`, ordering) compares exact.
  - All adversarial tests for `RT-36`, `RT-39`, `RT-40`, and `RT-41` pass: concurrent forget/quarantine/supersession/correction/pin-invalidation rejects with `Conflict` and replans from fresh reads (at most 3 retries / 4 attempts) without ever rendering a rejected snapshot; injected `session_turns` insert failure rolls back Trace, Zone 1, and `last_turn_at` atomically; each commit sets `busy_timeout = min(25, config.busy_timeout_ms)` restored via RAII on every exit and preserves v3 `Busy` fallback (`trace_id: None, turn_id: None`); `RT-39` verifies exact v3 retry/restart and cross-session `turn_id` parity; `RT-41` verifies bounded read limits (`list_events` `1..=100` and `kinds <= 16`, `get_events` `<= 128` chunked under `SQLITE_LIMIT_VARIABLE_NUMBER = 64` and narrowing-checked even when empty, `list_items` `1..=500`) and zero existence oracle.
  - All migrated `VS-01` tests (`RT-25`, `RT-26`, `RT-29`, `RT-30`, `P5`, `P6`, `<50 ms` Gate latency, CLI/hook/MCP suites) pass green.

#### PV2-A behavior-change ledger

Intentional behavioral differences from the pre-`PV2-A` v3 kernel:

1. **Race-only commit revalidation (`RT-40`)**: `commit_recall` re-checks full visibility (Trust Tier, status, Supersession/Correction, Tombstones, Pin and caller-Session exclusions) and rejects with `ERR_CONFLICT`; `cz-coding` drops the snapshot and re-plans from fresh reads (up to 3 replans / 4 attempts) instead of v3's in-place tombstone compact-and-rerender.
2. **Scoped citation counts (`ZON-01`)**: `citation_counts_for_items` counts only `Traces` whose `scope_id` is in the caller's resolved `Scope Chain`, so Zone 1 overflow `suggested_unpin_ids` can differ from v3 only when sibling-Scope `Traces` cite a shared ancestor `Pin`.
3. **Neutral core config (`PRV-07`)**: `KernelConfig::for_db` is neutral (zero kind bonuses, empty echo markers); the coding scoring profile and echo markers come from `cz_coding::apply_coding_policy`, applied on every `cz-cli` launch path (`LaunchConfig::kernel_config`).
4. **Canonical identity ingress**: `SessionId` and `AuthorId` reject leading/trailing whitespace at input (`parse`), while rows already stored still decode (`parse_stored`).
5. **Static launch Session without harness PID**: `mem mcp` launched without a known harness PID keeps its static launch `Session` instead of probing `$MEM_HOME/sessions/0.session`.
6. **Commit payload validation (`CON-13`)**: `commit_recall` rejects non-finite `f64` values, a `trigger_candidate_id` outside `candidates_payload.candidates`, and serialized `candidates_json` `> 992 KiB` before acquiring the writer lock (v3 had no cap, and larger rows could not be read back under `SQLITE_LIMIT_LENGTH`).
7. **Visible-only warm Pin inspection**: `inspect_zone1_state` exposes only previously rendered Pin IDs still visible with `pinned = 1` to the caller (omitted IDs set `any_rendered_pin_missing = true`).
8. **Scoped `list_items` provenance**: `list_items` keeps legitimate external `source_ids` while hiding internal `ev_`/`it_` IDs the caller cannot see.
9. **Meta nesting bound (`CON-13`)**: `save_item` and Event ingest reject `meta` nested deeper than `127` levels, the deepest value `serde_json` reads back; v3 accepted deeper values built directly in Rust, which then broke every read of that row. Stored rows that cannot be decoded read back as `null`.

- **PV2-A follow-ups (not in scope)**:
  - `PRV-06` oldest-200 entity-fallback fix (`ORDER BY id ASC LIMIT 200` in `scope_stats`): gated on `VER-05` golden fixtures and `mem replay`.
  - Turn-retry semantics redesign (idempotent `(session_id, turn_id)` replay and MCP trace preservation across retries instead of v3 `ON CONFLICT DO UPDATE`): gated on `TRC-03` replay.
  - Gate p99 latency benchmark at the `CON-13` scale envelope (only median latency on a small seeded store is tested today).
  - `cz-core` size target (`≈11.2k` non-test LOC vs the `5.5–6.5k` target): revise target or plan further extraction.
  - PID session-file hardening (reject symlinks, verify directory ownership/permissions, bind mapping to process lifetime against PID reuse) and a live-server PID rotation test.
  - Randomized twin-store differential parity is no longer possible on this branch (the old Gate was deleted); ongoing parity rests on the checked-in golden (`pv2a_parity_golden.json`).

### Blocked / Conditional Post-`PV2-A` Constraints

- **Module ownership (`PRV-07`/`PRV-08`)**: Keep `Kernel<C, F, E>` and its production and simulated adapters under ADR-0002. Preserve v3 Trace columns as private storage for replay parity. Any change in scoring still requires `TRC-03`, `VER-05`, and the applicable evaluation.
- **Storage changes (blocked)**: No destructive upgrade until fresh and populated stores agree on constraints and visibility, with rollback, restart, purge, stale-writer, and multi-Anchor tests. Introduce each primitive (`State Slots`, `Links`, bi-temporal windows) only when a concrete workflow needs it. A proposal to use Links or State Slots below is not approval of the v4 mapping.
- **`PV2-B` (blocked / conditional)**: Evaluate the smallest Rust interface with independent non-coding builders. Measure existing code removed, integration time, and unassisted repeat use through [the lifecycle trial](../docs/pre-vs-02-market-research.md#sdk-sell-one-maintenance-burden-removed). Require demonstrated reuse before stabilizing `ScopeHandle`, `mem rpc`, or a thin SDK (`sdk/ts`). Validity windows, mutable storage, reranking, and projection (`EventHook`) each need separate evidence. No unrestricted RPC mode or shared default Session.

---

## `VS-02` — Per-worktree Anchors, Resume Packet and MCP

- **Depends on**: `PV2-A` and a reviewed way to save and approve an Item with its complete evidence atomically, including multiple Anchors in one file. No dependency on RPC, language SDKs or Claims.
- **Goal**: Help a second agent avoid repeating failed work in this checkout. Support an explicit handoff even without a Checkpoint. Do not mistake recorded text for current workspace state.
- **Required Reading**:
  - [05-RESUME-AND-SIDECARS.md](05-RESUME-AND-SIDECARS.md) (`RES-01`..`RES-04`, `ANC-01`..`ANC-04`)
  - [06-SURFACES-AND-DAEMON.md](06-SURFACES-AND-DAEMON.md) (`MCP-01`, `CNN-02`, `CNN-03`)
  - [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) (`Fixtures 1, 2, 3, 5`, `RT-19`)
- **Requirements Covered**: `RES-01`..`RES-04`, `ANC-01`..`ANC-04` (`OPEN-03`), `CON-08` (`memory_resume`, `memory_verify`), `CNN-02`, `CNN-03`, `Fixtures 1, 2, 3, 5`, `RT-19`
- **Owned Paths**:
  - `crates/cz-coding/src/{anchors.rs,resume.rs}` and tested integration with search and Zone compilation. No dependency on a public reranker.
  - `crates/cz-mcp/src/tools.rs` (registers `memory_resume` and `memory_verify` — 5 tools total)
  - `crates/cz-cli/src/commands.rs` (adds `mem resume` and `mem verify`)
  - `crates/cz-coding/tests/anchors_and_resume.rs`
  - `examples/connectors/{jsonl-import.sh,markdown-watcher.py}`
- **Verification Commands**:
  - `make check-fast`
  - `cargo test -p cz-coding --test anchors_and_resume --locked --offline`
  - `cargo test -p cz-mcp --locked --offline`
  - Smoke tests for `jsonl-import.sh` and `markdown-watcher.py`
- **Exhaustive Completion Criteria**:
  - Pass `RT-37` for atomic multi-Anchor save and approval. Verify per-worktree Freshness, zero filesystem calls for unanchored Items, traversal, size and secret guardrails (`RT-19`), all three verifiers, racy-safe relocation and no cross-worktree changes to Item status.
  - `memory_resume(scope)` produces a `<= 650`-token `<mem-recall op="resume">` packet in `<25 ms` (snapshot supplied).
  - `mem mcp` exposes 5 tools (`memory_search`, `memory_slice`, `memory_save`, `memory_resume`, `memory_verify`) and passes end-to-end MCP tests.
  - Golden Fixtures 1 (`Maya`), 2 (`Auth Refactor`), 3 (`Resume`), and 5 (`20-Turn KV Stability`) plus `RT-19` pass with locked `insta` snapshots.

---

## `VS-03` — Trust Policy, Monotonic Session Taint & Low-Friction Governance

- **Depends on**: `VS-02`
- **Goal**: Close OWASP ASI06 / MINJA poisoning paths across all 4 Core data tables (`events`, `items`, `state_slots`, `links`) while keeping everyday clean coding approval-free via blast-radius gating and a non-blocking `mem inbox`.
- **Required Reading**:
  - [03-INGEST-AND-TAINT.md](03-INGEST-AND-TAINT.md) (`TNT-01`..`TNT-08`)
  - [06-SURFACES-AND-DAEMON.md](06-SURFACES-AND-DAEMON.md) (`CLI-02`)
  - [docs/adr/0008-transport-bound-identity-and-approval.md](../docs/adr/0008-transport-bound-identity-and-approval.md)
  - [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) (`RT-15`..`RT-18`, `RT-21`, `RT-23`, `RT-24`, `RT-27`, `RT-28`, `RT-31`, `RT-32`)
- **Requirements Covered**: `TNT-01`..`TNT-08`, `STO-07`, `CLI-02`, `RT-15`..`RT-18`, `RT-21`, `RT-23`, `RT-24`, `RT-27`, `RT-28`, `RT-31`, `RT-32`
- **Owned Paths**:
  - `crates/cz-core/src/taint.rs` (plus governance extensions in `items.rs`, `ingest.rs`, `state.rs`, `links.rs`, `scopes.rs`)
  - `crates/cz-cli/src/approval.rs` (`mem quarantine`, `mem session prune`, enhanced batch approval)
  - `crates/cz-core/tests/taint_and_governance.rs`
  - `crates/cz-cli/tests/approval_redteam.rs`
- **Verification Commands**:
  - `make check-fast`
  - `cargo test -p cz-core --test taint_and_governance --locked --offline`
  - `cargo test -p cz-cli --test approval_redteam --locked --offline`
- **Exhaustive Completion Criteria**:
  - `ChannelTrustPolicy` (`TNT-01`), TTY-gated `cli` vs `cli-unattended` ingest (`ADR-0008`), and default-taint allowlist `ToolTaintPolicy` (`TNT-08`) live in tested Rust.
  - `session_state.tainted` persists across fresh `Kernel::open` restarts, taints Events and Items, prevents State Slot and Link mutation, is NEVER deleted by `gc_ephemeral_scopes` (`RT-27`), and clears/prunes ONLY via explicit `HumanApproval`.
  - Low-friction Case B governance (`TNT-05`), `corrects_id` visibility-filtered `dependent_item_ids` (`RT-28`), `quarantine_item` ripple semantics, and all of `RT-15`..`RT-18`, `RT-21`, `RT-23`, `RT-24`, `RT-27`, `RT-28`, `RT-31`, `RT-32` pass.

---

## `VS-04` — Parallel Collision Watchlist, MCP `claim` (6/6 Tools) & Concurrency Proof (`OPEN-05`)

- **Depends on**: `VS-03`
- **Goal** — Deliver advisory Claims and a causal Watchlist. Resolve `OPEN-05` empirically before building a daemon or write batcher.
- **Required Reading**:
  - [04-SEARCH-GATE-AND-ZONES.md](04-SEARCH-GATE-AND-ZONES.md) (`WCH-01`..`WCH-03`)
  - [05-RESUME-AND-SIDECARS.md](05-RESUME-AND-SIDECARS.md) (`CLM-01`..`CLM-03`)
  - [06-SURFACES-AND-DAEMON.md](06-SURFACES-AND-DAEMON.md) (`DAE-01`, `DAE-02`, `CLI-01`, `MCP-01`, `MCP-03`)
  - [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) (`Fixture 4`, `Fixture 6`, `RT-22`)
- **Requirements Covered**: `CLM-01`..`CLM-03`, `CON-08` (`memory_claim` — 6/6 v1 tools), `WCH-01`..`WCH-03`, `Fixture 4`, `Fixture 6` (embedded WAL first), conditional `DAE-01`/`DAE-02`/`RT-22`
- **Owned Paths**:
  - `crates/cz-coding/src/{claims.rs,watchlist.rs}` (plus Gate Phase 1 wiring and hook resource link recording)
  - `crates/cz-mcp/src/tools.rs` (registers `memory_claim` — all 6 v1 tools live)
  - `crates/cz-cli/src/commands.rs` (adds `mem claim`)
  - `crates/cz-coding/tests/claims_and_watchlist.rs`
  - `crates/cz-daemon/**` (only if `Fixture 6` embedded WAL benchmark or HTTP connectors require `memd`; write batcher ONLY if `OPEN-05` chooses one)
- **Verification Commands**:
  - `make check-fast`
  - `cargo test -p cz-coding --test claims_and_watchlist --locked --offline`
  - `cargo test --workspace -- --ignored slow_50_writers_wal`
- **Exhaustive Completion Criteria**:
  - Re-run Fixture 3 with a live and expired peer Claim. The earlier no-Claim handoff must still work.
  - `RT-38` verifies concurrent registration, renewal, expiry and stale release. Keep the 30–3600 second TTL range and `expected_hash` conflict behavior (exit 5, HTTP 409).
  - Atomically index touched resources, page causally across 256 watched resources and preserve the Fixture 4 criteria for conflict escalation (at least two Authors and three alternations within the window).
  - **Empirical `OPEN-05` decision**: `Fixture 6` (50 concurrent writers × 20 writes + interleaved reads) runs against direct embedded SQLite WAL and records latency + `SQLITE_BUSY` count. Drop the 25 ms batcher permanently if embedded WAL passes cleanly; build `memd` only if measured contention or HTTP connectors require it.

---

## `VS-05` — Verification Fortress, Real-Trace Calibration & Release Readiness

- **Depends on**: `VS-04` (plus real `traces` collected from dogfooding `VS-01`..`VS-04`)
- **Goal**: Lock in long-term correctness across `cz-core` and `cz-coding`, and calibrate `GatePolicy` / `SRC-03` weights from real traces before calling v1 done.
- **Required Reading**:
  - [07-ENGINEERING-STANDARDS.md](07-ENGINEERING-STANDARDS.md) (`ENG-03`..`ENG-05`)
  - [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) (`VER-01`..`VER-06`, `EVL-01`)
  - [04-SEARCH-GATE-AND-ZONES.md](04-SEARCH-GATE-AND-ZONES.md) (`SRC-03` priors note)
- **Requirements Covered**: `VER-01`..`VER-06`, `EVL-01`, `ENG-03`..`ENG-05`
- **Owned Paths**:
  - `crates/cz-testkit/src/{oracle.rs,dst.rs,proptests.rs,redteam.rs,eval_adapter.rs}`
  - `crates/cz-testkit/tests/**`
  - `fuzz/fuzz_targets/fuzz_ingest_jsonl.rs`
  - `.github/workflows/ci.yml`
  - `docs/adr/0010-gate-policy-calibration.md`
- **Verification Commands**:
  - `make check-deep`
  - `make check-release`
- **Exhaustive Completion Criteria**:
  - Full `ReferenceOracle` differential proptest passes `>= 256` random sequences × `40..120` ops with 100% set-equality against SQLite (`scopes`, `events`, `items` + `as_of`, `state_slots`, `links`, `tombstones`, `session_state`).
  - Seeded single-threaded DST passes `>= 20` seeds (`20..50` virtual agents) across `cz-core` + `cz-coding` with exact seed reproducibility and all 7 `VER-03` invariants green.
  - Run all applicable red-team tests (`RT-15`..`RT-19`, `RT-21`..`RT-30`, `RT-36`..`RT-41`) and `fuzz_ingest_jsonl`. Require `RT-31/32` when mutable primitives ship and `RT-33`..`RT-35` before any RPC release.
  - `cargo mutants` clears `>= 85%` on `cz-core/src/{taint,items,state,links}.rs` and `cz-coding/src/{gate,anchors,claims}.rs` with `0` surviving security mutants.
  - All 6 golden fixtures + 4-arm eval adapter pass, and `GatePolicy`/`SRC-03` defaults are calibrated via `mem replay` over real dogfooded traces + fixtures and recorded in `docs/adr/0010-gate-policy-calibration.md`.
  - Measured warm `check-deep` and `check-release` timings are recorded in `ENG-05`, and hermetic CI (`--locked --offline`) passes green.

---

## `VS-06` *(Post-v1 — Deferred)* — Sandboxed Raw LLM SQL (`memory_query`) & OS Confirmation

- **Status**: Explicitly deferred to Post-v1 ([ADR-0004](../docs/adr/0004-double-view-sqlite-authorizer-sandbox.md), [ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md)). Do NOT build during v1.
- **Scope when scheduled**:
  - Enable `Kernel::query_sql`, MCP `memory_query`, `mem query`, and `POST /v1/query` over the existing `_cz_ev_<nonce>`/`_cz_it_<nonce>` (and optionally `_cz_st_<nonce>`/`_cz_lk_<nonce>`) double-layer views.
  - Activate the full C-level `sqlite3_set_authorizer` truth table (`SBX-02`), `ALLOWED_SQL_FUNCS` (`SBX-03`), `is_explain() == 0`, `readonly() == true`, single-statement check, 500 ms `progress_handler`, 50-row / 16,384-byte caps (`SBX-04`), nonce error scrubbing, `RT-01`..`RT-14`, `RT-20`, `fuzz_memory_query`, and `sandbox.rs` mutation testing.
  - Upgrade `HumanApproval` (`CLI-02`) from `/dev/tty` challenge to OS-level confirmation (macOS `LocalAuthentication` / Touch ID or native user dialog outside same-UID pty reach).
