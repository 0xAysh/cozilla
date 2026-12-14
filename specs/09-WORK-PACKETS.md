# 09 — Vertical-Slice Execution Plan (`VS-01` → `Pre-VS-02` → `VS-02`..`VS-05` + Post-v1 `VS-06`)

This execution plan sequences **end-to-end vertical slices** so Debrief Kernel ships both a **lean, embeddable Universal Memory Kernel SDK** (`dk-core` + `mem rpc` + `sdk/ts`) AND our **flagship Coding-Agent Vertical** (`dk-coding` + `dk-mcp` + `mem` CLI) built cleanly on top of that exact SDK ([ADR-0009](../docs/adr/0009-layered-memory-kernel-sdk-and-verticals.md)).

---

## Rules That Apply to Every Slice

- **Reading**: Every slice reads [CONTEXT.md](../CONTEXT.md), [00](00-INVARIANTS-AND-NON-GOALS.md), and [01](01-CONTRACTS.md), plus its own **Required Reading** list.
- **Decisions locked**: `OPEN-01`..`OPEN-04`, `OPEN-06`, and the 3-layer Core SDK + `dk-coding` split are accepted and recorded in [ADR-0007](../docs/adr/0007-erasure-hide-vs-purge.md), [ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md), [ADR-0009](../docs/adr/0009-layered-memory-kernel-sdk-and-verticals.md), and `00`–`08`. Only `OPEN-05` remains conditional on empirical benchmarking of `Fixture 6` against embedded SQLite WAL in `VS-04`.
- **Self-contained checks**: Every slice's Verification Commands and Completion Criteria test ONLY code and suites owned by that slice or earlier slices.
- **Frozen contracts**: [01-CONTRACTS.md](01-CONTRACTS.md) is the single source of truth for `schema.sql` (`v4`), `dk-core`/`dk-coding` interfaces, and wire schemas. Any future contract change updates `01-CONTRACTS.md` first.
- **No dead code & zero SQL outside `dk-core`**: `dead_code = "deny"` (`ENG-02`) stays green, and `rusqlite` is forbidden outside `dk-core` (`ENG-01`).

---

## Execution Order

```text
VS-01 (DONE & VERIFIED — 73/73 tests, 3.35s warm check-fast)
  │   Walking skeleton: WAL storage, FTS5, Gate, Zone 1, Replay, Inbox/Approve, 3-tool MCP & Claude Code hook
  ▼
Pre-VS-02 (NEXT — Single Spec: specs/PRE-VS-02-CORE-SDK-AND-CLEANUP.md)
  │   Split pure dk-core (5.5–6.5k LOC) from dk-coding (zero rusqlite); clean up types/;
  │   schema v4 (state_slots, links, bi-temporal items, slim session_state.meta_json);
  │   RecallReranker, EventHook, ScopeHandle SDK, headless `mem rpc` & zero-dep `sdk/ts/` + vertical recipes
  ▼
VS-02 (Built in dk-coding over dk-core SDK)
  │   Per-Worktree Anchors (links + state_slots), memory_verify, <25 ms Resume Packet (5/6 MCP tools) & Connectors
  ▼
VS-03 (Core Security & Governance Hardening)
  │   Full ChannelTrustPolicy, ToolTaintPolicy, Monotonic Session Taint across all 4 Core tables, Low-Friction Approvals
  ▼
VS-04 (Built in dk-coding over dk-core SDK + OPEN-05 Benchmark)
  │   Advisory Claims (state_slots), MCP Claim (6/6 v1 tools), Watchlist & Ping-Pong (links), Fixture 6 & Optional memd
  ▼
VS-05 (Verification Fortress, Real-Trace Calibration & Release Readiness)
  │   Full ReferenceOracle, Seeded DST, Fuzz, Mutation, 4-Arm Evals & GatePolicy Calibration (ADR-0010)
  │
  ▼ (Post-v1 — Deferred)
VS-06 (Raw LLM SQL `memory_query` Authorizer Sandbox & OS-Level Human Confirmation)
```

---

## `VS-01` *(Done & Verified)* — Dogfoodable Core Memory MVP

- **Status**: Complete and verified (`73/73` tests green, `3.35 s` warm `make check-fast`, `check-boundary` green, E2E binary/hook/MCP smoke test green, `user_version = 3`).
- **Delivered**: Embedded WAL storage, scoped read views, ingest pipeline (`ING-01`..`ING-06`), curated items & Hide/Purge erasure, 4-slot FTS5 search, `<50 ms` Gate, Zone 1 compiler (`P5`, `P6`, `RT-26`, `RT-29`), traces & replay (`RT-30`), `mem inbox`/`approve`/`forget` CLI, 3-tool `mem mcp` (`RT-25`, `OPEN-06`), Claude Code hook, and CI workflow.

---

## `Pre-VS-02` *(Next)* — Universal Memory Kernel SDK, Cleanup & `dk-coding` Split

- **Depends on**: `VS-01`
- **Authoritative Spec**: **[PRE-VS-02-CORE-SDK-AND-CLEANUP.md](PRE-VS-02-CORE-SDK-AND-CLEANUP.md)** (read in full alongside [ADR-0009](../docs/adr/0009-layered-memory-kernel-sdk-and-verticals.md) and [01-CONTRACTS.md](01-CONTRACTS.md)).
- **Goal**: Cleanly separate Layer 1 (`dk-core`, `5.5–6.5k LOC` universal memory kernel) from Layer 3 (`dk-coding`, flagship coding-agent vertical built 100% on `dk-core`'s public SDK with zero `rusqlite`), add the four missing universal SDK primitives (`state_slots`, `links`, bi-temporal `items`, `RecallReranker` + `EventHook`), ship fluent `ScopeHandle` + headless `mem rpc` + zero-dep `sdk/ts/` + 2 runnable vertical recipes, and keep all 73 `VS-01` tests passing with zero regression.
- **Requirements Covered**: `CLN-01`..`CLN-04`, `STO-10`, `STA-01`..`STA-04`, `LNK-01`..`LNK-03`, `BTM-01`..`BTM-02`, `SDK-01`..`SDK-05`, `RPC-01`..`RPC-03`, `RT-31`, `RT-32`, `RT-33`, `VER-01` (`ReferenceOracle` extended for `state_slots`, `links`, `as_of`).
- **Owned Paths, Verification Commands & Exhaustive Completion Criteria**: Defined normatively in [PRE-VS-02-CORE-SDK-AND-CLEANUP.md](PRE-VS-02-CORE-SDK-AND-CLEANUP.md) §7.

---

## `VS-02` — Per-Worktree Anchors, Cross-Model Resume, MCP `resume`/`verify` & Connectors

- **Depends on**: `Pre-VS-02`
- **Goal**: Upgrade `dk-coding` on top of `dk-core`'s universal SDK with live per-worktree ground-truth verification (anchored via `links` `rel = "anchored_to"`, cached per worktree in `state_slots`), `<25 ms` cross-model `Resume Packet`s, `memory_resume`/`memory_verify` on `mem mcp` (5 tools), and external note/JSONL connectors — with **zero schema edits to `dk-core`**.
- **Required Reading**:
  - [05-RESUME-AND-SIDECARS.md](05-RESUME-AND-SIDECARS.md) (`RES-01`..`RES-04`, `ANC-01`..`ANC-04`)
  - [06-SURFACES-AND-DAEMON.md](06-SURFACES-AND-DAEMON.md) (`MCP-01`, `CNN-02`, `CNN-03`)
  - [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) (`Fixtures 1, 2, 3, 5`, `RT-19`)
- **Requirements Covered**: `RES-01`..`RES-04`, `ANC-01`..`ANC-04` (`OPEN-03`), `CON-08` (`memory_resume`, `memory_verify`), `CNN-02`, `CNN-03`, `Fixtures 1, 2, 3, 5`, `RT-19`
- **Owned Paths**:
  - `crates/dk-coding/src/{anchors.rs,resume.rs}` (plus wiring `anchor_mult` into `dk-coding` search/gate/zones via `RecallReranker`)
  - `crates/dk-mcp/src/tools.rs` (registers `memory_resume` and `memory_verify` — 5 tools total)
  - `crates/dk-cli/src/commands.rs` (adds `mem resume` and `mem verify`)
  - `crates/dk-coding/tests/anchors_and_resume.rs`
  - `examples/connectors/{jsonl-import.sh,markdown-watcher.py}`
- **Verification Commands**:
  - `make check-fast`
  - `cargo test -p dk-coding --test anchors_and_resume --locked --offline`
  - `cargo test -p dk-mcp --locked --offline`
  - Smoke tests for `jsonl-import.sh` and `markdown-watcher.py`
- **Exhaustive Completion Criteria**:
  - Per-worktree `Anchors` (over `links`) + `anchor_cache` (over `state_slots`, `OPEN-03`): `0` FS calls on unanchored items, `.env`/key/traversal/`>1 MiB` guardrails (`RT-19`), `file_exists`, `code_span` (racy-safe `mtime+size` fast path + O(lines) rolling-hash shift relocation), `markdown_section`, and zero mutations to `items.status` across concurrent Git worktrees.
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
  - `crates/dk-core/src/taint.rs` (plus governance extensions in `items.rs`, `ingest.rs`, `state.rs`, `links.rs`, `scopes.rs`)
  - `crates/dk-cli/src/approval.rs` (`mem quarantine`, `mem session prune`, enhanced batch approval)
  - `crates/dk-core/tests/taint_and_governance.rs`
  - `crates/dk-cli/tests/approval_redteam.rs`
- **Verification Commands**:
  - `make check-fast`
  - `cargo test -p dk-core --test taint_and_governance --locked --offline`
  - `cargo test -p dk-cli --test approval_redteam --locked --offline`
- **Exhaustive Completion Criteria**:
  - `ChannelTrustPolicy` (`TNT-01`), TTY-gated `cli` vs `cli-unattended` ingest (`ADR-0008`), and default-taint allowlist `ToolTaintPolicy` (`TNT-08`) live in tested Rust.
  - `session_state.tainted` persists across fresh `Kernel::open` restarts, taints `Events`, `Items`, `State Slots`, and `Links`, is NEVER deleted by `gc_ephemeral_scopes` (`RT-27`), and clears/prunes ONLY via explicit `HumanApproval`.
  - Low-friction Case B governance (`TNT-05`), `corrects_id` visibility-filtered `dependent_item_ids` (`RT-28`), `quarantine_item` ripple semantics, and all of `RT-15`..`RT-18`, `RT-21`, `RT-23`, `RT-24`, `RT-27`, `RT-28`, `RT-31`, `RT-32` pass.

---

## `VS-04` — Parallel Collision Watchlist, MCP `claim` (6/6 Tools) & Concurrency Proof (`OPEN-05`)

- **Depends on**: `VS-03`
- **Goal**: Enable safe multi-agent parallel coding in `dk-coding` (`Claims` over `state_slots` + `memory_claim` completing all 6 v1 MCP tools + 4-layer `Watchlist` & ping-pong escalation over `links` `rel = "touches"` + `session_state.meta_json` — zero `dk-core` schema edits!), and empirically resolve `OPEN-05` before building any daemon or write batcher.
- **Required Reading**:
  - [04-SEARCH-GATE-AND-ZONES.md](04-SEARCH-GATE-AND-ZONES.md) (`WCH-01`..`WCH-03`)
  - [05-RESUME-AND-SIDECARS.md](05-RESUME-AND-SIDECARS.md) (`CLM-01`..`CLM-03`)
  - [06-SURFACES-AND-DAEMON.md](06-SURFACES-AND-DAEMON.md) (`DAE-01`, `DAE-02`, `CLI-01`, `MCP-01`, `MCP-03`)
  - [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) (`Fixture 4`, `Fixture 6`, `RT-22`)
- **Requirements Covered**: `CLM-01`..`CLM-03`, `CON-08` (`memory_claim` — 6/6 v1 tools), `WCH-01`..`WCH-03`, `Fixture 4`, `Fixture 6` (embedded WAL first), conditional `DAE-01`/`DAE-02`/`RT-22`
- **Owned Paths**:
  - `crates/dk-coding/src/{claims.rs,watchlist.rs}` (plus Gate Phase 1 wiring and hook resource link recording)
  - `crates/dk-mcp/src/tools.rs` (registers `memory_claim` — all 6 v1 tools live)
  - `crates/dk-cli/src/commands.rs` (adds `mem claim`)
  - `crates/dk-coding/tests/claims_and_watchlist.rs`
  - `crates/dk-daemon/**` (only if `Fixture 6` embedded WAL benchmark or HTTP connectors require `memd`; write batcher ONLY if `OPEN-05` chooses one)
- **Verification Commands**:
  - `make check-fast`
  - `cargo test -p dk-coding --test claims_and_watchlist --locked --offline`
  - `cargo test --workspace -- --ignored slow_50_writers_wal`
- **Exhaustive Completion Criteria**:
  - `Claims` enforce TTL (`30..=3600 s`), store leases as `state_slots` in the nearest non-ephemeral ancestor (`kernel.list_scopes`), renew the caller's own lease, and return `expected_hash` mismatches as `ClaimResponse.hash_conflict` (exit `5` / HTTP `409`).
  - `Watchlist` indexes touched resources via `links` (`rel = "touches"`), queries up to 256 watched resources in one indexed SQL batch (`LNK-02`), and triggers `[CONFLICT ESCALATION]` on `>= 2` authors and `>= 3` alternations (`A→B→A→B`) within `conflict_window_sec` using `ingested_at` (`Fixture 4` passes).
  - **Empirical `OPEN-05` decision**: `Fixture 6` (50 concurrent writers × 20 writes + interleaved reads) runs against direct embedded SQLite WAL and records latency + `SQLITE_BUSY` count. Drop the 25 ms batcher permanently if embedded WAL passes cleanly; build `memd` only if measured contention or HTTP connectors require it.

---

## `VS-05` — Verification Fortress, Real-Trace Calibration & Release Readiness

- **Depends on**: `VS-04` (plus real `traces` collected from dogfooding `VS-01`..`VS-04`)
- **Goal**: Lock in long-term correctness across `dk-core` and `dk-coding`, and calibrate `GatePolicy` / `SRC-03` weights from real traces before calling v1 done.
- **Required Reading**:
  - [07-ENGINEERING-STANDARDS.md](07-ENGINEERING-STANDARDS.md) (`ENG-03`..`ENG-05`)
  - [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) (`VER-01`..`VER-06`, `EVL-01`)
  - [04-SEARCH-GATE-AND-ZONES.md](04-SEARCH-GATE-AND-ZONES.md) (`SRC-03` priors note)
- **Requirements Covered**: `VER-01`..`VER-06`, `EVL-01`, `ENG-03`..`ENG-05`
- **Owned Paths**:
  - `crates/dk-testkit/src/{oracle.rs,dst.rs,proptests.rs,redteam.rs,eval_adapter.rs}`
  - `crates/dk-testkit/tests/**`
  - `fuzz/fuzz_targets/fuzz_ingest_jsonl.rs`
  - `.github/workflows/ci.yml`
  - `docs/adr/0010-gate-policy-calibration.md`
- **Verification Commands**:
  - `make check-deep`
  - `make check-release`
- **Exhaustive Completion Criteria**:
  - Full `ReferenceOracle` differential proptest passes `>= 256` random sequences × `40..120` ops with 100% set-equality against SQLite (`scopes`, `events`, `items` + `as_of`, `state_slots`, `links`, `tombstones`, `session_state`).
  - Seeded single-threaded DST passes `>= 20` seeds (`20..50` virtual agents) across `dk-core` + `dk-coding` with exact seed reproducibility and all 7 `VER-03` invariants green.
  - All active v1 red-team tests (`RT-15`..`RT-19`, `RT-21`..`RT-33`) and `fuzz_ingest_jsonl` run cleanly.
  - `cargo mutants` clears `>= 85%` on `dk-core/src/{taint,items,state,links}.rs` and `dk-coding/src/{gate,anchors,claims}.rs` with `0` surviving security mutants.
  - All 6 golden fixtures + 4-arm eval adapter pass, and `GatePolicy`/`SRC-03` defaults are calibrated via `mem replay` over real dogfooded traces + fixtures and recorded in `docs/adr/0010-gate-policy-calibration.md`.
  - Measured warm `check-deep` and `check-release` timings are recorded in `ENG-05`, and hermetic CI (`--locked --offline`) passes green.

---

## `VS-06` *(Post-v1 — Deferred)* — Sandboxed Raw LLM SQL (`memory_query`) & OS Confirmation

- **Status**: Explicitly deferred to Post-v1 ([ADR-0004](../docs/adr/0004-double-view-sqlite-authorizer-sandbox.md), [ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md)). Do NOT build during v1.
- **Scope when scheduled**:
  - Enable `Kernel::query_sql`, MCP `memory_query`, `mem query`, and `POST /v1/query` over the existing `_dk_ev_<nonce>`/`_dk_it_<nonce>` (and optionally `_dk_st_<nonce>`/`_dk_lk_<nonce>`) double-layer views.
  - Activate the full C-level `sqlite3_set_authorizer` truth table (`SBX-02`), `ALLOWED_SQL_FUNCS` (`SBX-03`), `is_explain() == 0`, `readonly() == true`, single-statement check, 500 ms `progress_handler`, 50-row / 16,384-byte caps (`SBX-04`), nonce error scrubbing, `RT-01`..`RT-14`, `RT-20`, `fuzz_memory_query`, and `sandbox.rs` mutation testing.
  - Upgrade `HumanApproval` (`CLI-02`) from `/dev/tty` challenge to OS-level confirmation (macOS `LocalAuthentication` / Touch ID or native user dialog outside same-UID pty reach).
