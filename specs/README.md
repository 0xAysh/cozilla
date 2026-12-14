# Debrief Kernel Specification Kit

This directory is the normative, test-gated specification for autonomous implementation of **Debrief Kernel** (`debrief-kernel`): a lean, embeddable **Universal Memory Kernel SDK** (`dk-core` + `mem rpc` + `sdk/ts`) paired with our flagship **Coding-Agent Vertical** (`dk-coding` + `dk-mcp` + `mem` CLI). Every requirement uses RFC 2119 keywords (`MUST`, `MUST NOT`, `SHOULD`, `MAY`) and carries a stable Requirement ID traceable from design to verification to work packet.

## Normative Precedence

1. [CONTEXT.md](../CONTEXT.md) — Canonical domain vocabulary (Universal Core + Flagship Coding Vertical).
2. [00-INVARIANTS-AND-NON-GOALS.md](00-INVARIANTS-AND-NON-GOALS.md) — Non-negotiable invariants and Day-1 scope limits.
3. [01-CONTRACTS.md](01-CONTRACTS.md) — **Single source of truth** for `store.sql` (`v4`), `dk-core` & `dk-coding` Rust interfaces, wire schemas (`mem rpc`, MCP, HTTP/UDS, CLI), error codes, and every numeric limit (`CON-13`).
4. [PRE-VS-02-CORE-SDK-AND-CLEANUP.md](PRE-VS-02-CORE-SDK-AND-CLEANUP.md) — Single authoritative pre-`VS-02` design & cleanup work packet (`ADR-0009`).
5. Behavioral specs (`02`–`06`) — Algorithms, state machines, and edge cases referencing `01-CONTRACTS.md` without duplicating schemas.
6. Quality & execution specs (`07`–`09`) — Engineering standards, conformance oracle, evals, and autonomous work-packet DAG.

## Decisions & Scope

- Decisions `OPEN-01`..`OPEN-04` and `OPEN-06` are accepted and encoded in [ADR-0007](../docs/adr/0007-erasure-hide-vs-purge.md), [ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md), and specs `00`–`09`.
- The 3-layer Universal Core SDK + `dk-coding` vertical split is accepted and encoded in [ADR-0009](../docs/adr/0009-layered-memory-kernel-sdk-and-verticals.md) and [PRE-VS-02-CORE-SDK-AND-CLEANUP.md](PRE-VS-02-CORE-SDK-AND-CLEANUP.md).
- `OPEN-05` (`memd` batcher vs. direct embedded WAL) is resolved empirically by `Fixture 6` in `VS-04`.
- Raw LLM SQL (`memory_query`, C authorizer sandbox, `RT-01`..`RT-14`/`RT-20`) is deferred to Post-v1 (`VS-06`, [ADR-0004](../docs/adr/0004-double-view-sqlite-authorizer-sandbox.md)).

## Specification Index

| File | Scope | Requirement Prefixes | Load When |
| :--- | :--- | :--- | :--- |
| [00-INVARIANTS-AND-NON-GOALS.md](00-INVARIANTS-AND-NON-GOALS.md) | Problem, layered solution, user stories (Core SDK + Coding Vertical), 5 Pre-Flight Invariants, v1 limits | `INV-*`, `US-*` | Every task |
| [01-CONTRACTS.md](01-CONTRACTS.md) | Frozen `store.sql` (`v4`), `dk-core` + `dk-coding` interfaces, newtypes, `RequestContext`, `mem rpc`/MCP/HTTP/CLI schemas, errors, limits | `CON-*` | Every task |
| [PRE-VS-02-CORE-SDK-AND-CLEANUP.md](PRE-VS-02-CORE-SDK-AND-CLEANUP.md) | Authoritative pre-`VS-02` Core SDK primitives (`state_slots`, `links`, bi-temporal `items`, `RecallReranker`, `EventHook`, `ScopeHandle`, `mem rpc`, `sdk/ts`) & `dk-core`/`dk-coding` cleanup | `CLN-*`, `STO-10`, `STA-*`, `LNK-*`, `BTM-*`, `SDK-*`, `RPC-*` | Executing `Pre-VS-02` or extending Core SDK |
| [02-STORAGE-AND-SANDBOX.md](02-STORAGE-AND-SANDBOX.md) | SQLite WAL, `v4` migration, CoW `scopes`, multi-root `_ctx_scopes`, 4 scoped `TEMP VIEW`s, tombstones + `--purge`, Post-v1 authorizer sandbox | `STO-*`, `SBX-*` | Storage, scopes, working state, links, or read views |
| [03-INGEST-AND-TAINT.md](03-INGEST-AND-TAINT.md) | Single-entry Ingest Pipeline, channel/token trust policy, tool taint policy, redaction, echo-strip, code tokenizer, `session_taint` across all 4 Core tables, governance & quarantine | `ING-*`, `TNT-*` | Ingest, saving items/state/links, taint, or governance |
| [04-SEARCH-GATE-AND-ZONES.md](04-SEARCH-GATE-AND-ZONES.md) | `dk-core` 4-slot FTS5 scoring, bi-temporal `as_of`, `RecallReranker`, lexical MMR; `dk-coding` `<50 ms` Gate, Zone 1/2 compiler, and collision watchlist | `SRC-*`, `GAT-*`, `ZON-*`, `WCH-*` | Search, reranking, Gate, Zone 1/2, or watchlists |
| [05-RESUME-AND-SIDECARS.md](05-RESUME-AND-SIDECARS.md) | `dk-coding` `memory_resume`, per-worktree `Anchors` (over `links` + `state_slots`), `Claims` (over `state_slots`), `dk-core` `traces` + `dk-coding` `mem replay`, future extension seams | `RES-*`, `ANC-*`, `CLM-*`, `TRC-*` | Resume, anchors, claims, traces, or replay |
| [06-SURFACES-AND-DAEMON.md](06-SURFACES-AND-DAEMON.md) | Layer 2 `mem rpc` + `sdk/ts`; Layer 3 `mem mcp`, `mem` CLI + hooks + inbox, conditional `memd` UDS/token-HTTP daemon, 30-line connectors | `RPC-*`, `DAE-*`, `MCP-*`, `CLI-*`, `CNN-*` | RPC, SDKs, daemon, MCP, CLI, or connectors |
| [07-ENGINEERING-STANDARDS.md](07-ENGINEERING-STANDARDS.md) | 6 active engineering pillars: 3-layer crate seams (`dk-core` vs `dk-coding`), LOC budget, lint/clippy walls, testing tiers, runtime asserts, DST, AST codemods, CI | `ENG-*` | Workspace setup, tooling, or CI |
| [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) | `ReferenceOracle` (incl. `state_slots`, `links`, `as_of`), property/fuzz/DST/mutation suites, red-team matrix (`RT-15`..`RT-33` v1), golden fixtures, benchmark adapter | `VER-*`, `EVL-*` | Writing tests, oracle, DST, or evals |
| [09-WORK-PACKETS.md](09-WORK-PACKETS.md) | Vertical-slice execution plan (`VS-01` → `Pre-VS-02` → `VS-02`..`VS-05` + Post-v1 `VS-06`), exact commands, completion criteria | `VS-*` | Executing implementation |

## How Autonomous Agents Use This Kit

1. Pick the next unblocked work packet in [09-WORK-PACKETS.md](09-WORK-PACKETS.md) (currently **`Pre-VS-02`**).
2. Load [CONTEXT.md](../CONTEXT.md), [00](00-INVARIANTS-AND-NON-GOALS.md), [01](01-CONTRACTS.md), and the files in that packet's **Required Reading** block.
3. Implement strictly within the packet's **Owned Paths**, obeying [01-CONTRACTS.md](01-CONTRACTS.md) and [07-ENGINEERING-STANDARDS.md](07-ENGINEERING-STANDARDS.md).
4. Run every command in the packet's **Verification Commands**; treat any red check, compiler warning, clippy lint, or skipped invariant test as incomplete.
5. Check off every item in the packet's **Exhaustive Completion Criteria** before handing off.
