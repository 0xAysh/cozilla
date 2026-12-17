# Cozilla Specification Kit

Cozilla is a **local-first persistent memory engine for coding and multi-channel agents**, built around an embedded Rust + SQLite WAL + FTS5 Memory Kernel (`cz-core`), a zero-SQL coding vertical (`cz-coding`), universal MCP & CLI surfaces (`cz-mcp`, `cz-cli`), and optional out-of-core sidecars (`cz-embed`, `memd`, channel connectors, idle curator, encrypted sync).

Execute the sequential milestones in [09-WORK-PACKETS.md](09-WORK-PACKETS.md) **one by one (`M1 → M2 → M3 → M4a → M4b → M5`)** to ship the complete, daily-usable v1 product from the already-green `M0` baseline (`VS-01` + `PV2-A`, 169 passing tests).

---

## Normative Precedence

1. [CONTEXT.md](../CONTEXT.md) — Canonical domain vocabulary.
2. [00-INVARIANTS-AND-NON-GOALS.md](00-INVARIANTS-AND-NON-GOALS.md) — Product vision, 5 Pre-Flight Invariants (`INV-01..05`), user stories, and core boundaries.
3. [01-CONTRACTS.md](01-CONTRACTS.md) — **Single source of truth** for the authoritative SQLite schema (`v3` base + additive migrations `v4`–`v6`), Rust interfaces (`cz-core` & `cz-coding`), wire contracts (MCP stdio & Streamable HTTP, HTTP/UDS, CLI, ingest JSONL), error codes (`CON-12`), and every numeric budget (`CON-13`).
4. Behavioral specs (`02`–`06`) — Exact algorithms, state machines, and edge cases referencing `01-CONTRACTS.md` without duplicating DDL or limits.
5. Quality & execution specs (`07`–`09`) — Engineering walls, conformance oracle, red-team matrix, golden fixtures, evals, and the executable `M0`–`M5` roadmap.

---

## Locked Decisions & Scope

- **Core invariants locked**: `OPEN-01`..`OPEN-04` and `OPEN-06` are accepted and encoded in [ADR-0007](../docs/adr/0007-erasure-hide-vs-purge.md), [ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md), and specs `00`–`08`.
- **Vertical split shipped (`M0`)**: `cz-coding` is extracted from `cz-core` over typed Rust interfaces with zero `rusqlite` outside `cz-core` ([ADR-0009](../docs/adr/0009-layered-memory-kernel-sdk-and-verticals.md)). Storage stays on relational schema `v3` with small, strictly additive migrations (`v4` `change_log`, `v5` `claims` generation, `v6` `replica_id`) — no destructive table rewrites.
- **Empirical concurrency gate**: `OPEN-05` (`memd` 25 ms write batcher vs. direct embedded SQLite WAL) is settled empirically by `Fixture 6` in `M4b`.
- **Deferred Post-v1 (non-blocking)**:
  - `VS-06`: Raw LLM SQL (`memory_query` + C-level `sqlite3_set_authorizer`, `RT-01..14`, `RT-20`) and OS Touch ID confirmation ([ADR-0004](../docs/adr/0004-double-view-sqlite-authorizer-sandbox.md)).
  - `PV2-B`: Public non-Rust SDK (`mem rpc`, `sdk/ts`, generic `state_slots`/`links`/bi-temporal `as_of`), archived in [PRE-VS-02-CORE-SDK-AND-CLEANUP.md](PRE-VS-02-CORE-SDK-AND-CLEANUP.md) and [PRE-VS-02-REVIEW.md](PRE-VS-02-REVIEW.md) until independent external builders earn it.

---

## Specification Index

| File | Scope | Prefixes | Load When |
| :--- | :--- | :--- | :--- |
| [00-INVARIANTS-AND-NON-GOALS.md](00-INVARIANTS-AND-NON-GOALS.md) | Vision, 5 Pre-Flight Invariants, user stories, out-of-core discipline | `INV-*`, `US-*` | Every task |
| [01-CONTRACTS.md](01-CONTRACTS.md) | Authoritative schema (`v3` + additive `v4`–`v6`), `cz-core` & `cz-coding` interfaces, MCP/HTTP/CLI contracts, errors, limits | `CON-*` | Every task |
| [02-STORAGE-AND-SANDBOX.md](02-STORAGE-AND-SANDBOX.md) | SQLite WAL, additive migrations, CoW `Scopes`, `change_log`, `Tombstones`/`--purge`, `SandboxedReadHandle`, Post-v1 authorizer | `STO-*`, `SBX-*` | Storage, scopes, migrations, read views |
| [03-INGEST-AND-TAINT.md](03-INGEST-AND-TAINT.md) | Single-entry Ingest Pipeline, redaction, echo-strip, code tokenizer, channel/tool taint policy, `Session Taint`, governance & quarantine | `ING-*`, `TNT-*` | Ingest, saving items, taint, governance |
| [04-SEARCH-GATE-AND-ZONES.md](04-SEARCH-GATE-AND-ZONES.md) | 4-slot FTS5, hybrid external-candidate RRF (`cz-embed`), scope-local IDF fix, `<50 ms` Gate, Zone 1/2 compiler, 4-layer Watchlist | `SRC-*`, `GAT-*`, `ZON-*`, `WCH-*` | Search, embeddings sidecar, Gate, Zones, Watchlist |
| [05-RESUME-AND-SIDECARS.md](05-RESUME-AND-SIDECARS.md) | `memory_resume`, per-worktree `Anchors`, advisory `Claims`, `traces`/`mem replay`, opt-in Idle Curator, Encrypted Delta Sync | `RES-*`, `ANC-*`, `CLM-*`, `TRC-*`, `CUR-*`, `SYN-*` | Resume, anchors, claims, replay, curator, sync |
| [06-SURFACES-AND-DAEMON.md](06-SURFACES-AND-DAEMON.md) | `mem init` & canonical auto-binding, missing-`Stop` catch-up, `mem` CLI/hooks, 6-tool `mem mcp`, `memd` UDS/HTTP/Streamable HTTP MCP, thin channel connectors | `CLI-*`, `MCP-*`, `DAE-*`, `CNN-*` | CLI, hooks, MCP, daemon, connectors |
| [07-ENGINEERING-STANDARDS.md](07-ENGINEERING-STANDARDS.md) | Crate graph, lint/clippy/ast-grep walls, interface-first testing, runtime invariants, DST, hermetic CI tiers | `ENG-*` | Workspace layout, lints, CI |
| [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) | `ReferenceOracle`, property & fuzz tests, seeded DST, red-team matrix (`RT-01..46`), 7 golden fixtures, mutation testing, 4-arm evals | `VER-*`, `EVL-*`, `RT-*` | Tests, oracle, DST, security, evals |
| [09-WORK-PACKETS.md](09-WORK-PACKETS.md) | Sequential product roadmap (`M0` Done → `M1` → `M2` → `M3` → `M4a` → `M4b` → `M5` → `Post-v1`), exact owned paths, commands, and completion gates | `M0`–`M5` | Picking & verifying a milestone |
| [PRE-VS-02-CORE-SDK-AND-CLEANUP.md](PRE-VS-02-CORE-SDK-AND-CLEANUP.md) | *Archived*: Superseded bundled v4/RPC proposal (retained for Post-v1 `PV2-B` reference) | *(historical)* | Post-v1 `PV2-B` only |
| [PRE-VS-02-REVIEW.md](PRE-VS-02-REVIEW.md) | *Archived*: Design review whose findings (`PRV-*`) are resolved in `01`–`09` | *(historical)* | Audit trail only |

---

## How to Execute Milestones One by One

1. Open [09-WORK-PACKETS.md](09-WORK-PACKETS.md) and pick the next incomplete milestone in strict order (`M1` → `M2` → `M3` → `M4a` → `M4b` → `M5`).
2. Read [CONTEXT.md](../CONTEXT.md), [00](00-INVARIANTS-AND-NON-GOALS.md), [01](01-CONTRACTS.md), and the milestone's **Required Reading** list.
3. Implement strictly within the milestone's **Owned Paths**, obeying [01-CONTRACTS.md](01-CONTRACTS.md) and [07-ENGINEERING-STANDARDS.md](07-ENGINEERING-STANDARDS.md).
4. Run every command in **Verification Commands** and confirm every box in **Exhaustive Completion Criteria** before moving to the next milestone.
