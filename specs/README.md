# Cozilla Specification Kit

Cozilla is a **local-first persistent memory and continual-learning engine for coding and multi-channel agents**, built around an embedded Rust + SQLite WAL + FTS5 Memory Kernel (`cz-core`), a zero-SQL coding vertical (`cz-coding`), universal MCP & CLI surfaces (`cz-mcp`, `cz-cli`), and optional out-of-core sidecars (`cz-embed` local 8K vectors + cross-encoder reranker, `memd`, channel connectors, 3-Tier SOTA Reasoning Continual Learning / Dreaming Engine, encrypted sync).

Execute the remaining sequential milestones in [09-WORK-PACKETS.md](09-WORK-PACKETS.md) **one by one (`M4c → M5a → M5b`)** to ship the complete v1.0 product on top of the green `M0`–`M4b` baseline (`e80759a`, schema `v5`, 6 MCP tools live).

---

## Normative Precedence

1. [CONTEXT.md](../CONTEXT.md) — Canonical domain vocabulary.
2. [00-INVARIANTS-AND-NON-GOALS.md](00-INVARIANTS-AND-NON-GOALS.md) — Product vision, 5 Pre-Flight Invariants (`INV-01..05`), user stories, and core boundaries.
3. [01-CONTRACTS.md](01-CONTRACTS.md) — **Single source of truth** for the authoritative SQLite schema (`v5` live + additive migrations `v6`–`v8`), Rust interfaces (`cz-core` & `cz-coding`), wire contracts (7-tool MCP stdio & Streamable HTTP, HTTP/UDS, CLI, ingest JSONL), error codes (`CON-12`), and every numeric budget (`CON-13`).
4. Behavioral specs (`02`–`06`) — Exact algorithms, state machines, and edge cases referencing `01-CONTRACTS.md` without duplicating DDL or limits.
5. Quality & execution specs (`07`–`09`) — Engineering walls, conformance oracle, red-team matrix (`RT-01..47`), 9 golden fixtures, 6-arm evals, and the executable `M0`–`M5b` roadmap.

---

## Locked Decisions & Scope

- **Core invariants locked**: `OPEN-01`..`OPEN-04` and `OPEN-06` are accepted and encoded in [ADR-0007](../docs/adr/0007-erasure-hide-vs-purge.md), [ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md), and specs `00`–`08`.
- **Shipped baseline (`M0`–`M4b`, schema `v5`)**: `cz-coding` split (`ADR-0009`), `mem init` & canonical auto-binding + catch-up (`M1`), live per-worktree `Anchors` & `memory_resume` (`M2`), `cz-embed` whole-record semantic recall & scope-local IDF (`M3`), Trust/Taint/Quarantine governance + sandboxed read-only SQL (`VS-06` `memory_query`, `ADR-0004`) + temporal/chronological/adaptive-MMR search & `fts5vocab` `local_bm25` (`M4a`), and Bi-Temporal `Items` + Scoped `Links` 1-hop graph + `item_utility` + 8K/quantized/reranker `cz-embed` + utility salience (`M4b`). Future migrations remain strictly additive (`v6` curation state/budget, `v7` claims generation, `v8` `replica_id` sync) — no destructive table rewrites.
- **Optimization priorities (`M4b`+)**: Foundational **memory quality**, **continual learning** (3-Tier SOTA Reasoning Dreaming), and **smart cost allocation** take priority over a rigid `<50 ms` Gate ceiling, while keeping `$0` write-time LLMs (`INV-01`) and `$0` local retrieval/reranking.
- **Empirical concurrency gate**: `OPEN-05` (`memd` 25 ms write batcher vs. direct embedded SQLite WAL) is settled empirically by `Fixture 6` in `M5a`.
- **Deferred Post-v1 (non-blocking)**:
  - OS Touch ID / `LocalAuthentication` confirmation for `HumanApproval` ([ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md)).
  - `PV2-B`: Public non-Rust SDK (`mem rpc`, `sdk/ts`, generic `state_slots`, `RT-31..35`), archived in [PRE-VS-02-CORE-SDK-AND-CLEANUP.md](PRE-VS-02-CORE-SDK-AND-CLEANUP.md) and [PRE-VS-02-REVIEW.md](PRE-VS-02-REVIEW.md) until independent external builders earn it.

---

## Specification Index

| File | Scope | Prefixes | Load When |
| :--- | :--- | :--- | :--- |
| [00-INVARIANTS-AND-NON-GOALS.md](00-INVARIANTS-AND-NON-GOALS.md) | Vision, 5 Pre-Flight Invariants, user stories, out-of-core discipline | `INV-*`, `US-*` | Every task |
| [01-CONTRACTS.md](01-CONTRACTS.md) | Authoritative schema (`v5` live + additive `v6`–`v8`), `cz-core` & `cz-coding` interfaces, 7-tool MCP/HTTP/CLI contracts, errors, limits | `CON-*` | Every task |
| [02-STORAGE-AND-SANDBOX.md](02-STORAGE-AND-SANDBOX.md) | SQLite WAL, additive migrations, CoW `Scopes`, Bi-Temporal `Items`, Scoped `Links`, `change_log`, `Tombstones`/`--purge`, `SandboxedReadHandle` & C-level SQL authorizer (`M4a`) | `STO-*`, `SBX-*` | Storage, scopes, migrations, read views, `query_sql` |
| [03-INGEST-AND-TAINT.md](03-INGEST-AND-TAINT.md) | Single-entry Ingest Pipeline, redaction, echo-strip, code tokenizer, channel/tool taint policy, `Session Taint`, governance & quarantine | `ING-*`, `TNT-*` | Ingest, saving items, taint, governance |
| [04-SEARCH-GATE-AND-ZONES.md](04-SEARCH-GATE-AND-ZONES.md) | 4-slot FTS5, `cz-embed` 8K/reranker hybrid recall, 1-hop `Links` graph, `fts5vocab` scope-local IDF, temporal/adaptive search, Gate, Zone 1/2 compiler, 4-layer Watchlist | `SRC-*`, `GAT-*`, `ZON-*`, `WCH-*` | Search, embeddings/reranker sidecar, Gate, Zones, Watchlist |
| [05-RESUME-AND-SIDECARS.md](05-RESUME-AND-SIDECARS.md) | `memory_resume`, per-worktree `Anchors`, advisory `Claims`, `traces`/`item_utility`/`mem replay`, 3-Tier SOTA Reasoning Dreaming (`M4c`), Encrypted Delta Sync (`M5b`) | `RES-*`, `ANC-*`, `CLM-*`, `TRC-*`, `CUR-*`, `SYN-*` | Resume, anchors, claims, replay, continual learning, sync |
| [06-SURFACES-AND-DAEMON.md](06-SURFACES-AND-DAEMON.md) | `mem init` & canonical auto-binding, missing-`Stop` catch-up, `mem` CLI/hooks, 7-tool `mem mcp`, `memd` UDS/HTTP/Streamable HTTP MCP, thin channel connectors | `CLI-*`, `MCP-*`, `DAE-*`, `CNN-*` | CLI, hooks, MCP, daemon, connectors |
| [07-ENGINEERING-STANDARDS.md](07-ENGINEERING-STANDARDS.md) | Crate graph, lint/clippy/ast-grep walls, interface-first testing, runtime invariants, DST, hermetic CI tiers | `ENG-*` | Workspace layout, lints, CI |
| [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) | `ReferenceOracle`, property & fuzz tests, seeded DST, red-team matrix (`RT-01..47`), 9 golden fixtures, mutation testing, 6-arm evals | `VER-*`, `EVL-*`, `RT-*` | Tests, oracle, DST, security, evals |
| [09-WORK-PACKETS.md](09-WORK-PACKETS.md) | Sequential product roadmap (`M0`–`M4b` Done → `M4c` → `M5a` → `M5b` → `Post-v1`), exact owned paths, commands, and completion gates | `M0`–`M5b` | Picking & verifying a milestone |
| [PRE-VS-02-CORE-SDK-AND-CLEANUP.md](PRE-VS-02-CORE-SDK-AND-CLEANUP.md) | *Archived*: Superseded bundled v4/RPC proposal (retained for Post-v1 `PV2-B` reference) | *(historical)* | Post-v1 `PV2-B` only |
| [PRE-VS-02-REVIEW.md](PRE-VS-02-REVIEW.md) | *Archived*: Design review whose findings (`PRV-*`) are resolved in `01`–`09` | *(historical)* | Audit trail only |

---

## How to Execute Milestones One by One

1. Open [09-WORK-PACKETS.md](09-WORK-PACKETS.md) and pick the next incomplete milestone in strict order (`M4c` → `M5a` → `M5b`).
2. Read [CONTEXT.md](../CONTEXT.md), [00](00-INVARIANTS-AND-NON-GOALS.md), [01](01-CONTRACTS.md), and the milestone's **Required Reading** list.
3. Implement strictly within the milestone's **Owned Paths**, obeying [01-CONTRACTS.md](01-CONTRACTS.md) and [07-ENGINEERING-STANDARDS.md](07-ENGINEERING-STANDARDS.md).
4. Run every command in **Verification Commands** and confirm every box in **Exhaustive Completion Criteria** before moving to the next milestone.
