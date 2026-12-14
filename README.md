# Debrief Kernel (`debrief-kernel`)

A lean, embedded, local-first **Memory Kernel SDK** for builders creating custom agent memory systems (state-managing agents, personal assistants, custom harnesses) — plus our flagship **Coding-Agent Vertical** built cleanly on top of the exact same SDK.

Built on Rust + bundled SQLite WAL + FTS5 with zero write-time LLM calls, Copy-on-Write scopes, scoped working state (`CAS + TTL`), typed graph links, bi-temporal items, kernel taint isolation, and deterministic verification.

## Architecture: Three Layers (`pi-mono` Model)

Just as `pi-mono` layers `pi-ai` → `pi-agent-core` → `pi-coding-agent`, Debrief Kernel separates universal memory primitives from domain-specific harness opinions ([ADR-0009](docs/adr/0009-layered-memory-kernel-sdk-and-verticals.md)):

1. **Layer 1 — Universal Memory Kernel (`crates/dk-core`, target `5.5–6.5k LOC`)**
   - **Hierarchical CoW `Scopes`**: parent-child isolation, multi-root chains, ephemeral GC, opt-in `protected` scopes.
   - **Lossless L2 `Events` + 4-slot FTS5**: `$0` write-time LLM cost, monotonic `lamport_ts`, `external_ref` idempotency, deterministic code+text tokenizer, narrow fail-closed secret redaction, `<mem-recall>` echo stripping.
   - **Versioned Bi-Temporal L0/L1 `Items`**: `[valid_from, valid_to)` + `as_of` retrieval, `Supersession` vs `Correction` lineage, `Tombstone` hide + human-approved `--purge` erasure ([ADR-0007](docs/adr/0007-erasure-hide-vs-purge.md)).
   - **Scoped Working State (`State Slots`)**: CoW-inherited JSON key-value slots with optimistic CAS (`expected_version`) and TTL — powers workflow state machines, advisory leases, and caches.
   - **Scoped Typed `Links`**: directed `(src_id, rel, dst_id, weight, meta)` edges with CoW deduplication, batch lookup, and automatic `Tombstone`/taint filtering.
   - **Hybrid-Ready Retrieval & Lifecycle Seams**: 4-slot FTS5 + scope-local DF + cold-start identifier boost + `Origin Root` dedup + lexical MMR, plus caller-pluggable `RecallReranker` (vector fusion / temporal decay) and post-commit `EventHook` (`MemoryEvent`).
   - **Kernel Security Wall**: Per-request `SQLITE_OPEN_READONLY` + `PRAGMA query_only = ON` scoped `TEMP VIEW`s, deterministic `Trust Tier`, monotonic `Session Taint`, non-blocking `Quarantine`, and transport-bound identity ([ADR-0008](docs/adr/0008-transport-bound-identity-and-approval.md)).
   - **Zero-Ceremony Rust SDK**: `Kernel::open_local(path)` + fluent `ScopeHandle`.
2. **Layer 2 — Headless Embedding Surface (`mem rpc` + `sdk/ts/`)**
   - Newline-delimited JSON-RPC 2.0 stdio server (`mem rpc`) exposing Layer 1 primitives to any language without SQLite reimplementation.
   - Zero-dependency TypeScript SDK (`sdk/ts/`) + runnable recipes (`examples/sdk/state-agent.ts`, `examples/sdk/personal-agent.ts`).
3. **Layer 3 — Flagship Coding-Agent Vertical (`crates/dk-coding`, `crates/dk-mcp`, `crates/dk-cli`)**
   - Built **100% on `dk-core`'s public SDK** (zero `rusqlite` outside `dk-core`): `<50 ms` proactive `Gate`, Two-Zone KV-cache-safe prompt compiler (`Zone 1` `L0 TOC <= 800 tokens` + pull-verified `Pin` invalidation, [ADR-0005](docs/adr/0005-two-zone-kv-split-and-session-state.md)), offline `mem replay`, Claude Code hooks, and neutral `memory_*` MCP stdio tools — plus `VS-02` `Anchors`/`Resume` and `VS-04` `Claims`/`Watchlist`.

## Workspace Layout

| Path | Layer | Description |
| --- | --- | --- |
| [crates/dk-core](crates/dk-core) | Layer 1 | Deep embedded Memory Kernel (`Kernel<C, F, E>`, `ScopeHandle`, SQLite WAL/FTS5, 8 universal tables) |
| `sdk/ts` *(Pre-`VS-02`)* | Layer 2 | Zero-dep TypeScript SDK wrapping `mem rpc` (+ `examples/sdk` vertical recipes) |
| `crates/dk-coding` *(Pre-`VS-02`)* | Layer 3 | Flagship Coding-Agent Vertical (`Gate`, `Zone 1/2`, `Replay`, turn ledger; `VS-02` `Anchors`/`Resume`; `VS-04` `Claims`/`Watchlist`) |
| [crates/dk-mcp](crates/dk-mcp) | Layer 3 | JSON-RPC 2.0 stdio MCP adapter (transport-bound `RequestContext`, strict schema validation) |
| [crates/dk-cli](crates/dk-cli) | Layer 2 + 3 | `mem` CLI binary (Core ops, `mem rpc`, Coding vertical ops/hooks, `mem mcp`) |
| [crates/dk-testkit](crates/dk-testkit) | Verify | Deterministic simulation adapters (`SimClock`, `SimWorkspaceFs`, `SimEntropy`) and `ReferenceOracle` |
| [examples/hooks/claude-code-hook.sh](examples/hooks/claude-code-hook.sh) | Layer 3 | Reference Claude Code hook integration (`UserPromptSubmit`, `PostToolUse`, `Stop`) |
| [CONTEXT.md](CONTEXT.md) | Docs | Canonical domain glossary (Core + Coding Vertical) |
| [AGENTS.md](AGENTS.md) | Docs | Agent guide and architectural invariants |
| [docs/pre-vs-02.md](docs/pre-vs-02.md) | Docs | Human-readable Pre-`VS-02` architecture, SDK walkthrough, and execution guide |
| [docs/adr/](docs/adr/) | Docs | Architectural Decision Records (`0001`–`0009`) |
| [specs/](specs/README.md) | Docs | Complete specification kit, [Pre-`VS-02` spec](specs/PRE-VS-02-CORE-SDK-AND-CLEANUP.md), and vertical-slice roadmap |

## Quickstart

### Build & Verify

```bash
# Run formatting, clippy (-D warnings), fast test suite, and crate-boundary checks
make check-fast

# Optional: vendor dependencies locally for strictly offline builds
make vendor

# Build the `mem` CLI binary
cargo build --release --bin mem --locked
```

### Coding-Agent CLI & MCP Usage (`VS-01` Live Today)

```bash
# Save an L1 item and run a pre-turn Gate check
mem --session sess_demo save --scope repo:app --kind anti_pattern \
  --title "Never retry verifySession in src/auth/session.ts" \
  --body "Causes PgBouncer pool exhaustion" \
  --tags "verifySession src/auth/session.ts"

echo "refactor verifySession" | mem --session sess_demo gate --scope repo:app

# Inspect traces, review inbox, and run offline replay
mem inbox
mem trace --stats
mem feedback <trace_id> helped
mem replay --last 50
mem doctor

# Run the MCP stdio server (VS-01: memory_search, memory_slice, memory_save)
MEM_AUTHOR="alice:agent" MEM_SCOPE="repo:app" mem mcp
```

## Roadmap Status

Execution follows [specs/09-WORK-PACKETS.md](specs/09-WORK-PACKETS.md):

- **`VS-01` (Done & Verified):** Embedded WAL storage, scoped read views, ingest pipeline, curated items & `--purge` erasure, 4-slot FTS5 search, `<50 ms` Gate, Zone 1 compiler, traces & replay, `mem inbox`/`approve`, 3-tool `mem mcp`, and Claude Code hook (73/73 tests green).
- **`Pre-VS-02` (Next — [Spec](specs/PRE-VS-02-CORE-SDK-AND-CLEANUP.md)):** Split pure `dk-core` (`5.5–6.5k LOC`) from `dk-coding`, clean up `types/`, add `state_slots` (CoW/CAS/TTL), `links`, bi-temporal `items`, `RecallReranker`, `EventHook`, fluent `ScopeHandle`, headless `mem rpc`, and zero-dep `sdk/ts/` + vertical recipes.
- **`VS-02`:** Per-worktree `Anchors` (over `links` + `state_slots`), `memory_verify`, `<25 ms` `Resume Packet` (`memory_resume`, 5/6 MCP tools), and JSONL/Markdown connectors.
- **`VS-03`:** Full `Trust Tier` / `ToolTaintPolicy`, monotonic `Session Taint` across all 4 Core tables (`RT-31`, `RT-32`), and low-friction operator governance.
- **`VS-04`:** Advisory `Claims` (over `state_slots`), `memory_claim` (6/6 MCP tools), 4-layer `Watchlist` (over `links`), and empirical `OPEN-05` embedded WAL benchmark (`Fixture 6`).
- **`VS-05`:** Full `ReferenceOracle`, seeded DST, fuzz/mutation suites, 4-arm evals, and real-trace `GatePolicy` calibration (`ADR-0010`).
- **`VS-06` *(Post-v1 — Deferred)*:** Sandboxed raw LLM SQL (`memory_query`) and OS-level `HumanApproval`.
