# Pre-`VS-02` Guide — Universal Memory Kernel SDK, Cleanup & Vertical Split

> **Quick links**: Normative spec in [specs/PRE-VS-02-CORE-SDK-AND-CLEANUP.md](../specs/PRE-VS-02-CORE-SDK-AND-CLEANUP.md) · Frozen contracts in [specs/01-CONTRACTS.md](../specs/01-CONTRACTS.md) · Decision record in [ADR-0009](adr/0009-layered-memory-kernel-sdk-and-verticals.md)

**Design history, not a runnable guide.** The [review](../specs/PRE-VS-02-REVIEW.md) blocks this combined proposal. The [current order](../specs/09-WORK-PACKETS.md#execution-order) separates internal extraction, coding continuity and conditional SDK publication. The examples and migration below describe targets, not current behavior.

---

## 1. Why `Pre-VS-02` Exists

`VS-01` shipped a working, verified baseline (`73/73` tests green, `3.35 s` warm `make check-fast`), but auditing the `15,959` production LOC exposed an architectural tangle inside `cz-core`:

| Area in `VS-01` | Production LOC | Share | What Actually Lives There |
| :--- | ---: | ---: | :--- |
| Reusable Memory Kernel substrate | `4,998` | 31% | Scopes/CoW, lossless L2 `Events`, versioned `Items`, `Tombstones`/Purge, ingest/redaction/tokenizer, FTS5 + MMR, scoped `TEMP VIEW`s, `diff`, `doctor`, seams |
| Monolithic `types.rs`, facade & OS glue | `3,756` | 24% | `types.rs` (`2,675 LOC` mixing core + coding types), `kernel.rs`, `os_adapters.rs` |
| Opinionated Coding-Agent Vertical inside `cz-core` | `3,120` | 20% | `gate.rs` (`912`), `sessions.rs` (`942`), `traces.rs` (`647`), `zones.rs` (`419`), `replay.rs` (`169`), `<mem-recall>` XML, `L0 TOC` Markdown |
| Outer CLI + MCP adapters | `3,576` | 22% | `cz-cli` (`2,975`), `cz-mcp` (`601`) |
| Testkit (`cz-testkit`) | `509` | 3% | `SimClock`, `SimWorkspaceFs`, `SimEntropy`, `ReferenceOracle` |

Two problems followed directly from that tangle:

1. **Bloated core for external builders**: Anyone building their own agent memory system (a state-managing workflow agent, a personal assistant, or a custom harness) shouldn't inherit `<mem-recall>` XML, `Zone 1` KV-cache Markdown, Claude Code turn ledgers, and a 2.7k-line `types.rs` just to embed a rock-solid SQLite memory kernel.
2. **Missing universal primitives**: Builders who avoid heavy write-time-LLM memory frameworks still end up hand-rolling four recurring primitives on raw SQLite:
   - **Scoped working memory** (`State Slots` with Copy-on-Write, optimistic CAS, and TTL)
   - **Scoped typed graph edges** (`Links` with automatic `Tombstone` and taint filtering)
   - **Bi-temporal fact windows** (`[valid_from, valid_to)` + `as_of` retrieval)
   - **Pluggable retrieval & lifecycle seams** (`RecallReranker` for hybrid vector fusion and post-commit `EventHook` for external indexers/projectors) plus a zero-ceremony Rust SDK and language-agnostic headless RPC (`mem rpc`).

**The `pi-mono` solution**: Split cleanly into three layers (`cz-core` → `mem rpc` + thin SDKs → `cz-coding`) so `cz-core` becomes the obvious embeddable substrate for any memory builder **and** our flagship coding-agent vertical dogfoods `cz-core`'s exact public SDK with zero raw SQL outside `cz-core`.

---

## 2. Before vs. After Architecture

```mermaid
flowchart TD
    subgraph L3["Layer 3 — Flagship Coding-Agent Vertical (ZERO rusqlite)"]
        CODING["cz-coding: Gate, Zone 1/2, Replay, TurnLedger (VS-02 Anchors/Resume, VS-04 Claims/Watchlist)"]
        MCP["cz-mcp: Coding MCP Stdio"]
        HOOKS["mem CLI & Hooks: Claude Code / Pi"]
    end

    subgraph L2["Layer 2 — Headless Embedding Surface"]
        RPC["mem rpc: JSON-Line JSON-RPC 2.0 Stdio"]
        TS["sdk/ts + examples/sdk: Zero-Dep TS SDK & Vertical Recipes"]
    end

    subgraph L1["Layer 1 — Universal Memory Kernel (5.5-6.5k LOC)"]
        CORE["cz-core: Kernel + ScopeHandle, RecallReranker, EventHook, SandboxedReadHandle"]
        DB[("SQLite WAL + FTS5 (Schema v4): 8 Universal Core Tables")]
    end

    TS --> RPC --> CORE
    MCP --> CODING
    HOOKS --> CODING
    HOOKS --> CORE
    MCP --> CORE
    CODING --> CORE
    CORE --> DB
```

### Concrete Structural Shift

| Dimension | `VS-01` Baseline | After `Pre-VS-02` |
| :--- | :--- | :--- |
| **`cz-core` production size** | `~11,874 LOC` (kernel + coding vertical mixed) | **`5,500–6,500 LOC`** (pure universal kernel; alarm `> 7,000 LOC`) |
| **`cz-core/src/types.rs`** | 1 monolithic file (`2,675 LOC`) | Split into `types/{mod,ids,context,records,ops}.rs` (no file `> 900 LOC`); coding types moved to `cz-coding/src/types.rs` |
| **SQLite schema (`user_version`)** | `v3` — 11 base tables (5 core + 6 sidecars incl. `session_state`), plus 2 FTS5 virtual tables | **`v4` — 8 universal Core tables** (0 coding-only tables), plus 2 FTS5 virtual tables |
| **Coding vertical (`Gate`, `Zone 1/2`, `Replay`, turns)** | Baked inside `cz-core` with raw SQL | Extracted intact to **`crates/cz-coding/`** (0 `rusqlite`, 100% over `cz-core` public SDK) |
| **Non-Rust embedding** | MCP only (coding-agent tools) | **`mem rpc`** (JSON-line stdio) + zero-dep **`sdk/ts/`** + 2 runnable vertical recipes |
| **Future `VS-02` & `VS-04` schema impact** | Required new SQLite tables & migrations | **Zero core schema edits** (`Anchors`, `anchor_cache`, `Claims`, `Watchlist` snap onto `links` + `state_slots` + `session_state.meta_json`) |

---

## 3. The 8 Universal Tables & 4 Scoped Read Views (Schema `v4`)

Every capability in `cz-core` rests on 8 universal SQLite tables (plus `events_fts` and `items_fts`):

1. **`scopes`**: Parent-child Copy-on-Write isolation tree (`ephemeral`, `protected`).
2. **`events`** (+ `events_fts`): Lossless append-only L2 causal log (`lamport_ts`, `root_id`, `external_ref`, 4-slot weighted FTS5, `$0` write-time LLM, secret redaction, echo-strip, code+text tokenizer).
3. **`items`** (+ `items_fts`): Curated L0/L1 versioned knowledge (`supersedes_id` vs `corrects_id`, `pinned`, `status`, `trust_tier`, `source_ids`, `meta_json`, plus new bi-temporal **`valid_from` / `valid_to`**).
4. **`tombstones`**: Durable `Hide` markers plus human-approved `--purge` physical erasure (`ADR-0007`).
5. **`state_slots`** *(new)*: Scoped CoW working memory — `(scope_id, slot_key, value_json, version, trust_tier, updated_by, expires_at, updated_at)`. Supports optimistic CAS (`expected_version`: `None` upsert, `Some(0)` create-if-absent/expired, `Some(v)` match live version → `ERR_CONFLICT`), optional `ttl_ms`, prefix listing, secret redaction, and `Session Taint` isolation.
6. **`links`** *(new)*: Scoped typed directed edges — `(id, scope_id, src_id, dst_id, rel, weight, trust_tier, meta_json, created_at)`. Supports idempotent upsert, CoW deduplication, batch `node_ids` lookup (`1..=256`), `Outgoing`/`Incoming`/`Both` + `rel` + `since_ms` filters, automatic `Tombstone` filtering, Purge cleanup, and `Session Taint` isolation.
7. **`session_state`** *(slimmed)*: Retains the monotonic security watermark (`tainted`, `taint_reason`, `tainted_at`, never deleted by automated GC) and replaces coding-specific columns with generic CAS-guarded **`meta_json` + `meta_version`** so outer harnesses (`cz-coding` or custom verticals) persist durable per-session bookkeeping across short-lived hook processes.
8. **`traces`**: Generic observability & feedback table (`op_kind`, `latency_ms`, `emitted_ids_json`, `cited`, `cited_ids_json`, `candidates_json`, `feedback`), scrubbed atomically during `ForgetMode::Purge` and writable with an optional bounded `max_busy_ms` cap.

Every read runs on a per-request `SQLITE_OPEN_READONLY` + `PRAGMA query_only = ON` `SandboxedReadHandle` over four scoped `TEMP VIEW`s:
- `scoped_events` (scope chain, non-tombstoned, non-tainted)
- `scoped_items` (scope chain, non-tombstoned, non-tainted, `active`, CoW + trust shadowing)
- `scoped_state_slots` (scope chain, non-tainted)
- `scoped_links` (scope chain, non-tainted, neither `src_id` nor `dst_id` tombstoned)

### Why 5 Coding Tables Disappear Cleanly

| Former `v3` Table / Columns | Replacement in `v4` (Built in `cz-coding` over `cz-core` SDK) | Advantage |
| :--- | :--- | :--- |
| `session_state.{zone1_*, watched_resources_json, last_watch_lamport_ts}` | `session_state.meta_json["coding"]` with CAS `meta_version` | Zero coding columns in `cz-core`; lost-update protection built into CAS; works even if session is tainted |
| `session_turns` | `session_state.meta_json["coding"]["turns"]` (CAS) | Eliminates separate table & orphan cleanup; atomic with session pruning |
| `anchors` (`VS-02`) | `links` (`src_id = item_id`, `dst_id = "file:<path>"`, `rel = "anchored_to"`) | Auto-filtered on `Hide`, auto-deleted on `Purge`, plus free O(1) reverse file→item lookup |
| `anchor_cache` (`VS-02`) | `state_slots` (`key = "coding:acache:<worktree_hash>:<link_id>"`, TTL 7d) | Per-worktree isolation (`OPEN-03`), auto-expiry, zero `items.status` mutation |
| `claims` (`VS-04`) | `state_slots` (`key = "coding:claim:<resource>:<author_id>"`, native TTL) in nearest non-ephemeral ancestor via `list_scopes` | Native TTL expiry and prefix listing with zero extra schema |
| `event_resources` (`VS-04`) | `links` (`src_id = event_id`, `dst_id = resource_key`, `rel = "touches"`) | One indexed SQL batch lookup (`list_links(node_ids = watched_resources)`) before LIMIT |

### Non-Destructive Forward Migration (`v3 -> v4`)
On opening any existing `v1`–`v3` store, `Kernel::open` migrates atomically inside one `BEGIN IMMEDIATE` transaction: adds `items.{valid_from, valid_to}`, creates `state_slots` and `links`, rebuilds `session_state` while copying any existing Zone 1 / watchlist / active `session_turns` data into `meta_json["coding"]` (preserving `tainted` verbatim), drops the legacy empty coding tables, and advances `PRAGMA user_version = 4`. A migrated store is schema-identical to a fresh `v4` store.

---

## 4. Developer Experience: How Builders Use `Pre-VS-02`

### A. Embedded Rust SDK (`cz-core`)

Zero-ceremony local setup via `Kernel::open_local` + `ScopeHandle`, without weakening `HumanApproval`, `Scope Binding`, `Session Taint`, or secret redaction:

```rust
let mem = Kernel::open_local("./agent.db")?;

// Observe post-commit mutations (e.g., feed an external vector index or Markdown vault)
mem.on_event(|ev| eprintln!("committed: {ev:?}"));

let root = mem.scope("app:prod")?;
root.put_state("workflow:phase", json!({ "step": "plan" }))
    .expected_version(0)          // CAS: create-if-absent
    .ttl_ms(300_000)
    .send()?;

// Copy-on-Write branch scope inherits parent state, items, events, and links
let branch = root.child("app:experiment")?;
let item = branch
    .item("fact", "Prefer WAL mode", "Zero SQLITE_BUSY under 50 concurrent writers")
    .valid_from(EpochMs(1_765_000_000_000))
    .save()?;

branch.add_link(item.item.id.as_str(), "topic:sqlite", "about").send()?;

// Hybrid-ready retrieval: scoped FTS5 + bi-temporal as_of + pluggable reranker + lexical MMR
let hits = branch
    .recall("WAL mode")
    .as_of(EpochMs(1_765_000_100_000))
    .rerank(|_query, hit| hit.score * 1.1)
    .limit(5)
    .send()?;
```

### B. Headless `mem rpc` + Zero-Dep TypeScript SDK (`sdk/ts/`)

Spawns one long-lived `mem rpc` subprocess over newline-delimited JSON-RPC 2.0 on `stdin`/`stdout` (modeled on `pi --mode rpc`):

```ts
import { CozillaClient } from "./sdk/ts/index.ts";

const mem = await CozillaClient.spawn({ db: "./agent.db" });
const root = await mem.scope("app:prod");
const branch = await root.child("app:experiment");

await branch.putState("lock:deploy", { holder: "worker-1" }, { expectedVersion: 0, ttlMs: 60_000 });
await branch.saveItem({
  kind: "fact",
  title: "Maya moved to SF",
  body: "Now pescatarian; prefers sushi",
  validFrom: 1765000000000,
});
await branch.addLink("person:maya", "city:sf", "lives_in");

const { hits } = await branch.recall("Maya dinner", { asOf: 1765000100000, limit: 5 });
await mem.close();
```

Two runnable end-to-end vertical recipes ship alongside `sdk/ts/`:
- `examples/sdk/state-agent.ts` — multi-worker workflow state machine using CoW branches, CAS locks, TTL leases, and audit `Events`.
- `examples/sdk/personal-agent.ts` — personal assistant using bi-temporal `validFrom`/`validTo` + `asOf`, `Supersession` vs `Correction`, and typed entity `Links`.

### C. Flagship Coding-Agent Vertical (`cz-coding`)

`CodingHarness<'a, C, F, E>` borrows `&Kernel<C, F, E>` and exposes the exact coding-agent surface (`compile_zone1`, `run_gate`, `replay_traces`, `get_turn`, `register_turn_trace`, `finalize_turn` — plus `VS-02` `resume`/`verify_items` and `VS-04` `claim_resource`/`record_watched_resources`) with **zero `rusqlite` dependency**:

- `cz-coding` uses `kernel.search_with_reranker(record_trace = false, exclude_session_id, exclude_pinned_items)`, `kernel.list_items`, `kernel.scope_stats`, `kernel.get_session_state`, `kernel.update_session_meta` (CAS), and `kernel.record_trace(max_busy_ms = Some(25))`.
- All time, filesystem, and randomness calls route through `kernel.clock()`, `kernel.fs()`, and `kernel.entropy()` so single-seed DST remains byte-identical across both crates.

---

## 5. Security & Hygiene Guarantees Preserved Across All 3 Layers

| Guarantee | Enforcement Mechanism |
| :--- | :--- |
| **Zero raw SQL outside `cz-core`** | `cargo tree -p cz-coding` + `ast-grep/rules/forbid-rusqlite-outside-core.yml` + `make check-boundary` |
| **No `HumanApproval` in MCP or `mem rpc`** | `HumanApproval` private `_sealed` field + `ast-grep/rules/forbid-human-approval-in-mcp.yml` extended to `crates/cz-cli/src/rpc.rs` |
| **Taint wall across all 4 Core data tables** | Tainted sessions mark `Events`, `Items` (`Quarantined`), `State Slots` (`RT-31`), and `Links` (`RT-32`) as `tainted`, hidden from all 4 `scoped_*` views |
| **No caller trust self-certification** | `serde(deny_unknown_fields)` on MCP + `mem rpc`; caller `trust_tier` → `ERR_PRIVILEGE_VIOLATION`; unattended `mem rpc --channel cli` downgrades to `rpc` (`RT-33`) |
| **Scope ceiling enforcement** | `MEM_SCOPE` + `MEM_EXTRA_ROOTS` enforces narrowing-only requests on `mem mcp` (`RT-25`) and `mem rpc` (`RT-33`) |
| **Secret redaction completeness (`P2`)** | `ING-03` redaction runs on `Events`, `Items`, `State Slots` (`value_json`), and `Links` (`meta_json`) |

---

## 6. Original Implementation Order (superseded)

The original proposal bundled five phases:

1. **Phase 1 — Clean up `cz-core/src/types/` & Schema `v4` (`CLN-02`, `STO-10`)**
   - Split `crates/cz-core/src/types.rs` into `types/{mod,ids,context,records,ops}.rs`.
   - Add `KernelError::{Conflict, LinkNotFound}` (`ERR_CONFLICT` / `ERR_NOT_FOUND`).
   - Update `schema.sql` to `v4` (8 universal tables), add `v3 -> v4` forward migration (preserving `tainted` and migrating legacy `zone1`/watchlist/`session_turns` into `session_state.meta_json["coding"]`), and materialize `scoped_state_slots` and `scoped_links` in `SandboxedReadHandle`.
2. **Phase 2 — Implement Universal Core Primitives & Rust SDK (`STA-*`, `LNK-*`, `BTM-*`, `SDK-*`)**
   - Implement `state.rs` (`put_state`, `get_state`, `list_state`, `delete_state` with CoW, CAS, TTL, redaction, taint).
   - Implement `links.rs` (`add_link`, `remove_link`, `list_links` with CoW dedup, batch `node_ids`, `rel`/`since_ms`, tombstone/taint filtering, Purge & GC cleanup).
   - Add bi-temporal `valid_from`/`valid_to` on `items` and SQL-level `as_of` + `exclude_session_id` + `exclude_pinned_items` + `record_trace` on `search`.
   - Add `get_item`, `list_items`, `list_scopes`, `scope_stats`, `get_session_state`, `update_session_meta`, bounded `record_trace`, `RecallReranker`, post-commit `EventHook` (`MemoryEvent`), `Kernel::open_local`, and `sdk.rs` (`ScopeHandle`).
3. **Phase 3 — Extract `crates/cz-coding/` & Rewire `cz-mcp` / `cz-cli` (`CLN-01`, `CLN-04`)**
   - Create `crates/cz-coding/` (`types.rs`, `zones.rs`, `gate.rs`, `turns.rs`, `replay.rs`, `lib.rs`) depending solely on `cz-core` (+ `serde`/`serde_json`/`sha2`).
   - Move coding-vertical logic and tests out of `cz-core` into `cz-coding`, preserving all `VS-01` behaviors (`<50 ms` Gate, Zone 1 `P5`/`P6`/`RT-26`/`RT-29`, replay `RT-30`, turn ledger).
   - Rewire `cz-mcp` and `cz-cli` (`gate`, `hook`, `replay`, MCP turn registration) onto `CodingHarness`.
   - Update `Makefile` (`check-boundary`), `.github/workflows/ci.yml`, and `ast-grep/rules/*.yml`.
4. **Phase 4 — Ship Layer 2 `mem rpc` + `sdk/ts/` + Vertical Recipes (`RPC-*`)**
   - Add `crates/cz-cli/src/rpc.rs` and `mem rpc [--channel <ch>]` subcommand.
   - Add zero-dep `sdk/ts/{package.json,index.ts}` and runnable `examples/sdk/{state-agent.ts,personal-agent.ts}`.
5. **Phase 5 — Verification & LOC Audit (`VER-01`, `RT-31`..`RT-33`)**
   - Extend `cz-testkit`'s `ReferenceOracle` to model `state_slots`, `links`, and bi-temporal `as_of` and verify differential proptest equality.
   - Add `cz-core/tests/sdk_primitives.rs` (incl. `RT-31`, `RT-32`) and `mem rpc` tests (incl. `RT-33`).
   - Run all verification commands from [specs/PRE-VS-02-CORE-SDK-AND-CLEANUP.md](../specs/PRE-VS-02-CORE-SDK-AND-CLEANUP.md) §7 and confirm `crates/cz-core/src/` sits within `5,500–6,500 LOC`.
