# Pre-`VS-02` — Universal Memory Kernel SDK Proposal *(Archived — Historical Record)*

- **Status**: **Superseded & Archived.** Do **not** execute this document.
  - The `cz-coding` vertical split (`PV2-A`) is **already shipped** on relational schema `v3` (`M0`, commit `08d0ec7`).
  - The active v1 product roadmap (`M1` → `M5`) lives in [09-WORK-PACKETS.md](09-WORK-PACKETS.md) and [01-CONTRACTS.md](01-CONTRACTS.md), using native relational tables (`anchors`, `anchor_cache`, `claims`, `event_resources`, `change_log`) rather than speculative `state_slots`/`links` mappings.
  - External non-Rust SDK ideas (`mem rpc`, `sdk/ts`, `state_slots`, `links`, bi-temporal `as_of`) are deferred to conditional **Post-v1 `PV2-B`** and preserved below strictly as historical design input.
- **Canonical ADR**: [ADR-0009](../docs/adr/0009-layered-memory-kernel-sdk-and-verticals.md)

---

## 1. Motivation & Design Goal

`VS-01` proved the storage, scoped read-view, FTS5, taint, and observability foundation, but it packed two different responsibilities into one `~11.9k LOC` `cz-core` crate:

1. **Universal Memory Kernel substrate (`~5.0k LOC`)**: hierarchical CoW `Scope`s, lossless append-only L2 `Event`s, curated versioned L0/L1 `Item`s, `Tombstone` Hide + `--purge`, fail-closed redaction, deterministic tokenizer, 4-slot FTS5 + lexical MMR, scoped read-only `TEMP VIEW`s, `Trust Tier` / monotonic `Session Taint`, and deterministic `Clock`/`WorkspaceFs`/`Entropy` seams.
2. **Opinionated Coding-Agent Vertical (`~3.1k LOC` + half of `2,675 LOC` `types.rs`)**: `<mem-recall>` XML formatting, `<!-- MEM L0 TOC -->` Markdown rendering, `<50 ms` `Gate` policy, `Zone 1` KV-cache state, `session_turns` ledgers, and offline `mem replay`.

Meanwhile, builders creating their own agent memory systems (state-managing workflow agents, personal assistants, custom coding harnesses) lack four universal primitives inside `cz-core`: **scoped working state (`State Slot`s)**, **scoped typed `Link`s**, **bi-temporal validity (`valid_from`/`valid_to`/`as_of`)**, and **pluggable retrieval/lifecycle seams (`RecallReranker`, `EventHook`)** exposed over a zero-ceremony Rust SDK and headless JSON-line `mem rpc`.

**`Pre-VS-02` achieves the best of both worlds** (modeled on `pi-mono`'s `pi-ai` → `pi-agent-core` → `pi-coding-agent` stack):

1. **Clean up and shrink `cz-core`** into a razor-sharp, embeddable **Universal Memory Kernel** (`5,500–6,500 LOC`) with zero coding-agent XML/Markdown/Gate/Zone-1/turn-ledger ceremony.
2. **Add the missing universal Core primitives** (`state_slots`, `links`, bi-temporal `items`, `get_item`/`list_items`/`scope_stats`/`list_scopes`, `RecallReranker`, `EventHook`, `ScopeHandle` SDK, `Kernel::open_local`) and ship **headless `mem rpc` + a zero-dep TypeScript SDK** with runnable non-coding vertical recipes.
3. **Extract our flagship Coding-Agent Vertical into `crates/cz-coding/`** — keeping `Gate`, `Zone 1`/`Zone 2`, `Replay`, and turn ledgers 100% intact, while proving by construction that a rich vertical builds **exclusively on `cz-core`'s public SDK with zero `rusqlite` outside `cz-core`**.

---

## 2. Layered Workspace Architecture (`CLN-01`)

```text
Layer 1 — Universal Memory Kernel (embeddable, zero coding opinions, zero async/net)
  └── crates/cz-core/          # Deep SQLite WAL + FTS5 kernel behind Kernel<C, F, E> + ScopeHandle
                               # Owns ALL rusqlite access (8 universal Core tables)

Layer 2 — Language-Agnostic Embedding Surface
  ├── crates/cz-cli/src/rpc.rs # Headless JSON-line JSON-RPC 2.0 server (`mem rpc`) over Layer 1
  ├── sdk/ts/                  # Zero-dependency TypeScript SDK wrapping `mem rpc`
  └── examples/sdk/            # Runnable vertical recipes (state-agent.ts, personal-agent.ts)

Layer 3 — Flagship Coding-Agent Vertical (dogfoods Layer 1 — ZERO rusqlite!)
  ├── crates/cz-coding/        # CodingHarness<C, F, E>: Gate, Zone 1/2, Replay, TurnLedger
  │                            #   + VS-02: Anchors + Resume Packet
  │                            #   + VS-04: Claims + Watchlist + Conflict Escalation
  ├── crates/cz-mcp/           # Coding-agent MCP stdio adapter (depends on cz-core + cz-coding)
  ├── crates/cz-cli/           # `mem` binary: Core commands + `mem rpc` + Coding vertical commands/hooks
  └── crates/cz-daemon/        # Optional VS-04 `memd` (conditional on OPEN-05)

Verification & Simulation Harness
  └── crates/cz-testkit/       # SimClock, SimWorkspaceFs, SimEntropy, ReferenceOracle (Core + Coding), DST, Evals
```

### Physical Crate Seam Rules (`CLN-01`)
- `cz-core` MUST NOT depend on `cz-coding`, `cz-mcp`, `cz-cli`, `cz-daemon`, any async/HTTP runtime (`tokio`, `hyper`, `axum`, `reqwest`), or any external channel SDK.
- `cz-coding` MUST depend ONLY on `cz-core` (plus pure value/serialization crates `serde`, `serde_json`, `sha2`). `cz-coding` MUST NOT depend on `rusqlite` and MUST obey the same `clippy.toml` bans on direct OS clock/FS/RNG calls (reading time, files, and entropy solely through `kernel.clock()`, `kernel.fs()`, `kernel.entropy()` so DST remains deterministic).
- `cz-mcp` and `crates/cz-cli/src/rpc.rs` MUST NEVER construct `HumanApproval` (enforced by `ast-grep/rules/forbid-human-approval-in-mcp.yml`, extended to cover `rpc.rs`).

### Cleanup & De-Bloating Targets (`CLN-02`)
1. **Split monolithic `crates/cz-core/src/types.rs` (`2,675 LOC`)** into focused domain submodules:
   - `crates/cz-core/src/types/mod.rs` (re-exports)
   - `crates/cz-core/src/types/ids.rs` (newtype IDs and scalars: `ScopeId`, `EventId`, `ItemId`, `LinkId`, `TraceId`, `StateKey`, `SessionId`, `AuthorId`, `ChannelName`, `ResourceKey`, `LamportTs`, `EpochMs`, `TokenCount`, `Sha256Hex`, `WorkspaceRoot`)
   - `crates/cz-core/src/types/context.rs` (`RequestContext`, `ScopeChainRequest`, `HumanApproval`, `TrustTier`, `ForgetMode`, `TombstoneTarget`, `UnboundSessionPolicy`)
   - `crates/cz-core/src/types/records.rs` (`ScopeRecord`, `EventRecord`, `ItemRecord`, `ItemStatus`, `StateSlotRecord`, `LinkRecord`, `LinkDirection`, `SessionState`, `TombstoneRecord`, `TraceRecord`, `MemoryEvent`, `ScopeStats`)
   - `crates/cz-core/src/types/ops.rs` (`KernelConfig`, `ChannelTrustPolicy`, `ToolTaintPolicy`, `KernelFeatures`, and Core request/receipt types)
2. **Move all Coding-Agent Vertical modules and types out of `cz-core` into `crates/cz-coding/`**:
   - Move `gate.rs`, `zones.rs`, `replay.rs`, and the coding-specific parts of `sessions.rs` (Zone 1 cache state, `TurnLedger` / `finalize_turn`, watchlist helpers) to `crates/cz-coding/src/{gate.rs,zones.rs,replay.rs,turns.rs,types.rs,lib.rs}`.
   - Keep `cz-core/src/sessions.rs` strictly for durable `Session Taint` monotonicity, `prune_sessions`, and generic CAS-guarded `session_state.meta_json` accessors.
   - Move `GatePolicy`, `GateRequest`, `GateResponse`, `GateDecisionReason`, `GateCandidatesPayload`, `TraceCandidateSummary`, `Zone1Request`, `Zone1Packet`, `OverflowWarning`, `ReplayRequest`, `ReplayReport`, `SessionTurn`, `FinalizeTurnRequest`, `FinalizeTurnReceipt`, `AnchorInput`, and `AnchorStatus` into `cz-coding`.
3. **Separate storage design from extraction**
   - Fresh `v4` stores contain **8 universal Core tables** (`scopes`, `events`, `items`, `tombstones`, `state_slots`, `links`, `session_state`, `traces`) plus `events_fts` and `items_fts`.
   - Keep `anchors`, `anchor_cache`, `claims`, `event_resources` and `session_turns` in v3. The proposed mapping in §6 needs separate evidence and review before any replacement (`STO-10`).
4. **LOC & Hygiene Discipline**:
   - Target production LOC for `crates/cz-core/src/`: `5,500–6,500 LOC` (hard review alarm above `7,000 LOC`).
   - Zero dead code (`dead_code = "deny"`), zero `#[allow(clippy::too_many_arguments)]`, zero compatibility shims.

---

## 3. Schema v4 & Forward Migration (`STO-10`)

Schema version advances from `user_version = 3` to `user_version = 4`.

### New & Updated Tables in `crates/cz-core/src/schema.sql`

1. **`items` — Bi-Temporal Validity Columns (`BTM-01`)**:
   ```sql
   -- Added to `items`:
   valid_from INTEGER,   -- inclusive start of fact validity (epoch ms; NULL = unbounded past)
   valid_to   INTEGER,   -- exclusive end of fact validity (epoch ms; NULL = unbounded future)
   CHECK (valid_from IS NULL OR valid_from >= 0)
   CHECK (valid_to IS NULL OR valid_to >= 0)
   CHECK (valid_from IS NULL OR valid_to IS NULL OR valid_to >= valid_from)
   ```
   Index: `CREATE INDEX IF NOT EXISTS idx_items_valid ON items(scope_id, valid_from, valid_to);`

2. **`state_slots` — Scoped Working State (`STA-01`)**:
   ```sql
   CREATE TABLE IF NOT EXISTS state_slots (
     scope_id    TEXT NOT NULL REFERENCES scopes(id),
     slot_key    TEXT NOT NULL CHECK (length(slot_key) BETWEEN 1 AND 256),
     value_json  TEXT NOT NULL CHECK (json_valid(value_json)),
     version     INTEGER NOT NULL CHECK (version >= 1),
     trust_tier  TEXT NOT NULL CHECK (trust_tier IN ('trusted', 'provisional', 'tainted')),
     updated_by  TEXT NOT NULL CHECK (length(updated_by) BETWEEN 1 AND 128),
     expires_at  INTEGER,
     updated_at  INTEGER NOT NULL,
     PRIMARY KEY (scope_id, slot_key)
   );
   CREATE INDEX IF NOT EXISTS idx_state_slots_exp
     ON state_slots(expires_at) WHERE expires_at IS NOT NULL;
   ```

3. **`links` — Scoped Typed Links (`LNK-01`)**:
   ```sql
   CREATE TABLE IF NOT EXISTS links (
     id          TEXT PRIMARY KEY,               -- ULID ("lk_<26-char ULID>")
     scope_id    TEXT NOT NULL REFERENCES scopes(id),
     src_id      TEXT NOT NULL CHECK (length(src_id) BETWEEN 1 AND 256),
     dst_id      TEXT NOT NULL CHECK (length(dst_id) BETWEEN 1 AND 256),
     rel         TEXT NOT NULL CHECK (length(rel) BETWEEN 1 AND 64),
     weight      REAL NOT NULL DEFAULT 1.0 CHECK (weight >= 0.0),
     trust_tier  TEXT NOT NULL CHECK (trust_tier IN ('trusted', 'provisional', 'tainted')),
     meta_json   TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(meta_json)),
     created_at  INTEGER NOT NULL,
     UNIQUE (scope_id, src_id, dst_id, rel)
   );
   CREATE INDEX IF NOT EXISTS idx_links_src   ON links(src_id, rel);
   CREATE INDEX IF NOT EXISTS idx_links_dst   ON links(dst_id, rel);
   CREATE INDEX IF NOT EXISTS idx_links_scope ON links(scope_id, created_at DESC);
   ```

4. **`session_state` — Slimmed Security Watermark + Generic Vertical Metadata (`CLN-03`)**:
   ```sql
   CREATE TABLE IF NOT EXISTS session_state (
     session_id    TEXT PRIMARY KEY CHECK (length(session_id) BETWEEN 1 AND 128),
     scope_id      TEXT NOT NULL REFERENCES scopes(id),
     author_id     TEXT NOT NULL CHECK (length(author_id) BETWEEN 1 AND 128),
     tainted       INTEGER NOT NULL DEFAULT 0 CHECK (tainted IN (0, 1)),
     taint_reason  TEXT,
     tainted_at    INTEGER,
     meta_json     TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(meta_json)),
     meta_version  INTEGER NOT NULL DEFAULT 0 CHECK (meta_version >= 0),
     updated_at    INTEGER NOT NULL
   );
   CREATE INDEX IF NOT EXISTS idx_session_scope ON session_state(scope_id, updated_at DESC);
   ```
   - `tainted` monotonicity and GC immunity (`STO-07`, `RT-27`) remain identical to `VS-01`.
   - `meta_json` + `meta_version` give any outer vertical (starting with `cz-coding`) durable, CAS-guarded per-session runtime state across short-lived hook processes without polluting `cz-core`'s schema with vertical-specific columns.

5. **`traces` — Generic Observability Table**:
   - Retains all existing `traces` columns unchanged so existing dogfooded traces stay readable and `ForgetMode::Purge` continues scrubbing trace payloads atomically inside `cz-core`.
   - `op_kind` remains an open validated string (`1..=32` ASCII `[a-z0-9_-]`) so both Core ops (`search`, `slice`, `save`) and vertical ops (`gate`, `resume`, `verify`, `claim`, or custom builder ops) write cleanly via `Kernel::record_trace`.

### Scoped Read Views (`CON-03` Extended)
Every `SandboxedReadHandle` materializes four scoped `TEMP VIEW`s on top of `_ctx_scopes`:
- `scoped_events` (via `_cz_ev_<nonce>`) — unchanged.
- `scoped_items` (via `_cz_it_<nonce>`) — unchanged (`valid_from` and `valid_to` projected automatically via `i.*`).
- `scoped_state_slots` (via `_cz_st_<nonce>`):
  ```sql
  CREATE TEMP VIEW _cz_st_<nonce> AS
  SELECT st.*, s.depth AS scope_depth
  FROM state_slots st
  JOIN _ctx_scopes s ON s.scope_id = st.scope_id
  WHERE st.trust_tier != 'tainted';
  CREATE TEMP VIEW scoped_state_slots AS SELECT * FROM _cz_st_<nonce>;
  ```
- `scoped_links` (via `_cz_lk_<nonce>`):
  ```sql
  CREATE TEMP VIEW _cz_lk_<nonce> AS
  SELECT lk.*, s.depth AS scope_depth
  FROM links lk
  JOIN _ctx_scopes s ON s.scope_id = lk.scope_id
  LEFT JOIN tombstones ts ON ts.target_id = lk.src_id
  LEFT JOIN tombstones td ON td.target_id = lk.dst_id
  WHERE lk.trust_tier != 'tainted'
    AND ts.target_id IS NULL
    AND td.target_id IS NULL;
  CREATE TEMP VIEW scoped_links AS SELECT * FROM _cz_lk_<nonce>;
  ```

### Populated upgrade requirements (`STO-10`, blocked)

PV2-A stays on v3. Before considering a replacement, compare a fresh database with an upgraded populated copy. Verify the same constraints, including invalid validity ranges, index behavior, visibility and erasure. Preserve all Anchor definitions, resource indexes, Session Taint, Zone 1 behavior, cursor state, Claims and active and finalized turns. Rebuild a disposable cache only after proving the evidence survives.

Backfill and verify before removing anything. Test forced rollback, restart, concurrent openers, multi-Anchor approval, purge and an old Stop retry. Advance the version only after successful verification in the same transaction. The former proposal to drop tables and add unconstrained columns is withdrawn.

---

## 4. Universal Core Kernel Primitives (`STA-*`, `LNK-*`, `BTM-*`, `SDK-*`)

### 4.1 Scoped Working State (`STA-01`..`STA-04`)
- **`STA-01` (CoW Inheritance & Expiry)**:
  - `get_state(ctx, scope_chain, key)` reads `scoped_state_slots` where `slot_key = key` AND `(expires_at IS NULL OR expires_at > now_ms)` ordered by `scope_depth ASC LIMIT 1`. Narrower child scopes shadow parent scopes without mutating the parent.
  - `list_state(ListStateRequest { ctx, scope_chain, prefix, limit })` merges unexpired visible slots across `scope_chain`, keeping the smallest `scope_depth` per `slot_key`, filtered by optional `prefix`, ordered by `slot_key ASC`, default limit `100` (max `500`).
- **`STA-02` (Optimistic CAS & TTL)**:
  - `put_state(PutStateRequest { ctx, scope, key, value, expected_version, ttl_ms })`:
    - Validates `scope` lies inside `ctx.binding` (`ERR_PRIVILEGE_VIOLATION`).
    - Serialized `value` MUST be `<= 256 KiB` (`ERR_PAYLOAD_TOO_LARGE`). Applies `ING-03` secret redaction to all JSON string leaves before persistence (`P2`).
    - Evaluate only the live local row in `(scope, key)` under the writer. An inherited parent version cannot authorize a mutation. Return the owning Scope on read.
      - `expected_version == None` permits an unconditional local upsert. Allocate a strictly increasing generation across expiry, deletion, collection and recreation. Never reuse an old lease version. The draft DDL cannot guarantee this yet.
      - `expected_version == Some(0)`: succeeds ONLY if absent or expired; otherwise returns `KernelError::Conflict` (`ERR_CONFLICT`, HTTP `409`, CLI exit `5`).
      - `expected_version == Some(v)` (`v >= 1`): succeeds ONLY if live row exists with `version == v`; otherwise returns `KernelError::Conflict`.
    - `ttl_ms = Some(ttl)`: validates `ttl >= 1` (`ERR_INVALID_INPUT`); `expires_at = now_ms + ttl` (checked overflow).
  - `delete_state(DeleteStateRequest { ctx, scope, key, expected_version })` enforces `ctx.binding` and optional CAS `expected_version` (`ERR_CONFLICT` on mismatch).
- **`STA-03` (Taint & Security Wall)**:
  - Reject unbound writers, tainted Channels and tainted Sessions for both `put_state` and `delete_state` before any mutation, including a create, overwrite or inherited shadow. Check inside the transaction. Return `ERR_PRIVILEGE_VIOLATION` with no new row or version change. No value is pending approval or available to read back. Preserve the prior visible value (`CON-06`, `RT-31`).
  - Collect expired State Slots in bounded batches, including on long-lived Scopes. Preserve generation safety and expose expired counts to the operator. Collect entries with ephemeral Scopes.
- **`STA-04` (Error Contract)**:
  - Add `KernelError::Conflict(String)` → `ERR_CONFLICT`, HTTP `409`, CLI exit `5`.
  - Add `KernelError::LinkNotFound(String)` → `ERR_NOT_FOUND`, HTTP `404`, CLI exit `4`.

### 4.2 Scoped Typed Links (`LNK-01`..`LNK-03`)
- **`LNK-01` (Idempotent Scoped Edges)**:
  - `add_link(AddLinkRequest { ctx, scope, src_id, dst_id, rel, weight, meta })`:
    - Validates `scope` inside `ctx.binding`, `src_id` & `dst_id` (`1..=256` non-control UTF-8), `rel` (`1..=64` non-control UTF-8), `weight.is_finite() && weight >= 0.0`, `meta` is a JSON object (`<= 64 KiB`), and applies `ING-03` secret redaction to `meta`.
    - Upserts on `(scope_id, src_id, dst_id, rel)`, updating `weight`, `meta_json`, `trust_tier`, and `created_at` while preserving existing `id` (`lk_<ULID>`).
  - `remove_link(ctx, scope, link_id)` enforces `ctx.binding` and deletes the link in `scope`.
- **`LNK-02` (CoW Deduplicated, Tombstone-Filtered, Batch-Capable Query)**:
  - `list_links(ListLinksRequest { ctx, scope_chain, node_ids, direction, rel, since_ms, limit })`:
    - `node_ids`: `1..=256` node IDs (single-node queries pass a 1-element vec; multi-resource queries such as `VS-04` `Watchlist` pass up to 256 resource keys in one indexed SQL query!).
    - Queries `scoped_links` (automatically excluding tainted edges and any edge whose `src_id` or `dst_id` is tombstoned).
    - Deduplicates by `(src_id, dst_id, rel)` keeping the smallest `scope_depth` (CoW shadowing), filters by optional `rel` and optional `since_ms` (`created_at >= since_ms`), ordered by `(scope_depth ASC, created_at DESC, id ASC)`, default limit `100` (max `500`).
- **`LNK-03` (Taint, GC & Purge Cleanup)**:
  - Apply `STA-03` to `add_link` and `remove_link` as well. A rejected write cannot alter or remove an existing edge, including its weight, timestamps or Trust Tier (`RT-32`).
  - `gc_ephemeral_scopes` deletes `links` in collected ephemeral scopes.
  - Purge removes incident Links and dependent evidence, including caches and derived facts whose endpoints omit the erased ID. Track supporting IDs and preserve facts with independent visible support. The draft endpoint-only DDL is insufficient (`PRV-13`).

### 4.3 Bi-Temporal Validity on `Items` (`BTM-01`..`BTM-02`)
- **`BTM-01` (Optional Validity Window)**:
  - `SaveItemRequest` and `ItemRecord` add `valid_from: Option<EpochMs>` (inclusive) and `valid_to: Option<EpochMs>` (exclusive).
  - Validation: if present, `valid_from >= 0`, `valid_to >= 0`, and if both present, `valid_to >= valid_from` (`ERR_INVALID_INPUT`).
- **`BTM-02` (Point-in-Time Retrieval)**:
  - `SearchRequest` and `ListItemsRequest` add `as_of: Option<EpochMs>`.
  - When `as_of = Some(t)`, SQL filters items BEFORE `LIMIT`:
    `(i.valid_from IS NULL OR i.valid_from <= ?as_of) AND (i.valid_to IS NULL OR i.valid_to > ?as_of)`.
  - Deferred to PV2-B (`PRV-05`). Default to current time. Determine which facts and successors apply at the requested time before Supersession. The current draft view shadows too early. Define valid time versus recorded time, Correction, gaps, overlaps and retroactive erasure before implementing historical reads.

### 4.4 Core Read Primitives & Pluggable Seams (`SDK-01`..`SDK-05`)
- **`SDK-01` (Core Item & Scope Introspection)**:
  - `Kernel::get_item(ctx, scope_chain, item_id) -> Result<Option<ItemRecord>, KernelError>` (via `scoped_items`).
  - `Kernel::list_items(ListItemsRequest { ctx, scope_chain, kind, pinned, as_of, limit }) -> Result<Vec<ItemRecord>, KernelError>` (ordered by `scope_depth ASC, updated_at DESC, id ASC`, cap `500`).
  - `Kernel::list_scopes(ctx, scope_chain) -> Result<Vec<ScopeRecord>, KernelError>` (returns resolved chain scopes in depth order with `ephemeral`/`protected` metadata).
  - `list_events`, `get_events` and `scope_stats` follow `CON-06`. Compare exact summaries, emitted bytes and hashes with v3. Exercise pagination and invisible IDs (`PRV-06`).
  - `Kernel::get_session_state(session_id)` and `Kernel::update_session_meta(UpdateSessionMetaRequest { session_id, scope_id, author_id, expected_version, meta, max_busy_ms })` (CAS-guarded per-session runtime metadata; never alters `tainted`!).
- **`SDK-02` (Hybrid Retrieval & `RecallReranker` Seam)**:
  - `SearchRequest` gains:
    - `as_of: Option<EpochMs>`
    - `exclude_session_id: Option<SessionId>` (skips self-session L2 Events)
    - `exclude_pinned_items: bool` (skips already-pinned L0 items)
    - `record_trace: bool` (default `true`; outer verticals like `cz-coding::run_gate` pass `false` when recording a composite trace)
  - `SearchHit` includes `raw_bm25: f64` and `pinned: bool` so rerankers and vertical policies have complete score transparency.
  - `pub trait RecallReranker`: `fn score(&self, query: &str, hit: &SearchHit) -> f64;` (implemented for closures `Fn(&str, &SearchHit) -> f64`).
  - `Kernel::search_with_reranker(req, reranker: Option<&dyn RecallReranker>)` runs the reranker after FTS5 + `Origin Root` dedup and before final lexical MMR selection; non-finite/negative scores clamp to `0.0`.
  - Export `cz_core::lexical_jaccard(a: &str, b: &str) -> f64` and `cz_core::extract_citation_tokens(title, body, tags_or_entities)` so outer verticals share exact deterministic tokenization.
- **`SDK-03` (Post-Commit Lifecycle `EventHook`)**:
  - `pub enum MemoryEvent`: `EventIngested`, `ItemSaved`, `StateUpdated`, `StateDeleted`, `LinkAdded`, `LinkRemoved`, `Forgotten`.
  - `Kernel::on_event(&self, hook: impl Fn(&MemoryEvent) + Send + Sync + 'static)` registers an observer invoked strictly **after** the SQLite writer transaction commits and the writer mutex is released (so hooks may safely re-enter `Kernel` without deadlocking).
  - This notification is process-local and can be missed. Durable projection is deferred until a builder needs a restartable stream with deletion, replay and reconciliation (`PRV-14`). A reranker only rescores existing candidates. Defer candidate fusion and require scoped revalidation of any external IDs (`PRV-15`).
- **`SDK-04` (Atomic recall and Trace recording, PRV-04)**
  - Gate uses the single `commit_recall` operation in `CON-06` for visibility, Session revision, Trace and turn. A stale revision or hidden candidate invalidates the prepared output. Cover concurrent forget, Pin invalidation, contention, MCP trace registration and late failure with `RT-36`. Separate successful writes cannot provide this guarantee.
  - `Kernel::record_trace(RecordTraceRequest { ..., max_busy_ms: Option<u32> }) -> Result<RecordTraceReceipt, KernelError>`:
    - Use standalone Trace recording only where there is no dependent Session or turn update. Never persist hidden candidate content and report it for removal afterward.
    - Respect `max_busy_ms` and restore `config.busy_timeout_ms` on every exit. Standalone recording on Busy returns no Trace ID.
- **`SDK-05` (Ergonomic Rust SDK — `Kernel::open_local` & `ScopeHandle`)**:
  - `Kernel::open_local(db_path)` opens a local OS-backed kernel with default `KernelConfig`.
  - `kernel.scope(scope_id)` is a write that idempotently ensures a Scope for a trusted local builder. Require a caller-bound Session for an ongoing run or generate a fresh one with `Entropy` for a new run. Preserve it across derived handles and never share an implicit Session across independent builders. RPC cannot use this helper to change its binding.
  - Fluent builders on `ScopeHandle`: `.append_event(...)`, `.item(...)`, `.get_item(...)`, `.list_items()`, `.put_state(...)`, `.get_state(...)`, `.list_state()`, `.delete_state(...)`, `.add_link(...)`, `.list_links(...)`, `.remove_link(...)`, `.recall(query).as_of(...).rerank(...).send()`, `.slice(...)`, `.diff(...)`, `.forget(...)`.
  - **Security invariant**: `ScopeHandle` NEVER bypasses `HumanApproval`, `Scope Binding` narrowing, `Session Taint`, or secret redaction.

---

## 5. Layer 2: Headless `mem rpc` & Thin TypeScript SDK (`RPC-*`)

Modeled directly on `pi --mode rpc`, `mem rpc` turns the compiled Rust binary into a zero-dependency, language-agnostic embedded memory engine over newline-delimited JSON-RPC 2.0 (`stdin`/`stdout`; diagnostics strictly to `stderr`).

### `mem rpc` Contract (`RPC-01`..`RPC-03`)
- **`RPC-01` (Protocol & Method Surface)**:
  - Framing: one JSON-RPC 2.0 request per line on `stdin`, one JSON-RPC 2.0 response per line on `stdout`. Unknown methods return `-32601`; `KernelError` maps to `-32000` with `data: { code: "ERR_...", message }`.
  - Use only the [CON-08b allowlist](01-CONTRACTS.md#42b-conditional-mem-rpc-protocol-con-08b-pv2-b). Require the bound `RequestContext` on every Kernel operation. Reject global diagnostics, Trace operations, Scope creation or collection, inbox, Quarantine, erasure and privilege operations as unknown methods. No nested identity overrides, trust fields or arbitrary Session mutation (`RT-35`).
- **`RPC-02` (Transport security, PRV-02/03)**
  - Require an explicit Author and Scope at launch. Bind Session, Channel, roots and workspace once per process as specified in `CON-08b`. Reuse an explicit Session on reconnect. Generate an independent Session via `Entropy` for each new run lacking one. Check every resolved Scope chain against the launch binding. Requests can only narrow it (`RT-33/34`).
  - Apply unattended trusted Channel downgrade. Keep privileged saves quarantined. No handler, helper or delegated path can create `HumanApproval`. `session.taint` affects only the bound Session.
- **`RPC-03` (Conditional language adapter)**
  - Defer language support until independent builders demonstrate the need. The first example must use the reviewed allowlist and exercise process startup, Session continuity, error handling, restart and version compatibility. State Slot and graph recipes require separate contracts.

---

## 6. Layer 3: Flagship Coding-Agent Vertical (`cz-coding`) (`CLN-04`)

`crates/cz-coding/` wraps `&Kernel<C, F, E>` via `CodingHarness<'a, C, F, E>` (or owning `CodingKernel<C, F, E>`) and implements our entire original coding-agent product **strictly through `cz-core`'s public SDK** (zero `rusqlite`!).

### Exact Mapping of Existing `VS-01` Coding Features onto `cz-core`
| Coding Feature | Former Implementation (in `cz-core`) | New Implementation (in `cz-coding`, zero raw SQL) |
| :--- | :--- | :--- |
| **`Gate` (`<50 ms`)** | `cz-core/src/gate.rs` | Prepare from scoped reads, call `commit_recall` once and render the validated result (`CON-06`, `RT-36`). |
| **`Zone 1` Compiler** | `cz-core/src/zones.rs` | Use exact Scope statistics and visible Pins. Include any cache update in the same commit as the Trace. |
| **Turn ledger** | `cz-core/src/sessions.rs` | Preserve active and retained finalized turns, cursor, trace registration, retry and atomic attribution behind the Kernel interface. Never expose SQL. |
| **`Replay` (`mem replay`)** | `cz-core/src/replay.rs` | `cz-coding/src/replay.rs`: reads `gate` traces via `kernel.list_traces_filtered(..., Some("gate"))`, replays `GatePolicy` over stored `candidates_json`, checks all 4 `TRC-03` non-regression conditions |
| **`cz-mcp` & `cz-cli` hooks** | Direct `cz_core::Kernel` Gate/Zone/Turn calls | Calls `cz-core` for universal ops (`ingest`, `save`, `search`, `slice`, `forget`, `inbox`, `approve`, `diff`, `doctor`, `rpc`) and `cz-coding` for `gate`, `hook`, `replay`, and MCP turn-ledger registration |

### Requirements before choosing storage for VS-02 or VS-04

- **Anchors** need distinct identities for two references in the same file. Commit and approve the complete evidence set with its Item. Hide and Purge must also cover derived data and caches (`RT-37`).
- **Resume** needs bounded, scoped Event reads by ID and recency. Worktree task state stays local. Claims first appear in VS-04.
- **Claims** need atomic observation and registration with non-reused lease versions. **Watchlist** needs atomic resource indexing on every ingest path and causal pagination. The original concatenated keys and wall-clock cursors are insufficient (`RT-38`).

---

## 7. Original combined checklist (superseded)

These paths and commands record the old proposal. Do not use them to execute a replacement packet. [09](09-WORK-PACKETS.md) requires a fresh checklist per slice.

### Owned Paths for `Pre-VS-02`
- `Cargo.toml`, `Makefile`, `.github/workflows/ci.yml`, `ast-grep/rules/*.yml`
- `crates/cz-core/**` (cleaned up, modular `types/`, v4 schema + migration, `state.rs`, `links.rs`, `sdk.rs`, zero Gate/Zone/Replay/turn-ledger code)
- `crates/cz-coding/**` (new flagship vertical crate: `gate.rs`, `zones.rs`, `replay.rs`, `turns.rs`, `types.rs`, `lib.rs`, plus moved Gate/Zone/Replay/Turn integration tests)
- `crates/cz-mcp/**` (updated to use `cz-core` + `cz-coding`)
- `crates/cz-cli/**` (updated to use `cz-core` + `cz-coding`, plus `src/rpc.rs` for `mem rpc`)
- `crates/cz-testkit/**` (extended `ReferenceOracle` covering `state_slots`, `links`, and bi-temporal `as_of`)
- `sdk/ts/{package.json,index.ts}` and `examples/sdk/{state-agent.ts,personal-agent.ts}`

### Verification Commands
1. `make check-fast` (fmt, clippy `-D warnings`, all workspace tests including `cz-core`, `cz-coding`, `cz-mcp`, `cz-cli`, `cz-testkit`, plus `make check-boundary`).
2. `cargo tree -p cz-core` — assert zero `cz-coding`, `cz-mcp`, `cz-cli`, `tokio`, `reqwest`, `hyper`, `axum`.
3. `cargo tree -p cz-coding --depth 1` — assert zero direct dependencies on `rusqlite`, `tokio`, `reqwest`, `hyper`, `axum`. SQLite is expected transitively through `cz-core`.
4. `cargo test -p cz-core --test sdk_primitives --locked --offline` — full SDK primitive suite (`state_slots`, `links`, bi-temporal `as_of`, `RecallReranker`, `EventHook`, `ScopeHandle`).
5. `cargo test -p cz-cli --test cli_commands rpc_ --locked --offline` — `mem rpc` protocol, ceiling enforcement, taint/quarantine, and TTY channel downgrade.
6. Run `examples/sdk/state-agent.ts` and `examples/sdk/personal-agent.ts` against the compiled `mem` binary (`node` / `bun`) and assert exit `0` + clean output.
7. Measure production LOC (`wc -l crates/cz-core/src/**/*.rs`) and confirm `cz-core` sits within `5,500–6,500 LOC`.

### Exhaustive Completion Criteria
- [ ] **All 73 existing `VS-01` tests remain green** (distributed cleanly across `cz-core`, `cz-coding`, `cz-mcp`, and `cz-cli` with zero behavioral regression on Gate `<50 ms`, Zone 1 stability, pull-verified Pin invalidation `RT-29`, scope-chain recompile `RT-26`, replay `RT-30`, Purge, MCP, or Claude Code hooks).
- [ ] **`cz-core` contains zero coding-agent vertical code** (zero `<mem-recall>` XML rendering outside echo-stripper, zero `L0 TOC` Markdown rendering, zero `GatePolicy`, zero `ReplayReport`, zero `session_turns`) and sits within `5,500–6,500` production LOC.
- [ ] **`cz-core/src/types/` is split cleanly** into `ids.rs`, `context.rs`, `records.rs`, `ops.rs` (no single file > 900 LOC).
- [ ] **`cz-coding` builds 100% on `cz-core`'s public SDK** with zero `rusqlite` dependency and passes `make check-boundary` + `ast-grep` rules.
- [ ] **Schema v4 + migration `v1 -> v2 -> v3 -> v4`** passes `doctor` and preserves existing `v1`/`v2`/`v3` events, items, session taint, and Zone 1/turn metadata cleanly while rejecting `user_version < 0` or `> 4`.
- [ ] **`state_slots`** passes CoW shadowing, CAS `expected_version` (`None`, `Some(0)`, `Some(v)` -> `ERR_CONFLICT`), TTL expiry, prefix listing, secret redaction (`P2`), ephemeral GC cleanup, and taint isolation (`RT-31`).
- [ ] **`links`** passes idempotent upsert, CoW dedup, batch `node_ids` lookup (`1..=256`), `Incoming`/`Outgoing`/`Both` + `rel` + `since_ms` filters, automatic tombstone filtering, Purge deletion, ephemeral GC cleanup, and taint isolation (`RT-32`).
- [ ] **Bi-temporal `items`** passes `valid_from`/`valid_to` validation and SQL-level `as_of` filtering in both `search` and `list_items`.
- [ ] **Seams & SDK** pass `RecallReranker` hybrid fusion, post-commit re-entrant `EventHook` (`MemoryEvent`), `Kernel::open_local`, and fluent `ScopeHandle` ergonomics without weakening `HumanApproval` or `Session Taint`.
- [ ] **`ReferenceOracle`** (`VER-01`) models `state_slots`, `links`, and bi-temporal `as_of` and matches SQLite with 100% equality under `proptest`.
- [ ] **`mem rpc` + `sdk/ts/` + both vertical examples** pass end-to-end against the compiled `mem` binary, enforcing `ADR-0008` channel downgrade, `MEM_SCOPE` ceiling, `serde(deny_unknown_fields)`, and zero `HumanApproval` construction.
