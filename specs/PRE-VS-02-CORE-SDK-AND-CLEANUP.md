# Pre-`VS-02` — Universal Memory Kernel SDK, Cleanup & Vertical Split

- **Status**: Normative Pre-`VS-02` Specification & Work Packet
- **Depends on**: `VS-01` (verified clean baseline: 73/73 tests, `user_version = 3`)
- **Unblocks**: `VS-02` (`Anchors` + `Resume Packet`), `VS-03` (Full Taint/Governance), `VS-04` (`Claims` + `Watchlist` + `OPEN-05`), and external vertical builders (state-managing agents, personal agents, custom coding harnesses)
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
3. **Eliminate unused coding-vertical SQLite tables from `cz-core`'s schema (`v4`)**:
   - Fresh `v4` stores contain **8 universal Core tables** (`scopes`, `events`, `items`, `tombstones`, `state_slots`, `links`, `session_state`, `traces`) plus `events_fts` and `items_fts`.
   - Unused `VS-02`/`VS-04` tables (`anchors`, `anchor_cache`, `claims`, `event_resources`) and `session_turns` are removed from `schema.sql` because `cz-coding` builds all of them cleanly on top of `links`, `state_slots`, and `session_state.meta_json` (Section 6).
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

### Forward-Only Migration `v3 -> v4` (`STO-10`)
Inside one `BEGIN IMMEDIATE` transaction when `user_version == 3`:
1. `ALTER TABLE items ADD COLUMN valid_from INTEGER;` and `ALTER TABLE items ADD COLUMN valid_to INTEGER;` + `CREATE INDEX IF NOT EXISTS idx_items_valid ...`.
2. Create `state_slots` and `links` tables and indexes.
3. Rebuild `session_state` into the slim v4 table, migrating existing `zone1_*` / `watched_resources_json` / `last_watch_lamport_ts` fields into `meta_json` under key `"coding"` (`meta_version = 1`) while preserving `tainted`, `taint_reason`, `tainted_at` verbatim.
4. Drop legacy unused tables `anchor_cache`, `anchors`, `claims`, `event_resources`, and `session_turns` (migrating any active unfinalized `session_turns` rows into the matching session's `session_state.meta_json["coding"]["turns"]` before dropping `session_turns`).
5. Set `PRAGMA user_version = 4;`.

Result: a DB migrated `v1 -> v2 -> v3 -> v4` is schema-identical to a fresh `v4` DB.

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
    - Evaluates live row in `(scope, key)` where `expires_at IS NULL OR expires_at > now_ms`:
      - `expected_version == None`: unconditional upsert (`version = prev_live_version + 1`, or `1` if absent/expired).
      - `expected_version == Some(0)`: succeeds ONLY if absent or expired; otherwise returns `KernelError::Conflict` (`ERR_CONFLICT`, HTTP `409`, CLI exit `5`).
      - `expected_version == Some(v)` (`v >= 1`): succeeds ONLY if live row exists with `version == v`; otherwise returns `KernelError::Conflict`.
    - `ttl_ms = Some(ttl)`: validates `ttl >= 1` (`ERR_INVALID_INPUT`); `expires_at = now_ms + ttl` (checked overflow).
  - `delete_state(DeleteStateRequest { ctx, scope, key, expected_version })` enforces `ctx.binding` and optional CAS `expected_version` (`ERR_CONFLICT` on mismatch).
- **`STA-03` (Taint & Security Wall)**:
  - `put_state` derives `trust_tier` deterministically from `ChannelTrustPolicy` AND checks `session_state(ctx.session_id).tainted`: if the bound session is tainted (or channel is tainted), the slot is stored with `trust_tier = 'tainted'` (and is therefore excluded from `scoped_state_slots` reads by clean sessions — `RT-31`).
  - `gc_ephemeral_scopes` deletes `state_slots` belonging to collected ephemeral scopes.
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
  - `add_link` inherits `TrustTier::Tainted` from tainted channels or tainted sessions (`RT-32`).
  - `gc_ephemeral_scopes` deletes `links` in collected ephemeral scopes.
  - `ForgetMode::Purge` deletes all `links` where `src_id == target_id OR dst_id == target_id` atomically inside the purge transaction.

### 4.3 Bi-Temporal Validity on `Items` (`BTM-01`..`BTM-02`)
- **`BTM-01` (Optional Validity Window)**:
  - `SaveItemRequest` and `ItemRecord` add `valid_from: Option<EpochMs>` (inclusive) and `valid_to: Option<EpochMs>` (exclusive).
  - Validation: if present, `valid_from >= 0`, `valid_to >= 0`, and if both present, `valid_to >= valid_from` (`ERR_INVALID_INPUT`).
- **`BTM-02` (Point-in-Time Retrieval)**:
  - `SearchRequest` and `ListItemsRequest` add `as_of: Option<EpochMs>`.
  - When `as_of = Some(t)`, SQL filters items BEFORE `LIMIT`:
    `(i.valid_from IS NULL OR i.valid_from <= ?as_of) AND (i.valid_to IS NULL OR i.valid_to > ?as_of)`.
  - When `as_of = None`, validity bounds do not filter (callers see all active unshadowed items unless they explicitly ask for a point in time, preserving 100% compatibility with non-temporal facts).

### 4.4 Core Read Primitives & Pluggable Seams (`SDK-01`..`SDK-05`)
- **`SDK-01` (Core Item & Scope Introspection)**:
  - `Kernel::get_item(ctx, scope_chain, item_id) -> Result<Option<ItemRecord>, KernelError>` (via `scoped_items`).
  - `Kernel::list_items(ListItemsRequest { ctx, scope_chain, kind, pinned, as_of, limit }) -> Result<Vec<ItemRecord>, KernelError>` (ordered by `scope_depth ASC, updated_at DESC, id ASC`, cap `500`).
  - `Kernel::list_scopes(ctx, scope_chain) -> Result<Vec<ScopeRecord>, KernelError>` (returns resolved chain scopes in depth order with `ephemeral`/`protected` metadata).
  - `Kernel::scope_stats(ctx, scope_chain) -> Result<Vec<ScopeStats>, KernelError>` (per-scope active item count, event count, and top tags/entities — powers both general dashboard inspection and `cz-coding`'s Zone 1 Memory Map without raw SQL!).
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
  - Enables out-of-core vector indexers, Markdown/Obsidian projectors, or telemetry streams with zero write-time LLMs inside `cz-core` (`INV-01`, `INV-05`).
- **`SDK-04` (Generic Trace Recording with Bounded Busy Timeout)**:
  - `Kernel::record_trace(RecordTraceRequest { ..., max_busy_ms: Option<u32> }) -> Result<RecordTraceReceipt, KernelError>`:
    - Checks `tombstones` against `emitted_ids` inside the commit transaction and returns `tombstoned_emitted_ids` so callers preserve concurrent-forget response/trace parity.
    - When `max_busy_ms = Some(ms)`, temporarily applies `PRAGMA busy_timeout = ms` and ALWAYS restores `config.busy_timeout_ms` on every exit path, returning `Ok(RecordTraceReceipt { trace_id: None, ... })` on `Busy` so latency-sensitive verticals like `Gate` never stall past their budget.
- **`SDK-05` (Ergonomic Rust SDK — `Kernel::open_local` & `ScopeHandle`)**:
  - `Kernel::open_local(db_path)` opens a local OS-backed kernel with default `KernelConfig`.
  - `kernel.scope(scope_id)` idempotently ensures the scope and returns a `ScopeHandle<'_, C, F, E>` with sensible local SDK defaults (`author_id = "local:sdk"`, `channel = "sdk"`, `session_id = Some("sdk:local")`, `binding = single(scope_id)`), with fluent overrides `.with_author(...)`, `.with_channel(...)`, `.with_session(...)`, `.with_extra_roots(...)`, `.with_workspace_root(...)`, `.child(child_id)?`.
  - Fluent builders on `ScopeHandle`: `.append_event(...)`, `.item(...)`, `.get_item(...)`, `.list_items()`, `.put_state(...)`, `.get_state(...)`, `.list_state()`, `.delete_state(...)`, `.add_link(...)`, `.list_links(...)`, `.remove_link(...)`, `.recall(query).as_of(...).rerank(...).send()`, `.slice(...)`, `.diff(...)`, `.forget(...)`.
  - **Security invariant**: `ScopeHandle` NEVER bypasses `HumanApproval`, `Scope Binding` narrowing, `Session Taint`, or secret redaction.

---

## 5. Layer 2: Headless `mem rpc` & Thin TypeScript SDK (`RPC-*`)

Modeled directly on `pi --mode rpc`, `mem rpc` turns the compiled Rust binary into a zero-dependency, language-agnostic embedded memory engine over newline-delimited JSON-RPC 2.0 (`stdin`/`stdout`; diagnostics strictly to `stderr`).

### `mem rpc` Contract (`RPC-01`..`RPC-03`)
- **`RPC-01` (Protocol & Method Surface)**:
  - Framing: one JSON-RPC 2.0 request per line on `stdin`, one JSON-RPC 2.0 response per line on `stdout`. Unknown methods return `-32601`; `KernelError` maps to `-32000` with `data: { code: "ERR_...", message }`.
  - Methods (strictly Layer 1 Universal Core primitives):
    - `kernel.info`, `kernel.doctor`
    - `scope.ensure`, `scope.list`, `scope.stats`, `scope.gc`
    - `event.append`, `event.slice`
    - `item.put`, `item.get`, `item.list`, `item.inbox`, `item.quarantine`
    - `state.put`, `state.get`, `state.list`, `state.delete`
    - `link.add`, `link.remove`, `link.list`
    - `recall` (supports `as_of`, `kind`, `limit`, `include_events`, `include_items`, `compact`)
    - `session.taint`
    - `trace.list`, `trace.stats`, `trace.feedback`
    - `diff`
  - **Strict `serde(deny_unknown_fields)`** on all params; caller-supplied `trust_tier` rejected with `ERR_PRIVILEGE_VIOLATION`.
- **`RPC-02` (Transport Security & Privilege Isolation)**:
  - `mem rpc` MUST NEVER construct `HumanApproval` (`approve`, `forget`, `clear_session_taint`, `prune_sessions` are NOT exposed over `mem rpc`; pinned/protected saves enter `Quarantine` with `requires_human_approval = true`).
  - Channel binding (`ADR-0008`): defaults to `channel = "rpc"` (`provisional`); `--channel cli` (or any trusted channel override) without a controlling TTY MUST downgrade to `"rpc"`.
  - Scope ceiling: if `MEM_SCOPE` (+ optional `MEM_EXTRA_ROOTS`) is set in launch env, every RPC request is strictly narrowed against that ceiling (`ERR_PRIVILEGE_VIOLATION` on widening). If unset, `mem rpc` runs in local SDK mode where each request binds to its requested scope chain (still enforcing `Session Taint`, `Quarantine`, and secret redaction).
- **`RPC-03` (Zero-Dep TypeScript SDK & Runnable Vertical Recipes)**:
  - `sdk/ts/` (`package.json`, `index.ts`): zero runtime npm dependencies (Node/Bun built-ins only), full TypeScript types, `CozillaClient.spawn(...)` managing a single long-lived `mem rpc` child process, fluent `ScopeClient` mirroring Rust `ScopeHandle`, and optional client-side `rerank` callback over returned candidates.
  - `examples/sdk/state-agent.ts`: runnable recipe demonstrating a state-managing workflow agent using CoW branch scopes, CAS optimistic locks (`expectedVersion`), TTL leases, and audit `Event`s.
  - `examples/sdk/personal-agent.ts`: runnable recipe demonstrating a personal assistant using bi-temporal `validFrom`/`validTo` + `asOf`, `Supersession` vs `Correction`, typed entity `Link`s (`person:maya --lives_in--> city:sf`), and hybrid recall.

---

## 6. Layer 3: Flagship Coding-Agent Vertical (`cz-coding`) (`CLN-04`)

`crates/cz-coding/` wraps `&Kernel<C, F, E>` via `CodingHarness<'a, C, F, E>` (or owning `CodingKernel<C, F, E>`) and implements our entire original coding-agent product **strictly through `cz-core`'s public SDK** (zero `rusqlite`!).

### Exact Mapping of Existing `VS-01` Coding Features onto `cz-core`
| Coding Feature | Former Implementation (in `cz-core`) | New Implementation (in `cz-coding`, zero raw SQL) |
| :--- | :--- | :--- |
| **`Gate` (`<50 ms`)** | `cz-core/src/gate.rs` (raw SQL + `sessions.rs`) | `cz-coding/src/gate.rs`: calls `kernel.search(record_trace=false, exclude_session_id, exclude_pinned_items)`, `compile_zone1`, `kernel.record_trace(max_busy_ms=25)`, and updates turn ledger via `update_session_meta` |
| **`Zone 1` Compiler** | `cz-core/src/zones.rs` (raw SQL on `scoped_items` + `session_state`) | `cz-coding/src/zones.rs`: calls `kernel.list_items(pinned=true)`, `kernel.scope_stats(...)`, `kernel.get_session_state(...)` (reading `meta.coding.zone1`), `kernel.update_session_meta(expected_version=...)` (CAS lost-update guard!) |
| **`TurnLedger` (`session_turns`)** | `cz-core/src/sessions.rs` (`session_turns` table) | `cz-coding/src/turns.rs`: stores bounded active/recent turns inside `session_state.meta_json["coding"]["turns"]` using `update_session_meta` CAS; `finalize_turn` atomically backfills model + calls `kernel.record_turn_outcome` |
| **`Replay` (`mem replay`)** | `cz-core/src/replay.rs` | `cz-coding/src/replay.rs`: reads `gate` traces via `kernel.list_traces_filtered(..., Some("gate"))`, replays `GatePolicy` over stored `candidates_json`, checks all 4 `TRC-03` non-regression conditions |
| **`cz-mcp` & `cz-cli` hooks** | Direct `cz_core::Kernel` Gate/Zone/Turn calls | Calls `cz-core` for universal ops (`ingest`, `save`, `search`, `slice`, `forget`, `inbox`, `approve`, `diff`, `doctor`, `rpc`) and `cz-coding` for `gate`, `hook`, `replay`, and MCP turn-ledger registration |

### How Upcoming `VS-02` and `VS-04` Snap Cleanly Into `cz-coding` (Zero Core Schema Edits!)
- **`VS-02` `Anchors` & `anchor_cache`**:
  - Anchor definitions stored as typed `Link`s (`src_id = item_id`, `dst_id = "file:<path>"`, `rel = "anchored_to"`, `meta = { verifier, ref, fingerprint }`) — automatically tombstone-filtered and purged with the `Item`, PLUS free reverse lookup (`list_links(node = "file:<path>", Incoming)`)!
  - Per-worktree freshness cache stored in `state_slots` (`key = "coding:acache:<worktree_hash>:<link_id>"`, TTL 7 days) — zero mutations to `items.status` (`OPEN-03`)!
- **`VS-02` `Resume Packet`**:
  - Built in `cz-coding/src/resume.rs` from `list_items(kind="checkpoint")`, `list_items(kind="anti_pattern")`, `kernel.fs().workspace_snapshot(root)`, `list_state(prefix="coding:claim:")`, and recent `events`.
- **`VS-04` `Claims` & `Watchlist`**:
  - Advisory `Claim`s stored in `state_slots` in the nearest non-ephemeral ancestor (discovered via `kernel.list_scopes`) under key `"coding:claim:<resource>:<author_id>"` with native `ttl_ms` and `expected_hash` verified via `kernel.fs()`.
  - `Watchlist` resource index stored as typed `Link`s (`src_id = event_id`, `dst_id = resource_key`, `rel = "touches"`), queried in one batch via `kernel.list_links(node_ids = watched_resources, Incoming, rel = "touches")`, with watched resources and cursor persisted in `session_state.meta_json["coding"]`!

---

## 7. Verification Commands & Exhaustive Completion Criteria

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
3. `cargo tree -p cz-coding` — assert zero `rusqlite`, `tokio`, `reqwest`, `hyper`, `axum`.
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
