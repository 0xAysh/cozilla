# 01 — Kernel, Coding Vertical, and Transport Contracts

This file is the **single source of truth** for the authoritative SQLite schema (`v3` base + small additive migrations `v4`–`v8`), Rust domain/interface contracts (`cz-core` and `cz-coding`), wire protocols (Ingest JSONL, MCP stdio & Streamable HTTP, `memd` HTTP/UDS, CLI), error codes (`CON-12`), and every numeric limit (`CON-13`).

- **Shipped baseline (`M0`–`M4b`, `e80759a`)**: Schema `user_version = 5` (`crates/cz-core/src/schema.sql`), `cz-core` + `cz-coding` split (`PV2-A`), 6 MCP tools live (`memory_search`, `memory_slice`, `memory_save`, `memory_resume`, `memory_verify`, `memory_query`), `cz-embed` 8K/quantized vector + loopback cross-encoder reranker sidecar, `fts5vocab` scope-local IDF, temporal/chronological/adaptive-MMR search, Bi-Temporal `Items`, Scoped `Links` 1-hop graph (`scoped_links`), `item_utility`, Trust/Taint/Quarantine governance, and C-level authorizer-sandboxed read-only SQL (`query_sql`).
- **Additive evolution (`M4c`–`M5b`)**: Every remaining schema addition is strictly additive (`v6` in `M4c`, `v7` in `M5a`, `v8` in `M5b`) with zero destructive table rewrites.
- **Deferred Post-v1**: OS Touch ID confirmation for `HumanApproval` and conditional external non-Rust SDK `PV2-B` (`mem rpc`, `sdk/ts`, generic `state_slots`, `RT-31..35`) do not block `M4c`–`M5b`. (`VS-06` `memory_query` shipped in `M4a`; Bi-Temporal `Items` and Scoped `Links` shipped in `M4b`.)

---

## 1. Brand & Neutral Wire Identifiers (`CON-01`)

- External wire contracts MUST remain brand-neutral:
  - MCP tool prefix: `memory_*`
  - HTTP/UDS prefix: `/v1/*` (including Streamable HTTP MCP at `/v1/mcp`)
  - Recall XML wrapper: `<mem-recall ...>...</mem-recall>` (echo-stripper also recognizes `<cozilla-recall>`, `<memkernel-recall>`, `<debrief-recall>`)
  - Binary names: `mem`, `memd` (optional sidecars: `cz-embed`, `cz-sync`)
  - Environment variables: `MEM_HOME`, `MEM_DB_PATH`, `MEM_SOCKET`, `MEM_HTTP_ADDR`, `MEM_WORKSPACE_ROOT`, `MEM_SCOPE`, `MEM_EXTRA_ROOTS`, `MEM_PARENT_SCOPE`, `MEM_AUTHOR`, `MEM_SESSION_ID`, `MEM_THREAD_ID`, `MEM_MODEL_ID`, `MEM_HARNESS_PID`, `MEM_STRICT_SCOPE`, `MEM_DEBUG`
    - `MEM_STRICT_SCOPE=1`: disables canonical auto-binding and requires an explicit `--scope` or `MEM_SCOPE` (`ERR_INVALID_INPUT` if absent; equivalent to `--strict-scope`).
    - `MEM_THREAD_ID`: non-empty thread identifier used for non-Git `scratch:<hash>` auto-binding (overridden by `--thread-id`; see §4.6).
    - Host/harness env vars also read by `cz-cli` (`LaunchConfig::from_env`): `HOME` (default `$MEM_HOME = $HOME/.cozilla` and user-level config root for `mem init`), `CLAUDE_CONFIG_DIR` (`mem init --harness claude|t3`), and `CODEX_HOME` (`mem init --harness codex|t3`).
- Product-branded defaults live in `cz_core::BrandConfig`:
  - `DEFAULT_DATA_DIR_NAME = ".cozilla"`
  - `DEFAULT_DB_FILENAME = "store.db"`
  - `DEFAULT_SOCKET_FILENAME = "memd.sock"`

---

## 2. Authoritative SQLite Schema (`CON-02`)

### 2.1 Base Schema `v3` Core Tables (Live `v5` in [`crates/cz-core/src/schema.sql`](../crates/cz-core/src/schema.sql) adds `change_log`, Bi-Temporal `items` columns, `links`, and `item_utility` per §2.2)

Keep connection `PRAGMA`s outside transactions (`STO-01`) and scoped read views in `TEMP` (`CON-03`).

```sql
-- ============================================================================
-- CORE TABLES (5: scopes, events, items, tombstones, traces)
-- ============================================================================

CREATE TABLE IF NOT EXISTS scopes (
  id          TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 128),
  parent_id   TEXT REFERENCES scopes(id),
  ephemeral   INTEGER NOT NULL DEFAULT 0 CHECK (ephemeral IN (0, 1)),
  protected   INTEGER NOT NULL DEFAULT 0 CHECK (protected IN (0, 1)),
  created_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scopes_parent ON scopes(parent_id);

CREATE TABLE IF NOT EXISTS events (
  id           TEXT PRIMARY KEY,              -- "ev_" + 26-char Crockford ULID
  scope_id     TEXT NOT NULL REFERENCES scopes(id),
  lamport_ts   INTEGER NOT NULL CHECK (lamport_ts >= 1),
  root_id      TEXT NOT NULL CHECK (length(root_id) >= 1),
  author_id    TEXT NOT NULL CHECK (length(author_id) BETWEEN 1 AND 128),
  session_id   TEXT CHECK (session_id IS NULL OR length(session_id) BETWEEN 1 AND 128),
  channel      TEXT NOT NULL CHECK (length(channel) BETWEEN 1 AND 64),
  external_ref TEXT,
  trust_tier   TEXT NOT NULL CHECK (trust_tier IN ('trusted', 'provisional', 'tainted')),
  kind         TEXT NOT NULL CHECK (length(kind) BETWEEN 1 AND 64),
  entities     TEXT NOT NULL DEFAULT '',      -- FTS weight 5.0
  title        TEXT NOT NULL DEFAULT '',      -- FTS weight 3.0
  body         TEXT NOT NULL DEFAULT '',      -- FTS weight 2.0
  raw          TEXT NOT NULL DEFAULT '',      -- FTS weight 0.5
  meta_json    TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(meta_json)),
  event_time   INTEGER NOT NULL,              -- Epoch ms when event occurred
  ingested_at  INTEGER NOT NULL               -- Epoch ms when kernel persisted it
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_events_extref
  ON events(scope_id, external_ref) WHERE external_ref IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_events_scope_time
  ON events(scope_id, trust_tier, event_time DESC);
CREATE INDEX IF NOT EXISTS idx_events_watch
  ON events(scope_id, kind, lamport_ts DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_events_lamport
  ON events(lamport_ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_session
  ON events(session_id, lamport_ts) WHERE session_id IS NOT NULL;

CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
  id UNINDEXED, entities, title, body, raw,
  content='events', content_rowid='rowid', tokenize='porter unicode61'
);
CREATE TRIGGER IF NOT EXISTS trg_events_ai AFTER INSERT ON events BEGIN
  INSERT INTO events_fts(rowid, id, entities, title, body, raw)
  VALUES (new.rowid, new.id, new.entities, new.title, new.body, new.raw);
END;

CREATE TABLE IF NOT EXISTS items (
  id            TEXT PRIMARY KEY,             -- "it_" + 26-char Crockford ULID
  scope_id      TEXT NOT NULL REFERENCES scopes(id),
  kind          TEXT NOT NULL CHECK (length(kind) BETWEEN 1 AND 64),
  pinned        INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
  status        TEXT NOT NULL CHECK (status IN ('active', 'quarantined', 'retired')),
  trust_tier    TEXT NOT NULL CHECK (trust_tier IN ('trusted', 'provisional', 'tainted')),
  root_id       TEXT NOT NULL CHECK (length(root_id) >= 1),
  title         TEXT NOT NULL CHECK (length(title) >= 1),
  body          TEXT NOT NULL,
  tags          TEXT NOT NULL DEFAULT '',
  supersedes_id TEXT REFERENCES items(id) CHECK (supersedes_id IS NULL OR supersedes_id != id),
  corrects_id   TEXT REFERENCES items(id) CHECK (corrects_id IS NULL OR corrects_id != id),
  source_ids    TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(source_ids)),
  meta_json     TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(meta_json)),
  updated_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_items_scope      ON items(scope_id, pinned, status, trust_tier);
CREATE INDEX IF NOT EXISTS idx_items_kind_time  ON items(scope_id, kind, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_items_supersedes ON items(supersedes_id) WHERE supersedes_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_items_corrects   ON items(corrects_id)   WHERE corrects_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_items_root       ON items(root_id);

CREATE VIRTUAL TABLE IF NOT EXISTS items_fts USING fts5(
  id UNINDEXED, tags, title, body,
  content='items', content_rowid='rowid', tokenize='porter unicode61'
);
CREATE TRIGGER IF NOT EXISTS trg_items_ai AFTER INSERT ON items BEGIN
  INSERT INTO items_fts(rowid, id, tags, title, body)
  VALUES (new.rowid, new.id, new.tags, new.title, new.body);
END;
CREATE TRIGGER IF NOT EXISTS trg_items_ad AFTER DELETE ON items BEGIN
  INSERT INTO items_fts(items_fts, rowid, id, tags, title, body)
  VALUES ('delete', old.rowid, old.id, old.tags, old.title, old.body);
END;
CREATE TRIGGER IF NOT EXISTS trg_items_au AFTER UPDATE ON items BEGIN
  INSERT INTO items_fts(items_fts, rowid, id, tags, title, body)
  VALUES ('delete', old.rowid, old.id, old.tags, old.title, old.body);
  INSERT INTO items_fts(rowid, id, tags, title, body)
  VALUES (new.rowid, new.id, new.tags, new.title, new.body);
END;

CREATE TABLE IF NOT EXISTS tombstones (
  target_id  TEXT PRIMARY KEY,
  deleted_at INTEGER NOT NULL,
  reason     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS traces (
  trace_id         TEXT PRIMARY KEY,          -- "tr_" + 26-char Crockford ULID
  scope_id         TEXT NOT NULL,
  channel          TEXT NOT NULL,
  model_id         TEXT NOT NULL,
  op_kind          TEXT NOT NULL,             -- "gate"|"resume"|"search"|"query"|"slice"|"save"|"verify"|"claim"
  latency_ms       REAL NOT NULL,
  zone1_hash       TEXT,
  gate_fired       INTEGER NOT NULL DEFAULT 0 CHECK (gate_fired IN (0, 1)),
  injected_tokens  INTEGER NOT NULL DEFAULT 0 CHECK (injected_tokens >= 0),
  emitted_ids_json TEXT CHECK (emitted_ids_json IS NULL OR json_valid(emitted_ids_json)),
  cited            INTEGER CHECK (cited IS NULL OR cited IN (0, 1)),
  cited_ids_json   TEXT CHECK (cited_ids_json IS NULL OR json_valid(cited_ids_json)),
  candidates_json  TEXT CHECK (candidates_json IS NULL OR json_valid(candidates_json)),
  feedback         TEXT CHECK (feedback IS NULL OR feedback IN ('helped', 'hurt')),
  created_at       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_traces_time       ON traces(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_traces_scope_time ON traces(scope_id, created_at DESC);

-- ============================================================================
-- KERNEL-MANAGED SIDECAR TABLES (6: anchors, anchor_cache, claims,
--   session_state, event_resources, session_turns)
-- ============================================================================

CREATE TABLE IF NOT EXISTS anchors (
  id          TEXT PRIMARY KEY,               -- "an_" + 26-char Crockford ULID
  item_id     TEXT NOT NULL REFERENCES items(id),
  verifier    TEXT NOT NULL CHECK (length(verifier) BETWEEN 1 AND 64),
  ref_json    TEXT NOT NULL CHECK (json_valid(ref_json)),
  fingerprint TEXT NOT NULL,                  -- 64-char SHA-256 hex or "" for file_exists
  created_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_anchors_item ON anchors(item_id);

CREATE TABLE IF NOT EXISTS anchor_cache (
  anchor_id        TEXT NOT NULL REFERENCES anchors(id) ON DELETE CASCADE,
  workspace_root   TEXT NOT NULL CHECK (length(workspace_root) BETWEEN 1 AND 1024),
  status           TEXT NOT NULL CHECK (status IN ('current', 'drifted', 'missing', 'unknown')),
  cached_mtime_ms  INTEGER,
  cached_size      INTEGER,
  shifted_ref_json TEXT CHECK (shifted_ref_json IS NULL OR json_valid(shifted_ref_json)),
  checked_at       INTEGER NOT NULL,
  PRIMARY KEY (anchor_id, workspace_root)
);

CREATE TABLE IF NOT EXISTS claims (
  scope_id   TEXT NOT NULL REFERENCES scopes(id),
  resource   TEXT NOT NULL CHECK (length(resource) BETWEEN 1 AND 256),
  author_id  TEXT NOT NULL CHECK (length(author_id) BETWEEN 1 AND 128),
  intent     TEXT NOT NULL CHECK (length(intent) BETWEEN 1 AND 256),
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (scope_id, resource, author_id)
);
CREATE INDEX IF NOT EXISTS idx_claims_scope_exp ON claims(scope_id, expires_at);

CREATE TABLE IF NOT EXISTS session_state (
  session_id             TEXT PRIMARY KEY CHECK (length(session_id) BETWEEN 1 AND 128),
  scope_id               TEXT NOT NULL REFERENCES scopes(id),
  author_id              TEXT NOT NULL CHECK (length(author_id) BETWEEN 1 AND 128),
  tainted                INTEGER NOT NULL DEFAULT 0 CHECK (tainted IN (0, 1)),
  taint_reason           TEXT,
  tainted_at             INTEGER,
  last_watch_lamport_ts  INTEGER NOT NULL DEFAULT 0 CHECK (last_watch_lamport_ts >= 0),
  watched_resources_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(watched_resources_json)),
  zone1_hash             TEXT,
  zone1_compiled_at      INTEGER,
  zone1_pinned_ids_json  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(zone1_pinned_ids_json)),
  scope_chain_hash       TEXT,
  last_turn_at           INTEGER,
  updated_at             INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_session_scope ON session_state(scope_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS event_resources (
  resource TEXT NOT NULL CHECK (length(resource) BETWEEN 1 AND 256),
  event_id TEXT NOT NULL REFERENCES events(id),
  PRIMARY KEY (resource, event_id)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS session_turns (
  session_id      TEXT NOT NULL CHECK (length(session_id) BETWEEN 1 AND 128),
  turn_id         TEXT NOT NULL CHECK (length(turn_id) BETWEEN 1 AND 128),
  trace_ids_json  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(trace_ids_json)),
  cursor_json     TEXT CHECK (cursor_json IS NULL OR json_valid(cursor_json)),
  finalized       INTEGER NOT NULL DEFAULT 0 CHECK (finalized IN (0, 1)),
  created_at      INTEGER NOT NULL,
  updated_at      INTEGER NOT NULL,
  PRIMARY KEY (session_id, turn_id)
);
CREATE INDEX IF NOT EXISTS idx_session_turns_updated        ON session_turns(updated_at);
CREATE INDEX IF NOT EXISTS idx_session_turns_session_active ON session_turns(session_id, finalized, created_at DESC);
```

### 2.2 Planned Strictly Additive Migrations (`v4`–`v8`, One Per Schema Milestone)

| Version | Milestone | Additive DDL | Purpose |
| :--- | :--- | :--- | :--- |
| **`v4`** *(Done)* | `M3` | `CREATE TABLE change_log (seq INTEGER PRIMARY KEY AUTOINCREMENT, target_kind TEXT NOT NULL CHECK (target_kind IN ('event','item')), target_id TEXT NOT NULL, scope_id TEXT NOT NULL, op TEXT NOT NULL CHECK (op IN ('upsert','tombstone','purge','quarantine','retire')), updated_at INTEGER NOT NULL);` + `idx_change_log_target(target_id)` | Durable, restartable, deletion-aware mutation cursor for `cz-embed` (and later `cz-sync`), resolving `PRV-14` cleanly. |
| **`v5`** | `M4b` | `ALTER TABLE items ADD COLUMN valid_from INTEGER;` + `ALTER TABLE items ADD COLUMN valid_to INTEGER;` + `CREATE TABLE links (id TEXT PRIMARY KEY, scope_id TEXT NOT NULL REFERENCES scopes(id), src_id TEXT NOT NULL, rel TEXT NOT NULL CHECK (length(rel) BETWEEN 1 AND 64), dst_id TEXT NOT NULL, trust_tier TEXT NOT NULL CHECK (trust_tier IN ('trusted','provisional','tainted')), weight REAL NOT NULL DEFAULT 1.0 CHECK (weight > 0.0 AND weight <= 1000.0), meta_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(meta_json)), created_at INTEGER NOT NULL);` + `idx_links_src(scope_id, src_id, rel)` + `idx_links_dst(scope_id, dst_id, rel)` + `CREATE TABLE item_utility (item_id TEXT PRIMARY KEY REFERENCES items(id) ON DELETE CASCADE, shown_count INTEGER NOT NULL DEFAULT 0 CHECK (shown_count >= 0), cited_count INTEGER NOT NULL DEFAULT 0 CHECK (cited_count >= 0), helped_count INTEGER NOT NULL DEFAULT 0 CHECK (helped_count >= 0), hurt_count INTEGER NOT NULL DEFAULT 0 CHECK (hurt_count >= 0), last_shown_at INTEGER, last_useful_at INTEGER);` | Foundational memory quality & continual-learning storage: Bi-Temporal Validity (`STO-11`, `valid_to > valid_from` & `rel` charset Rust-enforced), Scoped `Links` 1-hop entity/associative graph (`STO-12`, `SRC-08`), and zero-cost `item_utility` outcome counters (`TRC-02b`). |
| **`v6`** | `M4c` | `CREATE TABLE curation_state (scope_id TEXT PRIMARY KEY REFERENCES scopes(id), last_curated_lamport_ts INTEGER NOT NULL DEFAULT 0 CHECK (last_curated_lamport_ts >= 0), last_curated_at INTEGER, last_rem_at INTEGER, surprise_watermark_ts INTEGER NOT NULL DEFAULT 0 CHECK (surprise_watermark_ts >= 0), updated_at INTEGER NOT NULL);` + `CREATE TABLE curation_budget_log (id TEXT PRIMARY KEY, scope_id TEXT NOT NULL REFERENCES scopes(id), tier TEXT NOT NULL CHECK (tier IN ('digest','deep_dream','rem_synthesis','post_mortem')), model_id TEXT NOT NULL, reasoning_effort TEXT, input_tokens INTEGER NOT NULL DEFAULT 0 CHECK (input_tokens >= 0), cached_input_tokens INTEGER NOT NULL DEFAULT 0 CHECK (cached_input_tokens >= 0), output_tokens INTEGER NOT NULL DEFAULT 0 CHECK (output_tokens >= 0), estimated_cost_micros INTEGER NOT NULL DEFAULT 0 CHECK (estimated_cost_micros >= 0), deltas_applied INTEGER NOT NULL DEFAULT 0 CHECK (deltas_applied >= 0), created_at INTEGER NOT NULL);` + `idx_curation_budget_time(created_at DESC)` | Tracks per-scope continual-learning watermarks, REM schedule, per-tier model/reasoning ROI, and enforces configurable per-run/24h dollar safety caps (`CUR-02`..`CUR-04`). |
| **`v7`** | `M5a` | `ALTER TABLE claims ADD COLUMN generation INTEGER NOT NULL DEFAULT 1 CHECK (generation >= 1);` + `CREATE TABLE claim_seq (id INTEGER PRIMARY KEY CHECK (id = 1), next_gen INTEGER NOT NULL CHECK (next_gen >= 1));` | Guarantees strictly increasing lease generations across expiry, release, and reacquisition (`CLM-01`, `RT-38`, resolving `PRV-09/10`). |
| **`v8`** | `M5b` | `ALTER TABLE events ADD COLUMN replica_id TEXT NOT NULL DEFAULT 'local';` + `ALTER TABLE items ADD COLUMN replica_id TEXT NOT NULL DEFAULT 'local';` + `ALTER TABLE tombstones ADD COLUMN replica_id TEXT NOT NULL DEFAULT 'local';` + `ALTER TABLE links ADD COLUMN replica_id TEXT NOT NULL DEFAULT 'local';` + `CREATE TABLE link_change_log (seq INTEGER PRIMARY KEY AUTOINCREMENT, link_id TEXT NOT NULL, scope_id TEXT NOT NULL, op TEXT NOT NULL CHECK (op IN ('upsert','tombstone','purge')), updated_at INTEGER NOT NULL);` + `CREATE TABLE sync_watermarks (replica_id TEXT PRIMARY KEY, last_seq INTEGER NOT NULL CHECK (last_seq >= 0), last_link_seq INTEGER NOT NULL DEFAULT 0 CHECK (last_link_seq >= 0), updated_at INTEGER NOT NULL);` | Multi-device encrypted delta sync causal tie-breaker (`(lamport_ts, replica_id, id)`, `STO-03`, `SYN-01`) + additive link delta cursor (preserving `v4` `change_log` without table rewrite). |

The `3 → 4` migration backfills one `upsert` per existing Event and Item in the migration transaction, Events first and then Items, each in ascending `rowid` order and stamped with the migration's `clock.now_ms()`. Fresh stores start with an empty `change_log`.

### 2.3 Per-Connection Scoped `TEMP` Views (`CON-03`)

Materialized on every read-only `SandboxedReadHandle` before `PRAGMA query_only = ON`. `<nonce>` is a fresh per-connection 128-bit `Entropy`-sourced lowercase hex string (32 chars).

```sql
CREATE TEMP TABLE _ctx_scopes (
  scope_id TEXT PRIMARY KEY,
  depth    INTEGER NOT NULL CHECK (depth >= 0)
);

CREATE TEMP VIEW _cz_ev_<nonce> AS
SELECT e.*, s.depth AS scope_depth
FROM events e
JOIN _ctx_scopes s ON s.scope_id = e.scope_id
LEFT JOIN tombstones t ON t.target_id = e.id
WHERE t.target_id IS NULL
  AND e.trust_tier != 'tainted';

CREATE TEMP VIEW scoped_events AS
SELECT * FROM _cz_ev_<nonce>;

CREATE TEMP VIEW _cz_it_<nonce> AS
SELECT i.*, s.depth AS scope_depth
FROM items i
JOIN _ctx_scopes s ON s.scope_id = i.scope_id
LEFT JOIN tombstones t ON t.target_id = i.id
WHERE t.target_id IS NULL
  AND i.trust_tier != 'tainted'
  AND i.status = 'active'
  AND NOT EXISTS (
    SELECT 1
    FROM items c
    JOIN _ctx_scopes s2 ON s2.scope_id = c.scope_id
    LEFT JOIN tombstones t2 ON t2.target_id = c.id
    WHERE c.id != i.id
      AND c.trust_tier != 'tainted'
      AND (c.status = 'active' OR (c.status = 'retired' AND t2.target_id IS NOT NULL))
      AND s2.depth <= s.depth
      AND (c.trust_tier = 'trusted' OR i.trust_tier != 'trusted')
      AND (c.supersedes_id = i.id OR c.corrects_id = i.id)
  );

CREATE TEMP VIEW scoped_items AS
SELECT * FROM _cz_it_<nonce>;

-- Added in M4b (schema v5): scoped, taint-isolated, endpoint-verified, tombstone-filtered Links view
CREATE TEMP VIEW _cz_lk_<nonce> AS
SELECT l.*, s.depth AS scope_depth
FROM links l
JOIN _ctx_scopes s ON s.scope_id = l.scope_id
LEFT JOIN tombstones tl ON tl.target_id = l.id
LEFT JOIN tombstones ts ON ts.target_id = l.src_id
LEFT JOIN tombstones td ON td.target_id = l.dst_id
WHERE tl.target_id IS NULL
  AND ts.target_id IS NULL
  AND td.target_id IS NULL
  AND l.trust_tier != 'tainted'
  -- Prevent non-tombstoned invisible (quarantined/retired/tainted/out-of-scope) endpoint ID leaks (RT-47)
  AND (
    (l.src_id NOT LIKE 'it_%' AND l.src_id NOT LIKE 'ev_%')
    OR EXISTS (SELECT 1 FROM _cz_it_<nonce> vi WHERE vi.id = l.src_id)
    OR EXISTS (SELECT 1 FROM _cz_ev_<nonce> ve WHERE ve.id = l.src_id)
  )
  AND (
    (l.dst_id NOT LIKE 'it_%' AND l.dst_id NOT LIKE 'ev_%')
    OR EXISTS (SELECT 1 FROM _cz_it_<nonce> vi WHERE vi.id = l.dst_id)
    OR EXISTS (SELECT 1 FROM _cz_ev_<nonce> ve WHERE ve.id = l.dst_id)
  )
  AND NOT EXISTS (
    SELECT 1 FROM links l2
    JOIN _ctx_scopes s2 ON s2.scope_id = l2.scope_id
    LEFT JOIN tombstones tl2 ON tl2.target_id = l2.id
    WHERE l2.id != l.id
      AND tl2.target_id IS NULL
      AND l2.trust_tier != 'tainted'
      AND l2.src_id = l.src_id AND l2.rel = l.rel AND l2.dst_id = l.dst_id
      AND s2.depth < s.depth
      AND (l2.trust_tier = 'trusted' OR l.trust_tier != 'trusted')
  );

CREATE TEMP VIEW scoped_links AS
SELECT * FROM _cz_lk_<nonce>;
```

*Bi-Temporal `as_of` variant (`M4b`, `STO-11`)*: When a read supplies `as_of = Some(ts)`, `_cz_it_<nonce>` restricts rows to `(i.valid_from IS NULL OR i.valid_from <= ts) AND (i.valid_to IS NULL OR ts < i.valid_to)` and splits shadowing in the `NOT EXISTS` subquery into `((c.corrects_id = i.id) OR (c.supersedes_id = i.id AND (c.valid_from IS NULL OR c.valid_from <= ts)))` — so `Correction`s (facts wrong when recorded) ALWAYS shadow regardless of `as_of`, while `Supersession`s whose `valid_from > ts` do not erase historical truth at `ts`. When `as_of = None` (default current truth) and `include_historical = false`, rows with `i.valid_to IS NOT NULL AND i.valid_to <= <now_ms>` are excluded.

---

## 3. Rust Domain Types, Seams & Kernel / Coding Interfaces (`CON-04`..`CON-06`)

### 3.1 Validated Newtypes & Security Wrappers (`CON-04`)

Every validated identifier wraps a private inner value with a fallible constructor (`parse` / `TryFrom`), making illegal states unrepresentable:

```rust
pub struct ScopeId(String);        // 1..=128 ASCII [a-zA-Z0-9:._/-]
pub struct EventId(String);        // "ev_" + 26-char Crockford ULID
pub struct ItemId(String);         // "it_" + 26-char Crockford ULID
pub struct AnchorId(String);       // "an_" + 26-char Crockford ULID (M2)
pub struct LinkId(String);         // "lk_" + 26-char Crockford ULID (M4b)
pub struct TraceId(String);        // "tr_" + 26-char Crockford ULID
pub struct SessionId(String);      // 1..=128 non-control UTF-8; rejects leading/trailing whitespace at ingress
pub struct AuthorId(String);       // 1..=128 non-control UTF-8; rejects leading/trailing whitespace at ingress
pub struct ChannelName(String);    // 1..=64 lowercase [a-z0-9._-]
pub struct ResourceKey(String);    // 1..=256 "<prefix>:<value>", e.g. "file:src/auth/session.ts"
pub struct LamportTs(u64);         // >= 1 for events; 0 only for empty cursor
pub struct EpochMs(i64);           // Unix timestamp in milliseconds
pub struct TokenCount(u32);        // Deterministic estimate: ceil(utf8_bytes / 4)
pub struct Sha256Hex(String);      // Exactly 64 lowercase hex chars
pub struct WorkspaceRoot(String);  // 1..=1024 canonical non-empty path without NUL (OPEN-03)

pub enum TombstoneTarget { Event(EventId), Item(ItemId), Link(LinkId) } // Link added in M4b
pub enum ForgetMode { Hide, Purge }
pub enum TrustTier { Tainted, Provisional, Trusted }
pub enum ItemStatus { Active, Quarantined, Retired }
pub enum AnchorStatus { Current, Drifted, Missing, Unknown }

/// Caller identity sealed against untrusted deserialization (`!Deserialize`, private fields).
/// Bound at process/token edge (`cz-cli`, `cz-mcp`, `memd`) — NEVER from LLM tool arguments.
pub struct RequestContext {
    session_id: Option<SessionId>,
    author_id: AuthorId,
    channel: ChannelName,
    binding: ScopeChainRequest,            // widest allowed chain; requests may only narrow it
    workspace_root: Option<WorkspaceRoot>, // per-request worktree root (OPEN-03)
}

/// Sealed proof token for privileged mutations (pinned=1, any Item on protected=1 scopes,
/// clearing session_taint, approving quarantined items, forget/purge, pruning sessions).
/// Forbidden in `cz-mcp`, `cz-coding` prod, and `memd` (enforced by Makefile + ast-grep).
pub struct HumanApproval { approver: AuthorId, reason: String, _sealed: () }

pub(crate) struct SandboxedReadHandle { /* per-request RO conn + _ctx_scopes + nonce TEMP VIEWs */ }
pub(crate) struct ValidatedEnvelope { /* validated, echo-stripped, redacted, tokenized ingest row */ }
```

### 3.2 The Only Three Internal Seams (`CON-05`, [ADR-0002](../docs/adr/0002-deep-kernel-module-and-real-seams.md))

Each seam has exactly two real adapters: production (`OsClock`, `OsWorkspaceFs`, `OsEntropy`) and deterministic simulation (`SimClock`, `SimWorkspaceFs`, `SimEntropy` in `cz-testkit`):

```rust
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> EpochMs;
    fn monotonic_ms(&self) -> u64;
    fn monotonic_us(&self) -> u64;
    /// `'static` monotonic-ms reader required by `query_sql` progress handlers (`M4a`, `SBX-01`).
    fn monotonic_reader(&self) -> std::sync::Arc<dyn Fn() -> u64 + Send + Sync>;
}

pub trait Entropy: Send + Sync {
    fn fill(&self, buf: &mut [u8]);
}

pub enum ReadOutcome {
    Bytes(Vec<u8>),
    NotFound,
    SecretWithheld,               // .env, *.pem, *.key, credentials, etc.
    TooLarge { size_bytes: u64 }, // > 1 MiB
}

pub struct FileMeta {
    pub exists: bool,
    pub size_bytes: u64,
    pub mtime_ms: EpochMs,
    pub is_secret_path: bool,
}

pub struct WorkspaceSnapshot {
    pub branch: Option<String>,
    pub head_sha: Option<String>,
    pub status_lines: Vec<String>,
    pub last_test_summary: Option<String>,
}

/// Every method takes `root: &WorkspaceRoot` so one `Kernel` / `memd` serves many worktrees.
/// `OsWorkspaceFs` MUST NOT spawn `git` (INV-05): reads `.git/HEAD` (both standard `.git/` dir
/// and linked-worktree `.git` gitdir pointer file in M2) directly from disk.
pub trait WorkspaceFs: Send + Sync {
    fn stat(&self, root: &WorkspaceRoot, rel_path: &str) -> Result<FileMeta, KernelError>;
    fn read_capped(&self, root: &WorkspaceRoot, rel_path: &str, max_bytes: usize) -> Result<ReadOutcome, KernelError>;
    fn workspace_snapshot(&self, root: &WorkspaceRoot) -> Result<Option<WorkspaceSnapshot>, KernelError>;
}
```

`OsWorkspaceFs` path containment (`ANC-02`, `RT-19`): `stat` and `read_capped` apply the lexical path and secret checks, then canonicalize the root and the joined path. A target that resolves outside the canonical root, or whose resolved root-relative path matches a secret pattern, is withheld without being opened (`FileMeta { exists: false, is_secret_path: true, .. }` / `ReadOutcome::SecretWithheld`). Only regular files are opened; any other file type (directory, FIFO, device) reads as `ReadOutcome::NotFound` and stats as `exists: false`.

### 3.3 Deep `cz-core` Kernel & Layer 2 `cz-coding` Interfaces (`CON-06`)

```rust
// ============================================================================
// Layer 1: Embedded Memory Kernel (`crates/cz-core`)
// ============================================================================
pub struct Kernel<C: Clock, F: WorkspaceFs, E: Entropy> { /* private SQLite WAL + config + seams */ }

impl<C: Clock, F: WorkspaceFs, E: Entropy> Kernel<C, F, E> {
    // Lifecycle & seams (M0)
    pub fn open(config: KernelConfig, clock: C, fs: F, entropy: E) -> Result<Self, KernelError>;
    pub fn config(&self) -> &KernelConfig;
    pub fn clock(&self) -> &C;
    pub fn fs(&self) -> &F;
    pub fn entropy(&self) -> &E;

    // Scopes (M0; M4c adds list_child_scopes for repo-level cross-worktree promotion discovery)
    pub fn resolve_scope_chain(&self, ctx: &RequestContext, scope_chain: &ScopeChainRequest) -> Result<Vec<ScopeId>, KernelError>; // M3
    pub fn ensure_scope(&self, req: EnsureScopeRequest) -> Result<ScopeRecord, KernelError>;
    pub fn list_child_scopes(&self, ctx: &RequestContext, parent_scope: &ScopeId) -> Result<Vec<ScopeRecord>, KernelError>; // M4c (CUR-05)
    pub fn scope_stats(&self, ctx: &RequestContext, scope_chain: &ScopeChainRequest) -> Result<ScopeStatsReport, KernelError>;
    pub fn gc_ephemeral_scopes(&self, older_than_ms: EpochMs) -> Result<GcReport, KernelError>;

    // Lossless L2 Events & Durable Session State (M0)
    pub fn ingest(&self, reqs: Vec<IngestRequest>) -> Result<Vec<IngestReceipt>, KernelError>;
    pub fn ingest_session_event(&self, req: IngestRequest, previous_ref: Option<&str>) -> Result<IngestReceipt, KernelError>;
    pub fn mark_session_tainted(&self, session_id: &SessionId, scope_id: &ScopeId, author_id: &AuthorId, reason: &str) -> Result<SessionState, KernelError>;
    pub fn clear_session_taint(&self, session_id: &SessionId, approval: HumanApproval) -> Result<SessionState, KernelError>;
    pub fn prune_sessions(&self, older_than_ms: EpochMs, include_tainted: bool, approval: HumanApproval) -> Result<PruneReport, KernelError>;
    pub fn record_watched_resources(&self, session_id: &SessionId, scope_id: &ScopeId, author_id: &AuthorId, resources: &[ResourceKey]) -> Result<SessionState, KernelError>;
    pub fn get_turn(&self, session_id: &SessionId, turn_id: Option<&str>) -> Result<Option<SessionTurn>, KernelError>;
    pub fn finalize_turn(&self, req: FinalizeTurnRequest) -> Result<FinalizeTurnReceipt, KernelError>;

    // Curated L0/L1 Items, Governance & Erasure (M0; M2 adds atomic multi-Anchor persistence)
    pub fn save_item(&self, req: SaveItemRequest) -> Result<SaveItemReceipt, KernelError>;
    pub fn list_items(&self, req: ListItemsRequest) -> Result<ItemPage, KernelError>;
    pub fn list_quarantined(&self, req: InboxRequest) -> Result<Vec<ItemRecord>, KernelError>;
    pub fn approve_item(&self, item_id: &ItemId, pin: bool, approval: HumanApproval) -> Result<ItemRecord, KernelError>;
    pub fn quarantine_item(&self, item_id: &ItemId, reason: &str) -> Result<QuarantineReport, KernelError>;
    pub fn inspect_forget_target(&self, target: &TombstoneTarget) -> Result<ForgetTargetPreview, KernelError>;
    pub fn forget(&self, target: TombstoneTarget, mode: ForgetMode, reason: &str, approval: HumanApproval) -> Result<TombstoneRecord, KernelError>;

    // Scoped Retrieval, Bounded Reads, Sandboxed SQL & Atomic Recall Commits
    // (M0; M3 adds external_candidates RRF; M4a adds query_sql + temporal/adaptive SearchRequest; M4b adds as_of, 1-hop links, RecallReranker & salience)
    pub fn search(&self, req: SearchRequest) -> Result<SearchResponse, KernelError>;
    pub fn search_with_reranker(&self, req: SearchRequest, reranker: Option<&dyn RecallReranker>) -> Result<SearchResponse, KernelError>; // M4b
    pub fn query_sql(&self, req: QuerySqlRequest) -> Result<QuerySqlResponse, KernelError>; // M4a (VS-06)
    pub fn slice_events(&self, req: SliceRequest) -> Result<SliceResponse, KernelError>;
    pub fn list_events(&self, req: ListEventsRequest) -> Result<EventPage, KernelError>;
    pub fn get_events(&self, req: GetEventsRequest) -> Result<Vec<EventRecord>, KernelError>;
    pub fn retrieve_recall_candidates(&self, req: RecallCandidatesRequest) -> Result<RecallCandidatesResponse, KernelError>;
    pub fn inspect_zone1_state(&self, ctx: &RequestContext, scope_chain: &ScopeChainRequest) -> Result<Zone1Status, KernelError>;
    pub fn citation_counts_for_items(&self, ctx: &RequestContext, scope_chain: &ScopeChainRequest, item_ids: &[ItemId], since_ms: EpochMs) -> Result<BTreeMap<ItemId, usize>, KernelError>;
    pub fn commit_zone1(&self, req: CommitZone1Request) -> Result<(), KernelError>;
    pub fn commit_recall(&self, req: CommitRecallRequest) -> Result<CommitRecallReceipt, KernelError>;

    // Anchors Storage Ops (M2 — used by cz-coding::anchors over v3 `anchors` + `anchor_cache`)
    pub fn list_anchors_for_items(&self, ctx: &RequestContext, scope_chain: &ScopeChainRequest, item_ids: &[ItemId]) -> Result<BTreeMap<ItemId, Vec<AnchorRecord>>, KernelError>;
    pub fn read_anchor_cache(&self, ctx: &RequestContext, scope_chain: &ScopeChainRequest, anchor_ids: &[AnchorId], root: &WorkspaceRoot) -> Result<BTreeMap<AnchorId, AnchorCacheEntry>, KernelError>;
    pub fn upsert_anchor_cache(&self, entries: &[AnchorCacheWrite]) -> Result<(), KernelError>;

    // Durable Change Log (M3 — schema v4, powers cz-embed and M5b sync)
    pub fn read_change_log(&self, after_seq: u64, limit: usize) -> Result<Vec<ChangeLogEntry>, KernelError>;
    pub fn latest_change_seq(&self) -> Result<u64, KernelError>;
    pub fn read_untainted_index_records(&self, ids: &[String]) -> Result<Vec<IndexableRecord>, KernelError>;

    // Scoped Links & Item Utility Telemetry (M4b — schema v5)
    pub fn upsert_links(&self, req: UpsertLinksRequest) -> Result<Vec<LinkRecord>, KernelError>;
    pub fn list_links(&self, req: ListLinksRequest) -> Result<Vec<LinkRecord>, KernelError>;
    pub fn get_item_utility(&self, ctx: &RequestContext, scope_chain: &ScopeChainRequest, item_ids: &[ItemId]) -> Result<BTreeMap<ItemId, ItemUtility>, KernelError>;

    // Continual Learning Curation State & Cost Ledger (M4c — schema v6)
    pub fn read_curation_state(&self, scope_id: &ScopeId) -> Result<Option<CurationState>, KernelError>;
    pub fn record_curation_run(&self, req: RecordCurationRunRequest) -> Result<CurationBudgetSummary, KernelError>;
    pub fn curation_spend_since(&self, since_ms: EpochMs) -> Result<CurationBudgetSummary, KernelError>;

    // Claims & Watchlist Storage Ops (M5a — schema v7 `claims.generation` + `event_resources`)
    pub fn claim_resource(&self, req: KernelClaimRequest) -> Result<KernelClaimResult, KernelError>;
    pub fn list_active_claims(&self, ctx: &RequestContext, scope_chain: &ScopeChainRequest, resources: Option<&[ResourceKey]>) -> Result<Vec<ClaimRecord>, KernelError>;
    pub fn release_claim(&self, ctx: &RequestContext, scope_id: &ScopeId, resource: &ResourceKey, expected_generation: u64) -> Result<bool, KernelError>;
    pub fn query_watched_peer_events(&self, req: WatchedPeerEventsRequest) -> Result<WatchedPeerEventsPage, KernelError>;

    // Observability & Diagnostics (M0; M2 adds record_resume_trace / record_verify_trace via record_op_trace)
    pub fn record_op_trace(&self, req: RecordOpTraceRequest) -> Result<TraceId, KernelError>;
    pub fn list_traces(&self, limit: usize, scope_id: Option<&ScopeId>) -> Result<Vec<TraceRecord>, KernelError>;
    pub fn list_traces_filtered(&self, limit: usize, scope_id: Option<&ScopeId>, op_kind: Option<TraceOpKind>) -> Result<Vec<TraceRecord>, KernelError>;
    pub fn get_trace(&self, trace_id: &TraceId) -> Result<TraceRecord, KernelError>;
    pub fn trace_stats(&self, last_n: usize, scope_id: Option<&ScopeId>, op_kind: Option<TraceOpKind>) -> Result<TraceStats, KernelError>;
    pub fn record_turn_outcome(&self, trace_id: &TraceId, assistant_text: &str) -> Result<TurnOutcomeReceipt, KernelError>;
    pub fn update_trace_model_if_unknown(&self, trace_id: &TraceId, model_id: &str) -> Result<bool, KernelError>;
    pub fn record_feedback(&self, trace_id: &TraceId, feedback: TraceFeedback) -> Result<FeedbackReceipt, KernelError>;
    pub fn diff(&self, ctx: &RequestContext, scope_chain: &ScopeChainRequest, since_ms: EpochMs) -> Result<DiffReport, KernelError>;
    pub fn doctor(&self) -> Result<DoctorReport, KernelError>;

    // Encrypted Delta Sync Helpers (M5b — schema v8)
    pub fn export_sync_delta(&self, after_seq: u64, limit: usize) -> Result<SyncDeltaBatch, KernelError>;
    pub fn apply_sync_delta(&self, batch: SyncDeltaBatch) -> Result<SyncApplyReport, KernelError>;
}

// ============================================================================
// Layer 2: Flagship Coding Vertical (`crates/cz-coding` — ZERO `rusqlite`!)
// ============================================================================
pub struct CodingHarness<'a, C: Clock, F: WorkspaceFs, E: Entropy> { /* &Kernel + GatePolicy */ }

impl<'a, C: Clock, F: WorkspaceFs, E: Entropy> CodingHarness<'a, C, F, E> {
    pub fn new(kernel: &'a Kernel<C, F, E>, gate_policy: GatePolicy) -> Result<Self, KernelError>;
    pub fn with_default_policy(kernel: &'a Kernel<C, F, E>) -> Result<Self, KernelError>;

    // M0 (Shipped)
    pub fn compile_zone1(&self, req: Zone1Request) -> Result<Zone1Packet, KernelError>;
    pub fn run_gate(&self, req: GateRequest) -> Result<GateResponse, KernelError>;
    pub fn replay_traces(&self, req: ReplayRequest) -> Result<ReplayReport, KernelError>;

    // M2 (Live Anchors & Cross-Model Resume; M4a adds temporal/adaptive search; M4b adds RecallReranker seam & semantic save hints)
    pub fn search(&self, req: SearchRequest) -> Result<SearchResponse, KernelError>;
    pub fn search_with_reranker(&self, req: SearchRequest, reranker: Option<&dyn RecallReranker>) -> Result<SearchResponse, KernelError>; // M4b
    pub fn fingerprint_anchors(&self, ctx: &RequestContext, anchors: Vec<AnchorInput>) -> Result<Vec<AnchorInput>, KernelError>;
    pub fn verify_items(&self, req: VerifyRequest) -> Result<VerifyResponse, KernelError>;
    pub fn resume(&self, req: ResumeRequest) -> Result<ResumeResponse, KernelError>;

    // M4c (Opt-In 3-Tier SOTA Reasoning Dreaming & Continual Learning Engine — pure Rust, zero HTTP/LLM/embedding deps)
    pub fn detect_session_surprise(&self, req: SurpriseCheckRequest) -> Result<SurpriseReport, KernelError>;
    pub fn prepare_curation_batch(&self, req: CurationBatchRequest) -> Result<CurationBatch, KernelError>;
    pub fn prepare_rem_synthesis_batch(&self, req: RemSynthesisRequest) -> Result<CurationBatch, KernelError>;
    pub fn apply_curation_deltas(&self, req: ApplyCurationRequest) -> Result<CurationReport, KernelError>;

    // M5a (Advisory Claims & 4-Layer Watchlist)
    pub fn claim_resource(&self, req: ClaimRequest) -> Result<ClaimResponse, KernelError>;
    pub fn list_active_claims(&self, ctx: &RequestContext, scope_chain: &ScopeChainRequest) -> Result<Vec<ClaimRecord>, KernelError>;
}
```

### 3.4 Key Behavioral Contracts on `Kernel` (`CON-06a`)

- **Scope chain resolution (`M3`)**: `resolve_scope_chain(ctx, scope_chain)` runs the same chain resolver and narrowing check as every scoped read against `ctx.binding()` (a widening, foreign, or nonexistent chain → `ERR_PRIVILEGE_VIOLATION`) and returns the resolved Scope IDs in depth order (`0` = primary, then its ancestors, then each extra root and its not-yet-seen ancestors), exactly the chain `search` / `retrieve_recall_candidates` scope to. It opens one `SBX-01` read-only connection and materializes no `_ctx_scopes` / TEMP VIEWs, so sidecars can call it inside their query budget (`SRC-05`).
- **Ordering & Concurrency**: Every write runs inside one atomic `BEGIN IMMEDIATE` WAL transaction. Event inserts assign strictly increasing `lamport_ts`. Mutations listed in the Durable Change Log contract append entries inside that same transaction. Every read runs inside a per-request `SandboxedReadHandle` (`SBX-05`) so readers never block writers and writers never block readers. Multi-statement reads (`get_events`, `list_items`, `scope_stats`, `citation_counts_for_items`, `read_untainted_index_records`) execute inside one deferred read transaction.
- **Durable Change Log (`M3`, `STO-10`, `SRC-05`)**:
  - `cz-core` exports `ChangeTargetKind { Event, Item }` and `ChangeOp { Upsert, Tombstone, Purge, Quarantine, Retire }` as snake-case serde enums. `ChangeLogEntry { seq: u64, target_kind: ChangeTargetKind, target_id: String, scope_id: ScopeId, op: ChangeOp, updated_at: EpochMs }` carries cursor metadata. `IndexableRecord { id: String, target_kind: ChangeTargetKind, scope_id: ScopeId, kind: String, text: String, updated_at: EpochMs }` carries the stored kind and whole-record text. All four types implement `Serialize`, `Deserialize`, `Clone`, `Debug`, and `PartialEq`.
  - `read_change_log(after_seq, limit)` reads metadata only on a read-only connection, with `seq > after_seq` in ascending sequence order. `limit` outside `1..=500` returns `ERR_INVALID_INPUT`. An undecodable stored `target_kind`, `op`, or `scope_id` returns `KernelError::Storage`.
  - `latest_change_seq()` returns `MAX(change_log.seq)`, or `0` for an empty log, on a read-only connection (metadata only, Scope-agnostic like the other sidecar reads); a sidecar compares it with its watermark to detect pending changes without paging `read_change_log`.
  - `read_untainted_index_records(ids)` accepts up to 500 input IDs and reads chunks of at most 60 IDs and at most 60 bind parameters under the SQLite variable cap of 64, in one deferred read transaction. It returns deduplicated input order and omits malformed, nonexistent, tainted, tombstoned, and inactive records identically. Text is stored `title + "\n" + body + "\n" + tags` for active Items and `title + "\n" + body + "\n" + entities` for Events. Event `raw` is excluded. The timestamp is Item `updated_at` or Event `event_time`. The two sidecar reads are Scope-agnostic. Query-time candidate revalidation through the active `SandboxedReadHandle` enforces Scope Binding, visibility, and CoW shadowing (`SRC-05`).
  - Append only the following entries, with `updated_at = clock.now_ms()` for the transaction and deterministic ordering within that transaction:

    | Mutation | Target kind and operation |
    | :--- | :--- |
    | Event insert, including Session Events and kernel-generated audits | Event `upsert` per inserted Event. Deduplication adds no row. |
    | `save_item` | Item `upsert` for the new Item, including saves into Quarantine. Other Items that change status during the save emit `retire` or `quarantine` as applicable. |
    | `approve_item` | Item `upsert` followed by the audit Event's `upsert`. |
    | `quarantine_item` | Item `quarantine` for the target, then Item `retire` for echo copies that retire, then Item `quarantine` for dependents that newly enter Quarantine. |
    | Other Item retirement | Item `retire` if the transition has no Tombstone or Purge entry. |
    | `forget` with `Hide` | Event or Item `tombstone` only when the Tombstone is new. |
    | `forget` with `Purge` | Event or Item `purge` even if already hidden, followed by `upsert` if the audit Event was newly inserted. |
    | `gc_ephemeral_scopes` | Event or Item `tombstone` per new Tombstone, ordered by Scope, then Events before Items, then target ID. |
- **Policy Configuration Seams (`PRV-07`)**: `KernelConfig` carries neutral defaults (`scoring_profile: ScoringProfile` with zero kind bonuses, `mmr_lambda = 0.70`, `min_semantic_similarity = 0.55`, `use_scope_local_idf = true` by default — see `SRC-06`; `echo_markers: Vec<EchoMarker>` empty by default). `cz-coding` supplies `coding_scoring_profile()` (also `use_scope_local_idf = true`) and `coding_echo_markers()` via `apply_coding_policy`.
- **Bounded Scoped Reads (`PRV-06`, `RT-41`)**:
  - `list_events`: `(lamport_ts DESC, id DESC)`, exclusive `EventCursor`, optional `kinds <= 16` and `primary_scope_only` (only Events stored in `scope_chain.primary`) both applied before `LIMIT`, `limit` in `1..=100`.
  - `get_events`: `<= 128` IDs, chunked `<= 60` bind params per batch under `SQLITE_LIMIT_VARIABLE_NUMBER = 64`, validates narrowing even when empty, preserves deduplicated input order, omits invisible and nonexistent IDs identically.
  - `list_items`: `(scope_depth ASC, updated_at DESC, id ASC)`, exclusive `ItemCursor`, `limit` in `1..=500`, filters internal `ev_`/`it_` `source_ids` by caller visibility while preserving external refs.
  - `scope_stats`: counts visible Events and Items per Scope in depth order + `scope_chain_hash`; tokenizes nonempty Item tags (falling back to oldest 200 visible Events with entities, `ORDER BY id ASC LIMIT 200`, up to 5 tokens/Event), top 5 by `(count DESC, token ASC)`.
  - `citation_counts_for_items`: counts only `Traces` whose `scope_id` lies in the caller's resolved `Scope Chain`.
- **Item Author**: On every save, `save_item` sets `meta.author_id` from `req.ctx.author_id()`, replacing any caller-supplied value before checking the stored metadata size. *Known limitation*: Items saved before `M2` may carry a caller-supplied `meta.author_id`; nothing marks which values the kernel stamped, so `resume` (and every other reader) cannot tell the two apart.
- **Anchors Storage Ops (`M2`, `ANC-01`..`ANC-04`, `RT-37`)**:
  - Public types exported from `cz-core`: `AnchorId`, `AnchorRecord { id: AnchorId, item_id: ItemId, verifier: String, ref_json: Value, fingerprint: Option<Sha256Hex>, created_at: EpochMs }`, `AnchorCacheEntry { anchor_id: AnchorId, workspace_root: WorkspaceRoot, status: AnchorStatus, cached_mtime_ms: Option<EpochMs>, cached_size: Option<u64>, shifted_ref_json: Option<Value>, checked_at: EpochMs }`, and `AnchorCacheWrite` (same fields as `AnchorCacheEntry`).
  - `save_item` validates all `anchors` atomically before/within one `BEGIN IMMEDIATE` transaction: `<= 16` anchors per Item, `verifier` `1..=64` ASCII `[a-z0-9_]`, `ref_json` is a JSON object (`<= 127` nesting levels, serialized `<= 4 KiB`), `fingerprint: Option<Sha256Hex>`. Multiple anchors targeting the same file are permitted; any violation returns `ERR_INVALID_INPUT` and writes nothing; any DB failure rolls back the Item, anchors, and save trace together.
  - `list_anchors_for_items`: accepts `<= 500` `ItemId`s (chunked `<= 60` bind params under `SQLITE_LIMIT_VARIABLE_NUMBER = 64`), validates `scope_chain` narrowing against `ctx.binding()` even when empty, joins `scoped_items` in a single `read_snapshot` (every visible Item maps to its anchors, an empty list when unanchored; invisible/nonexistent IDs omitted identically), and orders each Item's anchors by `(created_at ASC, id ASC)`.
  - `read_anchor_cache`: accepts `<= 1,000` `AnchorId`s (chunked `<= 60` bind params in a single `read_snapshot`) keyed by `root: &WorkspaceRoot`. Validates `scope_chain` narrowing against `ctx.binding()` even when empty and joins `anchor_cache → anchors → scoped_items` on the scoped `SandboxedReadHandle`, so rows of Items invisible to the caller (quarantined, tombstoned, shadowed, out-of-scope) are omitted identically to nonexistent IDs (`INV-04`).
  - `upsert_anchor_cache`: accepts `<= 1,000` `AnchorCacheWrite`s (validating `shifted_ref_json` as a JSON object `<= 4 KiB` / depth `<= 127` and `cached_size <= i64::MAX`), runs in one `BEGIN IMMEDIATE` transaction under the same RAII `busy_timeout = min(25, config.busy_timeout_ms)` as `commit_recall` (returning `ERR_BUSY` rather than waiting the full configured timeout), and silently skips entries whose `anchor_id` no longer exists (e.g., purged concurrently).
- **Anchors Verification & Fingerprinting (`cz-coding`, `M2`, `ANC-01`..`ANC-04`, `RT-19`)**:
  - Public types exported from `cz-coding` (all response types `Serialize`/`Deserialize` for the MCP wire):
    - `VerifyRequest { ctx: RequestContext, scope_chain: ScopeChainRequest, item_ids: Vec<ItemId> }` (`1..=50` raw entries else `ERR_INVALID_INPUT`; `scope_chain` narrowing enforced by `Kernel`).
    - `VerifyResponse { results: Vec<ItemVerificationResult>, elapsed_ms: f64, trace_id: TraceId }` (deduplicated request order; invisible and nonexistent IDs omitted identically with zero existence oracle; records a `TraceOpKind::Verify` trace via `Kernel::record_op_trace`).
    - `ItemVerificationResult { item_id: ItemId, status: Option<AnchorStatus>, anchors: Vec<AnchorVerification> }` (`status == None` and `anchors == []` for visible unanchored Items with `0` FS calls; otherwise worst-wins `Missing > Drifted > Unknown > Current`, never mutating `items.status`).
    - `AnchorVerification { anchor_id: AnchorId, verifier: String, status: AnchorStatus, shifted_to: Option<Value> }`.
  - `CodingHarness::fingerprint_anchors(&self, ctx: &RequestContext, anchors: Vec<AnchorInput>) -> Result<Vec<AnchorInput>, KernelError>`: rejects more than 16 Anchors before filesystem access. For `code_span` and `markdown_section` inputs with `fingerprint == None` and a bound `ctx.workspace_root()`, reads through `kernel.fs()` under `ANC-02` guardrails and populates `fingerprint` (plus `"rolling"` on `code_span`); caller-supplied fingerprints are preserved untouched and un-fingerprintable inputs are returned unchanged (verifying as `Unknown`).
  - **Normalization & Rolling Hash (`ANC-03`)**:
    - UTF-8 file text is split into lines with `str::lines()` (stripping `\r\n` and `\n` line terminators, without a phantom trailing empty line after a final newline). Non-UTF-8 files resolve to `Unknown`.
    - `code_span`: `ref_json = {"path": string, "start_line": int >= 1, "end_line": int >= start_line, "rolling"?: string}` (1-based inclusive). Fingerprint = lowercase 64-char SHA-256 hex of `lines[(start_line - 1)..end_line].join("\n")` UTF-8 bytes. Optional `"rolling"` is a 16-char lowercase hex `u64` polynomial rolling hash over per-line 64-bit FNV-1a hashes (`offset = 0xcbf29ce484222325`, `prime = 0x00000100000001b3`) using base `B = 0x9e3779b97f4a7c15` modulo `2^64` (`R = sum_{j=0..k-1} h_j * B^(k-1-j) mod 2^64`). When `"rolling"` is absent, relocation is skipped (span-only check); when present and malformed, resolves to `Unknown`. Relocation scans at most the first `5,000` lines, collects rolling-hash hits in one pass, then confirms them with full SHA-256 nearest-first (distance from the original `start_line`, tie → lower line) and stops at the first confirmed match (so repeated spans cost one confirmation, not one per hit), and emits `shifted_to = {"path", "start_line", "end_line"}`.
    - `markdown_section`: `ref_json = {"path": string, "heading": string}` where `heading.trim()` is an ATX heading (`1..=6` `#` + ASCII space/tab + non-empty title). Matches the first line whose `trim()` equals `heading.trim()`; body = following lines until the next ATX heading of level `<= heading_level` or EOF. Lines inside fenced code blocks (opened by a line whose `trim_start()` begins with `>= 3` backticks or tildes; closed by a line of only that character with a run at least as long) are never matched as the heading nor end the section, at fingerprint and verification time alike; fingerprint = lowercase 64-char SHA-256 hex of `body_lines.join("\n")` UTF-8 bytes.
    - Racy-clean fast path (`ANC-03`): trusts cached `status == Current` when `cached_mtime_ms == meta.mtime_ms && cached_size == meta.size_bytes && entry.checked_at - cached_mtime_ms >= 2000` (`0` reads). Cache deltas are persisted in one `Kernel::upsert_anchor_cache` call per verification pass when `ctx.workspace_root()` is bound. Persistence is best-effort: `cz-coding` skips the write on `ERR_BUSY` (verification results are unaffected), so cache writes never defeat the Gate's bounded `Busy` fallback.
  - **Gate, Zone 1 & Search Anchor Integration (`M2`, `SRC-03`, `GAT-02`, `GAT-03`, `ZON-01`, `ZON-02`, `ANC-01`)**:
    - **Capped verification (`INV-02`, `ENG-04`)**: one `cz-coding` helper serves Gate, Zone 1, Search (and is exposed for Resume). It lists anchors for every candidate Item / Pin via `Kernel::list_anchors_for_items` (DB only, no FS), then FS-verifies at most `MAX_VERIFIED_ANCHORED_ITEMS = 12` **anchored** Items in rank/render order; unanchored Items never consume the budget and incur `0` FS calls. Any anchored Item past the budget is **excluded** from output, never emitted unverified. Without a bound `ctx.workspace_root()` every anchored Item resolves `Unknown` with `0` FS calls, so none is excluded. One `anchor_mult` table is parameterized by the caller's `Missing` policy (Gate: drop at `0.00`; Search: `0.25`).
    - `CodingHarness::run_gate`: applies capped verification to `HitSource::Item` candidates in pre-anchor rank order (`0` FS calls on unanchored items or Events). Applies `anchor_mult` (`unanchored`/`Current = 1.00`, `Unknown = 0.90`, `Drifted = 0.55`, `Missing = 0.00` dropped before ranking, fire-rule evaluation, and trace persistence), re-ranks by `(score DESC, scope_depth ASC, id ASC)`, and truncates to `<= 10` candidates for `candidates_json` so offline `replay_traces` reproduces decisions without FS access. Anchored card labels format as `[RECALL · <id> · CURRENT]`, `[RECALL · <id> · DRIFTED — re-check before trusting]`, and `[RECALL · <id> · UNKNOWN]`; unanchored items keep `[RECALL · <id>]`.
    - `CodingHarness::compile_zone1`: applies capped verification to pins in render order on both warm rendered-pin re-verification (`ZON-02` condition 2) and full recompilation (`ZON-01`), reusing warm verdicts within one compile; unanchored pins incur `0` FS calls. A rendered anchored pin left unverified forces recompilation; anchored pins past the budget are excluded from `## Hard Invariants` and `pinned_ids` and listed in `overflow_warning.omitted_pinned_ids`. Any `Missing` pin is excluded from `## Hard Invariants` and `pinned_ids`, sets `critical_invalidation = true`, and appends one `[INVALIDATED PIN] <ids> — anchored evidence missing; re-verify before relying on it` line within the `<= 800`-token cap.
    - `CodingHarness::search(&self, req: SearchRequest) -> Result<SearchResponse, KernelError>`: delegates to `Kernel::search` and, when `req.verify_anchors` is `true`, applies capped verification to `HitSource::Item` hits in rank order (excluding anchored hits past the budget), applying `anchor_mult` (`Current = 1.00`, `Unknown = 0.90`, `Drifted = 0.55`, `Missing = 0.25` with `stale_badge = Some("[STALE · MISSING]")`), setting `anchor_mult`/`anchor_status`, and re-sorting by `(score DESC, scope_depth ASC, id ASC)` only when any score changed (otherwise the kernel's MMR order is preserved). `verify_anchors = false`, Events, and unanchored items incur `0` FS calls. The `Search` trace written by `Kernel::search` records pre-anchor scores.
- **Cross-Model Resume (`cz-coding`, `M2`, `RES-01`..`RES-04`)**:
  - Public types exported from `cz-coding` (all response types `Serialize`/`Deserialize` for the MCP/CLI wire):
    - `ResumeRequest { ctx: RequestContext, scope_chain: ScopeChainRequest, workspace_snapshot: Option<WorkspaceSnapshot> }`.
    - `WorkspaceSource` (`Reported` | `Live`, `#[serde(rename_all = "snake_case")]`) recording whether `workspace` came from the caller (`[WORKSPACE (reported)]`) or `kernel.fs().workspace_snapshot(root)` (`[WORKSPACE (live)]`).
    - `ItemSummary { id: ItemId, kind: String, title: String, body: String, author_id: Option<AuthorId>, updated_at: EpochMs, anchor_status: Option<AnchorStatus> }` (`author_id` read only from `ItemRecord.meta["author_id"]`, or `None` if absent or invalid on an older Item; `body` reflects any `RES-02` truncation or `Missing`-anchor withholding).
    - `EventPointer { event_id: EventId, kind: String, title: String, author_id: AuthorId, event_time: EpochMs, prompt_only: bool }`.
    - `ResumeResponse { packet_xml: String, token_count: TokenCount, checkpoint: Option<ItemSummary>, anti_patterns: Vec<ItemSummary>, workspace: Option<WorkspaceSnapshot>, workspace_source: Option<WorkspaceSource>, l2_pointers: Vec<EventPointer>, trace_id: TraceId }` (`active_claims: Vec<ClaimRecord>` arrives in `M5a`).
  - `CodingHarness::resume(&self, req: ResumeRequest) -> Result<ResumeResponse, KernelError>`:
    - Selects the latest visible `kind = "checkpoint"` Item strictly in `scope_chain.primary` (never substituting an ancestor/sibling checkpoint); verifies anchors for up to `12` total Items (checkpoint + `anti_pattern`/`warning` pool across `scope_chain`) in one `list_anchors_for_items` + `verify_freshness` pass.
    - Withholds `Missing`-anchored checkpoint body/instructions (`anchor_status = Some(Missing)`) and labels `Drifted`/`Unknown`. When no primary-scope checkpoint exists, sets `checkpoint = None` and surfaces the latest eligible primary-scope Event (`diff`/`file_change`/`outcome`/`turn`) labeled as an unverified last recorded turn, or states explicit absence if neither exists.
    - Uses caller-supplied `workspace_snapshot` (`Reported`) without calling `kernel.fs().workspace_snapshot`; otherwise calls `kernel.fs().workspace_snapshot(root)` (`Live`) only when `ctx.workspace_root()` is bound (`0` FS calls when unbound). Absent `status_lines` or `last_test_summary` render as `unknown`, never clean/passed.
    - Excludes `Missing`-anchored anti-patterns/warnings and duplicates already in the checkpoint body; rechecks checkpoint `source_ids` via `get_events` plus up to `3` recent primary-scope Events (`diff`/`file_change`/`outcome`/`turn`) via one `list_events` with `primary_scope_only = true` (so parent-scope volume never hides the last recorded turn), deduplicated and labeling prompt-only events (`meta.capture == "prompt_only"` or `meta.prompt_only == true`).
    - Enforces `token_count <= 650` as an always-on `ENG-04` runtime invariant (`verify_invariant!`), packing strictly in `RES-02` priority order and truncating checkpoint/last-turn body with `"...[cut by kernel]"` only when the body text itself is `> 320` tokens (indentation and other formatting overhead count against the `650` packet cap, not this threshold). Records a `TraceOpKind::Resume` trace via `Kernel::record_op_trace`.
- **Vertical Operation Traces (`M2`, `TRC-01`, `ADR-0007`)**:
  - `record_op_trace(RecordOpTraceRequest { ctx, scope_chain, latency_ms, model_id, payload }) -> Result<TraceId, KernelError>` records a `resume` trace for `OpTracePayload::Resume(ResumeTracePayload { checkpoint_id, emitted_ids, token_count, has_workspace_snapshot })` or a `verify` trace for `OpTracePayload::Verify(VerifyTracePayload { item_ids, statuses })`; the trace `op_kind` is derived from the payload, so other op kinds are unrepresentable. The trace's `scope_id` is `scope_chain.primary`. Negative/non-finite `latency_ms` or a Resume `emitted_ids` entry that is not an `EventId`/`ItemId` fails with `ERR_INVALID_INPUT`; a `scope_chain` that does not narrow `ctx.binding()` fails with `ERR_PRIVILEGE_VIOLATION`.
  - Inside `BEGIN IMMEDIATE`, every Resume `emitted_ids` entry and `checkpoint_id` is revalidated against the resolved `scope_chain` with the **same SQL generator** as `sandbox.rs` (Tombstones, Trust Tier, status, CoW shadowing); any no-longer-visible ID rolls back and returns `ERR_CONFLICT` (never silently filtered). `CodingHarness::resume` handles `ERR_CONFLICT` like the Gate: it drops the compiled packet and recompiles from fresh reads, at most 4 attempts total, then propagates `ERR_CONFLICT`. Verify payloads strip concurrently tombstoned IDs before insertion, and `ForgetMode::Purge` scrubs purged IDs from stored `ResumeTracePayload` and `VerifyTracePayload` JSON alongside `emitted_ids_json` and `cited_ids_json`.
- **Atomic Recall & Zone 1 Commit (`PRV-04`, `RT-36`, `RT-39`, `RT-40`)**:
  - `commit_recall` validates finite floats, `emitted_ids ⊆ candidates`, `gate_fired == !emitted_ids.is_empty()`, and `candidates_json <= 992 KiB` before acquiring the writer lock.
  - Under one `BEGIN IMMEDIATE` (with RAII `PRAGMA busy_timeout = min(25, config.busy_timeout_ms)`), revalidates visibility of every candidate, rendered Pin (`pinned = 1`), and referenced `source_id` using the **same SQL generator** as `sandbox.rs`. Any invalid ID rolls back and returns `ERR_CONFLICT`.
  - `cz-coding` handles `ERR_CONFLICT` by dropping the rejected snapshot and replanning from fresh reads up to 3 retries (4 attempts total). On `Busy`, renders the current attempt's unrejected snapshot with `trace_id: None, turn_id: None`.
  - `M5a` extends `commit_recall` with optional `watch_cursor_advance: Option<LamportTs>` so Watchlist cursor updates commit atomically with the Gate Trace and `session_turns` (`WCH-02`).
- **Temporal & Query-Adaptive Search + Read-Only SQL (`M4a` Done, `SRC-07`, `SBX-02..04`)**:
  - `SearchRequest` supports optional `since: Option<EpochMs>`, `until: Option<EpochMs>` (inclusive, pushed into every lexical and external SQL site before `LIMIT`, wrapped in `SandboxedReadHandle::read_snapshot`; `N_local`/`df_local` remain window-free), `sort_by: SearchSortOrder` (`Relevance` default | `Chronological`), and `mmr_mode: MmrMode` (`Auto` default | `On` | `Off`, where `Auto` disables Jaccard diversity penalty on chronological or aggregation-style queries so list/count matches are not dropped). For `since`/`until` and `Chronological` ordering, `timestamp_ms` maps to `event_time` on Events and `updated_at` on Items in `M4a` (in `M4b`, `COALESCE(valid_from, updated_at)` and `[valid_from, valid_to)` overlap when `(valid_to IS NULL OR valid_to >= since)` and `(valid_from IS NULL OR valid_from <= until)`).
  - `Kernel::query_sql(QuerySqlRequest { ctx, scope_chain, sql, .. }) -> Result<QuerySqlResponse, KernelError>` (`as_of: Option<EpochMs>` added in `M4b`) executes caller-supplied read-only SQL strictly inside `SandboxedReadHandle` armed with `SBX-02..04` (`sqlite3_set_authorizer`, `500 ms` `progress_handler` driven by `Clock::monotonic_reader`, rejecting SQL that spells the view nonce, `<= 50` rows, complete serialized `QuerySqlResponse` JSON budgeted `<= 16,384` UTF-8 bytes under `verify_invariant!`, `truncated: bool`, `<nonce>` scrubbed from errors, `SQLITE_MISMATCH → ERR_INVALID_INPUT`, metadata-only `TraceOpKind::Query` scrubbed on `--purge`).
- **Bi-Temporal `Items`, Scoped `Links`, `RecallReranker` Seam & `item_utility` (`M4b`, `STO-11`, `STO-12`, `SRC-05b`, `SRC-08`, `TRC-02b`)**:
  - `SaveItemRequest` adds optional `valid_from: Option<EpochMs>` and `valid_to: Option<EpochMs>` (`valid_to > valid_from` when both present, Rust-enforced, else `ERR_INVALID_INPUT`). `SearchRequest` and `ListItemsRequest` add optional `as_of: Option<EpochMs>`, `include_historical: bool` (default `false`), and `expand_links: bool` (default `true` on `search`). `SearchResponse` adds `#[serde(default)] pub reranked: bool`.
  - `upsert_links(UpsertLinksRequest { ctx, scope_id, links })` accepts `<= 64` typed edges `(src_id, rel, dst_id, weight, meta)` (`rel` `1..=64` ASCII `[a-z0-9_:-]`, finite `weight` in `(0.0, 1000.0]`, `meta_json <= 4 KiB`), enforces `RequestContext.binding` narrowing and `Session Taint` (`ERR_PRIVILEGE_VIOLATION` on explicit tainted link writes; automatic entity-mention extraction during untainted ingest skips tainted Events). `list_links` reads strictly via `scoped_links` (`<= 200` edges per call).
  - `RecallReranker` trait (`cz-core`, zero ML per `INV-05`): `pub trait RecallReranker: Send + Sync { fn rerank(&self, query: &str, candidates: &[RerankCandidate]) -> Result<Vec<RerankScore>, KernelError>; }` where `RerankCandidate { id: String, title: String, body: String, base_score: f64 }` and `RerankScore { id: String, relevance: f64 }` (finite `[0.0, 1.0]`). Invoked by `Kernel::search_with_reranker` / `CodingHarness::search_with_reranker` strictly AFTER `SandboxedReadHandle` revalidation of FTS5 + `cz-embed` + 1-hop `scoped_links` candidates and `Origin Root` dedup (over `<= 80` candidates), and BEFORE final packing/MMR. Any unknown ID returned by a reranker is ignored (zero existence oracle). When no reranker is active, `SRC-05b` applies a lexical-exact floor in `fusion.rs` so semantic-only hits never displace exact `code_token` or numeric/identifier FTS5 matches.
  - `item_utility` (`TRC-02b`): `commit_recall` increments `shown_count` / `last_shown_at`; `record_turn_outcome` increments `cited_count` / `last_useful_at`; `record_feedback` increments `helped_count` (+ `last_useful_at`) or `hurt_count` atomically inside the existing transaction (`$0` LLM cost).
- **Continual Learning Curation State & Cost Ledger (`M4c`, `CUR-01..06`)**:
  - `cz-core` exports `CurationTier { Digest, DeepDream, RemSynthesis, PostMortem }`, `CurationState { scope_id: ScopeId, last_curated_lamport_ts: LamportTs, last_curated_at: Option<EpochMs>, last_rem_at: Option<EpochMs>, surprise_watermark_ts: LamportTs, updated_at: EpochMs }`, `RecordCurationRunRequest { scope_id: ScopeId, tier: CurationTier, last_curated_lamport_ts: LamportTs, surprise_watermark_ts: LamportTs, model_id: String, reasoning_effort: Option<String>, input_tokens: u64, cached_input_tokens: u64, output_tokens: u64, estimated_cost_micros: u64, deltas_applied: u32 }`, and `CurationBudgetSummary { run_count: u64, total_input_tokens: u64, total_cached_input_tokens: u64, total_output_tokens: u64, total_cost_micros: u64 }`.
  - `read_curation_state(scope_id)` reads `CurationState`; `record_curation_run` atomically advances `curation_state` (updating `last_rem_at` when `tier == RemSynthesis`) and appends a `curation_budget_log` row inside `BEGIN IMMEDIATE`; `curation_spend_since(since_ms)` returns aggregated `CurationBudgetSummary` so the caller enforces configurable per-run and rolling-24h cost ceilings before calling any paid LLM (`CUR-04`). `list_child_scopes(ctx, parent_scope)` returns child scopes of `parent_scope` visible within `ctx.binding()` (`CUR-05`).
  - `cz-coding` exports pure-Rust, zero-network curation structs: `SurpriseCheckRequest { ctx, scope_chain, since_lamport_ts }`, `SurpriseReport { should_curate: bool, recommended_tier: CurationTier, score: f64, signals: Vec<SurpriseSignal>, newest_lamport_ts: LamportTs }`, `CurationBatchRequest { ctx, scope_chain, tier: CurationTier, max_events: usize, similar_active_hints: Vec<SimilarItemHint> }`, `RemSynthesisRequest { ctx, scope_chain, include_children: bool, max_items: usize }`, `CurationBatch { tier: CurationTier, events: Vec<EventRecord>, existing_items: Vec<ItemRecord>, prompt_payload: String }`, `ApplyCurationRequest { ctx, scope_chain, deltas: Vec<CurationDelta>, policy_candidate: Option<GatePolicy> }`, and `CurationReport { applied_items: Vec<ItemId>, quarantined_items: Vec<ItemId>, added_links: usize, rejected_policy: bool }`. `CurationDelta` supports typed strata (`session_digest`, bi-temporal canonical state, `playbook`/`anti_pattern`/`warning` with ruled-out paths and trigger cues in `tags`/`links`), `SUPERSEDE`, `CORRECT`, and scoped `Links`.
- **External Semantic Candidates (`M3`, `SRC-05`)**:
  - `ExternalCandidate { id: String, rank: u32, similarity: f64 }` (`Serialize`/`Deserialize`/`Clone`/`Debug`/`PartialEq`, exported from `cz-core`; at most `64` per request, `rank >= 1`, `similarity` finite in `[0.0, 1.0]`). Passed as `external_candidates: Vec<ExternalCandidate>` on `SearchRequest`, `RecallCandidatesRequest`, and `cz_coding::GateRequest` (handed unchanged to `retrieve_recall_candidates`; `CodingHarness::search` passes `SearchRequest` through unchanged). An empty list is the lexical-only path. Revalidated strictly through `SandboxedReadHandle` before RRF fusion.
  - Validation runs before any read (and before `ERR_PRIVILEGE_VIOLATION` narrowing checks): more than `64` entries, `rank == 0`, non-finite or out-of-range `similarity`, or a duplicate `id` → `ERR_INVALID_INPUT`. The check is the public `cz_core::validate_external_candidates(&[ExternalCandidate]) -> Result<(), KernelError>` (pure, no I/O); `Kernel::search` and `retrieve_recall_candidates` call it first, and `CodingHarness::run_gate` calls it before Zone 1 preparation or any other read, so an out-of-contract list is `ERR_INVALID_INPUT` even with an over-broad `scope_chain` and leaves no Trace or Zone 1 write. An `id` that does not parse as an `EventId`/`ItemId` is NOT an error: it is dropped exactly like a nonexistent or invisible ID (zero existence oracle).
  - Revalidation (`RT-43`, `INV-04`): external IDs are re-read ONLY through the request's `SandboxedReadHandle` (`scoped_items` / `scoped_events`, chunked `<= 60` IDs per statement under `SQLITE_LIMIT_VARIABLE_NUMBER = 64`, at most two statements per table) with the lexical path's SQL filters applied before scoring: `include_events` / `include_items`, `kind`, `exclude_pinned_items` (`pinned = 0`), `exclude_caller_session_events`. Rows not returned (out-of-scope, tainted, quarantined, retired, shadowed, tombstoned, purged, nonexistent, malformed) are silently dropped, so a request containing an unauthorized ID returns exactly the response of the same request without it.
  - Fusion (`SRC-05`): see [04 §1 `SRC-05`](04-SEARCH-GATE-AND-ZONES.md). `SearchHit.bm25_norm` reports the fused `max(bm25_norm, sem_norm)` actually used in `SRC-03`; `SearchHit.raw_bm25` stays the FTS5 value (`0.0` for semantic-only hits). In `M3`, no new field is added to `SearchHit`, `RecallCandidate`, trace candidate summaries, or any MCP / `--json` output (`M4b` adds optional `SearchResponse.reranked`).
  - `ScoringProfile` gains `min_semantic_similarity: f64` (default `0.55`, validated finite in `[0.0, 1.0]`, `#[serde(default)]`) and `use_scope_local_idf: bool` (default `true`, `#[serde(default = "default_use_scope_local_idf")]`; `SRC-06`). When `true`, `Kernel::search` and `retrieve_recall_candidates` compute each FTS5 candidate's BM25 from rows visible in the request's `SandboxedReadHandle` only (`SearchHit.raw_bm25 = -mag` of that scope-local BM25), ranking every scoped FTS5 match by that scope-local score before the per-table `40`-row cut, so sibling-`Scope` writes change the candidate set and scores by exactly `0.0` for any number of scoped matches (`RT-43b`; cost O(scoped matches) when enabled, see [04 §1 `SRC-06`](04-SEARCH-GATE-AND-ZONES.md)). Both `ScoringProfile::default()` and `coding_scoring_profile()` enable `use_scope_local_idf = true` by default; frozen `v3` parity fixtures pin `use_scope_local_idf = false` explicitly while a companion parity test verifies all 8 scenario groups and Gate fire decisions under the default `true` (`M5b` calibrates `score_threshold` and scale-envelope latency).

---

### 3.5 Optional Vector & Reranker Sidecar (`M3`+`M4b`, `SRC-05`, `SRC-05b`, `SRC-08b`)

- `HashEmbedder::with_model_id(model_id, dims)` labels the same deterministic vectors with a caller-supplied model ID for index compatibility checks.
- `VectorReader::open_existing(path) -> Result<Option<VectorReader>, EmbedError>` uses a read-only connection with no busy wait or schema initialization. A missing file returns `None`. Its `query(kernel, embedder: Arc<dyn Embedder>, text, scope_ids, k, deadline)` returns the same `QueryOutcome` as `VectorIndex::query` and honors the supplied absolute deadline exactly. `SemanticQuery::new(path, embedder, timeout)` configures lazy access for launch adapters. Its `candidates(kernel, ctx, scope_chain, text)` resolves the request's narrowed Scope Chain with `Kernel::resolve_scope_chain` (one read-only connection, no sandbox views or Session reads) and returns `SemanticOutcome { candidates: Vec<ExternalCandidate>, degraded: Option<DegradeReason> }`: up to 32 untrusted hints within its timeout (in `M3`, `new` clamps to `12 ms` and `cz-cli` clamps `MEM_EMBED_TIMEOUT_MS` to `1..=12`; `M4b` lifts this cap per `SRC-05b` below) covering the whole request (opening the index, resolving the Scope Chain, embedding, and scanning), and, when it has none, why. A missing vector file is `MissingIndex`. An index whose cursor was initialized with another model ID or dimension than the configured embedder is `ModelMismatch` (checked right after opening and reported even past the deadline; the lower-level `query` reports such an index as `Empty`, since it holds no vector of the requested model). `SemanticOutcome::warning()` returns the reason an operator should be told about: every reason except `Empty` and `MissingIndex` (`DegradeReason::is_noteworthy`). Each `DegradeReason` displays as a one-line message; `StoreMismatch` and `ModelMismatch` name `mem embed rebuild`. `QueryOutcome::into_external_candidates()` preserves similarity order with one-based rank and maps degraded outcomes to an empty list. `SemanticOutcome::from(QueryOutcome)` keeps the reason.
- `Embedder: Send + Sync` supplies `model_id() -> &str`, `dims() -> usize`, and `embed(texts: &[&str], deadline: Option<Instant>) -> Result<Vec<Vec<f32>>, EmbedError>`. It returns one finite vector of the advertised dimension per input, in input order. `HashEmbedder` is deterministic lexical feature hashing (no semantic or paraphrase recall; intended for testing). `HashEmbedder::default()` has `HASH_DIMS = 256` dimensions and is labeled `HASH_MODEL_ID = "hash-256"`, the same label `mem` uses by default, so there is one hash model ID everywhere. Its work is linear and bounded: it reads only the first `HASH_MAX_INPUT_BYTES = 32 KiB` of each text (cut back to a character boundary) and hashes only the first `HASH_MAX_TOKEN_CHARS = 64` characters of each token. A text with no alphanumeric token (including an empty one) yields the all-zero vector, which the index treats as not embeddable; `embed` never fails on valid UTF-8 except on an expired deadline. `EmbedError::Unembeddable(String)` reports that a backend deterministically cannot embed an input; `OllamaEmbedder` returns it for HTTP `400`, `413`, and `422`, and `Http` for every other non-success status (a missing model is `404`). `OllamaEmbedder` uses an explicit `OllamaConfig { base_url: String, model_id: String, dims: usize }`. It accepts plain HTTP loopback addresses only and disables redirects and proxies. Its body limit is 32 bytes per requested coordinate plus 64 KiB for response metadata. It reads coordinates as `f64` and narrows them to `f32`, so a coordinate outside the `f32` range makes that one vector non-finite (`InvalidVector(NonFinite)`) instead of failing the whole response; a wrong count or dimension is `InvalidVector(Count | Dims)`.
- `VectorIndex::open(path)` opens or creates a vector file named `vectors.db` or `vectors-<12 lowercase hex digits>.db` (any other name is `EmbedError::Config`; schema v3, WAL, Unix mode `0600`). Schema v2 adds `sync_state.store_path BLOB` and `sync_state.store_file TEXT` to v1 additively. Schema v3 drops the write-only `vectors.target_kind` and `vectors.updated_at` columns, leaving `vectors(id, scope_id, model_id, dims, vec)`. Opening a v1 or v2 file migrates it in place, keeping vectors, cursor, and binding. Rollback: an older binary refuses to open a v3 file for sync or rebuild (`unsupported vector schema 3`) while its queries keep working; delete the vector file and run `mem embed rebuild` to downgrade. **Store binding**: every index is bound to the store it is built from, identified by the canonical path of the Kernel's `db_path` and, on Unix, the store file's `<device>:<inode>`. `sync` and `rebuild` write that binding with the cursor. An index may serve a store only when its binding equals the store's identity, or when it is unbound and still empty (a fresh file, or a v1 file with a zero watermark and no vectors). `sync` additionally requires the watermark not to exceed the store's latest `change_log.seq` (checked with `Kernel::latest_change_seq()`; `seq` is `AUTOINCREMENT` and never deleted, so a shorter log means a store recreated at the same path). On a mismatch `sync` returns `EmbedError::StoreMismatch` (its message names `mem embed rebuild`) without reading or writing anything, and `rebuild(kernel, embedder)` rebinds the index to the Kernel's store. A recreated store that reuses the old inode and has already outgrown the old watermark is not detected; Kernel revalidation still drops any ID it does not hold. `sync(kernel, embedder, max_entries)` consumes up to that many cursor entries in pages of at most 500. The last operation for each ID in a page wins. Eligible upserts embed exactly the Kernel's whole-record text. Each page is embedded before the write lock is taken, with a deadline of the sync timeout (`DEFAULT_SYNC_TIMEOUT` = 30 s, changed with `set_sync_timeout(Duration)`). Its writes and watermark then commit atomically under the write lock only if the watermark, model, and dimensions are unchanged; otherwise the page is discarded and the cursor re-read. A page-level `Unembeddable` or `InvalidVector` error, or a non-finite coordinate in the batch, falls back to embedding the page's texts one at a time. A record is not embeddable when its text is empty after trimming, or when embedding it alone returns `Unembeddable`, `InvalidVector(VectorFault::NonFinite | VectorFault::ZeroNorm)`, a non-finite vector, or an all-zero vector. Like missing records and removal operations, it deletes any existing vector and the watermark advances. A wrong vector count or dimension (`VectorFault::Count | Dims`, a configuration error that `mem` reports as `ERR_INVALID_INPUT` naming `MEM_EMBED_DIMS`), a malformed response (`VectorFault::Malformed`), and every other embedder error (HTTP failure, timeout, unavailable model) fail the page without advancing. A failed page can be retried, and a model ID or dimension change requires `rebuild(kernel, embedder)`, which commits an empty index with the new model and replays from sequence zero. `SyncReport` has `last_seq: u64`, `entries: usize`, `upserted: usize`, and `deleted: usize`, counting cursor entries, vector writes, and removed rows separately. A committed page that deleted vectors is followed by `PRAGMA wal_checkpoint(TRUNCATE)` (waiting up to 500 ms for concurrent readers, then failing with `Storage`). `forget(kernel, id, mode: ForgetMode) -> Result<bool, EmbedError>` deletes one record's vector at once after a committed Kernel forget and reports whether one existed; it checks the store binding first (`StoreMismatch`, deleting nothing), leaves the watermark untouched (the next sync re-applies the deletion idempotently), and for `ForgetMode::Purge` finishes with the same WAL truncation. `secure_delete` is on for every write connection.
- `status() -> EmbedStatus` reports the snapshot last observed by this handle. `VectorReader::status_with_kernel(kernel)` reads the same status as `VectorIndex::status_with_kernel` on the read-only connection without taking a lock, so a running sync never makes it fail. `status_with_kernel(kernel) -> Result<EmbedStatus, EmbedError>` reads the current index and sets `pending` to `Kernel::latest_change_seq()` minus the watermark (saturating at zero). `EmbedStatus::with_kernel_lag(kernel)` sets `pending` the same way on any status, so `EmbedStatus::default().with_kernel_lag(kernel)` describes an index that does not exist yet without creating it. Status fields are `last_seq: u64`, `vector_count: u64`, `model_id: Option<String>`, `dims: Option<usize>`, and `pending: Option<u64>`. Before the first committed page or rebuild, the model and dimensions are unset.
- `query(kernel, embedder: Arc<dyn Embedder>, text, scope_ids, k, budget) -> QueryOutcome` accepts up to 32 Scopes. It first checks the store binding against the Kernel's store (canonical path and file identity only: the watermark check needs a Kernel read, which costs milliseconds of the budget under load, so it is left to `sync`) and returns `Degraded(StoreMismatch)` without embedding on a mismatch, so another store's IDs are never returned. The query text is embedded on a detached worker thread that the caller waits for with `std::sync::mpsc::Receiver::recv_timeout` up to the deadline, so caller-observed latency is bounded by the budget even when an embedder ignores its deadline. A late worker is abandoned and exits after delivering into a closed channel; `HashEmbedder` work is bounded and `OllamaEmbedder` caps its HTTP timeout at the same deadline, so abandoned workers end promptly. The cosine scan keeps checking the deadline. The default `k` is 32, capped at 64. The budget, including embedding and scanning, is honored exactly and not capped by the index; in `M3` `DEFAULT_QUERY_BUDGET` is 12 ms and production callers cap their budget at it (`M4b` lifts this cap per `SRC-05b` and `CON-13`) while offline fixtures may grant more. `Candidates(Vec<Neighbor>)` contains `Neighbor { id: String, similarity: f64 }` in descending cosine similarity clamped to `[0.0, 1.0]`, then ascending ID. The 1-based position gives rank. An expired deadline, a store mismatch, an empty result or an error yields `Degraded(Timeout | StoreMismatch | Empty | Error(String))`. A disabled backend performs no query at all. A query text that is empty after trimming yields `Degraded(Empty)` without calling the embedder. Kernel revalidation is required before use in recall.
- `EmbedError` distinguishes `Config(String)`, `Storage(String)`, `Http(String)`, `ModelMismatch`, `StoreMismatch`, `Kernel(KernelError)`, `InvalidVector(VectorFault)`, `Timeout`, and `Unembeddable(String)`. `VectorFault` is `Count { expected, actual } | Dims { expected, actual } | NonFinite | ZeroNorm | Malformed(String)`.
- **`M4b` Vector & Local Reranker Upgrades (`SRC-05b`, `SRC-08b`)**:
  - **8K-context default & long-Event passage indexing**: `cz-embed` upgrades its recommended local Ollama/ONNX profile to 8K-context models (`nomic-embed-text-v1.5`, `Qwen3-Embedding-0.6B`, or `bge-m3`) and supports optional passage-level vectors for long L2 Events (`> 2 KiB` body), mapping passage hits back to their parent `EventId` (best-passage cosine) before Kernel revalidation — never mutating L2 `events`.
  - **Quantized fast scan & relaxed query budget**: `VectorReader` supports an int8/f16 quantized vector cache (warm in `memd` in `M5a`, mmap-backed in CLI) so 10K–100K vector Scopes scan in `< 10 ms`. Because Cozilla prioritizes memory quality and low dollar cost over a hard `< 50 ms` Gate, `M4b` lifts the rigid `12 ms` query clamp on `SemanticQuery` / `MEM_EMBED_TIMEOUT_MS` to a configurable budget (default `50 ms` for vector lookup, up to `500 ms` when local cross-encoder reranking is enabled; still fail-closed/degraded cleanly on timeout).
  - **Local cross-encoder `Reranker` seam (`cz-embed/src/rerank.rs`)**: `Reranker: Send + Sync` scores `(query, candidate_texts[..=80])` via a local loopback ONNX/Ollama cross-encoder (e.g., `bge-reranker-v2-m3` or `Qwen3-Reranker-0.6B`) at `$0.00` API cost, injected into `cz-core` / `cz-coding` via the `RecallReranker` seam (zero ML inside `cz-core` or `cz-coding`, `INV-05`).
  - **Semantic write-time conflict helper**: `cz-embed` exposes a top-`3` active-Item similarity query (`sim >= 0.78`, `Item`-only) injected from launch adapters (`cz-cli` / `memd`) into `mem save`, `cz-mcp` (`McpServer::with_similar_item_lookup`), and `mem curate` (`CurationBatchRequest.similar_active_hints`) — keeping `cz-core`, `cz-coding`, and `cz-mcp` free of `cz-embed` dependencies (`ENG-01`).

---

## 4. Wire Contracts (`CON-07`..`CON-11`)

### 4.1 Ingest Envelope (`POST /v1/ingest` & `mem ingest` JSONL, `CON-07`)

```json
{
  "scope": "repo:a1b2c3d4e5f6",
  "channel": "slack",
  "event_time": 1765000000000,
  "author": "alice:human",
  "body": "Never enable >2 auto-retries on JWT refresh.",
  "external_ref": "slack:C0123:1765000000.000100",
  "entities": "src/auth/session.ts PgBouncer",
  "title": "JWT retry limit",
  "raw": "",
  "kind": "note",
  "root_id": "slack:C0123:1765000000.000100",
  "session_id": "sess_01",
  "meta": { "resources": ["file:src/auth/session.ts"] }
}
```

- Required: `scope`, `channel`, `event_time` (`>= 0`), `author`, `body` (may be empty only if `title` or `raw` is non-empty).
- Optional: `external_ref` (unique per `(scope_id, external_ref)`), `entities`, `title`, `raw`, `kind` (default `"turn"`), `root_id` (default `external_ref` or generated `EventId`), `session_id` (must match transport-bound session if set), `meta` (JSON object; `meta.resources?: string[]` atomically indexed into `event_resources` in the same transaction).
- **Prohibited**: Any `trust_tier` field MUST fail with `ERR_PRIVILEGE_VIOLATION`; any other unknown field MUST fail with `ERR_INVALID_INPUT`.

### 4.2 Universal 7-Tool v1 MCP Surface (`CON-08`)

Served over **stdio** (`mem mcp`, `M0`–`M5a`) AND **Streamable HTTP** (`POST /v1/mcp` on `memd`, `M5a` for cloud ADEs like Devin).

- **Identity is NEVER a tool argument**: `session_id`, `author_id`, `channel = "mcp-tool"`, `binding`, and `workspace_root` come strictly from the launch/token `RequestContext`. Tool `scope`/`parent_scopes` may only narrow `binding` (`ERR_PRIVILEGE_VIOLATION` otherwise). Every schema declares `additionalProperties: false` and enforces `serde(deny_unknown_fields)`.
- **Progressive rollout**: `M0`/`M1` advertise 3 tools (`memory_search`, `memory_slice`, `memory_save`); `M2` adds `memory_resume`, `memory_verify` (5 tools); `M4a` adds `memory_query` (6 tools); `M5a` adds `memory_claim` (all 7 v1 tools).

1. **`memory_search`** *(M0; M2 adds live anchors; M3 adds optional `cz-embed` hybrid fusion; M4a adds temporal/adaptive args; M4b adds `as_of`, 1-hop links & local reranker)*
   - Input: `{ "query": string, "scope": string, "parent_scopes"?: string[], "kind"?: string, "limit"?: int (1..=25, default 8), "include_events"?: bool (default true), "include_items"?: bool (default true), "verify_anchors"?: bool (default true), "compact"?: bool (default true), "since"?: int (M4a), "until"?: int (M4a), "sort_by"?: "relevance" | "chronological" (M4a, default "relevance"), "mmr_mode"?: "auto" | "on" | "off" (M4a, default "auto"), "as_of"?: int (M4b), "include_historical"?: bool (M4b, default false), "expand_links"?: bool (M4b, default true) }`
   - Output: `{ "hits": SearchHit[], "total_candidates": int, "hybrid_used": bool, "reranked"?: bool, "trace_id": string }` (dispatched through `CodingHarness::search`; in the MCP output layer, `Missing` hits carry `stale_badge = "[STALE · MISSING]"` and prefix `title` with `"[STALE · MISSING] "`)
2. **`memory_slice`** *(M0)*
   - Input: `{ "event_id": string, "scope": string, "parent_scopes"?: string[], "window"?: int (0..=20, default 6) }`
   - Output: `{ "center_event_id": string, "events": EventRecord[], "trace_id": string }`
3. **`memory_save`** *(M0; M2 adds atomic multi-Anchor persistence; M4b adds Bi-Temporal validity & semantic `similar_active` hints)*
   - Input: `{ "scope": string, "kind": string, "title": string, "body": string, "tags"?: string, "pinned"?: bool (default false), "supersedes_id"?: string, "corrects_id"?: string, "source_ids"?: string[], "relies_on"?: string[], "root_id"?: string, "anchors"?: AnchorInput[], "valid_from"?: int (M4b), "valid_to"?: int (M4b), "meta"?: object }`
   - Output: `{ "item": ItemRecord, "similar_active": SimilarItemHit[], "dependent_item_ids": string[], "quarantined_by_taint": bool, "requires_human_approval": bool, "shadowing_blocked": bool }`
   - Up to 16 Anchors. Each accepts `{"verifier": string, "ref_json": object, "fingerprint"?: Sha256Hex | null}`. Before `save_item`, `CodingHarness::fingerprint_anchors` fills missing code span and Markdown section fingerprints from the bound workspace when possible (`CON-06a`).
   - *Privilege rule*: `cz-mcp` NEVER constructs `HumanApproval`. `pinned == true` or any Item on `protected = 1` scopes enters Quarantine (`pinned = 0`, `requires_human_approval = true`).
4. **`memory_resume`** *(M2; `active_claims` arrives in M5a)*
   - Input: `{ "scope": string, "parent_scopes"?: string[], "workspace_snapshot"?: WorkspaceSnapshot }`. A reported snapshot accepts only `status_lines: string[]` (required), `branch`, `head_sha`, and `last_test_summary` (optional strings or null). It never changes the bound workspace root.
   - Output: `{ "packet_xml": string, "token_count": int, "checkpoint": ItemSummary | null, "anti_patterns": ItemSummary[], "workspace": WorkspaceSnapshot | null, "workspace_source": "reported" | "live" | null, "l2_pointers": EventPointer[], "trace_id": string }` *(M5a adds `"active_claims": ClaimRecord[]`)*
5. **`memory_verify`** *(M2)*
   - Input: `{ "item_ids": string[] (1..=50), "scope": string, "parent_scopes"?: string[] }`
   - Output: `{ "results": ItemVerificationResult[], "elapsed_ms": number, "trace_id": string }`. Results follow deduplicated input order, omitting invisible and nonexistent Items identically.
6. **`memory_query`** *(Promoted to `M4a` `VS-06`)* — Sandboxed read-only SQL over `scoped_events`, `scoped_items`, and (`M4b`) `scoped_links` (`SBX-02`..`SBX-04`).
   - Input: `{ "sql": string (1..=16384 UTF-8 bytes), "scope": string, "parent_scopes"?: string[], "as_of"?: int (M4b) }`
   - Output: `{ "columns": string[], "rows": JsonValue[][], "row_count": int (<= 50), "truncated": bool, "elapsed_ms": number, "trace_id": string }`
7. **`memory_claim`** *(M5a)*
   - Input: `{ "scope": string, "resource": string, "intent"?: string, "ttl_sec"?: int (30..=3600, default 300), "expected_hash"?: string, "check_only"?: bool (default false), "release"?: bool (default false), "expected_generation"?: int }` (`intent` required unless `release == true`; `release == true` requires `expected_generation` and delegates to `Kernel::release_claim`)
   - Output: `{ "granted": bool, "released"?: bool, "claim": ClaimRecord | null, "active_peer_claims": ClaimRecord[], "hash_conflict": HashConflict | null }`

### 4.3 `memd` Daemon Endpoints (UDS + Token-Bound HTTP + Streamable HTTP MCP, `CON-09`, `M5a`)

Served on Unix socket (`$MEM_HOME/memd.sock`, mode `0600`) and optional loopback HTTP (`127.0.0.1:7742`, never `0.0.0.0` by default). Over HTTP, every request requires `Authorization: Bearer <token>` from `$MEM_HOME/connectors.toml` (mode `0600`, binding `(author_id, allowed_channels, allowed_scopes, workspace_root, allow_mcp)`), exact loopback `Host`, no `Origin` header (`403`), and JSON/NDJSON `Content-Type` (`DAE-01`, `RT-22`, `RT-44`). `POST /v1/mcp` accepts optional `Mcp-Session-Id` header (`DAE-03`). `memd` NEVER accepts `HumanApproval` over the wire. When `cz-embed` or Idle Curator is enabled, `memd` may host the warm quantized vector/reranker cache and opt-in idle-curation scheduler.

| Method & Path | Purpose | Durability |
| :--- | :--- | :--- |
| `GET /v1/health` | Liveness, schema version, WAL stats, hybrid/reranker sidecar & curator budget status | Read-only |
| `POST /v1/mcp` | **Streamable HTTP MCP** (7-tool JSON-RPC 2.0 over HTTP POST for remote/cloud ADEs like Devin, `DAE-03`) | Per-tool semantics |
| `POST /v1/ingest` | Ingest 1 JSON object or NDJSON batch (`<= 500` lines) | Awaits WAL `COMMIT` |
| `POST /v1/gate` | Execute pre-turn Gate + Zone 1/2 | Read + atomic `commit_recall` |
| `POST /v1/resume` | Execute `memory_resume` | Read + trace |
| `POST /v1/search` | Execute `memory_search` | Read + trace |
| `POST /v1/query` | Execute sandboxed read-only SQL `memory_query` (`SBX-02..04`) | Read + trace |
| `POST /v1/slice` | Execute `memory_slice` | Read + trace |
| `POST /v1/items` | Execute `memory_save` | Awaits WAL `COMMIT` |
| `POST /v1/verify` | Execute `memory_verify` | Read + `anchor_cache` update |
| `POST /v1/claims` | Execute `memory_claim` | Awaits WAL `COMMIT` |
| `POST /v1/session/taint` | Monotonically mark `tainted = 1` | Awaits WAL `COMMIT` |
| `POST /v1/session/watch` | Append `watched_resources` | Awaits WAL `COMMIT` |

### 4.4 Canonical `<mem-recall>` and `L0 TOC` Wire Formats (`CON-10`)

- **Zone 1 `L0 TOC`** (`<= 800` tokens; counts bucketed to `0`, `1+`, `10+`, `100+`, `1k+`, `10k+` for byte determinism `P6`):
  ```markdown
  <!-- MEM L0 TOC (scope: <scope_chain> · hash: <zone1_hash_12>) -->
  ## Hard Invariants
  - [<kind> · <scope_id> · <item_id>] <title>: <compact_body>

  ## Memory Map
  - <scope_id>: <bucketed_item_count> items, <bucketed_event_count> events (<top_tags_or_entities>)
  <!-- /MEM L0 TOC -->
  ```
- **Zone 2 Recall Wrapper**:
  ```xml
  <mem-recall op="gate|resume|peer_change_alert|conflict_escalation" scope="<scope_id>">
  ...body...
  </mem-recall>
  ```

### 4.5 CLI Surface & Exit Codes (`CON-11`)

Binary: `mem` (daemon: `memd`). All commands support global flags `--json`, `--db <path>`, `--socket <path>`, `--author <id>`, `--session <id>`, `--workspace-root <dir>`, `--strict-scope`, `--no-shared-learnings`, and `--thread-id <id>`.

On every scope-taking command (`scope resolve`, `ingest`, `gate`, `hook`, `catchup`, `search`, `query`, `slice`, `save`, `resume`, `verify`, `curate`, `claim`, `diff`), the Scope (`<scope_id>` for `resume`, `--scope` otherwise) is optional and resolves via the unified §4.6 `LaunchBinding` precedence (explicit CLI Scope or `MEM_SCOPE` → `--strict-scope`/`MEM_STRICT_SCOPE=1` error → canonical auto-binding).

| Command | Milestone | Purpose |
| :--- | :--- | :--- |
| `mem init [--harness claude\|codex\|t3] [--print]` | `M1` | Zero-friction setup: resolves every relative destination (`--db`/`MEM_DB_PATH`, `MEM_HOME`, `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `HOME`-derived) once against the launch cwd (never `workspace_root`), creates/tightens `$MEM_HOME` (`0700`, own UID, non-symlink after normalizing trailing `/` and terminal `.`), ensures `store.db` exists (creates no scopes), verifies executable valid-UTF-8 `mem` binary, reports canonical binding, and optionally installs (or prints with `--print`) user-level harness config with exclusive no-replace one-time `.mem-init.bak` backups. `--json`: `{"mem_home","db_path","mem_binary","harness":null\|"claude"\|"codex"\|"t3","mode":"write"\|"print","binding":{…},"files":[{"path","kind","action":"created"\|"updated"\|"unchanged"\|"printed","snippet"?}],"notices":[…]}`. Targets: `claude` → `${CLAUDE_CONFIG_DIR:-$HOME/.claude}/settings.json` (shell hooks requiring all-tools matcher coverage—absent, `""`, or `"*"`, appending an all-tools group + overlap notice when only a restricted matcher matches—plus 12 deny rules) & `${CLAUDE_CONFIG_DIR:-$HOME}/.claude.json` (`mcpServers.mem`); `codex` → `${CODEX_HOME:-$HOME/.codex}/config.toml` (parsed with `toml_edit`, append-only `[mcp_servers.mem]` with `startup_timeout_sec = 10` and `tool_timeout_sec = 30`, re-parsed to verify `mcp_servers.mem.command`; invalid TOML ⇒ `ERR_INVALID_INPUT` untouched; existing `mcp_servers.mem` in any form ⇒ `unchanged` + notice; non-standard `mcp_servers` such as inline/dotted ⇒ `unchanged` + snippet), `hooks.json` (same all-tools matcher rule), `rules/cozilla-mem.rules` (6 `prefix_rule`s) + `/hooks` trust notice; `t3` → `$HOME/.t3/userdata/settings.json` (`mcpServers.mem`) + conditional Claude/Codex provider hooks/rules (never provider MCP; warns on duplicate MCP using the same TOML/JSON parsers). Refusals (write nothing): `ERR_PRIVILEGE_VIOLATION` (exit `3`) for any target, `$MEM_HOME`, or `store.db` inside the workspace's Git worktree (discovered from raw `launch_cwd`/workspace path regardless of binding source, `INV-03`), any symlinked `store.db` or `$MEM_HOME` (including trailing `/` or `/.`), hard-linked `store.db` (`nlink() > 1` on Unix) before opening SQLite, symlinked harness targets in write mode (allowed in `--print`), or symlinked `.mem-init.bak` backup destinations; `ERR_INVALID_INPUT` (exit `2`) for `.` or `..` in non-existing destination suffixes, missing worktree-discovery start path, non-UTF-8 `mem` binary path, non-regular existing `.mem-init.bak` backup destinations (e.g. directory), or duplicate planned targets resolving to the same canonical parent + leaf (naming both roles); `ERR_CONFLICT` (exit `5`) if a target changes, appears, or disappears between planning and commit (re-read through verified parent immediately before each write). **Known limitations**: generated shell deny rules and Codex `prefix_rule`s match only `mem <subcommand> …` and do not match global flags placed before the subcommand (e.g. `mem --json approve …`; `Human Approval` TTY challenge remains the enforcing barrier); unknown JSON numbers outside exact `f64`/`i64`/`u64` range (e.g. integers `> u64::MAX`) may lose precision during JSON merge (`serde_json` without `arbitrary_precision`). |
| `mem scope resolve [--scope <id>] [--extra-roots <csv>]` | `M1` | Prints deterministic `LaunchBinding` without mutating SQLite or creating scopes. `--json`: `{"primary","parent_scope","extra_roots","ephemeral","source":"explicit"\|"repo"\|"worktree"\|"scratch"\|"user_local","workspace_root","git_common_dir","worktree_root"}`. |
| `mem catchup [--scope <id>] [--extra-roots <csv>] [--session <id>] [--transcript <path>]` | `M1` | Recovers an unfinalized prior turn idempotently (`CLI-06c`); requires `--session`/`MEM_SESSION_ID` (`ERR_INVALID_INPUT`); `--transcript` is canonicalized without trimming whitespace and must match cursor `transcript_path` (`ERR_PRIVILEGE_VIOLATION` on mismatch). `--json` (also embedded under `"catchup"` in `mem hook user-prompt-submit --json`): `{"session_id","turn_id","status","event_id","bytes_read","finalized","error"?}`, `status` ∈ `nothing_to_recover` \| `current_turn` \| `scope_mismatch` \| `no_transcript` \| `unreadable` \| `tombstoned` \| `conflict` \| `recovered` \| `deduplicated` \| `truncated` \| `no_text` \| `failed` (`"error"` present on `failed`; hook catch-up errors emit a structured `failed` report instead of `null` while allowing the prompt to continue). Finalize rule: both triggers finalize on `recovered`/`deduplicated` (never on `tombstoned`/`conflict`/`unreadable`/`failed`/`current_turn`/`no_transcript`); `NextPrompt` (`user-prompt-submit`) also finalizes `scope_mismatch` (without reading the transcript), `truncated`, and `no_text` with empty text, whereas `Manual` (`mem catchup`) never finalizes without recovered ingested text. Exits `0` for all non-error statuses. |
| `mem hook <user-prompt-submit\|post-tool-use\|stop> [--scope <id>] [--extra-roots <csv>]` | `M0`+`M1` | Harness lifecycle hook entrypoint (explicit scope or canonical auto-binding; hook errors always exit `1`, never `2`) |
| `mem ingest [--scope <id>] [--channel <ch>] [--parent <id>] [--file <path>] [--strict]` | `M0`+`M1` | Stream JSONL from stdin (or `--file`) into Ingest Pipeline (TTY-gated `cli` vs `cli-unattended`; `--scope` optional) |
| `mem gate [--scope <id>] [--extra-roots <csv>] [--files <csv>] [--force-cold]` | `M0`+`M1` | Run pre-turn Gate + Zone 1/2 (prompt read from stdin, never argv; `--scope` optional) |
| `mem search <query> [--scope <id>] [--extra-roots <csv>] [--kind <k>] [--limit <n>] [--since <ts>] [--until <ts>] [--as-of <ts>] [--include-historical] [--sort relevance\|chronological] [--mmr auto\|on\|off] [--no-links] [--no-events] [--no-items] [--full]` | `M0`+`M1`+`M3`+`M4a`+`M4b` | Run 4-slot FTS5 (+ `cz-embed` RRF/reranker + 1-hop links + temporal/bi-temporal filters + adaptive MMR; `--scope` optional) |
| `mem query <sql> [--scope <id>] [--extra-roots <csv>] [--as-of <ts>]` | `M4a` | Run sandboxed read-only SQL over `scoped_events` / `scoped_items` / (`M4b`) `scoped_links` (`SBX-02..04`) |
| `mem slice <event_id> [--scope <id>] [--extra-roots <csv>] [--window <n>]` | `M0`+`M1` | Print raw L2 causal slice (`--scope` optional) |
| `mem save [--scope <id>] --kind <k> --title <t> --body <b> [--tags <csv>] [--pin] [--supersedes <id>] [--corrects <id>] [--source <id>] [--anchor <spec>] [--valid-from <ts>] [--valid-to <ts>] [--approve] [--reason <r>]` | `M0`+`M1`+`M2`+`M4b` | Save curated `Item` (`--scope` optional; repeat `--anchor` up to 16 times using the inline JSON format below; `--pin`/`--approve` requires `/dev/tty` challenge) |
| `mem resume [<scope_id>] [--session <id>]` | `M2` | Print the Zone 2 Resume Packet XML (`<= 650` tokens). `--json` prints the full `ResumeResponse` |
| `mem verify <item_id...> [--scope <id>]` | `M2` | Verify 1–50 Item IDs against the bound worktree. Print one line per visible Item in deduplicated request order, `<id> <current\|drifted\|missing\|unknown\|unanchored>`, appending ` shifted_to=<compact JSON>` for each relocated Anchor. `--json` prints the full `VerifyResponse` |
| `mem embed sync [--max <n>] [--json]` | `M3`+`M4b` | Synchronize at most `n` positive change-log entries (default all pending; `M4b` adds optional long-Event passage indexing). |
| `mem embed status [--json]` | `M3`+`M4b` | Report whether the sidecar/reranker is enabled and its observed index status. |
| `mem embed rebuild [--json]` | `M3`+`M4b` | Reset the derived index and replay the full change log using the configured model. |
| `mem curate [--scope <id>] [--mode auto\|digest\|dream\|rem\|post-mortem] [--include-children] [--batch] [--dry-run] [--force] [--budget-usd <f>]` | `M4c` | Run opt-in 3-Tier SOTA Reasoning Dreaming & Continual Learning Engine over untainted L2 `Events` / L1 `Items` (`CUR-01..06`; `--batch` opts into async Batch API discount; `--budget-usd` overrides per-run cap bounded by 24h guardrail) |
| `mem claim <resource> [--scope <id>] [--intent <i>] [--ttl <sec>] [--expected-hash <h>] [--check-only] [--release --generation <n>]` | `M5a` | Acquire, check, or release advisory `Claim` |
| `mem inbox [--scope <id>] [--limit <n>] [--include-tainted]` | `M0`+`M4a` | Non-blocking review of quarantined/pending `Items` (`--include-tainted` requires TTY challenge) |
| `mem approve <item_id...> [--pin] [--reason <r>]` / `mem approve --session-id <id>` | `M0`+`M4a` | Batch human approval promoting items or clearing `Session Taint` (one TTY challenge) |
| `mem quarantine <item_id> --reason <r>` | `M4a` | Quarantine item, retire copies, cascade relying dependents |
| `mem forget <target_id> --reason <r> --yes [--purge]` | `M0` | Hide via `Tombstone` or physically scrub SQLite/FTS5/WAL/anchors/links/vectors (`--purge`) |
| `mem session prune --older-than <dur> [--include-tainted] --reason <r>` | `M4a` | Human-approved deletion of old `session_state` rows |
| `mem trace [--last <n>] [--scope <id>] [--op <op>] [--explain <id>] [--stats]` | `M0` | Inspect recent `traces`, explain a Gate decision, or view dogfooding stats |
| `mem diff [--scope <id>] [--extra-roots <csv>] --since <dur_or_ms>` | `M0`+`M1` | Show `Items`, `Events`, `Tombstones`, and `Anchors` changed since timestamp (`--scope` optional) |
| `mem replay [--last <n>] [--threshold <f>] [--margin <f>] [--mmr-lambda <f>] [--max-card-tokens <n>]` | `M0` | Offline non-regression replay over logged `traces` |
| `mem doctor` | `M0` | Verify WAL, FTS5 integrity, scoped view self-test, and optional sidecar/socket health |
| `mem sync <push\|pull\|status>` | `M5b` | Run optional encrypted `replica_id` delta sync (`SYN-01..03`) |
| `mem mcp` | `M0`..`M5a` | Run v1 7-tool Coding-Agent MCP stdio server |

Each `mem save --anchor` argument is a single inline JSON object with the same fields and fingerprinting rules as a `memory_save` Anchor (`CON-08`). For example, `--anchor '{"verifier":"code_span","ref_json":{"path":"src/a.ts","start_line":12,"end_line":40}}'` binds lines 12–40 inclusive. Invalid JSON, unknown Anchor fields, and more than 16 Anchors return `ERR_INVALID_INPUT` (exit `2`).

Only explicit `mem curate` loads `MEM_CURATE_BACKEND` (unset by default) and `MEM_CURATE_MODEL`. The base endpoint `MEM_CURATE_URL` defaults to `https://api.openai.com` for `openai`, `https://api.anthropic.com` for `anthropic`, `https://generativelanguage.googleapis.com` for `gemini`, or `http://127.0.0.1:11434` for loopback-only `ollama` ($0). Non-loopback endpoints require HTTPS and `MEM_CURATE_API_KEY` from the environment. `MEM_CURATE_TIMEOUT_MS` defaults to 60000. Paid models require `MEM_CURATE_INPUT_USD_PER_MILLION`, `MEM_CURATE_CACHED_INPUT_USD_PER_MILLION` and `MEM_CURATE_OUTPUT_USD_PER_MILLION` (USD per million tokens). `MEM_CURATE_BUDGET_USD` defaults to $0.50 per Digest, Deep Dream or Post-Mortem and $2.50 per REM Synthesis (explicit `--mode rem` only). Tier settings override these defaults and shared settings by inserting the tier after `MEM_CURATE_`, as in `MEM_CURATE_DIGEST_MODEL`, `MEM_CURATE_DREAM_MODEL`, `MEM_CURATE_POST_MORTEM_MODEL` and `MEM_CURATE_REM_MODEL`. Neither tier overrides nor `--budget-usd` change the shared rolling `MEM_CURATE_24H_BUDGET_USD` cap (default $5.00). For OpenAI and Anthropic only, `--batch` reserves the 50%-discounted ceiling at submission and saves the job under `$MEM_HOME`. Run `mem curate --batch` again with the matching provider, endpoint, model and Scope Binding to collect results. A pending job defers live curation on that Scope for up to 24 hours. With `--include-children`, bind direct child Scopes in comma-separated `MEM_EXTRA_ROOTS`. If none are bound, the command warns once and continues on the parent.

The process selects embeddings with `MEM_EMBED_BACKEND`: unset or `off` disables all vector access, `ollama` uses a local model whose dimension is `MEM_EMBED_DIMS` (default 768, matching `nomic-embed-text`; an integer in `1..=4096`, Ollama only), and `hash` uses the deterministic offline 256-dimensional adapter. The `hash` backend is lexical feature hashing intended for testing and smoke runs: it matches shared words and character trigrams only and gives no semantic or paraphrase recall (`mem embed --help` says so). `MEM_EMBED_MODEL` defaults to `nomic-embed-text` for Ollama and `hash-256` for hash. `MEM_EMBED_URL` applies to Ollama only and defaults to `http://127.0.0.1:11434`; it must be plain HTTP loopback. `MEM_EMBED_TIMEOUT_MS` applies to queries only: in `M3` it defaults to `12` and clamps unsigned integer values to `1..=12`; in `M4b` (`SRC-05b`) the clamp lifts to `1..=500` (default `50` for vector lookup, configurable higher when local cross-encoder reranking is enabled via `MEM_RERANK_BACKEND` / `MEM_RERANK_MODEL` / `MEM_RERANK_URL`). `MEM_EMBED_SYNC_TIMEOUT_MS` is the deadline for embedding one `mem embed sync` / `rebuild` page (a positive integer, default 30000); a stalled backend makes the command fail with `ERR_QUERY_TIMEOUT` (exit `6`) instead of hanging, without advancing the cursor. When off, the other embedding settings are ignored. Invalid configuration returns `ERR_INVALID_INPUT` (exit `2`, or exit `1` for hooks under `CLI-05`).

Each store has its own index: the default store (`$MEM_HOME/store.db`) uses `$MEM_HOME/vectors.db`, and any other store (`--db`, `MEM_DB_PATH`) uses `$MEM_HOME/vectors-<first 12 lowercase hex digits of sha256(canonical store path bytes)>.db`, so switching stores never shares or rebuilds an index. An index bound to another or a recreated store (§3.5 store binding) makes sync return `ERR_CONFLICT` (exit `5`) naming `mem embed rebuild`, while queries fall back to pure FTS5. Vectors whose size or shape does not match the configured model (for example a model that is not `MEM_EMBED_DIMS`-dimensional) return `ERR_INVALID_INPUT`. Disabled sync and rebuild return `ERR_INVALID_INPUT`. Successful sync and rebuild JSON is `{"enabled":true,"model_id","dims","processed","upserted","deleted","last_seq"}`; `processed` counts change-log entries. Enabled status opens the index read-only (never creating, migrating, or locking it, so a running sync cannot make it fail); when the file is absent it reports a zero cursor and vector count, null model and dimensions, and `pending` equal to the latest Kernel sequence. Status JSON is `{"enabled","model_id","dims","last_seq","vector_count","pending"}`. Model and dimensions reflect the stored index and are null before its cursor is initialized. Disabled status has null model, dimensions, and pending, with zero cursor and vector count.

After a successful `mem forget <id>` (with or without `--purge`), when embeddings are enabled and the store's vector file exists, `mem` deletes that record's vector immediately with `VectorIndex::forget` (`SRC-05`); a failure prints one stderr line `warning: could not delete the forgotten record's vector: <error>` and the forget still exits `0` with unchanged stdout. With embeddings off or no vector file, forget never creates or opens one. `mem search`, `mem gate`, the prompt-submit hook, and MCP `memory_search` query existing vectors only. Index synchronization is explicit through `mem embed sync` or `mem embed rebuild`. `cz-mcp` does not depend on `cz-embed` (`ENG-01`): it defines `trait SemanticCandidates<C, F, E>: Send + Sync { fn candidates(&self, kernel, ctx, scope_chain, query) -> SemanticHints }` with `SemanticHints { candidates: Vec<ExternalCandidate>, warning: Option<String> }`, and `McpServer::with_semantic_candidates(Option<Box<dyn SemanticCandidates<C, F, E>>>)` takes the optional launch-bound lookup, which `mem mcp` implements with `cz-embed`'s `SemanticQuery`. In `M4b`, `cz-mcp` adds matching optional launch-injected seams `McpServer::with_reranker(Option<Arc<dyn RecallReranker>>)` and `McpServer::with_similar_item_lookup(Option<Box<dyn SimilarItemLookup<C, F, E>>>)` so `memory_search` reranking and `memory_save` semantic `similar_active` hints run with zero `cz-embed` dependency in `cz-mcp`. The existing `hybrid_used` field is true when a returned, Kernel-revalidated hit matched a vector hint. When an enabled lookup degrades for a noteworthy reason (`SemanticOutcome::warning`: anything but `Empty` or `MissingIndex`), `mem search`, `mem gate`, the prompt-submit hook, and MCP `memory_search` (via `SemanticHints::warning`) each write exactly one line `warning: semantic recall degraded: <reason>` to stderr; stdout, `--json` output, hook stdout, and tool output are unchanged.

**Canonical Exit Codes**: `0` OK · `1` hook error (`CLI-05`) · `2` invalid input/dry-run · `3` sandbox or privilege denied · `4` not found · `5` conflict (OCC hash mismatch or CAS/peer conflict) · `6` timeout / budget exceeded · `10` internal/storage error.

### 4.6 Launch Binding, PID Session File & Turn Cursor (`M1`)

- **`LaunchBinding` Precedence (`CLI-06b`, `MCP-05`, `RT-42`)**: Resolved once in `cz-cli` `LaunchConfig::resolve_binding` (including once at `mem mcp` process startup before `Kernel::open`, never inside `cz-core`, preserving `INV-05`) and installed as the immutable `RequestContext.binding` ceiling (LLM/tool calls may only narrow it, `RT-25`):
  1. **Explicit (`source = "explicit"`)**: Per-command `--scope` and/or `MEM_SCOPE` (`--extra-roots`, falling back to `MEM_EXTRA_ROOTS`; `MEM_PARENT_SCOPE` parsed lazily only when explicit binding is selected and used as CoW parent). Conflicting `--scope` vs `MEM_SCOPE`, or `extra_roots` adding any scope outside `MEM_EXTRA_ROOTS` when `MEM_SCOPE` is set, fails with `ERR_PRIVILEGE_VIOLATION`. Ensuring an explicit scope preserves pre-existing CoW parent lineage.
  2. **Strict**: If `--strict-scope` or `MEM_STRICT_SCOPE=1` is set without an explicit scope, fails with `ERR_INVALID_INPUT`.
  3. **Canonical Auto-Binding**: Pure filesystem inspection from canonicalized `workspace_root` (zero `git` subprocesses; `MEM_PARENT_SCOPE` ignored without validation; `--extra-roots`/`MEM_EXTRA_ROOTS` still apply; `h(x) = sha256_hex(bytes)[..12]` over raw `OsStr` path bytes on Unix / UTF-8 lossy on non-Unix, or UTF-8 bytes for thread IDs):
     - Walk upward for `.git`:
       - `.git` directory → canonicalize `.git` (following `commondir` if present): `primary = repo:<h(git_common_dir)>`, `parent = None`, `source = "repo"`.
       - `.git` pointer file: opened nonblocking (`O_NONBLOCK`), verified as a regular file on the opened descriptor, bounded to `<= 64 KiB`, parsed strictly as raw bytes matching Git (`gitdir: ` prefix with exact space, stripping only trailing `\n`/`\r\n`, preserving all other path whitespace, rejecting any additional non-empty line or NUL byte; same nonblocking/regular-file/`<= 64 KiB`/strict trailing-newline rules for `commondir`). Resolved against checkout root and canonicalized: if `gitdir/commondir` exists → linked worktree (`primary = ws:<h(canonical_worktree_root)>`, `parent = repo:<h(git_common_dir)>`, `source = "worktree"`); without `commondir` (submodule / `--separate-git-dir`) → standalone repo (`primary = repo:<h(gitdir)>`, `parent = None`, `source = "repo"`).
       - Malformed/non-regular/oversized `.git` entry or `commondir`, or unreadable `gitdir` → `ERR_INVALID_INPUT` (never falls back to `user:local`, never hangs on FIFOs).
     - No `.git` ancestor (outside Git): thread ID precedence `--thread-id` > `MEM_THREAD_ID` > launch session (`--session`/`MEM_SESSION_ID`) > harness hook payload `session_id` (hooks only). Non-empty thread ID → `primary = scratch:<h(thread_id)>`, `parent = user:local`, `ephemeral = true`, `source = "scratch"`; otherwise → `primary = user:local`, `parent = None`, `ephemeral = false`, `source = "user_local"`.
     - **Shared cross-repo learnings (`learnings:global`)**: Auto-bound scopes (`repo`, `worktree`, `scratch`, `user_local`) automatically append `learnings:global` (ensured with `protected = 1`, `parent_id = None`) at the end (deepest priority depth) of `extra_roots` unless `--no-shared-learnings` or `MEM_NO_SHARED_LEARNINGS=1` is set (or `learnings:global` is already present). Explicit `--scope`/`MEM_SCOPE` bindings NEVER auto-attach `learnings:global`, preserving strict compartment isolation (`RT-25`, `RT-26`). Because `learnings:global` has `protected = 1`, every unapproved Item write targeting it enters `mem inbox` Quarantine (`TNT-05`), and because `use_scope_local_idf = true` by default (`SRC-06`), private repo scopes never leak text or BM25 IDF statistics into sibling repos.
     - **Parent-lineage enforcement**: Auto-bound scopes (`repo`, `worktree`, `scratch`, `user_local`) fail closed with `ERR_PRIVILEGE_VIOLATION` if the scope already exists with a different `parent_id` (naming the scope, expected parent, and remedy).
- **PID Session File (`$MEM_HOME/sessions/<pid>.session`, `CLI-05`, `OPEN-06`, `RT-42`)**:
  - Strict JSON (`serde(deny_unknown_fields)`): `{"pid": <u32>, "process_start": "<opaque token>", "session_id": "<SessionId>"}`. Legacy plain-text files fail closed (`None`) and are replaced on the next hook write. Read capped at `4 KiB` (`CON-13`).
  - **Directory & file rules (Unix)**: `$MEM_HOME/sessions` MUST NOT be a symlink, MUST be owned by the current UID, and MUST have exact mode `(mode & 0o7777) == 0o700` (including no setuid/setgid/sticky special bits; writer creates `0700` or tightens/clears special bits on an own-UID directory via `fchmod` on an `O_NOFOLLOW` dirfd; reader rejects any violation). Files are opened with `openat(..., O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)` and `fstat`-verified as a regular file owned by current UID with `((mode & 0o7777) & 0o7077) == 0` (no group, other, or special bits).
  - **Atomic write**: Same-directory temp file (`O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`, mode `0600`), `write` + `flush` + `sync_data`, `renameat` over `<pid>.session`. Always probes the live `process_start` token and skips atomic rewrite only when an existing valid secure file already maps `(pid, process_start, session_id)`.
  - **Process-start token (`process_start`)**:
    - Linux: `/proc/<pid>/stat` rejects zombie/dead state (`Z`/`X`/`x` at 0-based index 0 after the last `)`) and extracts field 22 (`starttime`, 0-based index 19 after the last `)`), ASCII digits only.
    - Other Unix (macOS/BSD): `ps -o stat=,lstart= -p <pid>` with `LC_ALL=C` and `TZ=UTC`; rejects states starting with `Z`/`X` and returns only the trimmed non-empty `lstart` value.
    - Non-Unix or dead/zombie/zero PID: `None` (reads return `None`; writes fail).
  - Read requires `record.pid == pid` and `record.process_start == live_token`. `mem mcp` probes the harness PID's live token once at startup and passes it into its session resolver closure.
- **Turn Cursor (`session_turns.cursor_json`), Retry Guard & Turn-ID Resolution (`CLI-05`, `CLI-06c`, `RT-42`)**:
  - Written atomically by `user-prompt-submit` (`run_gate`): `{"scope": "<primary ScopeId>", "transcript_path"?: "<canonical absolute path>", "transcript_offset"?: <u64 file byte len at submit>}`. At submit, `transcript_path` is resolved without trimming whitespace, canonicalized (`fs::canonicalize`), and opened nonblocking (`O_NONBLOCK`) to verify it is an existing regular file before persisting its canonical absolute path and byte length. `Stop` and `mem catchup --transcript` compare caller-supplied paths after canonicalizing without trimming whitespace.
  - **Same-ID retry rules (`user-prompt-submit`)**: When the payload carries a turn ID `X` and `get_turn(session, Some(X))` already exists:
    - Finalized: do NOT call `run_gate` (never reopen); log a stderr warning, print nothing on stdout in text mode or `{"skipped":"turn_already_finalized","turn_id":<X>}` in `--json` mode, and exit `0`.
    - Unfinalized with `cursor_json.scope != current_primary`: fail closed with `ERR_PRIVILEGE_VIOLATION` before any write.
    - Unfinalized in the same `Scope`: call `run_gate` passing the existing `cursor_json` verbatim as `turn_cursor` (preserving original `transcript_offset`; `cz-core` turn upsert replacing `trace_ids_json` is a known kernel limitation).
  - **Retained on finalize**: `finalize_turn` retains `cursor_json` (never NULLs it). `Stop` rejects any resolved turn (finalized or not) whose `cursor_json.scope` differs from the current primary Scope with `ERR_PRIVILEGE_VIOLATION` before reading transcripts or ingesting.
  - **Turn-ID resolution & authoritative `external_ref`**: Both `user-prompt-submit` and `stop` resolve payload `turn_id` (Codex) else `prompt_id` (Claude Code); either, if present and non-null, MUST be a nonblank string of `1..=128` non-control/non-NUL bytes (`ERR_INVALID_INPUT` otherwise). When a turn ID resolves on `Stop`, the turn-derived `external_ref` and `previous_ref` are authoritative—a payload `external_ref` that differs fails with `ERR_INVALID_INPUT` before ingest; payload `external_ref` is honoured only when no turn ID resolves.
  - **Shared turn Event & transcript reader**: `Stop` and catch-up open transcripts nonblocking (`O_NONBLOCK`), verify regular-file metadata on the opened handle (non-regular files such as FIFOs report `unreadable` without blocking), read at most `2 MiB` from `[max(transcript_offset, file_len - 2 MiB), file_len)` (dropping a leading partial line when `window_start > transcript_offset`, never reading before `transcript_offset`), and recognize both standard assistant envelopes and Codex `{"type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text"|"text","text":...}]}}` entries. Keyed turn Events always ingest via `Kernel::ingest_session_event` with `channel = "claude-code"`, `kind = "turn"`, canonical `title = "agent turn"` (storing any non-empty payload `title` in `meta.title`), `external_ref = "hook:stop-v2:<session_len>:<session_id>:<turn_id>"`, and `previous_ref = "hook:stop:<turn_id>"`. On `Stop` with no inline assistant text and an `unreadable` recorded transcript, log a stderr warning, leave the turn open (`capture = "unreadable"`), and exit `0`.

---

## 5. Canonical Error Codes (`CON-12`)

| `KernelError` Variant | Wire Code | HTTP | CLI Exit |
| :--- | :--- | :--- | :--- |
| `InvalidInput` | `ERR_INVALID_INPUT` | `400` | `2` |
| `ScopeNotFound` / `ItemNotFound` / `EventNotFound` / `TraceNotFound` | `ERR_NOT_FOUND` | `404` | `4` |
| `Conflict` (conflicting `external_ref` or commit visibility/CAS conflict) | `ERR_CONFLICT` | `409` | `5` |
| `ScopeCycle` / `LineageCycle` | `ERR_CYCLE_DETECTED` | `409` | `5` |
| `PrivilegeViolation` (incl. `memd` `Origin` header / scope-or-channel grant exceeded) | `ERR_PRIVILEGE_VIOLATION` | `403` | `3` |
| `Unauthorized` (bad/missing `memd` bearer token or bad `Host`) | `ERR_UNAUTHORIZED` | `401` | `3` |
| `SandboxDenied` | `ERR_SANDBOX_DENIED` | `403` | `3` |
| `QueryTimeout` | `ERR_QUERY_TIMEOUT` | `408` | `6` |
| `BudgetExceeded` | `ERR_BUDGET_EXCEEDED` | `422` | `6` |
| `PayloadTooLarge` | `ERR_PAYLOAD_TOO_LARGE` | `413` | `2` |
| *(transport maps `ClaimResponse.hash_conflict != null`, `CLM-02`)* | `ERR_HASH_CONFLICT` | `409` | `5` |
| `Busy` | `ERR_STORAGE_BUSY` | `503` | `10` |
| `InvariantViolation` (`verify_invariant!` failed closed, `ENG-04`) | `ERR_INTERNAL_INVARIANT` | `500` | `10` |
| `Storage` | `ERR_STORAGE` | `500` | `10` |

---

## 6. Limits & Budgets (`CON-13`)

Single source of truth for every numeric limit enforced across the kit. If any other file disagrees, this table wins.

| Budget | Value | Owner |
| :--- | :--- | :--- |
| Zone 1 `L0 TOC` | `<= 800` estimated tokens (`<= 680` for pins, `>= 120` reserved for Memory Map) | `ZON-01` |
| Gate recall card | default `180` (`GatePolicy.max_card_tokens`), hard cap `250`; `400` only when carrying peer alerts or `[CONFLICT ESCALATION]` | `GAT-02` |
| Resume Packet | target `400–600`, hard cap `650` tokens | `RES-02` |
| Read value/row length | `1,048,576` bytes (`SQLITE_LIMIT_LENGTH`; must exceed largest storable row) | `SBX-01` |
| Ingest fields | `title <= 4 KiB`, `body <= 256 KiB`, `raw` accepted `<= 1 MiB`, stored `raw <= 65,536` bytes incl. marker | `ING-01`, `ING-03` |
| Item provenance | `source_ids <= 128` entries, each `<= 512` UTF-8 bytes, serialized JSON `<= 64 KiB` | `TNT-03`, `P7` |
| Item & Event `meta` | Item `meta_json <= 64 KiB`; JSON nesting `<= 127` levels for both (checked before sanitizing); undecodable stored `meta_json` reads back as `null` | `ING-03`, `ZON-01` |
| Gate `commit_recall` & `commit_zone1` | `<= 50` candidates; serialized `candidates_json <= 992 KiB`; all `f64` finite; `trigger_candidate_id` in payload; `rendered_pin_ids`, `zone1_update.pinned_ids`, `referenced_source_ids` each `<= 256`; max 4 attempts (3 replans); per-commit `busy_timeout = min(25, config.busy_timeout_ms)` | `CON-06`, `GAT-02`, `TRC-01` |
| Scoped reads | `list_events`: `1..=100`, `kinds <= 16`; `get_events`: `<= 128` (chunked `<= 60` under `SQLITE_LIMIT_VARIABLE_NUMBER = 64`); `list_items`: `1..=500`; `retrieve_recall_candidates`: `1..=50` | `CON-06a`, `RT-41` |
| External semantic candidates & reranker (`M3`+`M4b`) | `<= 64` `ExternalCandidate`s per search/Gate (`M3` query clamp `<= 12 ms`; lifted in `M4b` to configurable `MEM_EMBED_TIMEOUT_MS` default `50 ms`, up to `500 ms` with local cross-encoder reranking over `<= 80` candidates); `read_change_log` limit `1..=500`; `read_untainted_index_records` `<= 500` IDs, chunked `<= 60` | `SRC-05`, `SRC-05b`, `SRC-08`, `STO-10` |
| Catch-up & `Stop` transcript scan (`M1`) | max `2 MiB` (`2,097,152` bytes) read from tail window `[max(transcript_offset, len - 2 MiB), len)`; never reads before `transcript_offset` or rewinds to byte `0` on truncation | `CLI-05`, `CLI-06c` |
| PID session file (`M1`) | max `4 KiB` (`4,096` bytes) read cap; file mode `0600` (no group/other bits) in `0700` same-UID directory | `CLI-05` |
| Scope hierarchy | depth `<= 16`; bound chain `<= 32` scopes | `STO-05`, `STO-06` |
| Anchors (`M2`) | file read `<= 1 MiB`; racy-clean `>= 2,000 ms`; relocation scan `<= 5,000` lines; `verify_items` `1..=50` Item IDs; FS-verify `<= 12` anchored Items per Gate/Zone 1/Search/Resume call; `<= 16` Anchors per Item (`verifier` `1..=64` `[a-z0-9_]`, `ref_json`/`shifted_ref_json` JSON object `<= 4 KiB`); `list_anchors_for_items <= 500` Item IDs; `read_anchor_cache`/`upsert_anchor_cache <= 1,000` entries | `ANC-01`..`ANC-03`, `CON-06a` |
| Sandboxed `memory_query` (`M4a`, `VS-06`) | `500 ms`, `50` rows, `16,384` bytes JSON output, `<= 16,384` bytes SQL text | `SBX-01`, `SBX-04` |
| Scoped `Links` & 1-hop graph (`M4b`) | `<= 64` links per `upsert_links`; `<= 200` per `list_links`; `<= 16` auto-extracted entity links per Event; top-`8` seed hits expanding to `<= 24` 1-hop graph-expanded candidates per search; `rel` `1..=64` `[a-z0-9_:-]`; `weight` in `(0.0, 1000.0]`; `meta_json <= 4 KiB` | `STO-12`, `SRC-08a` |
| Continual Learning / 3-Tier Dreaming (`M4c`) | max `100` untainted L2 Events per session batch (`<= 200` L1 `Items`/digests per REM sweep); max `12` proposed deltas per session run (`<= 24` per REM sweep); reasoning+output headroom `4K–8K` tok (Deep Dream / Post-Mortem, medium effort) and `8K–16K` tok (REM Synthesis, high effort); configurable default dollar safety guardrails (`<= $0.50` Deep Dream / Post-Mortem, `<= $2.50` REM Synthesis, `<= $5.00` rolling 24h; optional 50%-off Batch API; `$0.00` local Ollama); `>= 2` independent `Origin Root`s required to propose cross-Scope promotion | `CUR-01`..`CUR-05` |
| Claims (`M5a`) | TTL `30..=3600 s`, default `300 s` | `CLM-01` |
| Watchlist (`M5a`) | `<= 256` watched resources per session | `WCH-02` |
| `memd` HTTP/UDS (`M5a`) | body `<= 4 MiB`, NDJSON `<= 500` lines; conditional batcher `25 ms` / `64` ops / queue `512` (`OPEN-05`) | `DAE-01`, `DAE-02` |
| Latency & Cost Priorities | Memory quality, continual learning, and `$` cost take priority over sub-50 ms latency (`M4a`+): `$0` write-path LLM in core (`INV-01`), `$0` local embed/rerank, soft interactive search/Gate target (`<= 250 ms` p95 with hybrid + local reranker; FTS5-only `<= 50 ms` p95 on `<= 10K` scoped rows), Resume `< 25 ms` excluding snapshot acquisition | `INV-01`, `SRC-05b`, `SRC-08`, `CUR-04`, `RES-01` |
| Scale envelope | `1M` events, `50k` items, `2 GB` store, laptop-class SSD | `M5b` perf & cost gate |
| Trace retention | `30` days (`KernelConfig.trace_retention_days`) | `TRC-04` |
