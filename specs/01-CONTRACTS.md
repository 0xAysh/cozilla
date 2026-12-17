# 01 — Kernel and transport contracts

**Availability:** v3 is implemented and `PV2-A` extraction interfaces in `CON-06` have landed. The v4 DDL, mutable storage primitives (`State Slots`, `Links`), and `PV2-B` external SDK/RPC surfaces below remain blocked design targets, not migration instructions or a compatibility promise. See the [execution order](09-WORK-PACKETS.md#execution-order) and [PRE review](PRE-VS-02-REVIEW.md).

This file defines shared interfaces, limits and error codes for the behavioral specs. Treat the proposed interfaces for extraction, the v4 schema and the external SDK as separate decisions. The requirements below constrain any replacement packet.

---

## 1. Brand & Neutral Wire Identifiers (`CON-01`)

- External wire contracts MUST use brand-neutral identifiers so the repository or product can be renamed cleanly without breaking clients:
  - MCP tool prefix: `memory_*`
  - HTTP/UDS prefix: `/v1/*`
  - Recall XML wrapper: `<mem-recall ...>...</mem-recall>` (echo-stripper MUST also recognize aliases `<cozilla-recall>`, `<memkernel-recall>`, and `<debrief-recall>`)
  - CLI & daemon binary names: `mem`, `memd`
  - Environment variables: `MEM_HOME`, `MEM_DB_PATH`, `MEM_SOCKET`, `MEM_HTTP_ADDR`, `MEM_WORKSPACE_ROOT`
- All product-branded defaults MUST live in one `BrandConfig` struct in `cz-core`:
  - `DEFAULT_DATA_DIR_NAME = ".cozilla"`
  - `DEFAULT_DB_FILENAME = "store.db"`
  - `DEFAULT_SOCKET_FILENAME = "memd.sock"`

---

## 2. Proposed SQLite schema (`store.sql`, schema `v4`, blocked) (`CON-02`)

The [v3 schema](../crates/cz-core/src/schema.sql) remains authoritative for existing stores. The following draft DDL is for review only. No automatic v3 → v4 migration is authorized. See `STO-01` and the populated upgrade requirements in `STO-10`. Keep connection PRAGMAs outside transactions and scoped read views in `temp`.

```sql
-- ============================================================================
-- UNIVERSAL CORE TABLES (8: scopes, events, items, tombstones,
--                           state_slots, links, session_state, traces)
-- ============================================================================

-- 1. CoW Hierarchical Scopes
CREATE TABLE IF NOT EXISTS scopes (
  id          TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 128),
  parent_id   TEXT REFERENCES scopes(id),
  ephemeral   INTEGER NOT NULL DEFAULT 0 CHECK (ephemeral IN (0, 1)),
  protected   INTEGER NOT NULL DEFAULT 0 CHECK (protected IN (0, 1)),
  created_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scopes_parent ON scopes(parent_id);

-- 2. L2: Lossless Append-Only Event Log ($0 write LLM · 4 Salience Slots)
CREATE TABLE IF NOT EXISTS events (
  id           TEXT PRIMARY KEY,              -- ULID ("ev_<26-char ULID>")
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
  ON events(lamport_ts DESC);                 -- UNIQUE: the DB itself enforces strictly increasing lamport_ts (ENG-04 #4)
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

-- 3. L0 / L1: Versioned Bi-Temporal Knowledge Items (Open kind, CoW Supersession & Correction)
CREATE TABLE IF NOT EXISTS items (
  id            TEXT PRIMARY KEY,             -- ULID ("it_<26-char ULID>")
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
  valid_from    INTEGER CHECK (valid_from IS NULL OR valid_from >= 0),
  valid_to      INTEGER CHECK (valid_to IS NULL OR valid_to >= 0),
  updated_at    INTEGER NOT NULL,
  CHECK (valid_from IS NULL OR valid_to IS NULL OR valid_to >= valid_from)
);
CREATE INDEX IF NOT EXISTS idx_items_scope      ON items(scope_id, pinned, status, trust_tier);
CREATE INDEX IF NOT EXISTS idx_items_kind_time  ON items(scope_id, kind, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_items_supersedes ON items(supersedes_id) WHERE supersedes_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_items_corrects   ON items(corrects_id)   WHERE corrects_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_items_root       ON items(root_id);
CREATE INDEX IF NOT EXISTS idx_items_valid      ON items(scope_id, valid_from, valid_to);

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

-- 4. Durable Tombstones (Hide + Purge)
CREATE TABLE IF NOT EXISTS tombstones (
  target_id  TEXT PRIMARY KEY,
  deleted_at INTEGER NOT NULL,
  reason     TEXT NOT NULL
);

-- 5. Scoped Working State (CoW-inherited JSON slots with optimistic CAS, TTL & taint wall)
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

-- 6. Scoped Typed Links (CoW-deduplicated, tombstone- & taint-filtered directed edges)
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

-- 7. Durable Per-Session Security Watermark & Generic Harness Metadata (never deleted by GC)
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

-- 8. Generic Observability & Feedback Traces (Always On; scrubbed atomically on Purge)
CREATE TABLE IF NOT EXISTS traces (
  trace_id         TEXT PRIMARY KEY,          -- ULID ("tr_<26-char ULID>")
  scope_id         TEXT NOT NULL,
  channel          TEXT NOT NULL,
  model_id         TEXT NOT NULL,
  op_kind          TEXT NOT NULL CHECK (length(op_kind) BETWEEN 1 AND 32),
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
CREATE INDEX IF NOT EXISTS idx_traces_time ON traces(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_traces_scope_time ON traces(scope_id, created_at DESC);
```

### Per-Connection Scoped `TEMP` Views (`CON-03`)

Materialized on every read-only connection before enabling `PRAGMA query_only = ON` (and, in Post-v1 `memory_query`, attaching `sqlite3_set_authorizer`). `<nonce>` is a fresh per-connection 128-bit `Entropy`-sourced lowercase hex string (32 chars).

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
      AND (c.status = 'active' OR (c.status = 'retired' AND t2.target_id IS NOT NULL)) -- forgotten active successors keep shadowing; quarantined/retired copies do not (STO-08, OPEN-04)
      AND s2.depth <= s.depth
      AND (c.trust_tier = 'trusted' OR i.trust_tier != 'trusted')
      AND (c.supersedes_id = i.id OR c.corrects_id = i.id)
  );

CREATE TEMP VIEW scoped_items AS
SELECT * FROM _cz_it_<nonce>;

CREATE TEMP VIEW _cz_st_<nonce> AS
SELECT st.*, s.depth AS scope_depth
FROM state_slots st
JOIN _ctx_scopes s ON s.scope_id = st.scope_id
WHERE st.trust_tier != 'tainted';

CREATE TEMP VIEW scoped_state_slots AS
SELECT * FROM _cz_st_<nonce>;

CREATE TEMP VIEW _cz_lk_<nonce> AS
SELECT lk.*, s.depth AS scope_depth
FROM links lk
JOIN _ctx_scopes s ON s.scope_id = lk.scope_id
LEFT JOIN tombstones ts ON ts.target_id = lk.src_id
LEFT JOIN tombstones td ON td.target_id = lk.dst_id
WHERE lk.trust_tier != 'tainted'
  AND ts.target_id IS NULL
  AND td.target_id IS NULL;

CREATE TEMP VIEW scoped_links AS
SELECT * FROM _cz_lk_<nonce>;
```

---

## 3. Rust Domain Types & Deep `Kernel` Interface (`CON-04`)

### Refinement / Newtype Wrappers (Make Illegal States Unrepresentable)

Every validated identifier and bounded scalar wraps a private inner value with a fallible constructor (`TryFrom` / `parse`):

```rust
// All IDs reject empty strings, NUL bytes, control chars, and enforce max byte lengths.
pub struct ScopeId(String);        // 1..=128 ASCII [a-zA-Z0-9:._/-]
pub struct EventId(String);        // "ev_" + 26-char Crockford ULID
pub struct ItemId(String);         // "it_" + 26-char Crockford ULID
pub struct LinkId(String);         // "lk_" + 26-char Crockford ULID
pub struct TraceId(String);        // "tr_" + 26-char Crockford ULID
pub struct StateKey(String);       // 1..=256 non-control non-whitespace-only UTF-8
pub struct SessionId(String);      // 1..=128 non-control UTF-8; rejects leading/trailing whitespace at ingress (stored rows still decode)
pub struct AuthorId(String);       // 1..=128 non-control UTF-8; rejects leading/trailing whitespace at ingress (stored rows still decode)
pub struct ChannelName(String);    // 1..=64 lowercase [a-z0-9._-]
pub struct ResourceKey(String);    // 1..=256 "<prefix>:<value>", e.g. "file:src/auth/session.ts"
pub struct LamportTs(u64);         // >= 1 for events; 0 allowed only for empty cursor
pub struct EpochMs(i64);           // Unix timestamp in milliseconds
pub struct TokenCount(u32);        // Deterministic ESTIMATE: ceil(utf8_bytes / 4). Under-counts code and CJK text;
                                   // every "token cap" in this kit caps this estimate, not a model tokenizer.
pub struct Sha256Hex(String);      // Exactly 64 lowercase hex chars
pub struct WorkspaceRoot(String);  // 1..=1024 canonical non-empty path without NUL (OPEN-03)
// Coding-vertical types (`GatePolicy`, `Zone1Request`/`Zone1Packet`, `OverflowWarning`,
// `GateRequest`/`GateResponse`, `ReplayRequest`/`ReplayReport`, plus VS-02 `Resume*`/`Verify*`
// and VS-04 `Claim*`) live in `crates/cz-coding/src/types.rs`. On v3 storage (`PV2-A`),
// `AnchorInput`, `AnchorStatus`, `SessionTurn`, `FinalizeTurn*`, and `GateCandidatesPayload`/
// `TraceCandidateSummary`/`GateDecisionReason` stay in `cz-core`.

/// Target of `forget`: an Event or an Item, never an arbitrary string.
pub enum TombstoneTarget { Event(EventId), Item(ItemId) }

/// Erasure mode for `forget` (ADR-0007): Hide (Tombstone only) or Purge (scrub SQLite/FTS5/WAL bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForgetMode { Hide, Purge }

/// Identity of the caller, sealed against untrusted deserialization (`!Deserialize`, private fields).
/// Bound by edge transport adapters (`cz-mcp`, `mem`) via `RequestContext::new(...)` from launch
/// configuration (env / config file / CLI flags of the human operator) — NEVER from LLM tool arguments.
/// Over UDS, `memd` validates/derives identity from peer credentials; over HTTP, `memd` binds
/// `channel` and `binding` from per-connector bearer tokens (`connectors.toml`). See ADR-0008 and MCP-05.
pub struct RequestContext {
    session_id: Option<SessionId>,         // None = unbound; TNT-05 applies `unbound_session_policy`
    author_id: AuthorId,                   // one acting human or agent instance; parallel agents differ
    channel: ChannelName,                  // bound by transport / connector token (ADR-0008)
    binding: ScopeChainRequest,            // widest chain this caller may read/write; requests may only narrow it
    workspace_root: Option<WorkspaceRoot>, // per-request worktree root for read-time Anchor freshness (OPEN-03)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TrustTier { Tainted, Provisional, Trusted }

/// Item lifecycle status. Freshness (`drifted`/`missing`) is a per-worktree read-time observation,
/// NOT a global item lifecycle status (OPEN-03).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItemStatus { Active, Quarantined, Retired }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorStatus { Current, Drifted, Missing, Unknown }

/// Proof token required for privileged mutations (pinned=1, protected-scope rule/principle,
/// clearing session_taint, approving quarantined items, forget/purge, pruning sessions).
/// Never constructible by MCP tool handlers from unauthenticated LLM args — only by explicit
/// CLI human commands or verified user-confirmation surfaces.
pub struct HumanApproval {
    approver: AuthorId,
    reason: String,
    _sealed: (),
}
impl HumanApproval {
    pub fn from_explicit_human(approver: AuthorId, reason: impl Into<String>) -> Result<Self, KernelError>;
}

/// Private to cz-core! Constructible ONLY through Sandbox::open_read_only() after
/// binding _ctx_scopes, double-layer nonce TEMP VIEWs, PRAGMA query_only=ON, and sqlite3_limit
/// (plus sqlite3_set_authorizer and progress_handler in Post-v1 `memory_query`).
pub(crate) struct SandboxedReadHandle { /* ... */ }

/// Private to cz-core! Constructible ONLY through IngestPipeline::validate(), which applies
/// channel TrustTier policy, secret redaction, echo stripping, and code tokenization.
pub(crate) struct ValidatedEnvelope { /* ... */ }
```

### The Only Three Internal Seams (`CON-05`)

No other trait ports exist inside `cz-core` (see [ADR-0002](../docs/adr/0002-deep-kernel-module-and-real-seams.md)). Each has exactly two real adapters: an OS adapter (`OsClock`, `OsWorkspaceFs`, `OsEntropy`) and a deterministic one in `cz-testkit` (`SimClock`, `SimWorkspaceFs`, `SimEntropy`).

```rust
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> EpochMs;
    /// Monotonic instant in milliseconds for latency & timeout measurement.
    fn monotonic_ms(&self) -> u64;
}

/// Sole source of randomness in cz-core: view nonces (SBX-01) and the random bits of every
/// ULID. Production: OS CSPRNG. DST: seeded PRNG, so a SIM_SEED replays to a byte-identical DB
/// (VER-03 #6). Without this seam the DST determinism invariant is unachievable.
pub trait Entropy: Send + Sync {
    fn fill(&self, buf: &mut [u8]);
}

pub enum ReadOutcome {
    Bytes(Vec<u8>),
    NotFound,
    SecretWithheld,   // .env, *.pem, *.key, credentials, etc.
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
    pub status_lines: Vec<String>,   // e.g. "M src/auth/session.ts (+38/-11)"
    pub last_test_summary: Option<String>,
}

/// Every method takes `root: &WorkspaceRoot` from `RequestContext` so one `Kernel` / `memd`
/// serves many Git worktrees simultaneously with per-worktree Anchor freshness (OPEN-03).
/// `OsWorkspaceFs` MUST NOT spawn `git` (INV-05): it may read `<root>/.git/HEAD` for
/// `branch`/`head_sha`; `status_lines` come from the caller-supplied snapshot (RES-01).
pub trait WorkspaceFs: Send + Sync {
    fn stat(&self, root: &WorkspaceRoot, rel_path: &str) -> Result<FileMeta, KernelError>;
    fn read_capped(&self, root: &WorkspaceRoot, rel_path: &str, max_bytes: usize) -> Result<ReadOutcome, KernelError>;
    fn workspace_snapshot(&self, root: &WorkspaceRoot) -> Result<Option<WorkspaceSnapshot>, KernelError>;
}
```

### Deep `cz-core` Kernel Interface & Layer 3 `cz-coding` Vertical Interface (`CON-06`)

```rust
// ============================================================================
// Layer 1: Universal Memory Kernel (`crates/cz-core`)
// ============================================================================
pub struct Kernel<C: Clock, F: WorkspaceFs, E: Entropy> { /* private SQLite WAL conn + config + adapters */ }

// Blocked / post-PV2-A (`PV2-B`):
// impl Kernel<OsClock, OsWorkspaceFs, OsEntropy> {
//     pub fn open_local(db_path: impl Into<PathBuf>) -> Result<Self, KernelError>;
// }

impl<C: Clock, F: WorkspaceFs, E: Entropy> Kernel<C, F, E> {
    pub fn open(config: KernelConfig, clock: C, fs: F, entropy: E) -> Result<Self, KernelError>;
    pub fn config(&self) -> &KernelConfig;
    pub fn clock(&self) -> &C;
    pub fn fs(&self) -> &F;
    pub fn entropy(&self) -> &E;
    // Blocked / post-PV2-A (`PV2-B`):
    // pub fn scope(&self, scope_id: impl AsRef<str>) -> Result<ScopeHandle<'_, C, F, E>, KernelError>;
    // pub fn on_event<H: Fn(&MemoryEvent) + Send + Sync + 'static>(&self, hook: H);

    // Scopes (`resolve_scope_chain` is private `pub(crate)` — callers pass `ScopeChainRequest`)
    pub fn ensure_scope(&self, req: EnsureScopeRequest) -> Result<ScopeRecord, KernelError>;
    pub fn scope_stats(&self, ctx: &RequestContext, scope_chain: &ScopeChainRequest) -> Result<ScopeStatsReport, KernelError>; // PV2-A
    pub fn gc_ephemeral_scopes(&self, older_than_ms: EpochMs) -> Result<GcReport, KernelError>;
    // Blocked / post-PV2-A:
    // pub fn list_scopes(&self, ctx: &RequestContext, scope_chain: &ScopeChainRequest) -> Result<Vec<ScopeRecord>, KernelError>;

    // Lossless L2 Events & Durable Session Security / v3 Session Storage
    pub fn ingest(&self, reqs: Vec<IngestRequest>) -> Result<Vec<IngestReceipt>, KernelError>;
    pub fn ingest_session_event(&self, req: IngestRequest, previous_ref: Option<&str>) -> Result<IngestReceipt, KernelError>;
    pub fn mark_session_tainted(&self, session_id: &SessionId, scope_id: &ScopeId, author_id: &AuthorId, reason: &str) -> Result<SessionState, KernelError>;
    pub fn clear_session_taint(&self, session_id: &SessionId, approval: HumanApproval) -> Result<SessionState, KernelError>;
    pub fn prune_sessions(&self, older_than_ms: EpochMs, include_tainted: bool, approval: HumanApproval) -> Result<PruneReport, KernelError>;
    pub fn record_watched_resources(&self, session_id: &SessionId, scope_id: &ScopeId, author_id: &AuthorId, resources: &[ResourceKey]) -> Result<SessionState, KernelError>; // v3 storage op
    pub fn get_turn(&self, session_id: &SessionId, turn_id: Option<&str>) -> Result<Option<SessionTurn>, KernelError>; // v3 storage op
    pub fn finalize_turn(&self, req: FinalizeTurnRequest) -> Result<FinalizeTurnReceipt, KernelError>; // v3 storage op
    // Blocked / post-PV2-A:
    // pub fn get_session_state(&self, session_id: &SessionId) -> Result<Option<SessionState>, KernelError>;
    // pub fn update_session_meta(&self, req: UpdateSessionMetaRequest) -> Result<SessionState, KernelError>;

    // Curated L0/L1 Items, Governance & Erasure
    pub fn save_item(&self, req: SaveItemRequest) -> Result<SaveItemReceipt, KernelError>;
    pub fn list_items(&self, req: ListItemsRequest) -> Result<ItemPage, KernelError>; // PV2-A
    pub fn list_quarantined(&self, req: InboxRequest) -> Result<Vec<ItemRecord>, KernelError>;
    pub fn approve_item(&self, item_id: &ItemId, pin: bool, approval: HumanApproval) -> Result<ItemRecord, KernelError>;
    pub fn quarantine_item(&self, item_id: &ItemId, reason: &str) -> Result<QuarantineReport, KernelError>;
    pub fn inspect_forget_target(&self, target: &TombstoneTarget) -> Result<ForgetTargetPreview, KernelError>;
    pub fn forget(&self, target: TombstoneTarget, mode: ForgetMode, reason: &str, approval: HumanApproval) -> Result<TombstoneRecord, KernelError>;
    // Blocked / post-PV2-A:
    // pub fn get_item(&self, ctx: &RequestContext, scope_chain: &ScopeChainRequest, item_id: &ItemId) -> Result<Option<ItemRecord>, KernelError>;

    // Scoped Working State (`state_slots`) & Typed Links (`links`) — Blocked / post-PV2-A:
    // pub fn put_state(&self, req: PutStateRequest) -> Result<StateSlotRecord, KernelError>;
    // pub fn get_state(&self, ctx: &RequestContext, scope_chain: &ScopeChainRequest, key: &StateKey) -> Result<Option<StateSlotRecord>, KernelError>;
    // pub fn list_state(&self, req: ListStateRequest) -> Result<Vec<StateSlotRecord>, KernelError>;
    // pub fn delete_state(&self, req: DeleteStateRequest) -> Result<bool, KernelError>;
    // pub fn add_link(&self, req: AddLinkRequest) -> Result<LinkRecord, KernelError>;
    // pub fn remove_link(&self, ctx: &RequestContext, scope: &ScopeId, link_id: &LinkId) -> Result<bool, KernelError>;
    // pub fn list_links(&self, req: ListLinksRequest) -> Result<Vec<LinkRecord>, KernelError>;

    // Scoped Retrieval, Bounded Event Reads & Recall Support
    pub fn search(&self, req: SearchRequest) -> Result<SearchResponse, KernelError>;
    pub fn slice_events(&self, req: SliceRequest) -> Result<SliceResponse, KernelError>;
    pub fn list_events(&self, req: ListEventsRequest) -> Result<EventPage, KernelError>; // PV2-A
    pub fn get_events(&self, req: GetEventsRequest) -> Result<Vec<EventRecord>, KernelError>; // PV2-A
    pub fn retrieve_recall_candidates(&self, req: RecallCandidatesRequest) -> Result<RecallCandidatesResponse, KernelError>; // PV2-A
    pub fn inspect_zone1_state(&self, ctx: &RequestContext, scope_chain: &ScopeChainRequest) -> Result<Zone1Status, KernelError>; // PV2-A
    pub fn citation_counts_for_items(&self, ctx: &RequestContext, scope_chain: &ScopeChainRequest, item_ids: &[ItemId], since_ms: EpochMs) -> Result<BTreeMap<ItemId, usize>, KernelError>; // PV2-A
    // Blocked / post-PV2-A (`PV2-B`):
    // pub fn search_with_reranker(&self, req: SearchRequest, reranker: Option<&dyn RecallReranker>) -> Result<SearchResponse, KernelError>;
    // Post-v1 deferred (`VS-06`, ADR-0004):
    // pub fn query_sql(&self, req: QuerySqlRequest) -> Result<QuerySqlResponse, KernelError>;

    // Atomic Zone 1 / Recall Commit, Observability & Diagnostics
    pub fn commit_zone1(&self, req: CommitZone1Request) -> Result<(), KernelError>; // PV2-A
    pub fn commit_recall(&self, req: CommitRecallRequest) -> Result<CommitRecallReceipt, KernelError>; // PV2-A
    pub fn list_traces(&self, limit: usize, scope_id: Option<&ScopeId>) -> Result<Vec<TraceRecord>, KernelError>;
    pub fn list_traces_filtered(&self, limit: usize, scope_id: Option<&ScopeId>, op_kind: Option<TraceOpKind>) -> Result<Vec<TraceRecord>, KernelError>;
    pub fn get_trace(&self, trace_id: &TraceId) -> Result<TraceRecord, KernelError>;
    pub fn trace_stats(&self, last_n: usize, scope_id: Option<&ScopeId>, op_kind: Option<TraceOpKind>) -> Result<TraceStats, KernelError>;
    pub fn record_turn_outcome(&self, trace_id: &TraceId, assistant_text: &str) -> Result<TurnOutcomeReceipt, KernelError>;
    pub fn update_trace_model_if_unknown(&self, trace_id: &TraceId, model_id: &str) -> Result<bool, KernelError>;
    pub fn record_feedback(&self, trace_id: &TraceId, feedback: TraceFeedback) -> Result<FeedbackReceipt, KernelError>;
    pub fn diff(&self, ctx: &RequestContext, scope_chain: &ScopeChainRequest, since_ms: EpochMs) -> Result<DiffReport, KernelError>;
    pub fn doctor(&self) -> Result<DoctorReport, KernelError>;
    // Blocked / post-PV2-A:
    // pub fn record_trace(&self, req: RecordTraceRequest) -> Result<RecordTraceReceipt, KernelError>;
}

// ============================================================================
// Layer 3: Flagship Coding-Agent Vertical (`crates/cz-coding` — ZERO rusqlite!)
// ============================================================================
// Pure policy helpers exported by `cz-coding`:
//   `coding_scoring_profile() -> ScoringProfile`
//   `coding_echo_markers() -> Vec<EchoMarker>`
//   `apply_coding_policy(config: KernelConfig) -> KernelConfig`
//   `coding_kernel_config(db_path: impl Into<PathBuf>) -> KernelConfig`
pub struct CodingHarness<'a, C: Clock, F: WorkspaceFs, E: Entropy> { /* borrows &Kernel + validated GatePolicy */ }

impl<'a, C: Clock, F: WorkspaceFs, E: Entropy> CodingHarness<'a, C, F, E> {
    pub fn new(kernel: &'a Kernel<C, F, E>, gate_policy: GatePolicy) -> Result<Self, KernelError>;
    pub fn with_default_policy(kernel: &'a Kernel<C, F, E>) -> Result<Self, KernelError>;

    // PV2-A (extracted intact from VS-01; `cz-cli` calls v3 storage ops `get_turn`, `finalize_turn`,
    // and `record_watched_resources` directly on `Kernel`)
    pub fn compile_zone1(&self, req: Zone1Request) -> Result<Zone1Packet, KernelError>;
    pub fn run_gate(&self, req: GateRequest) -> Result<GateResponse, KernelError>;
    pub fn replay_traces(&self, req: ReplayRequest) -> Result<ReplayReport, KernelError>;
    // Blocked / post-PV2-A (`Kernel::search` and `Kernel::slice_events` auto-attribute mid-turn traces in v3):
    // pub fn register_turn_trace(&self, session_id: &SessionId, scope_id: &ScopeId, author_id: &AuthorId, trace_id: TraceId) -> Result<(), KernelError>;

    // VS-02 (blocked on PV2-A + multi-Anchor storage contract)
    // pub fn resume(&self, req: ResumeRequest) -> Result<ResumeResponse, KernelError>;
    // pub fn verify_items(&self, req: VerifyRequest) -> Result<VerifyResponse, KernelError>;

    // VS-04 (blocked on VS-03)
    // pub fn claim_resource(&self, req: ClaimRequest) -> Result<ClaimResponse, KernelError>;
    // pub fn list_active_claims(&self, ctx: &RequestContext, scope_chain: &ScopeChainRequest) -> Result<Vec<ClaimRecord>, KernelError>;
}
```

**Ordering & Concurrency Contract**:
- Every write method in `cz-core` runs inside an atomic SQLite WAL transaction (`BEGIN IMMEDIATE`). Every method that appends an `Event` (including audit events) assigns `lamport_ts = max(events.lamport_ts) + 1` inside that transaction (`STO-03`).
- Every read method (`search`, `slice_events`, `list_events`, `get_events`, `list_items`, `scope_stats`, `inspect_zone1_state`, `citation_counts_for_items`, `retrieve_recall_candidates`, `diff`) reads through a per-request `SandboxedReadHandle` (`SBX-05`) so reads never block writers and writers never block reads.
- **Policy configuration seams (`PV2-A`, `PRV-07`).** `KernelConfig` replaces `gate_policy` with `scoring_profile: ScoringProfile` (`item_base_bonus`, `item_kind_bonuses`, `event_base_bonus`, `event_kind_bonuses`, `mmr_lambda`; neutral zero bonuses and `mmr_lambda = 0.70` by default; `anchor_mult` stays a `1.00` constant in `cz-core`; float addition order `base + map.get(kind).unwrap_or(0.0)`) and `echo_markers: Vec<EchoMarker>` (`XmlTag`, `HtmlCommentBlock`, `HtmlCommentSingle`; empty by default; max 32 validated and compiled once in `Kernel::open`). `cz-coding` supplies the coding weights and the 6 v3 echo regexes byte-for-byte; enforcement stays in `cz-core`. Scoring changes remain governed by `cz-coding`'s `TRC-03` replay and `VER-05` golden-fixture non-regression law.
- **Scoped reads (`PV2-A`, `PRV-06`, `RT-41`).** `list_events`, `get_events`, and `list_items` require a bound `RequestContext` and narrowed `ScopeChainRequest` and never substitute `diff` or relevance search.
  - `list_events`: descending `(lamport_ts DESC, id DESC)` with exclusive `EventCursor`, optional `kinds` allowlist (no `primary_only`) applied before `LIMIT`, `limit` in `1..=100` (`0` or `> 100` returns `ERR_INVALID_INPUT`).
  - `get_events`: accepts `<= 128` `EventId`s (`> 128` returns `ERR_INVALID_INPUT`), chunks SQL `IN (...)` queries under `SQLITE_LIMIT_VARIABLE_NUMBER = 64` (`<= 60` bind params per batch) on one `SandboxedReadHandle`, validates Scope narrowing (`open_read_handle`) even when `event_ids` is empty, preserves deduplicated first-occurrence order, and omits invisible and nonexistent IDs identically.
  - `list_items`: optional `kind` and `pinned` filters before `LIMIT`, keyset-paginated over `(scope_depth ASC, updated_at DESC, id ASC)` with an exclusive `ItemCursor` and `ItemPage { items, next_cursor }` (`next_cursor` is `Some` iff more rows remain), `limit` in `1..=500` (`0` or `> 500` returns `ERR_INVALID_INPUT`). Item `source_ids` keep legitimate external references (non-`ev_`/`it_`) while hiding internal Event/Item IDs the caller cannot see (unlike `search`, which drops external references and also applies `exclude_session_id`).
  - `citation_counts_for_items`: deduplicates ids, resolves visibility independently of citation history, and counts only Traces whose `scope_id` is in the caller's resolved Scope Chain.
  - Multi-statement reads (`get_events`, `list_items`, `scope_stats`, `citation_counts_for_items`) run in one deferred read transaction so a concurrent commit cannot change visibility mid-call.
  - `retrieve_recall_candidates`: trace-free FTS5 + `ScoringProfile` + Origin-Root-deduplicated candidates (`limit` in `1..=50`), returning pre-compaction `word_set` and `citation_tokens` alongside `SearchHit` with optional `exclude_caller_session_events` (bound to `ctx.session_id()` only) and `exclude_pinned_items`.
- **Scope statistics (`PV2-A`).** `scope_stats` returns `ScopeStatsReport` (`scopes` in resolved depth order plus deterministic `scope_chain_hash`). Count visible Events and Items per Scope matching v3 exactly ([`collect_scope_stats`](../crates/cz-core/src/reads.rs#L69)): tokenize all nonempty Item tags; only if no eligible tokens remain, take the first 200 visible Events with nonempty entities by `ORDER BY id ASC LIMIT 200` and up to five tokens per Event; lowercase, discard tokens `< 2` UTF-8 bytes, count, and take five by `(count DESC, token ASC)`. Bucketing and Markdown rendering stay in `cz-coding`.
- **Atomic recall & Zone 1 commit (`PV2-A`, `PRV-04`, `RT-36`, `RT-39`, `RT-40`).** `CommitRecallRequest` carries a bound `RequestContext`, narrowed `ScopeChainRequest`, optional `Zone1CommitUpdate`, `rendered_pin_ids`, `zone1_hash`, typed `candidates_payload: GateCandidatesPayload` (retained in `cz-core/src/types/trace.rs` as v3 trace storage schema), ordered `emitted_ids`, `referenced_source_ids`, `exclude_caller_session_events`, `exclude_pinned_items`, `gate_fired`, `injected_tokens`, optional `turn_id` and `turn_cursor`, and `start_us`. There is no `SessionRevision` and no `RecallCandidateCheck`; before acquiring the writer lock, `cz-core` validates `emitted_ids ⊆ candidates_payload.candidates` IDs, `gate_fired == !emitted_ids.is_empty()`, and input bounds.
- Under one `BEGIN IMMEDIATE`, `commit_recall` revalidates full visibility of every candidate in `candidates_payload.candidates`, every Pin in `rendered_pin_ids` (plus `pinned = 1`), and every referenced `source_id` using SQL generated from the **same source** as `SandboxedReadHandle`'s `_cz_ev_*` / `_cz_it_*` views (`sandbox.rs` — covering Scope chain, Trust Tier, Quarantine/status, Supersession/Correction shadowing, Tombstones, plus `exclude_pinned_items` / `exclude_caller_session_events`). On ANY invalid ID, roll back completely and return `ERR_CONFLICT`. Otherwise atomically persist optional `Zone1CommitUpdate`, `last_turn_at`, the Gate `traces` row, and `session_turns` using v3 `start_session_turn_in_tx` (`ON CONFLICT(session_id, turn_id)` replaces `trace_ids_json`/`cursor_json` and resets `finalized = 0`; `RT-39`). A failed ledger write rolls back the entire transaction. `CommitRecallReceipt` returns `{ trace_id, turn_id, emitted_ids }`. `commit_zone1` applies the same Pin visibility revalidation and atomic `Zone1CommitUpdate` persistence.
- Each `commit_recall` / `commit_zone1` call sets `PRAGMA busy_timeout = min(25, config.busy_timeout_ms)` and restores `config.busy_timeout_ms` via RAII on every exit path. In `cz-coding`, `run_gate` (and `compile_zone1`) handles `Conflict` by dropping the rejected snapshot and re-running Phase A from fresh reads up to 3 retries (4 attempts; returning `Err(Conflict)` without rendering if exhausted). `<mem-recall>` XML is rendered ONLY from post-commit validated `emitted_ids` — or, on `Busy`, from the current attempt's unrejected snapshot with `trace_id: None, turn_id: None` (never a conflict-rejected snapshot). Any other error propagates without rendering.
- **Mutable writes (blocked / conditional, `PRV-01`, `RT-31`/`RT-32`).** Validate the bound Session, Channel and requested Scope in the writer transaction before every State Slot or Link mutation, including delete. Reject unbound or tainted writers with `ERR_PRIVILEGE_VIOLATION` before lookup or mutation. No invisible replacement, inherited shadow, pending value or read-back exception. Append-only Events and versioned Items retain `ING-06` and `TNT-05`. This rule does not permit omitting tainted evidence from a compound Item save.

### Request / Response Types Partition (`CON-06a`)

`crates/cz-core/src/types/` is partitioned into `ids.rs`, `context.rs`, `config.rs`, `records.rs`, `ops.rs`, `reads.rs`, `recall.rs`, and `trace.rs`, while coding-vertical policy and harness types live in `crates/cz-coding/src/types.rs`.

| Layer / Crate | Type Groups | Source |
| :--- | :--- | :--- |
| **`cz-core` (`types/ids.rs`)** | `ScopeId`, `EventId`, `ItemId`, `TraceId`, `SessionId`, `AuthorId`, `ChannelName`, `ResourceKey`, `LamportTs`, `EpochMs`, `TokenCount`, `Sha256Hex`, `WorkspaceRoot`; *blocked/post-PV2-A*: `LinkId`, `StateKey` | `CON-04`, `PV2-A` |
| **`cz-core` (`types/context.rs`)** | `RequestContext`, `ScopeChainRequest`, `HumanApproval`, `TrustTier`, `ForgetMode`, `TombstoneTarget`, `UnboundSessionPolicy` | `CON-04`, `STO-06`, `STO-09` |
| **`cz-core` (`types/config.rs`)** | `KernelConfig`, `ScoringProfile`, `EchoMarker`, `ChannelTrustPolicy`, `ToolTaintPolicy`, `KernelFeatures`, `SynchronousLevel` | `CON-06`, `PRV-07`, `TNT-01`, `TNT-08` |
| **`cz-core` (`types/records.rs`)** | `ScopeRecord`, `EventRecord`, `ItemRecord`, `ItemStatus`, `SessionState` (v3 fields), `SessionTurn` (v3 storage), `AnchorStatus` (v3 storage), `TombstoneRecord`, `SimilarItemHit`, `ForgetTargetPreview`; *blocked/post-PV2-A*: `StateSlotRecord`, `LinkRecord`, `LinkDirection`, `MemoryEvent`, `ItemRecord.{valid_from,valid_to}`, `SessionState.{meta,meta_version}` | `CON-04`, `CON-06`, `PV2-A` |
| **`cz-core` (`types/reads.rs`)** | `EventCursor`, `ListEventsRequest`, `EventPage`, `GetEventsRequest`, `ListItemsRequest`, `ItemCursor`, `ItemPage`, `ScopeStats`, `ScopeStatsReport` | `CON-06`, `PV2-A`, `PRV-06` |
| **`cz-core` (`types/recall.rs`)** | `WarmZone1State`, `Zone1Status`, `RecallCandidate`, `RecallCandidatesRequest`, `RecallCandidatesResponse`, `Zone1CommitUpdate`, `CommitZone1Request`, `CommitRecallRequest`, `CommitRecallReceipt` | `CON-06`, `PV2-A`, `PRV-04` |
| **`cz-core` (`types/trace.rs`)** | `TraceRecord` (with `gate_payload()`), `TraceOpKind`, `TraceFeedback`, `TraceStats`, `LatencySummary`, `GateCandidatesPayload`, `TraceCandidateSummary`, `GateDecisionReason` (retained in `cz-core` as v3 trace storage schema for Purge scrubbing and `trace_stats`) | `CON-06`, `TRC-01`, `ADR-0007` |
| **`cz-core` (`types/ops.rs`)** | `EnsureScopeRequest`, `GcReport`, `IngestRequest`/`IngestReceipt`, `SaveItemRequest`/`SaveItemReceipt`, `AnchorInput` (v3 storage), `HitSource`, `SearchHit` (`raw_bm25` and `pinned` already exist in v3, `PRV-27`), `SearchRequest`/`SearchResponse`, `SliceRequest`/`SliceResponse`, `FinalizeTurnRequest`/`FinalizeTurnReceipt` (v3 storage), `TurnOutcomeReceipt`, `FeedbackReceipt`, `InboxRequest`, `QuarantineReport`, `PruneReport`, `DiffReport`, `DoctorReport`; *blocked/post-PV2-A*: `PutStateRequest`, `DeleteStateRequest`, `ListStateRequest`, `AddLinkRequest`, `ListLinksRequest`, `UpdateSessionMetaRequest`, `RecordTraceRequest`/`RecordTraceReceipt` | `CON-06`, `PV2-A`, `PRV-27` |
| **`cz-coding` (`types.rs`)** | `GatePolicy`, `GateRequest`/`GateResponse`, `Zone1Request`/`Zone1Packet`, `OverflowWarning`, `ReplayRequest`/`ReplayReport`; *VS-02*: `ResumeRequest`/`ResumeResponse`, `VerifyRequest`/`VerifyResponse`, `ItemVerificationResult`, `ItemSummary`, `EventPointer`; *VS-04*: `ClaimRequest`/`ClaimResponse`, `ClaimRecord`, `HashConflict` | `CON-06`, `GAT-*`, `ZON-*`, `RES-*`, `CLM-*` |

---

## 4. Wire Contracts (`CON-07`)

### 4.1 Ingest Envelope (`POST /v1/ingest` & `mem ingest` JSONL)

```json
{
  "scope": "space:personal",
  "channel": "telegram",
  "event_time": 1765000000000,
  "author": "alice:human",
  "body": "Maya moved to SF, eats fish.",
  "external_ref": "tg:chat_42:msg_991",
  "entities": "Maya SF dinner",
  "title": "Dinner plans",
  "raw": "",
  "kind": "note",
  "root_id": "tg:chat_42:msg_991",
  "session_id": "sess_01",
  "meta": {}
}
```

| Field | Required | Constraints & Defaults |
| :--- | :--- | :--- |
| `scope` | **Yes** | Valid `ScopeId`; auto-creates root scope if missing only when `auto_create_scope = true` (default `true` for CLI/HTTP ingest, `parent_id = NULL` unless `parent_scope` supplied) |
| `channel` | **Yes** | Valid `ChannelName`; drives deterministic kernel `TrustTier` policy. Over HTTP, `memd` validates `channel` against the caller's connector token (`connectors.toml`); over CLI, `channel = "cli"` requires a controlling TTY (else `cli-unattended`, `provisional`). See [ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md) |
| `event_time` | **Yes** | Integer Unix epoch milliseconds (`>= 0`) |
| `author` | **Yes** | Valid `AuthorId` |
| `body` | **Yes** | UTF-8 string (may be empty only if `title` or `raw` is non-empty); max 256 KiB |
| `external_ref` | No | Optional idempotency key; unique within `(scope_id, external_ref)` |
| `entities` | No | Default `""`; kernel appends deterministic code-identifier splits from `entities`, `title`, and `body` |
| `title` | No | Default `""`; max 4 KiB |
| `raw` | No | Default `""`; max 1 MiB accepted; stored value (head + marker + tail) is at most `65,536` bytes *including* the `[...truncated by kernel...]` marker (`ING-03`) |
| `kind` | No | Default `"turn"`; open string (`1..=64` chars) |
| `root_id` | No | Default: `external_ref` if present, else the generated `EventId` |
| `session_id` | No | Persisted in `events.session_id`. When the transport binds a session (`RequestContext`), an envelope value MUST equal it (`ERR_PRIVILEGE_VIOLATION` otherwise). A `tainted` event flips `session_state.tainted = 1`; every event ingested while the session is tainted is itself stored `tainted` (`ING-06`) |
| `meta` | No | Default `{}`; JSON object; secrets redacted before storage. `meta.resources?: string[]` lists `ResourceKey`s the event touched (indexed by `cz-coding` via typed `Link`s with `rel = "touches"`, `WCH-*`) |

**Prohibited caller field**: An envelope containing a `trust_tier` key MUST be rejected with `ERR_PRIVILEGE_VIOLATION` on every surface (HTTP, UDS, CLI, MCP) so buggy connectors fail loudly instead of silently expecting self-certified trust. Any other unknown key is rejected with `ERR_INVALID_INPUT`.

### 4.2 Universal 6-Tool v1 MCP Surface (+ Post-v1 `memory_query`) (`CON-08`)

Every MCP tool runs over JSON-RPC 2.0 stdio and returns structured JSON (plus rendered `<mem-recall>` text for `memory_resume` and optional compact rendering for `memory_search`).

**Identity is not a tool argument.** `session_id`, `author_id`, and `workspace_root` come from the server's `RequestContext`, bound at launch (`MCP-05`). `scope` + `parent_scopes` MUST resolve to a chain contained in the bound chain; a request that would widen it (e.g. `parent_scopes: ["user:maya"]` from a pair session) fails with `ERR_PRIVILEGE_VIOLATION`. Without this, the session-taint wall (`TNT-05`) is bypassed by omitting `session_id`, and the multiplayer privacy guarantee (`US-18`) is bypassed by naming another compartment.

1. **`memory_resume`**
   - Input: `{ "scope": string, "parent_scopes"?: string[], "workspace_snapshot"?: WorkspaceSnapshot }`
   - Output: `{ "packet_xml": string, "token_count": int, "checkpoint": ItemSummary | null, "anti_patterns": ItemSummary[], "active_claims": ClaimRecord[], "workspace": WorkspaceSnapshot | null, "l2_pointers": EventPointer[], "trace_id": string }`
2. **`memory_search`**
   - Input: `{ "query": string, "scope": string, "parent_scopes"?: string[], "kind"?: string, "limit"?: int (1..=25, default 8), "include_events"?: bool (default true), "include_items"?: bool (default true), "verify_anchors"?: bool (default true), "compact"?: bool (default true) }`
   - Output: `{ "hits": SearchHit[], "total_candidates": int, "trace_id": string }`
3. **`memory_slice`**
   - Input: `{ "event_id": string, "scope": string, "parent_scopes"?: string[], "window"?: int (0..=20, default 6) }`
   - Output: `{ "center_event_id": string, "events": EventRecord[], "trace_id": string }`
4. **`memory_save`**
   - Input: `{ "scope": string, "kind": string, "title": string, "body": string, "tags"?: string, "pinned"?: bool (default false), "supersedes_id"?: string, "corrects_id"?: string, "source_ids"?: string[], "relies_on"?: string[], "root_id"?: string, "anchors"?: AnchorInput[], "meta"?: object }`
   - Output: `{ "item": ItemRecord, "similar_active": SimilarItemHit[], "dependent_item_ids": string[], "quarantined_by_taint": bool, "requires_human_approval": bool, "shadowing_blocked": bool }`
   - *Privilege rule*: MCP callers (LLM agents) CANNOT pass `HumanApproval`. If `pinned == true` or (`kind in ["rule","principle"]` on an explicitly `protected = 1` scope), `memory_save` MUST persist the item with `status = 'quarantined'`, `pinned = 0`, `meta_json.pending_approval = true` (recording `requested_pinned: true` if requested) and return `requires_human_approval: true`. Ordinary unpinned saves (including `rule`/`principle`) on non-protected scopes succeed without approval. `dependent_item_ids` is filtered to items visible under the caller's `Scope Binding` (`TNT-06`).
5. **`memory_verify`**
   - Input: `{ "item_ids": string[] (1..=50), "scope": string, "parent_scopes"?: string[] }`
   - Output: `{ "results": ItemVerificationResult[], "elapsed_ms": number }`
6. **`memory_claim`**
   - Input: `{ "scope": string, "resource": string, "intent": string, "ttl_sec"?: int (30..=3600, default 300), "expected_hash"?: string, "check_only"?: bool (default false) }`
   - Output: `{ "granted": bool, "claim": ClaimRecord | null, "active_peer_claims": ClaimRecord[], "hash_conflict": HashConflict | null }`
7. **`memory_query` *(Post-v1 — Deferred to `VS-06`, [ADR-0004](../docs/adr/0004-double-view-sqlite-authorizer-sandbox.md))***
   - Input: `{ "sql": string, "params"?: (string | number | null)[], "scope": string, "parent_scopes"?: string[] }`
   - Output: `{ "columns": string[], "rows": json[][], "truncated": bool, "row_count": int, "byte_count": int, "elapsed_ms": number, "trace_id": string }`

### 4.2b Conditional `mem rpc` protocol (`CON-08b`, PV2-B)

If a builder needs stdio, start with newline-delimited JSON-RPC 2.0. Use stdout for replies and stderr for diagnostics. Process one bounded request at a time. Exact framing limits and supported runtimes must be settled before publication.

- **PRV-02 / RT-33–34.** Require explicit Author and primary Scope at launch (`--author` / `MEM_AUTHOR`, `--scope` / `MEM_SCOPE`). Bind optional extra roots and workspace root once. Use the operator-bound Session or generate one from `Entropy` once per process. Reuse the same explicit Session when reconnecting a continuing run. No unbound mode or shared default. Channel defaults to provisional `rpc`, with unattended trusted overrides downgraded per ADR-0008.
- **PRV-03 / RT-35.** Start with `event.append`, `event.slice`, `item.put`, `item.get`, `item.list`, `recall` and `session.taint` for the current Session only. Each reachable Kernel operation must take the launch-bound `RequestContext` and enforce narrowing on every resolved chain, object, parent and write. No automatic Scope creation. Context-free Rust operations are ineligible. Reject request identity, Channel, workspace, approval, trust and unknown fields, including nested envelopes. Widening or caller-supplied trust yields `ERR_PRIVILEGE_VIOLATION`.
- No global diagnostics, Trace access, maintenance, inbox, Quarantine mutation, approval, erasure or other Session management. No RPC path may construct `HumanApproval`. Protected and pinned saves follow MCP Quarantine rules. New methods require separate review and isolation tests.

### 4.3 Optional `memd` HTTP / Unix Domain Socket Endpoints (`CON-09`)

Built in `VS-04` only if the embedded WAL `Fixture 6` benchmark or HTTP connector needs justify a daemon (**OPEN-05**). Served over Unix socket (`$MEM_HOME/memd.sock`, mode `0600`) and optional loopback-only HTTP (`127.0.0.1:<port>`, default `127.0.0.1:7742`, NEVER `0.0.0.0`).

- **Per-client `RequestContext` contract ([ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md))**:
  - **UDS (`0600`, same UID)**: Edge adapters (`cz-mcp`, `mem`) forward their launch-bound `RequestContext` in an explicit `ctx` envelope field (`{ "ctx": { "session_id", "author_id", "channel", "binding", "workspace_root" }, "payload": ... }`). `memd` enforces narrowing against `ctx.binding` and NEVER accepts `HumanApproval` over the wire (approval commands run locally in `mem` CLI).
  - **Loopback HTTP**: Every HTTP request MUST carry `Authorization: Bearer <token>` matching `$MEM_HOME/connectors.toml` (mode `0600`, which binds each token to `(allowed_channels, allowed_scopes)`), an exact `Host` header naming the bound loopback address, no `Origin` header (`403`), and JSON/NDJSON `Content-Type` (`DAE-01`). `memd` rejects any request whose `channel` or `scope` exceeds its token's grant (`ERR_PRIVILEGE_VIOLATION`).

| Method & Path | Purpose | Sync Durability |
| :--- | :--- | :--- |
| `GET /v1/health` | Liveness, schema version, WAL stats, queue depth | Read-only |
| `POST /v1/ingest` | Ingest 1 JSON object or NDJSON batch (`Content-Type: application/json` or `application/x-ndjson`) | Awaits WAL `COMMIT` ACK |
| `POST /v1/gate` | Execute `<50 ms` pre-turn Gate + Zone 1/2 check | Read + `session_state` write (awaits WAL ACK; never dropped) + trace write |
| `POST /v1/resume` | Execute `memory_resume(scope)` | Read-only + trace write |
| `POST /v1/search` | Execute `memory_search` | Read-only + trace write |
| `POST /v1/slice` | Execute `memory_slice` | Read-only + trace write |
| `POST /v1/items` | Execute `memory_save` | Awaits WAL `COMMIT` ACK |
| `POST /v1/verify` | Execute `memory_verify` | Read-only + `anchor_cache` update |
| `POST /v1/claims` | Execute `memory_claim` | Awaits WAL `COMMIT` ACK |
| `POST /v1/session/taint` | Monotonically mark `session_taint = 1` | Awaits WAL `COMMIT` ACK |
| `POST /v1/session/watch` | Append `watched_resources` for session | Awaits WAL `COMMIT` ACK |
| `POST /v1/query` *(Post-v1)* | Execute sandboxed `memory_query` | Read-only + trace write |

### 4.4 Canonical `<mem-recall>` and `L0 TOC` Wire Formats (`CON-10`)

- **Zone 1 `L0 TOC`** (plain Markdown wrapped in HTML comments; hard cap `<= 800` tokens):
  ```markdown
  <!-- MEM L0 TOC (scope: <scope_chain> · hash: <zone1_hash_12>) -->
  ## Hard Invariants
  - [<kind> · <scope_id> · <item_id>] <title>: <compact_body>

  ## Memory Map
  - <scope_id>: <bucketed_item_count> items, <bucketed_event_count> events (<top_tags_or_entities>)
  <!-- /MEM L0 TOC -->
  ```
  Counts are bucketed to their leading power of ten (`0`, `1+`, `10+`, `100+`, `1k+`, `10k+`, ...). Raw counts change on every ingested turn, so un-bucketed counts would make every recompile byte-different and bust a warm KV cache (`ZON-01`, `P6`).
- **Zone 2 Recall Wrapper** (all dynamic injections use `<mem-recall>` so echo-stripping is 100% deterministic):
  ```xml
  <mem-recall op="gate|resume|peer_change_alert|conflict_escalation" scope="<scope_id>">
  ...body...
  </mem-recall>
  ```

### 4.5 CLI Surface & Exit Codes (`CON-11`)

Binary: `mem` (daemon binary: `memd`). All commands support `--json` for machine output and `--db <path>` / `--socket <path>`.

| Command | Purpose |
| :--- | :--- |
| `mem ingest --scope <id> [--channel <ch>] [--parent <id>]` | Stream JSONL from stdin into the Ingest Pipeline |
| `mem gate --scope <id> [--session <id>] [--files <csv>]` | Run `<50 ms` pre-turn Gate + Zone 1/2 output. Reads the prompt from **stdin**, never argv: Linux caps one argv string at 128 KiB (`MAX_ARG_STRLEN`) and argv is visible to every local user via `ps` |
| `mem hook <user-prompt-submit\|post-tool-use\|stop> [--scope <id>]` | Run Gate, tool observation or turn ingest from harness JSON. Requires explicit Scope (`MEM_SCOPE` or flag) and Session (launch or harness); hook errors exit 1 (`CLI-05`). |
| `mem resume <scope_id> [--session <id>]` | Print Zone-2 `Resume Packet` |
| `mem search <query> --scope <id> [--kind <k>] [--limit <n>]` | Run 4-slot FTS5 + MMR search |
| `mem slice <event_id> --scope <id> [--window <n>]` | Print raw L2 causal slice |
| `mem save --scope <id> --kind <k> --title <t> --body <b> [--tags <t>] [--pin] [--supersedes <id>] [--corrects <id>] [--approve]` | Save curated `Item`; `--pin` / `--approve` supplies `HumanApproval` only after the controlling-TTY challenge of `CLI-02` |
| `mem verify <item_id...> --scope <id>` | Live per-worktree ground-truth `Anchor` check |
| `mem claim <resource> --scope <id> --author <a> --intent <i> [--ttl <sec>] [--expected-hash <h>]` | Acquire/check advisory `Claim` |
| `mem inbox [--scope <id>] [--limit <n>] [--include-tainted]` | Non-blocking review of quarantined/pending `Items` (no TTY needed for untainted pending saves; `--include-tainted` requires the `CLI-02` TTY challenge; `TNT-02`) |
| `mem approve <item_id...> [--pin] [--reason <r>]` / `mem approve --session-id <id> [--reason <r>]` | Human approval promoting one or more quarantined items (one TTY challenge per batch) or clearing `Session Taint` |
| `mem quarantine <item_id> --reason <r>` | Quarantine item and cascade to relying dependents |
| `mem forget <target_id> --reason <r> --yes [--purge]` | Hide via `Tombstone` (default) or physically scrub SQLite/FTS5/WAL bytes (`--purge`, [ADR-0007](../docs/adr/0007-erasure-hide-vs-purge.md)) |
| `mem session prune --older-than <duration> [--include-tainted] --reason <r>` | Human-approved deletion of old `session_state` rows (skips `tainted = 1` unless `--include-tainted`; `STO-07`) |
| `mem trace [--last <n>] [--scope <id>]` | Inspect recent `traces` (incl. `emitted_ids` and `cited_ids`) |
| `mem diff --scope <id> --since <duration_or_ms>` | Show `Items`, `Events`, `Tombstones`, and `Anchors` changed since timestamp |
| `mem replay [--last <n>] [--threshold <f>] [--margin <f>] [--mmr-lambda <f>] [--max-card-tokens <n>]` | Offline non-regression replay over logged `traces` (incl. cited-ID retention) |
| `mem doctor` | Verify WAL integrity, FTS5 sync, view self-test, and optional socket health |
| `mem rpc --scope <id> --author <id> [--channel <ch>]` | Proposed stdio adapter, with environment equivalents under `CON-08b` (conditional PV2-B) |
| `mem mcp` | Run 6-tool v1 Coding-Agent MCP stdio server |
| `mem query <sql> --scope <id> [--include-tainted]` *(Post-v1)* | Deferred to `VS-06`: run sandboxed read-only SQL |

**Canonical Exit Codes**: `0` OK · `2` invalid arguments/input · `3` sandbox or privilege denied · `4` not found · `5` conflict (OCC hash mismatch or active peer claim) · `6` timeout / resource cap exceeded · `10` internal/storage error.

---

## 5. Canonical Error Codes (`CON-12`)

Every `KernelError` maps deterministically to one stable `code` string across Rust, HTTP, MCP, and CLI:

| `KernelError` Variant | Wire Code | HTTP | CLI Exit |
| :--- | :--- | :--- | :--- |
| `InvalidInput` | `ERR_INVALID_INPUT` | `400` | `2` |
| `ScopeNotFound` / `ItemNotFound` / `EventNotFound` / `TraceNotFound` / `LinkNotFound` | `ERR_NOT_FOUND` | `404` | `4` |
| `Conflict` (conflicting immutable Event reference or optimistic CAS mismatch) | `ERR_CONFLICT` | `409` | `5` |
| `ScopeCycle` / `LineageCycle` | `ERR_CYCLE_DETECTED` | `409` | `5` |
| `PrivilegeViolation` | `ERR_PRIVILEGE_VIOLATION` | `403` | `3` |
| `Unauthorized` (missing/invalid `memd` bearer token, bad `Host`, `Origin` present) | `ERR_UNAUTHORIZED` | `401` | `3` |
| `SandboxDenied` | `ERR_SANDBOX_DENIED` | `403` | `3` |
| `QueryTimeout` | `ERR_QUERY_TIMEOUT` | `408` | `6` |
| `BudgetExceeded` | `ERR_BUDGET_EXCEEDED` | `422` | `6` |
| `PayloadTooLarge` | `ERR_PAYLOAD_TOO_LARGE` | `413` | `2` |
| — (not a `KernelError`: transports map `ClaimResponse.hash_conflict != null`, `CLM-02`) | `ERR_HASH_CONFLICT` | `409` | `5` |
| `Busy` | `ERR_STORAGE_BUSY` | `503` | `10` |
| `InvariantViolation` (`verify_invariant!` failed closed, `ENG-04`) | `ERR_INTERNAL_INVARIANT` | `500` | `10` |
| `Storage` | `ERR_STORAGE` | `500` | `10` |

---

## 6. Limits & Budgets (`CON-13`)

Single source of truth for every number the behavioral specs enforce. If a number elsewhere in the kit disagrees with this table, this table wins and the other file has a bug.

| Budget | Value | Owner |
| :--- | :--- | :--- |
| Zone 1 `L0 TOC` | `<= 800` estimated tokens (`<= 680` for pins, `>= 120` reserved for Memory Map) | `ZON-01` |
| Gate recall card | default `180` (`GatePolicy.max_card_tokens`), hard cap `250`; `400` only when carrying peer alerts or `[CONFLICT ESCALATION]` | `GAT-02` |
| Resume Packet | target `400–600`, hard cap `650` tokens | `RES-02` |
| `memory_query` *(Post-v1)* | `500 ms`, `50` rows, `16,384` bytes of JSON output | `SBX-04` |
| Sandbox SQL text *(Post-v1)* | `<= 16,384` bytes (`SQLITE_LIMIT_SQL_LENGTH`) | `SBX-01` |
| Read value/row length | `1,048,576` bytes (`SQLITE_LIMIT_LENGTH`; must exceed the largest storable row) | `SBX-01` |
| Ingest fields | `title <= 4 KiB`, `body <= 256 KiB`, `raw` accepted `<= 1 MiB`, stored `raw <= 65,536` bytes incl. marker | `ING-01`, `ING-03` |
| Item provenance | `source_ids`: at most 128 Event IDs or external references, each at most 512 UTF-8 bytes, at most 64 KiB for the serialized JSON array | `TNT-03`, `P7` |
| Item and Event `meta` | Item meta is a JSON object with `meta_json <= 64 KiB`; nesting `<= 127` levels for both, the deepest value `serde_json` reads back (`ERR_INVALID_INPUT` beyond, checked before sanitizing); a stored row whose `meta_json` cannot be decoded reads back as `null` instead of failing the scoped read | `ING-03`, `ZON-01` |
| Gate Trace `candidates_json` & recall/Zone 1 commits (`commit_recall`, `commit_zone1`) | `<= 50` candidates; serialized `candidates_json <= 992 KiB` (the 1 MiB row-length bound above minus 32 KiB for the rest of the Trace row; v3 had no cap); every `f64` finite; `trigger_candidate_id`, when set, is a payload candidate; `commit_recall`: `rendered_pin_ids <= 256`, `zone1_update.pinned_ids <= 256`, `referenced_source_ids <= 256` (`ev_`/`it_` only); `commit_zone1`: `update.pinned_ids <= 256` (`ERR_INVALID_INPUT`, checked before the writer lock) | `CON-06`, `TRC-01` |
| Scoped Event, Item & Recall reads (`PV2-A`) | `list_events`: `limit` `1..=100`, `kinds <= 16`; `get_events`: `<= 128` (chunked under `SQLITE_LIMIT_VARIABLE_NUMBER = 64`); `list_items`: `1..=500`; `retrieve_recall_candidates`: `1..=50` | `CON-06`, `PRV-06` |
| `memd` request *(if built in `VS-04`)* | body `<= 4 MiB`, NDJSON `<= 500` lines | `DAE-01` |
| `memd` batcher *(conditional, `OPEN-05`)* | `25 ms` / `64` ops / queue `512` (only if embedded WAL fails `Fixture 6`) | `DAE-02` |
| Scope hierarchy | depth `<= 16`; bound chain `<= 32` scopes | `STO-05`, `STO-06` |
| Claim TTL | `30..=3600 s`, default `300 s` | `CLM-01` |
| Anchors | file read `<= 1 MiB`; relocation scan `<= 5,000` lines; verify only top `<= 12` candidates | `ANC-01`..`ANC-03` |
| Watchlist | `<= 256` watched resources per session | `WCH-02` |
| Latency | Gate p50 `< 30 ms`, p99 `< 50 ms`; Resume `< 25 ms` excluding workspace-snapshot acquisition; both measured at the scale envelope below | `GAT-*`, `RES-01` |
| Scale envelope | Provisional: `1M` events, `50k` items, `2 GB` store, laptop-class SSD (tunable after dogfooding `VS-01`..`VS-04`) | `VS-05` perf criteria |
| Trace retention | `30` days (`KernelConfig.trace_retention_days`) | `TRC-04` |
| Working State (`state_slots`) | `slot_key <= 256` chars; `value_json <= 256 KiB`; `list_state` default `100`, max `500` | `STA-01`, `STA-02` |
| Typed Links (`links`) | `src_id`/`dst_id <= 256` chars; `rel <= 64` chars; `meta_json <= 64 KiB`; `list_links` `node_ids <= 256`, default limit `100`, max `500` | `LNK-01`, `LNK-02` |
| `cz-core` production size budget | `5,500–6,500 LOC` target / `> 7,000 LOC` alarm dropped for `PV2-A` (`PRV-19`; v3 extraction landed at `≈11.2k` non-test LOC; target revision or further extraction is tracked as a `PV2-A` follow-up in [09](09-WORK-PACKETS.md), while module ownership is enforced by `make check-boundary` and `ast-grep`) | `PV2-A`, `PRV-19` |
