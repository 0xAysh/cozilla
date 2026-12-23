-- ============================================================================
-- CORE TABLES (5: scopes, events, items, tombstones, traces)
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

-- 3. L0 / L1: Versioned Knowledge Items (Open kind, CoW Supersession & Correction)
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
  updated_at    INTEGER NOT NULL,
  valid_from    INTEGER,
  valid_to      INTEGER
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

-- 4. Tombstones & Non-Regression Traces (Always On)
CREATE TABLE IF NOT EXISTS tombstones (
  target_id  TEXT PRIMARY KEY,
  deleted_at INTEGER NOT NULL,
  reason     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS traces (
  trace_id         TEXT PRIMARY KEY,          -- ULID ("tr_<26-char ULID>")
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
CREATE INDEX IF NOT EXISTS idx_traces_time ON traces(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_traces_scope_time ON traces(scope_id, created_at DESC);

-- ============================================================================
-- DAY-1 SIDECARS (Joined by item_id / scope_id / event_id — zero edits to core tables)
-- ============================================================================

-- Sidecar 1: Opt-In Ground-Truth Anchors + Per-Worktree Freshness Cache (OPEN-03)
CREATE TABLE IF NOT EXISTS anchors (
  id          TEXT PRIMARY KEY,               -- ULID ("an_<26-char ULID>")
  item_id     TEXT NOT NULL REFERENCES items(id),
  verifier    TEXT NOT NULL CHECK (length(verifier) BETWEEN 1 AND 64),
  ref_json    TEXT NOT NULL CHECK (json_valid(ref_json)),
  fingerprint TEXT NOT NULL,                  -- SHA-256 hex (64 lowercase hex chars) or "" for file_exists (Rust: Option<Sha256Hex>)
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

-- Sidecar 2: Short-TTL Advisory Claims
CREATE TABLE IF NOT EXISTS claims (
  scope_id   TEXT NOT NULL REFERENCES scopes(id),
  resource   TEXT NOT NULL CHECK (length(resource) BETWEEN 1 AND 256),
  author_id  TEXT NOT NULL CHECK (length(author_id) BETWEEN 1 AND 128),
  intent     TEXT NOT NULL CHECK (length(intent) BETWEEN 1 AND 256),
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (scope_id, resource, author_id)
);
CREATE INDEX IF NOT EXISTS idx_claims_scope_exp ON claims(scope_id, expires_at);

-- Sidecar 3: Durable Per-Session Runtime State (Survives short-lived hook processes; never deleted by GC)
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
  zone1_pinned_ids_json  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(zone1_pinned_ids_json)), -- rendered Pin IDs pull-verified on warm reads (ZON-02)
  scope_chain_hash       TEXT,                  -- SHA-256 of the full resolved chain; any change forces Zone 1 recompile (ZON-02)
  last_turn_at           INTEGER,               -- last run_gate call; KV-cache coldness is measured from here (ZON-02)
  updated_at             INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_session_scope ON session_state(scope_id, updated_at DESC);

-- Sidecar 4: Resource index for the Watchlist (populated at ingest from meta.resources[]; WCH-01..03)
CREATE TABLE IF NOT EXISTS event_resources (
  resource TEXT NOT NULL CHECK (length(resource) BETWEEN 1 AND 256),
  event_id TEXT NOT NULL REFERENCES events(id),
  PRIMARY KEY (resource, event_id)
) WITHOUT ROWID;

-- Sidecar 5: Per-Session Turn Trace Ledger (keyed by (session_id, turn_id) -> atomic finalize_turn)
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
CREATE INDEX IF NOT EXISTS idx_session_turns_updated ON session_turns(updated_at);
CREATE INDEX IF NOT EXISTS idx_session_turns_session_active
  ON session_turns(session_id, finalized, created_at DESC);

CREATE TABLE IF NOT EXISTS change_log (
  seq         INTEGER PRIMARY KEY AUTOINCREMENT,
  target_kind TEXT NOT NULL CHECK (target_kind IN ('event','item')),
  target_id   TEXT NOT NULL,
  scope_id    TEXT NOT NULL,
  op          TEXT NOT NULL CHECK (op IN ('upsert','tombstone','purge','quarantine','retire')),
  updated_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_change_log_target ON change_log(target_id);

-- v5 (M4b): Scoped typed Links between Events, Items, and `entity:<norm>` keys (STO-12).
-- `rel` charset `[a-z0-9_:-]` is Rust-enforced (`links.rs`), like `anchors.verifier`.
CREATE TABLE IF NOT EXISTS links (
  id         TEXT PRIMARY KEY,
  scope_id   TEXT NOT NULL REFERENCES scopes(id),
  src_id     TEXT NOT NULL,
  rel        TEXT NOT NULL CHECK (length(rel) BETWEEN 1 AND 64),
  dst_id     TEXT NOT NULL,
  trust_tier TEXT NOT NULL CHECK (trust_tier IN ('trusted','provisional','tainted')),
  weight     REAL NOT NULL DEFAULT 1.0 CHECK (weight > 0.0 AND weight <= 1000.0),
  meta_json  TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(meta_json)),
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_links_src ON links(scope_id, src_id, rel);
CREATE INDEX IF NOT EXISTS idx_links_dst ON links(scope_id, dst_id, rel);

-- v5 (M4b): Zero-cost per-Item outcome counters (TRC-02b).
CREATE TABLE IF NOT EXISTS item_utility (
  item_id        TEXT PRIMARY KEY REFERENCES items(id) ON DELETE CASCADE,
  shown_count    INTEGER NOT NULL DEFAULT 0 CHECK (shown_count >= 0),
  cited_count    INTEGER NOT NULL DEFAULT 0 CHECK (cited_count >= 0),
  helped_count   INTEGER NOT NULL DEFAULT 0 CHECK (helped_count >= 0),
  hurt_count     INTEGER NOT NULL DEFAULT 0 CHECK (hurt_count >= 0),
  last_shown_at  INTEGER,
  last_useful_at INTEGER
);

-- v6 (M4c): Continual-learning watermarks and the per-run curation cost ledger (CON-02 §2.2,
-- CUR-02..CUR-04). Both tables reference `scopes(id)`, so ephemeral Scope GC keeps the Scope row.
CREATE TABLE IF NOT EXISTS curation_state (
  scope_id                TEXT PRIMARY KEY REFERENCES scopes(id),
  last_curated_lamport_ts INTEGER NOT NULL DEFAULT 0 CHECK (last_curated_lamport_ts >= 0),
  last_curated_at         INTEGER,
  last_rem_at             INTEGER,
  surprise_watermark_ts   INTEGER NOT NULL DEFAULT 0 CHECK (surprise_watermark_ts >= 0),
  updated_at              INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS curation_budget_log (
  id                    TEXT PRIMARY KEY,
  scope_id              TEXT NOT NULL REFERENCES scopes(id),
  tier                  TEXT NOT NULL CHECK (tier IN ('digest','deep_dream','rem_synthesis','post_mortem')),
  model_id              TEXT NOT NULL,
  reasoning_effort      TEXT,
  input_tokens          INTEGER NOT NULL DEFAULT 0 CHECK (input_tokens >= 0),
  cached_input_tokens   INTEGER NOT NULL DEFAULT 0 CHECK (cached_input_tokens >= 0),
  output_tokens         INTEGER NOT NULL DEFAULT 0 CHECK (output_tokens >= 0),
  estimated_cost_micros INTEGER NOT NULL DEFAULT 0 CHECK (estimated_cost_micros >= 0),
  deltas_applied        INTEGER NOT NULL DEFAULT 0 CHECK (deltas_applied >= 0),
  created_at            INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_curation_budget_time ON curation_budget_log(created_at DESC);
