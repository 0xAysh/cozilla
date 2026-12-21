# 02 — Storage, CoW Scopes, Change Log, and Scoped Read Handle

Normative DDL, interfaces, and limits live in [01-CONTRACTS.md](01-CONTRACTS.md) (`CON-02`, `CON-03`, `CON-04`, `CON-12`, `CON-13`). This spec defines SQLite WAL initialization, strictly additive migrations (`v4`–`v8`), `Scope` isolation, Bi-Temporal `Items`, Scoped `Links`, `Tombstones`/`--purge`, the durable `change_log`, and the `SandboxedReadHandle` + C-level read-only SQL authorizer (`M4a`, [ADR-0004](../docs/adr/0004-double-view-sqlite-authorizer-sandbox.md)).

---

## 1. SQLite WAL, Additive Migrations & Durability (`STO-01`..`STO-04`)

- **`STO-01` (Initialization & Additive Schema Evolution)**:
  - `Kernel::open` MUST execute in order:
    1. Create parent directories if missing (`$MEM_HOME` mode `0700`).
    2. Open the writer connection with `SQLITE_OPEN_READ_WRITE | SQLITE_OPEN_CREATE`.
    3. Outside any transaction, apply `PRAGMA journal_mode = WAL; PRAGMA synchronous = <level>; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;` (`NORMAL` unless `OPEN-05` chooses `FULL`), then read back `journal_mode` (`"wal"`) and `foreign_keys` (`1`), failing with `KernelError::Storage` otherwise.
    4. Check `PRAGMA user_version` against `CURRENT_SCHEMA_VERSION`. Reject negative or newer unsupported versions (`KernelError::Storage`, never downgrade). Before migrating an existing file-backed store (`0 < user_version < CURRENT_SCHEMA_VERSION`), snapshot the pre-migration database (capturing WAL state) outside any transaction via `VACUUM INTO` to a sibling temp file, verify its `user_version` matches the expected pre-migration version, set mode `0600` (Unix), and atomically publish `<db_path>.v<user_version>.bak` without following symlinks or overwriting an existing backup (`KernelError::Storage` on symlink/non-file target). When upgrading, re-read `user_version` inside `BEGIN IMMEDIATE` before applying migrations:
       - `0` → initialize current schema and set `CURRENT_SCHEMA_VERSION`.
       - `1 → 2 → 3` (`M0`, live): ordered additive migrations preserving all existing rows.
       - `3 → 4` (`M3`, Done): add `change_log` + `idx_change_log_target` (`CON-02` §2.2).
       - `4 → 5` (`M4b`): add `items.valid_from`/`items.valid_to` (Bi-Temporal Validity), `links` + indexes, and `item_utility` (`CON-02` §2.2, `STO-11`, `STO-12`).
       - `5 → 6` (`M4c`): add `curation_state` + `curation_budget_log` (per-scope continual-learning watermark, surprise cursor, and hard token/dollar budget ledger, `CON-02` §2.2, `CUR-04`).
       - `6 → 7` (`M5a`): add `claims.generation` + `claim_seq` (`CON-02` §2.2, `CLM-01`).
       - `7 → 8` (`M5b`): add `replica_id` columns on `events`/`items`/`tombstones`/`links` + `sync_watermarks` (`CON-02` §2.2, `SYN-01`).
    - Every migration MUST be strictly additive (no destructive drops), verified against both fresh and populated prior-version stores, and advance `user_version` in the same transaction.
  - Per-connection PRAGMAs (`synchronous`, `foreign_keys`, `busy_timeout`) apply to both writer and every reader connection. Under `synchronous = NORMAL` in WAL mode, committed transactions survive process crashes but may roll back on OS crash / power loss.
- **`STO-02` (Reader / Writer Isolation)**:
  - Every read runs on a separate `SQLITE_OPEN_READONLY` connection (`PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;`) wrapped in a per-request `SandboxedReadHandle` (`SBX-05`). Readers never block writers; writers never block readers.
- **`STO-03` (Monotonic `lamport_ts` & Cross-Replica Tie-Breaker)**:
  - Every `events` insert assigns `lamport_ts = max(events.lamport_ts) + 1` (or `1` if empty) inside `BEGIN IMMEDIATE`, enforced by `UNIQUE INDEX idx_events_lamport`.
  - In `M5b` (schema `v8`), cross-device sync orders events causally by `(lamport_ts, replica_id, id)` (`SYN-01`).
- **`STO-04` (FTS5 Sync & Integrity)**:
  - `events_fts` (`trg_events_ai`) and `items_fts` (`ai`/`ad`/`au`) stay synchronized with their content tables.
  - `events` rows are NEVER updated or deleted except by human-approved `ForgetMode::Purge` (`STO-09`).
  - `Kernel::doctor()` runs `PRAGMA quick_check`, `PRAGMA foreign_key_check`, and `integrity-check` on both `events_fts` and `items_fts`.

---

## 2. CoW Hierarchical Scopes, Visibility & Erasure (`STO-05`..`STO-10`)

- **`STO-05` (Scope Creation & Cycle Guard)**:
  - `ensure_scope(EnsureScopeRequest { id, parent_id, ephemeral, protected })` is idempotent for identical lineage.
  - If `id` exists with a different `parent_id`, return `ERR_INVALID_INPUT` (immutable lineage).
  - For `parent_id = Some(p)`: verify `p` exists (`ERR_NOT_FOUND`), `p != id`, ancestor depth `<= 16`, and no cycle (`ERR_CYCLE_DETECTED`).
- **`STO-06` (Single & Multi-Root Scope Chain Resolution)**:
  - Given `ScopeChainRequest { primary, extra_roots }`:
    1. Walk `primary` up `parent_id` until `NULL`, assigning `depth = 0, 1, 2, ...`.
    2. Walk each `root` in `extra_roots` in caller order, assigning strictly increasing depths after the prior chain and skipping any already-bound `scope_id` (preserving its smallest depth).
    3. Total bound scopes MUST be `<= 32` (`ERR_INVALID_INPUT`).
  - Every public read method validates that the resolved chain is a subset of `RequestContext.binding` (`ERR_PRIVILEGE_VIOLATION` on widening).
  - *Compartment isolation*: A pair session bound to `[session:pair, repo:pay, org:acme]` omits `user:*` completely—zero private rows can enter `_ctx_scopes`.
- **`STO-07` (Ephemeral Scope GC & Human-Approved Session Pruning)**:
  - `gc_ephemeral_scopes(older_than_ms)` selects `scopes` where `ephemeral = 1 AND created_at < older_than_ms` with no child scopes and no `pinned = 1` items:
    1. Insert `Tombstone` rows (reason `"ephemeral_scope_gc"`) for all non-tombstoned `events`, `items`, and (`M4b`) `links` in that scope, mark tombstoned active items `status = 'retired'` (leaving `quarantined` items `quarantined`), delete expired/ephemeral `claims` in that scope, and append `change_log` entries (`M3`, plus `link_change_log` in `M5b`) so sidecars drop vectors and sync deletions.
    2. **NEVER delete `session_state` rows in automated GC.** Doing so would silently clear `Session Taint` without `HumanApproval` (`TNT-02`, `RT-27`).
    3. Leave `scopes` row intact if FK-referenced by retained `events`/`items`/`session_state`.
  - `prune_sessions(older_than_ms, include_tainted, approval: HumanApproval)` deletes old `session_state` rows ONLY under explicit `HumanApproval`; skips `tainted = 1` rows unless `include_tainted == true`.
- **`STO-08` (`scoped_items` Visibility & Shadowing Precedence)**:
  An `Item` `i` is visible in `scoped_items` at `scope_depth = s.depth` iff ALL hold:
  1. `i.scope_id` is in `_ctx_scopes` at `s.depth`.
  2. `i.id` is NOT in `tombstones`.
  3. `i.trust_tier != 'tainted'`.
  4. `i.status = 'active'` (`Freshness` is a per-worktree read-time observation, NEVER an `items.status` value, `OPEN-03`).
  5. No `Item` `c` exists in `_ctx_scopes` at `s2.depth` with:
     - `c.id != i.id` and `c.trust_tier != 'tainted'`,
     - `c.status = 'active' OR (c.status = 'retired' AND c.id IN tombstones)` (`OPEN-04`: forgotten active successors keep shadowing so old facts do not resurrect; quarantined or untombstoned retired copies never shadow),
     - `s2.depth <= s.depth` (broader ancestors never shadow narrower child CoW overrides),
     - `c.trust_tier = 'trusted' OR i.trust_tier != 'trusted'` (provisional never shadows trusted),
     - `c.supersedes_id = i.id OR c.corrects_id = i.id`.
- **`STO-09` (Tombstones & Physical Purge — [ADR-0007](../docs/adr/0007-erasure-hide-vs-purge.md))**:
  - `forget(target, mode, reason, approval)` requires `HumanApproval`, records `(target_id, clock.now_ms(), reason)` in `tombstones` (idempotent), and for `ItemId` sets `pinned = 0` and updates `status = 'retired'` ONLY if `status == 'active'` (preserving `quarantined`).
  - **`ForgetMode::Hide`** (default): Target disappears immediately from all scoped views, searches, slices, warm `Zone 1` (via `zone1_pinned_ids` pull-verification, `ZON-02`, `RT-29`), and `change_log` records `op = 'tombstone'` (`M3`, causing `cz-embed` to delete its vector). Re-ingesting the same `external_ref` returns `deduplicated: true, tombstoned: true` without resurrecting the row.
  - **`ForgetMode::Purge`** (`mem forget --purge`): Performs `Hide` PLUS:
    1. Overwrites payload columns (`title`, `body`, `raw`, `entities`, `meta_json`, `tags`) with `''` / `'{}'` (`title = '-'` for items) while keeping `id`, `scope_id`, `lamport_ts`, `root_id` for lineage.
    2. Deletes `anchors` (cascading to `anchor_cache`), deletes `event_resources` rows for purged Events, deletes (`M4b`) `item_utility` rows for purged Items (explicitly, since purged `items` rows are retained for lineage so `ON DELETE CASCADE` does not fire) and all `links` rows whose `src_id` or `dst_id` equals the purged target, and scrubs target IDs/text from `traces`.
    3. Removes old FTS5 entries and runs `'optimize'` on the affected FTS5 index.
    4. Runs under `PRAGMA secure_delete = ON` (restored via RAII) + `PRAGMA wal_checkpoint(TRUNCATE)`.
    5. Appends `change_log` `op = 'purge'` (`M3`) and a payload-free `kind = "purged"` audit `Event` (`external_ref = "audit:purge:<target_id>"`).
    6. When sibling pre-migration backup files (`<db_file>.v<N>.bak`, `STO-01`) exist, `mem forget --purge` prints one warning line on `stderr` naming them so operators scrubbing a leaked secret know to remove old backups manually (`stdout` / `--json` unchanged).
- **`STO-10` (Durable `change_log` Cursor — `M3`, Schema `v4`)**:
  - Append `change_log(target_kind, target_id, scope_id, op, updated_at)` inside the mutation's `BEGIN IMMEDIATE` transaction, with one entry per applicable target and operation in the [Durable Change Log contract](01-CONTRACTS.md#34-key-behavioral-contracts-on-kernel-con-06a).
  - `Kernel::read_change_log(after_seq, limit)` (`1..=500`) returns ordered `(seq, target_kind, target_id, scope_id, op, updated_at)` metadata with zero payload bytes.
  - `Kernel::read_untainted_index_records(ids)` returns text strictly for non-tombstoned, `trust_tier != 'tainted'`, active `Items` and untainted `Events` (never exposing tainted, quarantined, retired, or tombstoned payloads to `cz-embed` or other projectors).
- **`STO-11` (Bi-Temporal Validity on `Items` — `M4b`, Schema `v5`)**:
  - `items.valid_from` and `items.valid_to` are nullable `INTEGER` epoch-ms columns distinct from transaction time `updated_at`. Because SQLite `ALTER TABLE ADD COLUMN` cannot express a cross-column `CHECK`, `valid_to > valid_from` (when both are present) is enforced in Rust (`save_item` / `apply_sync_delta`, returning `ERR_INVALID_INPUT`).
  - When `as_of: Option<EpochMs>` is omitted (`None`, default), `scoped_items` returns currently active unshadowed items (including open-ended items with `valid_to IS NULL` and items whose `[valid_from, valid_to)` covers `clock.now_ms()`, while expired closed windows `valid_to <= clock.now_ms()` are excluded from default current-truth recall unless `as_of` or `include_historical = true` is supplied).
  - When `as_of = Some(ts)` is supplied on `SearchRequest`, `ListItemsRequest`, or `QuerySqlRequest`, `cz-core` filters `_cz_it_<nonce>` to items whose validity window covers `ts` (`(valid_from IS NULL OR valid_from <= ts) AND (valid_to IS NULL OR ts < valid_to)`), relaxes `supersedes_id` shadowing for successors whose `valid_from > ts`, and keeps `corrects_id` shadowing active regardless of `valid_from` (a corrected fact was wrong when recorded), so historical truth at `ts` remains queryable without corrupting present-day recall (`RT-47`).
- **`STO-12` (Scoped `Links` Graph & Automatic Tombstone/Taint Filtering — `M4b`, Schema `v5`)**:
  - Native `links` table stores scoped, typed directed edges `(id, scope_id, src_id, rel, dst_id, trust_tier, weight, meta_json, created_at)` connecting `EventId`s, `ItemId`s, and canonical entity keys (`entity:<normalized_key>`). `rel` charset (`[a-z0-9_:-]`) is Rust-enforced like `anchors.verifier`.
  - **Session Taint refusal (`CONTEXT.md`)**: Explicit `upsert_links` calls from a tainted session or tainted channel MUST be refused with `ERR_PRIVILEGE_VIOLATION` (zero rows written). Automatic entity-mention extraction during `ING-06` skips tainted Events so tainted content never populates `links`.
  - `SandboxedReadHandle` materializes `_cz_lk_<nonce>` / `scoped_links` (`CON-03`) enforcing `_ctx_scopes`, `trust_tier != 'tainted'`, `tombstones` exclusion on `id`, `src_id`, and `dst_id`, endpoint visibility verification (any `it_*`/`ev_*` endpoint MUST exist in `_cz_it_<nonce>` / `_cz_ev_<nonce>`, preventing quarantined/retired/tainted/out-of-scope ID leaks in `memory_query`), and trust-preserving CoW shadowing for duplicate `(src_id, rel, dst_id)` across `scope_depth` (narrower child Scope wins only when `l2.trust_tier = 'trusted' OR l.trust_tier != 'trusted'`).
  - `ForgetMode::Purge` deletes all `links` rows whose `src_id` or `dst_id` equals the purged target (`STO-09`), and `gc_ephemeral_scopes` inserts `TombstoneTarget::Link` rows for links in collected ephemeral scopes (`STO-07`).

---

## 3. Per-Request `SandboxedReadHandle` & Read-Only SQL Authorizer (`SBX-01`..`SBX-05`)

All `cz-core` read paths execute compile-time-constant `TrustedSql(&'static str)` queries over `scoped_events`, `scoped_items`, and (`M4b`) `scoped_links` inside a per-request `SandboxedReadHandle`. In `M4a` (`VS-06`), `Kernel::query_sql` adds safe, bounded read-only SQL over those exact views using `rusqlite`'s safe `authorizer` and `progress_handler` bindings (zero `unsafe` code, `ENG-02`).

### Connection Setup Sequence (`SBX-01`)

`SandboxedReadHandle::open` executes in strict order:
1. Open with `SQLITE_OPEN_READONLY | SQLITE_OPEN_NO_MUTEX`.
2. Set `SQLITE_DBCONFIG_DEFENSIVE = 1`, `TRUSTED_SCHEMA = 0`, `ENABLE_TRIGGER = 0`, `ENABLE_FTS3_TOKENIZER = 0` (built without `load_extension`).
3. Apply `Connection::set_limit`: `SQL_LENGTH = 16_384`, `LENGTH = 1_048_576` (must exceed largest storable row, `P7`), `EXPR_DEPTH = 64`, `COMPOUND_SELECT = 10`, `VARIABLE_NUMBER = 64`, `ATTACHED = 0`.
4. Draw a fresh 128-bit lowercase hex `<nonce>` from `Entropy` (`CON-05`) — never leaked to callers.
5. Materialize `TEMP TABLE _ctx_scopes`, populate `(scope_id, depth)` from the narrowed `ScopeChain`, and create `_cz_ev_<nonce>` / `scoped_events`, `_cz_it_<nonce>` / `scoped_items` (applying optional `M4b` `as_of` / `include_historical` predicate directly in `_cz_it_<nonce>`), and (`M4b`) `_cz_lk_<nonce>` / `scoped_links` (`CON-03`).
6. Execute `PRAGMA query_only = ON;` (blocks all writes, including writes to `TEMP` tables).
7. *(`M4a` `VS-06` `Kernel::query_sql` / `memory_query` only)* Attach C-level `sqlite3_set_authorizer` (`SBX-02`) and arm `sqlite3_progress_handler` (`500 ms` via `clock.monotonic_ms()`).

### Handle Lifecycle (`SBX-05`)

- A `SandboxedReadHandle` serves exactly one request (`PRAGMA query_only = ON` prevents `_ctx_scopes` rebinding).
- Any read-connection pool (`memd`, `M5a`) MUST drop all `TEMP` objects, clear any authorizer, set `query_only = OFF`, and re-run steps 4–6 (plus step 7 for `query_sql`) with a fresh nonce before reuse; otherwise drop the connection after the request.

### Read-Only SQL Authorizer (`SBX-02`..`SBX-04`, Promoted to `M4a` `VS-06`)

Normative rules for `Kernel::query_sql` / MCP `memory_query` ([ADR-0004](../docs/adr/0004-double-view-sqlite-authorizer-sandbox.md)), where `V_EV = _cz_ev_<nonce>`, `V_IT = _cz_it_<nonce>`, and (`M4b`) `V_LK = _cz_lk_<nonce>`:
- **`SBX-02` (Default-Deny Authorizer)**: Allow ONLY `SQLITE_SELECT`, `SQLITE_READ` on `scoped_events`/`scoped_items`/(`M4b`) `scoped_links` (`temp`), `V_EV` from `scoped_events`, `V_IT` from `scoped_items`, (`M4b`) `V_LK` from `scoped_links`, (`M4b`) `V_EV`/`V_IT` from `V_LK` (for `scoped_links` endpoint visibility subqueries), `events`/`items`/(`M4b`) `links`/`tombstones` (`main`) + `_ctx_scopes` (`temp`) ONLY when `source` equals `V_EV`, `V_IT`, or (`M4b`) `V_LK` (defeating CTE masquerading `RT-03`), `json_each`/`json_tree`, and `SQLITE_FUNCTION` in `ALLOWED_SQL_FUNCS`. Deny `SQLITE_RECURSIVE`, `events_fts`/`items_fts`, `sqlite_master`/`pragma_*`/`dbstat`, all internal/sidecar tables (`session_state`, `session_turns`, `traces`, `scopes`, `anchors`, `anchor_cache`, `claims`, `claim_seq`, `event_resources`, `change_log`, `item_utility`, `curation_state`, `curation_budget_log`, `link_change_log`, `sync_watermarks`), and all writes/DDL/PRAGMAs.
- **`SBX-03` (`ALLOWED_SQL_FUNCS`)**: Built-in pure scalar/string (`abs`, `coalesce`, `concat`, `concat_ws`, `format`, `glob`, `hex`, `ifnull`, `iif`, `instr`, `length`, `like`, `lower`, `ltrim`, `nullif`, `octet_length`, `printf`, `quote`, `replace`, `round`, `rtrim`, `sign`, `substr`, `substring`, `trim`, `typeof`, `unicode`, `upper`), numeric/aggregate (`avg`, `count`, `group_concat`, `max`, `min`, `string_agg`, `sum`, `total`), date/time (`date`, `datetime`, `julianday`, `strftime`, `time`, `timediff`, `unixepoch`), JSON (`json*`, `->`, `->>`), and window functions. Explicitly exclude `load_extension`, `fts5`, `bm25`, `highlight`, `snippet`, `randomblob`, `zeroblob`, `sqlite_*`, `changes`, `last_insert_rowid`.
- **`SBX-04` (Statement & Output Caps)**: Reject multi-statement SQL, `Statement::is_explain() != 0`, and `!stmt.readonly()`; scrub `<nonce>` from all error strings; enforce `500 ms` timeout (`ERR_QUERY_TIMEOUT`), `<= 50` rows, and `<= 16,384` UTF-8 JSON bytes (`truncated = true`).
