---
status: accepted — implemented in M4a (amended 2026-12-20)
---

# Double-Layer Nonce TEMP VIEWs for the SQLite Authorizer Sandbox

We enforce caller-supplied SQL (`memory_query`) isolation using per-connection `SQLITE_OPEN_READONLY` handles, `PRAGMA query_only = ON`, and two nested `TEMP VIEW` layers: public `scoped_events`/`scoped_items` select from private views `_cz_ev_<128bit_nonce>`/`_cz_it_<128bit_nonce>`, which wrap `events`/`items`, `tombstones`, and `_ctx_scopes`. Live testing against SQLite 3.53.4/3.54 proved that a single view layer is vulnerable to CTE masquerading (`WITH scoped_events AS (SELECT * FROM events) SELECT * FROM scoped_events`) because SQLite passes the CTE name in the authorizer's `source` parameter; requiring `source == _cz_ev_<nonce>` to read `main.events` (while blocking `sqlite_temp_master`, `EXPLAIN`, `PRAGMA`, and `SQLITE_RECURSIVE`) defeats CTE masquerading completely while still permitting legitimate user CTEs over `scoped_events` and `scoped_items`.

## Amendment (2026-12-08)

- **Raw LLM SQL (`memory_query`) was initially deferred to Post-v1 (`VS-06`).** During `M0`–`M3`, agent reads went through structured Kernel methods (`search`, `slice_events`, `run_gate`, `compile_zone1`, `resume`, `verify_items`), which run compile-time-constant `TrustedSql(&'static str)` queries over per-request read-only `scoped_events` / `scoped_items` `TEMP VIEW`s (`SQLITE_OPEN_READONLY` + `PRAGMA query_only = ON`).

## Amendment (2026-12-20 — Promoted & Shipped in `M4a`, `8d9e62b`)

- **Promoted into v1 `M4a` and implemented** (`crates/cz-core/src/{sandbox.rs,query_sql.rs}`, 6th MCP tool `memory_query`, `mem query`, and `sql_sandbox_redteam.rs` covering `RT-01`..`RT-14` and `RT-20`) after MemoryBench evaluations showed closed-loop read-only SQL over lossless L2 is the highest-leverage `$0`-write lever for chronological ordering, aggregations, and multi-session synthesis.
- Hardening shipped in `M4a`: SQL spelling the view nonce is rejected up front, `Clock::monotonic_reader` drives the `500 ms` `progress_handler` with zero OS wall-clock fallback, and the complete serialized `QuerySqlResponse` JSON envelope + columns + rows is budgeted `<= 16,384` UTF-8 bytes under `verify_invariant!`.
- In `M4b` (schema `v5`), the same double-layer nonce view + authorizer pattern extends additively to `_cz_lk_<nonce>` / `scoped_links` (including endpoint visibility checks against `_cz_ev_<nonce>` and `_cz_it_<nonce>`) and optional `as_of` Bi-Temporal filtering on `_cz_it_<nonce>`.

## Consequences

- Agents can run closed-loop read-only SQL (`memory_query`) safely in v1 with zero `unsafe` code, zero `<nonce>` leakage, and full `Scope`/`Session Taint`/`Tombstone` isolation.
- Direct FTS5 reads (`events_fts`, `items_fts`) remain strictly internal to trusted `memory_search` joined against `scoped_events`/`scoped_items`.
