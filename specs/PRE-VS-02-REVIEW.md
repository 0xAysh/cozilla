# Pre-`VS-02` Review — Spec, Vision & Codebase Findings *(Archived Historical Record)*

- **Status**: **Archived historical audit trail (non-normative).** All Critical and High findings from this review have been resolved or dispositioned in the active product-first specs ([01-CONTRACTS.md](01-CONTRACTS.md)–[09-WORK-PACKETS.md](09-WORK-PACKETS.md)):
  - `PV2-A` (`cz-coding` extraction on schema `v3`) shipped in `M0` (`08d0ec7`), resolving `PRV-04`, `PRV-06`, `PRV-07`, `PRV-18`, `PRV-19`, `PRV-21`, `PRV-23`, and `PRV-27`.
  - Keeping native relational tables (`anchors` + `anchor_cache` in `M2`, `change_log` `v4` in `M3`, `claims.generation` `v5` + `event_resources` in `M4b`) resolves `PRV-09`..`PRV-15` directly without speculative `state_slots`/`links` mappings.
  - Speculative v4 `state_slots`/`links`, bi-temporal `as_of`, and `mem rpc` (`PRV-01`..`PRV-03`, `PRV-05`) are deferred to conditional **Post-v1 `PV2-B`** and do **not** block `M1`–`M5`.
- **Date**: 2026-12-11 (reconciled 2026-12-17)
- **Reviewed**: [PRE-VS-02-CORE-SDK-AND-CLEANUP.md](PRE-VS-02-CORE-SDK-AND-CLEANUP.md), [ADR-0009](../docs/adr/0009-layered-memory-kernel-sdk-and-verticals.md), [docs/pre-vs-02.md](../docs/pre-vs-02.md), [CONTEXT.md](../CONTEXT.md), specs `00`, `01`, `03`, `06`, `09`, `README.md`, and the working-tree `cz-core` implementation (`schema.sql`, `kernel.rs`, `gate.rs`, `sessions.rs`, `zones.rs`, `search.rs`, `ingest.rs`), `Makefile`, and `ast-grep/rules/*.yml`.
- **Baseline observed**: working tree passes `73/73` workspace tests (`cargo test --workspace --locked`), schema `user_version = 3`. `HEAD` (`448f5c0`) is still `user_version = 2` with `60` tests — the baseline the spec depends on is **uncommitted**.

**December 14 follow-up.** This review records the December 11 baseline. The v3 baseline landed in `46f9903` (`PRV-17`). [ADR-0009](../docs/adr/0009-layered-memory-kernel-sdk-and-verticals.md#product-and-sequencing-amendment-2026-12-14-prv-00) and [09](09-WORK-PACKETS.md) now separate coding continuity from SDK publication. Revised requirements in PRE, `CON-06` and `CON-08b` assign `RT-31` through `RT-36` to the four Critical findings. These are proposed safeguards. The replacement interfaces and remaining High findings still need review. The block remains in force.

**December 16 follow-up (`PV2-A` ready).** `PV2-A` is scoped strictly to extracting `cz-coding` on v3 storage (`user_version = 3`; no v4 DDL, no `state_slots`/`links`, no `mem rpc`/`sdk/ts`). `PV2-A` resolves `PRV-04` (single `BEGIN IMMEDIATE` `commit_recall` with single-source visibility revalidation and render-only-allowed retry loop, without `SessionRevision`, preserving v3 turn-ledger semantics), `PRV-06` (`list_events`, `get_events`, `list_items`, exact `scope_stats`), `PRV-07` (`ScoringProfile` and `EchoMarker` seams on `KernelConfig`, PID helpers moved to launch adapters), `PRV-18` (`cargo tree --depth 1`), `PRV-19` (dropped `5.5–6.5k` LOC alarm for v3 extraction), `PRV-21` (retaining v3 `session_state` and separate `session_turns` eliminates single-blob `meta_json` contention), `PRV-23` (fixed in [docs/pre-vs-02.md](../docs/pre-vs-02.md)), and `PRV-27` (`SearchHit.{raw_bm25, pinned}` already exist). `PRV-08` is rejected per [09](09-WORK-PACKETS.md). `PRV-01`..`PRV-03`, `PRV-05`, `PRV-09`..`PRV-16`, `PRV-20`, `PRV-22`, and `PRV-24`..`PRV-26` remain deferred to `VS-02`, `VS-04`, or conditional `PV2-B` with `RT-31`..`RT-41` assigned in [08](08-VERIFICATION-AND-EVALS.md). [PRE-VS-02-CORE-SDK-AND-CLEANUP.md](PRE-VS-02-CORE-SDK-AND-CLEANUP.md), v4 DDL, and `PV2-B` remain blocked.

**2026-12-17 follow-up (`PV2-A` done).** `PV2-A` landed; `PRV-04`/`06`/`07`/`18`/`21`/`23`/`27` resolved as recorded in [09](09-WORK-PACKETS.md) (`PRV-19` size-target revision stays tracked as a `PV2-A` follow-up in [09](09-WORK-PACKETS.md)); remaining `PRV` items stay deferred as recorded.

Finding IDs use the prefix `PRV-` (Pre-VS-02 Review). Each carries a severity (`Critical` / `High` / `Medium` / `Low`) and a confidence level (`high` / `moderate` / `low`).

---

## 1. Verdict

The direction (thin kernel, flagship vertical on top) is sound. The packet as written is **not executable**: it contains security regressions, internally contradictory contracts, VS-02/VS-04 mappings that do not fit the proposed primitives, and an LOC budget the arithmetic rules out. It must not be handed to an autonomous agent until §3–§4 are resolved.

---

## 2. Vision-Level Findings

### `PRV-00` — Platform before product (High, confidence: high)

- The problem statement in [00-INVARIANTS-AND-NON-GOALS.md](00-INVARIANTS-AND-NON-GOALS.md) is entirely coding-agent pain: stale code facts, the pull-skip cliff, KV-cache blowups, parallel-agent collisions, memory poisoning.
- The "universal memory SDK for workflow agents and personal assistants" (`US-25`..`US-28`) has no user, no measured demand, and fixes no failure the flagship has. It enters a space already occupied by mem0, Letta, Zep, and Graphiti.
- Pre-VS-02 bundles three projects into one gate:
  1. **Refactor**: split `types.rs`, extract `cz-coding`.
  2. **Five new primitives**: `State Slots`, `Links`, validity windows, `RecallReranker`, `EventHook`.
  3. **Frozen wire contract + SDK**: `mem rpc`, `sdk/ts`, two recipes.
- The primitives' shapes are designed from guesses about VS-02/VS-04, not from working code. §6 of the spec maps `Anchors`, `Claims`, `Watchlist`, and `Resume Packet` onto them, and that mapping is already wrong in at least five places (`PRV-09`..`PRV-13`). Freezing `mem rpc` and a TS SDK now freezes a contract that will break once VS-02 actually exercises the primitives.
- The `pi-mono` analogy cuts the other way: layered stacks are typically extracted *after* the top layer works.
- ADR-0009 rejects the feature-flag option on a weak argument. The real driver for the crate split is the "zero `rusqlite` in `cz-coding`" rule, which is what forces generic primitives. That is a legitimate reason; the ADR should state it.

**Required resolution — split the packet:**

| Packet | Scope | When |
| :--- | :--- | :--- |
| **`PV2-A`** | Commit the VS-01 baseline; split `types.rs`; extract `cz-coding`; add only what `cz-coding` needs for VS-01 parity: `session_state.meta_json`, `state_slots`, `links`, `list_items`, `scope_stats`, a compound write (`PRV-04`), and the missing event reads (`PRV-06`). | Now |
| **`PV2-B`** | `mem rpc`, `sdk/ts`, `examples/sdk/*`, `EventHook`, `ScopeHandle` sugar, `Kernel::open_local`, validity windows. | After VS-02 lands and has exercised the primitives |

---

## 3. Critical Findings — Security & Correctness

### `PRV-01` — Tainted writes overwrite trusted `State Slots` and `Links` (Critical, confidence: high)

- **Where**: [PRE-VS-02 §3 / `STA-03` / `LNK-01`](PRE-VS-02-CORE-SDK-AND-CLEANUP.md); [01-CONTRACTS.md](01-CONTRACTS.md) `state_slots` and `links` DDL.
- **Defect**: `state_slots` is `PRIMARY KEY (scope_id, slot_key)`; `links` is `UNIQUE (scope_id, src_id, dst_id, rel)` and `LNK-01` says upsert updates `trust_tier`. A tainted session's `put_state` / `add_link` therefore replaces the trusted row in place and marks it `tainted`; `scoped_state_slots` / `scoped_links` then hide it from every reader.
- **Effect**: poisoned content can delete trusted workflow state, `Claims`, anchor caches, and links. `Items` avoid this because every version is a new row routed to `Quarantine`; slots and links do not.
- **Compounding gaps**:
  - No approval path exists for tainted slots/links (`mem approve` only handles `Items`; TNT says clearing taint is not retroactive), so tainted rows are dead forever.
  - A tainted session cannot read back its own writes. The `state-agent.ts` recipe breaks on its first web fetch.
- **Required resolution**: a tainted write MUST NEVER replace a non-tainted row. Either (a) reject it with `ERR_PRIVILEGE_VIOLATION` (fail loud — preferred over silent data loss), or (b) write a separate quarantined row (e.g., `trust_tier` in the key) with an explicit `Human Approval` promotion path. State the read-your-writes position explicitly.

### `PRV-02` — `mem rpc` identity is unspecified; `Session Taint` is bypassable (Critical, confidence: high)

- **Where**: [`RPC-02`](PRE-VS-02-CORE-SDK-AND-CLEANUP.md), [06-SURFACES-AND-DAEMON.md](06-SURFACES-AND-DAEMON.md) §2.
- **Defect**:
  - The spec never says where `session_id` and `author_id` come from under `mem rpc`. The obvious implementation is per-request params; a tainted caller then switches to a clean `session_id` and the monotonic watermark is meaningless.
  - "Local SDK mode" (no `MEM_SCOPE`) binds each request to the scope chain it requests. This directly contradicts the identity wall in `INV-04` and [ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md) ("binding from launch configuration, never from arguments") and reopens the `US-18` compartment leak (any caller reads private `user:*` scopes).
- **Required resolution**: bind `session_id`, `author_id`, and the scope ceiling at launch (`--scope` / `MEM_SCOPE` required; session id generated per process from `Entropy`). Requests may only narrow. If an unbound mode is truly needed, make it an explicit `--unsafe-unbound` flag, never the default.

### `PRV-03` — RPC methods map to context-free core calls; the scope ceiling does not apply (Critical, confidence: high)

- **Where**: [`RPC-01`](PRE-VS-02-CORE-SDK-AND-CLEANUP.md); [`kernel.rs:387`](../crates/cz-core/src/kernel.rs#L387).
- **Defects**:
  - `item.quarantine` → `quarantine_item(item_id, reason)` takes no `RequestContext`, no binding, no approval. Any RPC caller can quarantine any `Item` in any `Scope` by id, including the dependent cascade and pinned `Items` (which also forces `Zone 1` invalidation).
  - `trace.list` → `list_traces(limit, scope_id: Option<_>)` reads traces across all scopes.
  - `scope.gc` → `gc_ephemeral_scopes(older_than)` collects every caller's ephemeral scopes.
  - `session.taint` → can taint another agent's `Session` — a durable denial of service, since only `Human Approval` clears it.
  - `item.inbox` returns quarantined/tainted content to the agent. CONTEXT lists "inspecting tainted rows" as requiring `Human Approval`; the CLI only gates `--include-tainted`. The RPC inbox's exact return set is undefined.
- **Required resolution**: every RPC-reachable core method takes a `RequestContext` and is checked against the binding. `session.taint` may only target the launch-bound session. Remove `item.quarantine`, `scope.gc`, and `item.inbox` from the RPC surface in `PV2`.

### `PRV-04` — Moving `Gate` onto the public SDK loses commit atomicity (Critical, confidence: high)

- **Where**: [`gate.rs:480`](../crates/cz-core/src/gate.rs#L480) (`commit_gate_tx`); [`SDK-04`](PRE-VS-02-CORE-SDK-AND-CLEANUP.md).
- **Current behavior**: one `BEGIN IMMEDIATE` transaction performs the `Zone 1` update, the `last_turn_at` touch, tombstone revalidation of candidates (compacting the payload and re-evaluating emission), the trace insert, and the turn-ledger row. The code's own invariant: "a concurrent forget never leaks into EITHER the Trace OR the GateResponse."
- **Spec behavior**: `record_trace` writes an opaque `candidates_json` and only *reports* `tombstoned_emitted_ids` afterward. The ledger update (`update_session_meta`) is a second transaction.
- **Effects**:
  - Forgotten content can be persisted in traces (erasure leak).
  - If the second transaction hits `Busy` after the first commits, the trace is orphaned: it never receives citations, skewing `mem replay` (`TRC-03`).
- **Required resolution**: add a core compound write — e.g., `kernel.write_tx(|w| …)` exposing typed `w.record_trace`, `w.update_session_meta`, `w.filter_tombstoned` — preserving atomicity without exposing raw SQL. Alternative: `record_trace` accepts a closure that rebuilds the payload inside the transaction given the tombstoned set.

---

## 4. High Findings — Internal Contradictions

### `PRV-05` — "Bi-temporal" validity conflicts with `Supersession` (High, confidence: high)

- **Defect**: `scoped_items` hides any `Item` with an active successor (`c.supersedes_id = i.id`). With Maya-SF superseding Maya-Brooklyn, `as_of = <March>` returns **nothing**: Brooklyn is shadowed by supersession, SF is filtered by `valid_from`. This is exactly what `personal-agent.ts` is meant to demonstrate (`US-02` + `US-26`).
- **Additional defects**:
  - `as_of = None` returns facts whose `valid_to` is already past — "current" queries mix expired and current truth.
  - `valid_to >= valid_from` admits a zero-length window; it must be `>`.
  - It is not bi-temporal: there is no transaction-time ("as known at T") query. It is a single valid-time window.
- **Required resolution**:
  - Replace `as_of: Option<EpochMs>` with `enum Validity { Current, At(EpochMs), Any }`, defaulting to `Current`.
  - Define that when validity filtering is active, supersession shadowing yields to the windows — or saving a successor sets the predecessor's `valid_to`.
  - Rename the CONTEXT term to `Validity Window`, or add real transaction-time queries.

### `PRV-06` — The public SDK cannot express `Resume Packet`, `Watchlist`, or `Zone 1` (High, confidence: high)

- **Defects**:
  - `Resume Packet` needs "recent `Events`" ([PRE-VS-02 §6](PRE-VS-02-CORE-SDK-AND-CLEANUP.md)). The only event reads are `slice_events(event_id, window)` and `search`; there is no `list_events(scope_chain, kind, since)`.
  - `Watchlist` ping-pong detection needs the author and `lamport_ts` of each `touches` event; there is no `get_events(ids)`.
  - `scope_stats` is specified only as "top tags/entities". `Zone 1` must be byte-identical (`INV-03`), and the memory map in [`zones.rs:344`](../crates/cz-core/src/zones.rs#L344) has exact rules (tags first, fall back to entities, first 5 tokens per row, token length `>= 2`, count-desc then lexical sort, top 5). `scope_stats` must be specified to that precision or every `zone1_hash` changes.
- **Pre-existing bug**: the entity fallback queries `ORDER BY id ASC LIMIT 200` ([`zones.rs:379`](../crates/cz-core/src/zones.rs#L379)) — the **oldest** 200 events — so a mature repo's memory map is frozen on ancient entities. Fix it deliberately with a replay / golden-fixture run (`VER-05`), not as a side effect of the move.
- **Required resolution**: add `list_events` and `get_events(ids)` to the `cz-core` SDK and specify `scope_stats` exactly.

### `PRV-07` — "Zero coding in core" is not true of what remains in core (High, confidence: high)

- **Residue the spec does not address**:
  - [`search.rs:627`](../crates/cz-core/src/search.rs#L627) hardcodes `kind_bonus` for `anti_pattern | warning | rule | file_change | contract | outcome`, plus an `anchor_mult` constant — `Gate` scoring inside core.
  - The "generic" `traces` table keeps `zone1_hash`, `gate_fired`, `injected_tokens`.
  - Ingest echo-stripping knows the `<mem-recall>` and `L0 TOC` markers.
  - `os_adapters` exports harness-PID session-file helpers (`read_pid_session_file`, `write_pid_session_file`, `resolve_harness_pid_from`, `current_parent_pid`) — Claude Code hook glue.
- **Required resolution**: move kind bonuses into a `ScoringProfile` in `KernelConfig` supplied by `cz-coding`; let the vertical register echo markers; move PID helpers to `cz-cli`; either move the trace columns into `meta_json` or record that they stay. State explicitly that core scoring changes fall under `cz-coding`'s `mem replay` non-regression law (`TRC-03`, `VER-05`).

### `PRV-08` — `WorkspaceFs` is a dead type parameter in core (High, confidence: high)

- **Where**: [`kernel.rs:174`](../crates/cz-core/src/kernel.rs#L174).
- **Defect**: `cz-core` never uses `fs()` beyond the accessor. Its only consumer (`Anchors`) is moving to `cz-coding`.
- **Required resolution**: `Kernel<C, E>`; `CodingHarness` owns `F`. Every generic signature shrinks (`ScopeHandle<'_, C, F, E>` → `ScopeHandle<'_, C, E>`), consistent with AGENTS.md's port discipline.

---

## 5. High Findings — VS-02 / VS-04 Mappings (PRE-VS-02 §6)

### `PRV-09` — `Claim` slot keys overflow and collide (High, confidence: high)

- `coding:claim:<resource>:<author_id>` reaches `13 + 256 + 1 + 128 = 398` characters; `slot_key` is capped at `256` (`CON-13`).
- Prefix listing is ambiguous: `list_state(prefix = "coding:claim:src/a.ts")` also matches `src/a.tsx…`, and `ResourceKey` values may contain `:`.
- **Required resolution**: fixed-width keys, e.g. `coding:claim:<sha256(resource)>:<sha256(author_id)>`, with readable values in `value_json`.

### `PRV-10` — Expired `State Slots` are never collected (High, confidence: high)

- TTL only filters at read time; `STA-03` only collects slots of ephemeral scopes. `Claims` and the 7-day anchor cache grow without bound.
- **Required resolution**: an expiry sweep in `gc` (and a `doctor` metric for expired-row count).

### `PRV-11` — `Watchlist` cursor degrades from causal to wall-clock (High, confidence: high)

- `links.created_at` is wall-clock epoch ms, so `since_ms` replaces the causal `last_watch_lamport_ts` cursor. Same-millisecond ties and clock skew drop or duplicate peer alerts.
- `LNK-01` upsert rewrites `created_at`, so the column is really `updated_at`.
- `list_links` caps at `500` with no pagination; a 256-resource batch lookup can be silently truncated.
- **Required resolution**: carry the source event's `lamport_ts` on `touches` links (or query events by lamport via `PRV-06` APIs), rename/split `created_at` vs `updated_at`, add a pagination cursor.

### `PRV-12` — Nothing creates `touches` links for non-hook ingest (High, confidence: high)

- [`ingest.rs:192`](../crates/cz-core/src/ingest.rs#L192) currently indexes `meta.resources[]` into `event_resources` inside the ingest transaction (`ING-06`). The spec calls the table "unused", drops it, and delegates indexing to outer verticals.
- Events arriving via `mem ingest` JSONL, `event.append` over RPC, `memd`, or another harness never pass through `cz-coding`; peers' edits become invisible to the `Watchlist`. Post-hoc indexing is non-atomic: a crash between event commit and link write leaves the event unindexed.
- **Required resolution**: either a generic opt-in rule in core (e.g., `IngestRequest.links: Vec<LinkSpec>` written in the same transaction) or an explicit statement that coverage is hook-only.

### `PRV-13` — `Purge` leaves derived data behind (High, confidence: moderate)

- Purging an `Item` deletes its `anchored_to` links but orphans the anchor-cache slot (`coding:acache:<worktree_hash>:<link_id>`) holding path, fingerprint, and shifted ref.
- `EventHook` projections (`PRV-14`) are not reliably told about a `Purge`.
- Both violate [ADR-0007](../docs/adr/0007-erasure-hide-vs-purge.md)'s erasure guarantee.
- **Required resolution**: key derived slots so `Purge` can find them (e.g., include the `ItemId`), or have `Purge` accept vertical-registered cleanup; specify erasure semantics for external projections.

---

## 6. High Findings — Extension Seams

### `PRV-14` — `EventHook` is at-most-once and process-local (High, confidence: high)

- Fires in-process after commit; a crash between commit and callback loses the event. Writes from other processes (short-lived CLI hooks, parallel agents) are invisible. A vector index or Markdown projector built on it drifts and never drops purged data.
- The payload exports tainted content to external sinks unless it carries `trust_tier`.
- **Required resolution**: a durable change cursor (`changes_since(seq)` over a monotonic sequence spanning all mutation kinds), or cut `EventHook` from `PV2`.

### `PRV-15` — `RecallReranker` can reorder but never add candidates (High, confidence: high)

- It only rescores FTS5 candidates; anything with no lexical match is unreachable, so "hybrid vector fusion" is overstated.
- Rust reranks **before** MMR; the TS SDK reranks client-side **after** server-side MMR. The two SDKs diverge semantically.
- **Required resolution**: let `search` accept external `(id, score)` candidates fused via reciprocal-rank fusion, or defer the seam to `PV2-B`.

### `PRV-16` — `ScopeHandle` defaults share one `Session` across all users (High, confidence: high)

- `session_id = "sdk:local"` is shared by every SDK user and process. One web fetch anywhere taints it permanently (monotonic, GC-immune).
- `kernel.scope()` performs a write (ensure-scope) inside what reads as an accessor.
- **Required resolution**: generate the session id per handle or per process from `Entropy`; document the write side effect of `scope()`.

---

## 7. Medium Findings — Process, Verification & Budget

### `PRV-17` — Baseline is uncommitted (Medium, confidence: high)

- `HEAD` has `CURRENT_SCHEMA_VERSION = 2` and `60` tests. The "`73/73` tests, `user_version = 3`" baseline lives only in uncommitted changes across 38 crate files (all 73 pass).
- **Required resolution**: commit it as the VS-01 baseline before starting `PV2-A`.

### `PRV-18` — Verification command 3 can never pass (Medium, confidence: high)

- [PRE-VS-02 §7](PRE-VS-02-CORE-SDK-AND-CLEANUP.md) command 3, `cargo tree -p cz-coding`, always lists `rusqlite` transitively through `cz-core`.
- **Required resolution**: `cargo tree -p cz-coding --depth 1`, matching what the `Makefile` already does for `cz-mcp` / `cz-cli`.

### `PRV-19` — LOC target is arithmetically implausible (Medium, confidence: moderate)

| | LOC |
| :--- | ---: |
| `crates/cz-core/src/**/*.rs` today | `11,673` |
| Removed: `gate.rs`, `zones.rs`, `replay.rs`, coding parts of `sessions.rs`/`types.rs`, PID glue | `≈ −3,100 to −3,300` |
| Added: `state.rs`, `links.rs`, `ScopeHandle` builders, v4 migration, list/stats/get APIs, session meta, reranker/hook, new types | `≈ +2,500 to +2,900` |
| **Expected result** | **`≈ 10,500–11,000`** |

- The `5,500–6,500` target is about half that; the `7,000` alarm will trip.
- **Required resolution**: cut scope (`PV2-B`) or drop the number from `CLN-02` and `CON-13`.

### `PRV-20` — v3→v4 migration embeds coding knowledge in core (Medium, confidence: high)

- Translating `zone1_*`, watchlist columns, and `session_turns` into `meta_json["coding"]` hardcodes `cz-coding`'s data layout inside `cz-core` (`INV-05`).
- `Zone 1` state is a cache (dropping it costs one KV-cache miss); unfinalized turns cost at most some lost citations.
- **Required resolution**: drop that data in the migration instead of translating it.

### `PRV-21` — `session_state.meta_json` is unbounded and contended (Medium, confidence: moderate)

- No size cap in `CON-13`.
- The `Gate` (hook process) and `register_turn_trace` (MCP process) now contend on one CAS-versioned blob per session. Today the writer lock serializes them; after the split, the Gate's 25 ms path sees `ERR_CONFLICT` retries.
- **Required resolution**: add a size cap; specify retry policy and budget, or use the compound write from `PRV-04`.

### `PRV-22` — `HumanApproval` ban in `rpc.rs` is lint-only (Medium, confidence: high)

- `rpc.rs` lives in `cz-cli` next to modules that construct approvals. A call such as `commands::forget_with_tty(...)` never mentions the `HumanApproval` token, so `ast-grep/rules/forbid-human-approval-in-mcp.yml` cannot see it.
- **Required resolution**: move RPC into its own `cz-rpc` crate under the same rule as `cz-mcp`.

---

## 8. Low Findings

- **`PRV-23`**: [docs/pre-vs-02.md](../docs/pre-vs-02.md) says v3 has "10 tables (5 core + 5 coding sidecars)". It has 11 (6 sidecars including `session_state`).
- **`PRV-24`**: `StateKey` "≤ 256 chars" is ambiguous — SQL `length()` counts characters, Rust validation usually counts bytes. Pick one.
- **`PRV-25`**: `mem rpc` defines no maximum line length (OOM risk) and no request ordering/concurrency rule.
- **`PRV-26`**: `sdk/ts/index.ts` with "zero deps" requires a Node version with native type stripping, or Bun. State the minimum runtime.
- **`PRV-27`**: `SDK-02` lists `SearchHit.raw_bm25` and `pinned` as additions; both already exist.

---

## 9. Resolution Order

1. Commit the VS-01 baseline; split the packet into `PV2-A` / `PV2-B` (`PRV-00`, `PRV-17`).
2. Taint/overwrite rules for `State Slots` and `Links`, an approval path, and a read-your-writes position (`PRV-01`).
3. Launch-bound `mem rpc` identity; context on every RPC-reachable method; remove dangerous methods (`PRV-02`, `PRV-03`).
4. Core compound write preserving `Gate` atomicity (`PRV-04`).
5. Resolve validity windows vs `Supersession` and rename (`PRV-05`).
6. Add `list_events`, `get_events(ids)`, and an exact `scope_stats` (`PRV-06`).
7. Rework `Claims`, `Watchlist`, anchor-cache, and `touches` mappings (`PRV-09`..`PRV-13`).
8. Fix verification command 3 and the LOC target; `Kernel<C, E>`; `ScoringProfile` (`PRV-07`, `PRV-08`, `PRV-18`, `PRV-19`).

## 10. Completion Criteria for This Review

- [x] Every `Critical` finding (`PRV-01`..`PRV-04`) is resolved in [01-CONTRACTS.md](01-CONTRACTS.md) (`CON-06`, `CON-08b`) with a red-team test ID (`RT-31`..`RT-36`, `RT-39`..`RT-41`) assigned in [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md); `PV2-A` carries only `PRV-04` (`RT-36`, `RT-39`, `RT-40`), while `PRV-01`..`PRV-03` remain hard gates on storage primitives and `PV2-B`.
- [x] Every `High` finding (`PRV-05`..`PRV-16`) is resolved for `PV2-A` (`PRV-06`, `PRV-07`), rejected by spec (`PRV-08`), or explicitly deferred to `VS-02`, `VS-04`, or `PV2-B` with a recorded reason and test gate (see [09-WORK-PACKETS.md](09-WORK-PACKETS.md)).
- [x] `PRV-00` is decided in an ADR ([ADR-0009](../docs/adr/0009-layered-memory-kernel-sdk-and-verticals.md#product-and-sequencing-amendment-2026-12-14-prv-00)).
- [x] [09-WORK-PACKETS.md](09-WORK-PACKETS.md) reflects the `PV2-A` / `PV2-B` split and specifies owned paths, verification commands, and completion criteria for `PV2-A` (while keeping [PRE-VS-02-CORE-SDK-AND-CLEANUP.md](PRE-VS-02-CORE-SDK-AND-CLEANUP.md), v4 DDL, and `PV2-B` blocked).
