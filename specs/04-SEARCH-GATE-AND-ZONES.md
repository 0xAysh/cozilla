# 04 — Search (`cz-core`), Calibrated `<50 ms` Gate, Two-Zone KV Compiler, and Collision Watchlist (`cz-coding`)

Normative contracts live in [01-CONTRACTS.md](01-CONTRACTS.md) (`CON-06`, `CON-08`, `CON-10`) and [PRE-VS-02-CORE-SDK-AND-CLEANUP.md](PRE-VS-02-CORE-SDK-AND-CLEANUP.md) ([ADR-0009](../docs/adr/0009-layered-memory-kernel-sdk-and-verticals.md)). Section 1 (`SRC-*`, bi-temporal `as_of`, and `RecallReranker`) lives in **Layer 1 (`cz-core`)**; Sections 2–4 (`GAT-*`, `ZON-*`, `WCH-*`) live in **Layer 3 (`cz-coding`)**, built strictly on `cz-core`'s public SDK with zero raw SQLite access ([ADR-0005](../docs/adr/0005-two-zone-kv-split-and-session-state.md)).

---

## 1. 4-Slot Weighted FTS5 Search, Bi-Temporal `as_of`, and Pluggable Reranking (`SRC-*`, `cz-core`)

### Query Preprocessing & Safe FTS5 Escaping (`SRC-01`)

1. Run the same deterministic code-identifier tokenizer from `ING-04` over `req.query` to extract:
   - `raw_terms`: lowercased alphanumeric/identifier terms (`len >= 2`, dropping English stopwords `the, a, an, is, are, was, were, to, of, in, for, on, with, at, by, from, it, this, that, and, or, can, you, do, we, my, me, please` ONLY when at least one non-stopword remains).
   - `code_tokens`: whole compound tokens containing `/`, `\`, `.`, `:`, `_`, or internal `camelCase`/`PascalCase` transitions (e.g., `src/auth/session.ts`, `verifySession`, `refresh_token`), plus each path's basename (`session.ts`). Their split sub-tokens (`src`, `ts`, `auth`) go to `raw_terms`, NOT to `code_tokens`. If sub-tokens counted as code tokens, any prompt that mentions any path would hand an exact-entity boost to every Item titled with `src` or `ts` (see `SRC-03` arithmetic).
2. Construct a safe SQLite FTS5 `MATCH` expression by double-quoting each sanitized token (`"` escaped as `""`) and joining with `OR` (max 24 query tokens; never pass raw unescaped user text to `MATCH` so FTS5 syntax characters `-`, `:`, `*`, `NEAR`, `NOT`, `(` never trigger SQLite syntax errors or operator injection).
   - Each compound `code_token` is sent as an FTS5 *phrase* of its parts (`"src auth session ts"`), which matches the parts adjacent and in order. That is the only way to match a path exactly, since `unicode61` never keeps it as one term.
   - Drop any single term whose **scope-local** document frequency exceeds 50% of the visible rows in `scoped_items` / `scoped_events` (for scopes with `>= 8` visible rows). Measure this via bounded scoped FTS5 lookup (`SELECT 1 FROM items_fts f JOIN scoped_items i ON i.id = f.id WHERE items_fts MATCH ?1 LIMIT 1 OFFSET (total_rows / 2)`, and equivalently for `events_fts`/`scoped_events`) rather than global `fts5vocab` over the base table, so sibling scopes never leak corpus statistics across isolation boundaries and SQLite's native Porter stemmer is used directly. Above 50% DF, FTS5 floors the term's IDF at `1e-6`, adding ~0 to `bm25()` while flooding candidates inside the 50 ms budget.
3. If `raw_terms` is empty after sanitization, return an empty hit list immediately (`0 ms`).

### Trusted Scoped FTS5 Execution (`SRC-02`)

`memory_search` MUST execute inside a `SandboxedReadHandle` joining `events_fts` ONLY against `scoped_events` and `items_fts` ONLY against `scoped_items` (never returning tombstoned, tainted, quarantined, retired, out-of-scope, or shadowed rows):

```sql
-- Events (4 salience slots: entities=5.0, title=3.0, body=2.0, raw=0.5)
SELECT e.id, e.scope_id, e.scope_depth, e.trust_tier, e.root_id, e.kind,
       e.entities, e.title, e.body, e.event_time, e.lamport_ts,
       bm25(events_fts, 0.0, 5.0, 3.0, 2.0, 0.5) AS raw_bm25
FROM events_fts f
JOIN scoped_events e ON e.id = f.id
WHERE events_fts MATCH ?1
ORDER BY raw_bm25 ASC
LIMIT 40;

-- Items (3 slots: tags=4.0, title=3.0, body=2.0)
SELECT i.id, i.scope_id, i.scope_depth, i.trust_tier, i.root_id, i.kind,
       i.status, i.pinned, i.tags, i.title, i.body, i.source_ids, i.updated_at,
       bm25(items_fts, 0.0, 4.0, 3.0, 2.0) AS raw_bm25
FROM items_fts f
JOIN scoped_items i ON i.id = f.id
WHERE items_fts MATCH ?1
ORDER BY raw_bm25 ASC
LIMIT 40;
```

*Cold-start fallback*: When an exact `code_token` is present and FTS5 returns `< 5` hits (e.g., punctuation-heavy path), also check `scoped_items`/`scoped_events` with bounded exact substring match (`instr(lower(entities || ' ' || title), ?1) > 0`, `LIMIT 10`) and assign `raw_bm25 = 0.0`.

*SQL-level pre-LIMIT filters (`BTM-02`, `SDK-02`)*: Both FTS5 and fallback queries apply optional `as_of` (`(valid_from IS NULL OR valid_from <= ?as_of) AND (valid_to IS NULL OR valid_to > ?as_of)`), `exclude_pinned_items` (`pinned = 0`), and `exclude_session_id` (`events.session_id IS NULL OR events.session_id != ?sid`) inside SQL BEFORE `LIMIT`.

### Exact Positive-Is-Better Scoring Formula (`SRC-03`)

SQLite FTS5 `bm25()` returns **negative** floats (more negative = better). It does not return `0.0` on cold start: FTS5 floors each term's IDF at `1e-6` whenever the term occurs in at least about half the rows, so a 1- or 2-row store, or any very common term, yields values near `-1e-6` (verified: `-1.375e-06` for 1 row, `-1.32e-06` for 2 rows). Tests MUST compare rankings, never `bm25() == 0.0`. To prevent sign-flip bugs, ALL ranking MUST convert to a strictly positive-is-better score.

**Every numeric default in `SRC-03` and `GAT-01` is an uncalibrated prior.** No calibration dataset exists yet. `VS-05` MUST fit them by `mem replay` over your dogfooded traces and golden episodes and record the fitted values and dataset in an ADR before `GatePolicy` defaults are frozen.

Worked check of the priors (why `code_tokens` excludes sub-tokens): an `Item` at `scope_depth = 0` with an exact code-token hit and **zero** lexical relevance scores `0.60·0 + 0.35 + 0.15 + 0.10 = 0.60 >= 0.52`. `has_exact_entity_hit` also satisfies the margin clause, so the Gate fires on the entity boost alone. That is acceptable for a real symbol (`verifySession`) and disastrous for `src`.

1. **Saturating BM25 normalization** (`[0.0, 1.0)`):
   $$\text{bm25\_mag} = \max(0.0, -\text{raw\_bm25}), \qquad \text{bm25\_norm} = \frac{\text{bm25\_mag}}{\text{bm25\_mag} + 4.0}$$
2. **Cold-start & exact-entity boost (`entity_boost`)**:
   - Let `haystack_tokens` = normalized token set of `entities + title` (for `Events`) or `tags + title` (for `Items`).
   - If ANY `code_token` of length `>= 4` (whole compound, basename, or symbol; never a split sub-token) is in `haystack_tokens`:
     `entity_boost = 0.35`, `has_exact_entity_hit = true`.
   - Else if `raw_terms` has `h > 0` exact matches in `haystack_tokens`:
     `entity_boost = 0.20 * (h as f64 / raw_terms.len() as f64)`, `has_exact_entity_hit = (h == raw_terms.len())`.
   - Else: `entity_boost = 0.0`, `has_exact_entity_hit = false`.
3. **Scope-depth proximity bonus**:
   $$\text{scope\_bonus} = \frac{0.15}{1.0 + \text{scope\_depth}}$$
4. **Source & kind bonus**:
   - `Items`: base `+0.10`; plus `+0.08` if `kind IN ("anti_pattern", "warning", "rule")`.
   - `Events`: base `+0.00`; plus `+0.04` if `kind IN ("file_change", "contract", "outcome")`.
5. **Trust & anchor freshness multipliers**:
   - `trust_mult`: `trusted = 1.00`, `provisional = 0.85`.
   - `anchor_mult` (evaluated ONLY on top `12` pre-ranked item candidates via [05-RESUME-AND-SIDECARS.md](05-RESUME-AND-SIDECARS.md); `0 ms` no-op when unanchored):
     - `unanchored` or `current` → `1.00`
     - `unknown` → `0.90`
     - `drifted` → `0.55`
     - `missing` → `0.00` in `run_gate` (excluded from proactive Zone 2!); `0.25` in explicit `memory_search` with explicit `[STALE · MISSING]` badge so the agent knows the old file was deleted.
6. **Final score**:
   $$\text{score} = \big(0.60 \cdot \text{bm25\_norm} + \text{entity\_boost} + \text{scope\_bonus} + \text{kind\_bonus}\big) \cdot \text{trust\_mult} \cdot \text{anchor\_mult}$$

### `Origin Root` Deduplication & Read-Time Lexical MMR (`SRC-04`)

Applied strictly at **read time** (`memory_search` and `run_gate`)—NEVER at write time:

1. **Root deduplication**: Group candidates by `root_id`. Keep the highest-scoring candidate per `root_id` (tie-break: `Item > Event`, smaller `scope_depth`, newer timestamp, lexicographically smaller `id` for 100% determinism).
   - Compute `independent_roots` for claims sharing normalized titles across *distinct* `root_id`s (5 copies sharing one `root_id` = `1` source; 2 distinct `root_id`s from distinct authors = `2` independent confirmations).
2. **Optional Pluggable `RecallReranker` (`SDK-02`)**: When invoked via `Kernel::search_with_reranker(req, Some(reranker))`, invoke `reranker.score(query, &hit)` on each root-deduplicated candidate (clamping non-finite/negative scores to `0.0`) and re-sort deterministically before MMR. `cz-coding` also uses this seam in `VS-02` to apply per-worktree `anchor_mult` cleanly without baking `Anchors` into `cz-core`!
3. **Greedy Lexical MMR** (`mmr_lambda = 0.70`, configurable):
   - Tokenize each candidate's `title + body` into a lowercase word set $T(d)$.
   - Select top candidate $d_1 = \arg\max_d \text{score}(d)$.
   - For each subsequent slot up to `limit`, pick:
     $$d_k = \arg\max_{d \notin S} \Big( \lambda \cdot \text{score}(d) - (1 - \lambda) \cdot \max_{s \in S} \text{Jaccard}(T(d), T(s)) \Big)$$
   - Tie-break deterministically by `(score DESC, scope_depth ASC, id ASC)`.

---

## 2. Calibrated `<50 ms` Proactive Gate (`GAT-*`, `cz-coding`)

`CodingHarness::run_gate(req)` prepares the decision from scoped Kernel reads and uses the atomic `CON-06` commit. Targets remain `<30 ms` median and `<50 ms` p99 locally, with zero model calls.

### `GatePolicy` Parameters (`GAT-01`)

All thresholds live in a serializable `GatePolicy` struct (replayable offline via `mem replay`):

```rust
pub struct GatePolicy {
    pub score_threshold: f64,          // default: 0.52
    pub margin_threshold: f64,         // default: 0.06
    pub mmr_lambda: f64,               // default: 0.70
    pub max_card_tokens: u32,          // default: 180 (hard runtime cap: 250)
    pub max_hits_in_card: usize,       // default: 3
    pub conflict_window_sec: u64,      // default: 1800 (30 min)
    pub conflict_min_authors: usize,   // default: 2
    pub conflict_min_alternations: usize, // default: 3 (A→B→A→B); see WCH-03
    pub cold_cache_ttl_sec: u64,       // default: 300 (5 min) — provider/harness-specific, see ZON-02
}
```

### Exact Gate Decision Rule (`GAT-02`)

1. **Phase 1 — Collision & Watchlist Check (`WCH-01`..`WCH-03`)**:
   - Evaluate active peer `claims` overlapping `req.open_files` / `req.active_resources` AND reverse `Watchlist` peer `file_change`/`contract` events since `session_state.last_watch_lamport_ts`.
   - If ANY active peer claim conflict, peer breakage alert, or ping-pong escalation triggers → **`gate_fired = true`** immediately (collision alerts bypass recall silence!).
2. **Phase 2 — Candidate Recall & Opt-In Anchor Verification**:
   - Run `SRC-01`..`SRC-04` over `req.prompt` (+ `req.open_files` paths appended as query hints if non-empty), dropping `missing` anchored items (`anchor_mult == 0.0`).
   - Exclude Events whose `session_id == req.ctx.session_id`. They are this session's own ingested turns, already in the model's context. Without this, the turn the `Stop` hook ingested a minute ago is the best lexical match for the next prompt, and the Gate keeps "recalling" the conversation back to itself (self-echo).
   - Let `top` be the highest-scoring non-pinned candidate (pinned items are already in Zone 1 `L0 TOC` and MUST NOT be redundantly echoed in Zone 2 unless their anchor just flipped to `drifted`).
   - Recall fires IF AND ONLY IF:
     - `top.score >= policy.score_threshold`, AND
     - (`top.has_exact_entity_hit == true` OR `candidates.len() == 1` OR `(top.score - second_unrelated_score) >= policy.margin_threshold`), where `second_unrelated_score` is the highest score among candidates with `Jaccard(top, c) < 0.30`.
3. **Phase 3 — Silence Is Default (`INV-02`)**:
   - If neither Phase 1 nor Phase 2 triggers: emit `zone2_xml = None`, `injected_tokens = 0`, `gate_fired = false`, and log the trace row with top candidate scores in `candidates_json` (for offline `mem replay`).
4. **Phase 4 — Token-Capped Zone-2 Emission**:
   - Pack collision alerts first (never dropped), then up to `policy.max_hits_in_card` compact pointer lines until `TokenCount <= policy.max_card_tokens`.
   - Always-on runtime invariant (`ENG-04`): assert `injected_tokens <= 250` for recall gate cards (up to `400` only when carrying a `[CONFLICT ESCALATION]` + peer alerts) and assert ZERO `tainted`, `quarantined`, `tombstoned`, or `missing`-anchored items appear in the emitted XML.
5. **Phase 5 — Bounded Commit (`<50 ms` Latency Protection)**:
   - All Gate reads run strictly via `cz-core`'s read-only SDK methods (no writer mutex held across retrieval or Zone 1 compilation, and zero trace-retention purge on the hot path).
   - Use `commit_recall` under `CON-06` (`RT-36`). Each `commit_recall` call sets `PRAGMA busy_timeout = min(25, config.busy_timeout_ms)` (restored via RAII on every exit). On `ERR_CONFLICT`, `cz-coding` drops the rejected snapshot and re-plans from fresh reads for at most 4 attempts total (3 replans), returning `Err(Conflict)` without rendering if exhausted. Never split the Trace, Session update, and turn across transactions. The `Busy` fallback renders the current attempt's unrejected snapshot with neither a Trace ID nor a turn ID.

### Canonical Zone-2 Gate Card Format (`GAT-03`)

```xml
<mem-recall op="gate" scope="ws:feat-jwt">
[ACTIVE CLAIM] agent:b editing file:src/auth/session.ts (4m left — "rate limiter")
[RECALL · it_01J8... · CURRENT] anti_pattern: Never add >2 auto-retries on JWT refresh (PgBouncer exhaustion; slice ev_01J8...)
[RECALL · it_01J7... · DRIFTED — re-check before trusting] fact: Auth middleware check in src/auth/session.ts:12-40
</mem-recall>
```

---

## 3. Two-Zone KV-Cache Compiler (`ZON-*`, `cz-coding`)

### Zone 1 `L0 TOC` Compilation & Hard `<= 800` Token Cap (`ZON-01`)

`CodingHarness::compile_zone1(req)` inspects warm state via `kernel.inspect_zone1_state` and, on cold compiles or invalidations, builds the epoch-frozen `L0 TOC` for `req.scope_chain` using `cz-core`'s keyset-paginated `list_items(pinned = Some(true))`, `scope_stats`, and `citation_counts_for_items`:

1. On a cold compile, fetch all visible `pinned = 1` items via keyset-paginated `kernel.list_items(pinned = Some(true))` (`limit = 500`, following `next_cursor` until exhausted) ordered by `(scope_depth ASC, updated_at DESC, id ASC)`.
2. Run opt-in anchor check (`VS-02`) on any anchored pinned items:
   - If a pinned item's anchor is `missing`, exclude it from `Hard Invariants`, flag `critical_invalidation = true`, and append a one-line `[INVALIDATED PIN]` notice for the operator.
3. Render `## Hard Invariants` (pinned items) and `## Memory Map` (per-scope active item/event counts from `kernel.scope_stats` bucketed per `CON-10` + top 5 frequent tags/entities for Information Scent).
   - **Compile determinism**: two compiles with the same pinned set, the same bucketed counts, and the same top tags MUST produce byte-identical output (`P6`). Raw counts or timestamps in the TOC would change the bytes on every ingested turn and bust the KV cache at every recompile.
4. **Hard `<= 800` Token Enforcement**:
   - Measure deterministic `TokenCount = ceil(utf8_bytes / 4)`.
   - Always-on runtime invariant: emitted `Zone 1` `L0 TOC` MUST satisfy `token_count <= 800`.
   - If pinned items exceed `800` tokens (leaving at least `120` tokens reserved for the `Memory Map` header/lines):
     - Include pinned items greedily in `(scope_depth ASC, updated_at DESC)` order while `tokens <= 680`.
     - Populate `Zone1Packet.overflow_warning = Some(OverflowWarning { omitted_pinned_ids, suggested_unpin_ids })`, where `suggested_unpin_ids` ranks pinned items by **lowest historical citation count** via `kernel.citation_counts_for_items` (last 30 days, counting only `Traces` whose `scope_id` is in the caller's resolved `Scope Chain`; up to 5 IDs, tie-broken by `ItemId ASC`) so the user knows which pinned rules to unpin without cross-Scope citation disclosure.
5. Compute `zone1_hash = sha256(placeholder_toc)` over the deterministic placeholder-header TOC (before substituting the 12-char hash prefix into the `<!-- MEM L0 TOC ... -->` banner) so `zone1_hash` is a pure function of the compiled content. Include the hash, compilation time, Pin IDs, Scope chain hash and `expected_prev_compiled_at` in `Zone1CommitUpdate`. Persist standalone compiles via `commit_zone1` and Gate-triggered recompiles only through `commit_recall`.

### Cold-Cache Refresh & Pull-Verified Pin Invalidation Policy (`ZON-02`)

`Zone 1` MUST remain byte-identical across turns while the prompt KV cache is warm (`INV-03`). In `PV2-A` (v3 storage), `CodingHarness` reads warm state through `kernel.inspect_zone1_state(ctx, scope_chain)` over the v3 `session_state` columns (`zone1_hash`, `zone1_pinned_ids_json`, `scope_chain_hash`, `last_turn_at`, `zone1_compiled_at`); `inspect_zone1_state` pull-verifies only previously rendered Pin IDs and returns only those still visible with `pinned = 1` to the caller (`WarmZone1State.pinned_ids`) alongside `any_rendered_pin_missing`. *(Blocked / post-`PV2-A` v4 design target: storing Zone 1 cache metadata in `session_state.meta_json["coding"]["zone1"]` with CAS.)*

| Condition | Action |
| :--- | :--- |
| `zone1_hash` is absent (first turn or post-compaction) | Recompile Zone 1, persist `Zone1CommitUpdate` via `commit_zone1` / `commit_recall` (v3 `session_state` columns), return `recompiled = true` |
| **Pull-verified Pin invalidation**: `inspect_zone1_state` reports `any_rendered_pin_missing == true` (any previously rendered `ItemId` is no longer visible with `pinned = 1` in `scoped_items` due to `forget`, `corrects_id`, `quarantine_item`, unpinning, or a narrowed chain) OR *(VS-02)* now verifies as `Missing` anchor for `req.ctx.workspace_root` | Recompile Zone 1 immediately, persist via `commit_zone1` / `commit_recall`, return `recompiled = true`, `critical_invalidation = true` |
| Scope chain changed (`sha256(resolved chain) != scope_chain_hash`) — the whole chain including `extra_roots`, not just the primary scope | Recompile Zone 1, persist via `commit_zone1` / `commit_recall`, return `recompiled = true` |
| `clock.now_ms() - last_turn_at >= cold_cache_ttl_sec * 1000` (KV cache already cold) | Recompile Zone 1, persist via `commit_zone1` / `commit_recall`, return `recompiled = true` |
| `req.force_cold_refresh == true` (harness signals compaction or explicit refresh) | Recompile Zone 1, persist via `commit_zone1` / `commit_recall`, return `recompiled = true` |
| Otherwise (KV cache is **warm**; note that *newly added* Pins wait for the next cold-cache boundary) | Return `recompiled = false` with the frozen `zone1_hash` and caller-visible `pinned_ids` unchanged (zero KV prefix invalidation) |

- **Why pull-verify rendered Pin IDs instead of push-invalidation**: `kernel.inspect_zone1_state` checks only the ~5–20 previously rendered Pin IDs against `scoped_items (pinned = 1)` (zero full Pin body scan on a warm turn, `<0.2 ms` indexed) and makes it impossible for any write path (`forget`, `corrects_id`, `quarantine_item`, unpin, future extensions) or multi-root `extra_roots` binding to keep serving a removed `Pin` in a warm `Zone 1` (`STO-09`, [ADR-0005](../docs/adr/0005-two-zone-kv-split-and-session-state.md)).
- Every `run_gate` sets `last_turn_at = clock.now_ms()` after deciding. Coldness is measured from the **last use**, not from the last compile, because provider prompt caches refresh their TTL on every hit. Measuring from `zone1_compiled_at` recompiled a busy session every 5 minutes, and with live counts in the Memory Map every recompile busted a warm cache.
- Comparing only `session_state.scope_id` missed `extra_roots` changes. A session first bound with `user:alice` and then rebound as a pair session kept serving Alice's private pinned items from a "warm" Zone 1, which violates `US-18`.
- `cold_cache_ttl_sec` is a property of the model provider and harness (e.g. 5-minute vs 1-hour cache tiers), so it belongs in per-harness config, not a global constant.
- **What the kernel can and cannot promise**: the kernel guarantees that Zone 1 *bytes* are deterministic and change only under this table. Whether those bytes sit in the cached prompt *prefix* is decided by the harness: a per-turn hook such as `UserPromptSubmit` adds context next to the turn, not at the prefix. Each harness connector MUST document its prefix injection point (e.g. a session-start hook or an untracked local instructions file) and how it applies a recompiled Zone 1. A KV-cache hit rate is a harness-level metric and cannot be verified by kernel tests (`Fixture 5` verifies byte stability only).
- Harnesses MUST NEVER mutate Git-tracked `AGENTS.md` or `CLAUDE.md` to inject Zone 1.

---

## 4. 4-Layer Parallel Collision Watchlist & Ping-Pong Circuit Breaker (`WCH-*`, `cz-coding`, `VS-04`)

A peer has a different Author. Use distinct Author IDs for concurrent agents. Preserve causal ordering and Scope visibility under any storage mapping. Test `RT-38` before replacing the v3 resource index.

- **`WCH-01` (Forward Awareness)**: When `run_gate` receives `open_files` or `active_resources`:
  1. Surface non-expired peer Claims overlapping those resources within the bound chain.
  2. Surface the most recent visible peer `file_change` or `contract` Event touching those resources within the conflict window.
- **`WCH-02` (Reverse Breakage Watchlist)**:
  - Whenever an agent reads or edits files/symbols, the harness calls `Kernel::record_watched_resources(session_id, scope_id, author_id, resources)` (deduplicated, capped at `256` most recent resources in v3 `session_state.watched_resources_json`). *(Blocked / post-`PV2-A` v4 design target: moving this onto `CodingHarness` over `session_state.meta_json["coding"]["watchlist"]["resources"]` via `update_session_meta` CAS.)*
  - On the next Gate, read visible peer `file_change` and `contract` Events after the causal cursor. Filter by bound Scope, resources and Author before limiting. Order by ascending `(lamport_ts, event_id)`, deduplicate Events touching multiple resources and page without gaps. A wall-clock timestamp cannot substitute for the causal cursor.
  - Advance only through processed Events in the same commit as the resulting Trace and turn (`CON-06`). Preserve the cursor on failed writes.
  - Emit `<mem-recall op="peer_change_alert" scope="...">` citing peer author, resource, what/why, and `memory_slice("<event_id>")`.
- **`WCH-03` (Ping-Pong Conflict Escalation Circuit Breaker)**:
  - For each watched/open resource touched by a new peer `file_change`, inspect the `file_change` events touching the resource with `ingested_at` in `[now - conflict_window_sec, now]`, ordered by `lamport_ts`. Use `ingested_at`, never the caller-supplied `event_time`: back-filled events would otherwise count as fresh edits.
  - Count **alternations**: consecutive edits whose authors differ.
  - If `distinct_authors >= policy.conflict_min_authors` (default `2`) AND `alternations >= policy.conflict_min_alternations` (default `3`, i.e. `A→B→A→B`):
    - Emit `<mem-recall op="conflict_escalation" scope="...">` with `[CONFLICT ESCALATION]` listing the competing authors, recent edit count, and event IDs, instructing the agent to pause editing and coordinate/escalate to the human operator.
  - Why alternations, not raw edit count: the earlier rule (`>= 2` authors, `>= 3` edits) fired on an ordinary handoff (`A` writes, `B` reviews and edits, `A` fixes) and would interrupt healthy multi-agent work constantly. A stronger optional signal for Day 2: a `file_change` whose `meta.after_hash` equals an earlier `after_hash` in the window, meaning the file is oscillating between states.
