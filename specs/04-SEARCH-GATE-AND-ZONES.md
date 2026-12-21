# 04 — Search, Hybrid Recall, Reranking, Gate, Two-Zone Compiler & Watchlist

Normative contracts live in [01-CONTRACTS.md](01-CONTRACTS.md) (`CON-06`, `CON-08`, `CON-10`, `CON-13`). Section 1 (`SRC-01`..`SRC-08`) lives in **`cz-core`** (with optional local vector indexing and cross-encoder reranking in **`cz-embed`** outside `cz-core`). Sections 2–4 (`GAT-*`, `ZON-*`, `WCH-*`) live in **`cz-coding`** with zero `rusqlite` ([ADR-0005](../docs/adr/0005-two-zone-kv-split-and-session-state.md), [ADR-0009](../docs/adr/0009-layered-memory-kernel-sdk-and-verticals.md)).

---

## 1. 4-Slot Weighted FTS5, Hybrid RRF, Graph Expansion & Reranking (`SRC-01`..`SRC-08`)

### Query Preprocessing & Safe FTS5 Escaping (`SRC-01`)

1. Run the `ING-04` deterministic tokenizer over `req.query`:
   - `raw_terms`: lowercased terms (`len >= 2`, dropping English stopwords ONLY when at least one non-stopword remains).
   - `code_tokens`: whole compound tokens containing `/`, `\`, `.`, `:`, `_`, or internal `camelCase`/`PascalCase` transitions plus path basenames (`session.ts`). Split sub-tokens (`src`, `ts`) go ONLY to `raw_terms`, NEVER `code_tokens`.
2. Build a safe FTS5 `MATCH` expression by double-quoting each sanitized token (`"` → `""`), sending compound `code_tokens` as FTS5 phrases (`"src auth session ts"`), joining with `OR` (max 24 tokens).
   - Drop any single term whose **scope-local** document frequency exceeds 50% of visible rows in `scoped_items`/`scoped_events` (when `total_rows >= 8`), measured via bounded scoped FTS5 `LIMIT 1 OFFSET (total_rows / 2)` (never global `fts5vocab`).
3. If `raw_terms` is empty AND `external_candidates` (`SRC-05`) is empty, return immediately (`0 ms`).

### Trusted Scoped FTS5 Execution (`SRC-02`)

Execute inside `SandboxedReadHandle`, joining `events_fts` ONLY with `scoped_events` (`bm25(events_fts, 0.0, 5.0, 3.0, 2.0, 0.5)`) and `items_fts` ONLY with `scoped_items` (`bm25(items_fts, 0.0, 4.0, 3.0, 2.0)`), `LIMIT 40` each. Apply `exclude_pinned_items` (`pinned = 0`) and `exclude_caller_session_events` (`session_id IS NULL OR session_id != ?sid`) in SQL BEFORE `LIMIT`.

*Cold-start fallback*: When a `code_token` is present and FTS5 returns `< 5` hits, run a bounded exact substring fallback (`instr(lower(entities || ' ' || title), ?1) > 0`, `LIMIT 10`, `raw_bm25 = 0.0`).

### Positive-Is-Better Scoring Formula (`SRC-03`)

SQLite FTS5 `bm25()` returns negative floats (and floors near `-1e-6` on 1–2 row stores, not `0.0`). All ranking converts to strictly positive-is-better scores (`ScoringProfile` supplies `item_base_bonus`, `item_kind_bonuses`, `event_base_bonus`, `event_kind_bonuses`, `mmr_lambda`; coding defaults below are priors calibrated in `M5b` via `mem replay` + `VER-05`):

1. **BM25 normalization**: $\text{bm25\_mag} = \max(0.0, -\text{raw\_bm25}),\quad \text{bm25\_norm} = \frac{\text{bm25\_mag}}{\text{bm25\_mag} + 4.0}$.
2. **Exact-entity boost**:
   - Let `haystack_tokens` = normalized token set of `entities + title` (`Events`) or `tags + title` (`Items`).
   - Any `code_token` (`len >= 4`) in `haystack_tokens` → `entity_boost = 0.35`, `has_exact_entity_hit = true`.
   - Else `h > 0` matches of `raw_terms` in `haystack_tokens` → `entity_boost = 0.20 * (h / raw_terms.len())`, `has_exact_entity_hit = (h == raw_terms.len())`.
   - Else `0.0`, `false`.
3. **Scope-depth proximity**: $\text{scope\_bonus} = \frac{0.15}{1.0 + \text{scope\_depth}}$.
4. **Source & kind bonus** (from `ScoringProfile`, coding defaults): `Items` `+0.10` (`+0.08` for `anti_pattern`/`warning`/`rule`); `Events` `+0.00` (`+0.04` for `file_change`/`contract`/`outcome`).
5. **Trust & anchor freshness multipliers**:
   - `trust_mult`: `trusted = 1.00`, `provisional = 0.85`.
   - `anchor_mult` (`cz-core` keeps constant `1.00`; `cz-coding` applies live per-worktree verification on top `<= 12` item candidates in `M2` per `ANC-01..04`): `unanchored`/`current = 1.00`, `unknown = 0.90`, `drifted = 0.55`, `missing = 0.00` in `run_gate` (`0.25` with `[STALE · MISSING]` badge in `memory_search`).
6. **Lexical score**:
   $$\text{score}_{\text{lex}} = \big(0.60 \cdot \text{bm25\_norm} + \text{entity\_boost} + \text{scope\_bonus} + \text{kind\_bonus}\big) \cdot \text{trust\_mult} \cdot \text{anchor\_mult}$$

### `Origin Root` Dedup & Read-Time Lexical MMR (`SRC-04`)

1. Group candidates by `root_id`, keeping highest `score` (tie-break: `Item > Event`, smaller `scope_depth`, newer timestamp, `id ASC`). Count `independent_roots` across distinct `root_id`s.
2. Greedy lexical MMR (`mmr_lambda = 0.70`): pick $d_1 = \arg\max \text{score}(d)$, then iteratively pick:
   $$d_k = \arg\max_{d \notin S} \Big( \lambda \cdot \text{score}(d) - (1 - \lambda) \cdot \max_{s \in S} \text{Jaccard}(T(d), T(s)) \Big)$$
   tie-breaking by `(score DESC, scope_depth ASC, id ASC)`.

### Hybrid Whole-Record Semantic Recall & RRF Fusion (`SRC-05`, `M3`)

Solves natural-language paraphrase recall (e.g., *"why did login retries crash Postgres?"* matching *"Never add >2 auto-retries on JWT refresh; PgBouncer exhaustion"*) **without chunk splitting** and **without putting embeddings inside `cz-core`** (`INV-05`):

1. **Out-of-Core Whole-Record Sidecar (`crates/cz-embed`)**:
   - Consumes `Kernel::read_change_log` incrementally from its persisted `last_seq` watermark (`STO-10`).
   - Fetches text strictly via `Kernel::read_untainted_index_records` so tainted/quarantined/tombstoned rows are **never embedded**.
   - **Whole-record indexing (zero arbitrary chunking)**: embeds each active untainted L1 `Item` (`title + "\n" + body + "\n" + tags`) as **1 vector**, and each compact untainted L2 `Event` (`title + "\n" + body + "\n" + entities` — NEVER bulky `raw` logs) as **1 vector**.
   - Removal is split (orchestrator decision, `M3` fix batch 2b): `mem forget` (Hide or `--purge`) **immediately deletes** the forgotten record's vector from the store's vector file (`$MEM_HOME/vectors.db` or `vectors-<hash12>.db`, mode `0600`) right after the Kernel forget commits, when the backend is enabled and the file exists; this is best-effort (a failure prints one `warning:` line on stderr and the forget still succeeds) and leaves the watermark untouched. Every other `change_log` removal op (`'quarantine'`, `'retire'`, and `'tombstone'`/`'purge'` entries written by other surfaces) is applied by the next `mem embed sync`, which deletes the vector and never re-indexes the record; until then query-time Kernel revalidation already drops the ID (`RT-43`). `secure_delete` is always on for the vector file, and Purge as well as any sync page that deleted vectors finish with `PRAGMA wal_checkpoint(TRUNCATE)` so the embedding bytes leave the WAL (mirroring `STO-09`).
   - Pluggable local embedding backend (local ONNX / Ollama / loopback embedding server; zero required cloud API; offline deterministic stub embedder for CI/DST).
   - At query time (`cz-cli` / `cz-mcp` / `memd`), if `cz-embed` is enabled, query top-`32` nearest IDs within the configured timeout (`12 ms` cap in `M3`; lifted to configurable `50–500 ms` in `M4b` per `SRC-05b`) and pass them as `req.external_candidates`; if disabled, unavailable, or slow, pass `[]` and proceed seamlessly on FTS5; when enabled but degraded for a reason other than "no candidates matched" or "no index yet", print one stderr line `warning: semantic recall degraded: <reason>` (stdout unchanged).
2. **Fail-Closed Revalidation & RRF Inside `cz-core` (`RT-43`)**:
   - Accept up to `64` `ExternalCandidate { id, rank, similarity }` entries (`rank >= 1`, finite `similarity` in `[0.0, 1.0]`).
   - Fetch every external ID **strictly through the active `SandboxedReadHandle`** (`scoped_events` / `scoped_items` with `exclude_pinned_items` and `exclude_caller_session_events`). Any out-of-scope, tainted, quarantined, shadowed, or tombstoned ID is **silently dropped** before scoring (`RT-43`).
   - Drop semantic-only candidates (not matched by FTS5) whose `similarity < scoring_profile.min_semantic_similarity` (default `0.55`).
   - Compute Reciprocal Rank Fusion over surviving lexical rank `r_lex` and semantic rank `r_vec` (`k = 60`, default `w_lex = 1.0`, `w_vec = 1.0`):
     $$\text{rrf\_raw} = \frac{w_{\text{lex}}}{60 + r_{\text{lex}}} \text{ (if lex)} + \frac{w_{\text{vec}}}{60 + r_{\text{vec}}} \text{ (if vec)}, \qquad \text{sem\_norm} = \min\!\left(1.0,\; \frac{\text{rrf\_raw}}{1/61 + 1/61} \cdot 0.65 + 0.35 \cdot \text{similarity}\right)$$
   - Rank definitions (`M3` clarification): `r_lex` is the 1-based position of a candidate among the lexically retrieved rows of the request (Items and Events together, after scoped filtering and `LIMIT 40`), ordered by `(FTS5 hit before substring-fallback hit, bm25_norm DESC, id ASC)`. `r_vec` is the 1-based position among the external candidates that survive revalidation AND the `min_semantic_similarity` drop, ordered by `(rank ASC, id ASC)`; a dropped ID therefore never shifts another candidate's `r_vec` (zero existence oracle). An external candidate that matches FTS5 but falls outside the `LIMIT 40` pre-selection is not in the lexical set and is scored as semantic-only. `RRF_K = 60`, `w_lex = w_vec = 1.0` are `cz-core` constants (no configuration knob in `M3`). Since `rrf_raw <= 2/61`, `sem_norm <= 0.65 + 0.35 = 1.0`; the `min(1.0)` only guards float rounding.
   - Replace `bm25_norm` in `SRC-03` with `max(bm25_norm, sem_norm)` when `external_candidates` matched the candidate. All downstream rules (`scope_bonus`, `kind_bonus`, `trust_mult`, live `anchor_mult`, `Origin Root` dedup, MMR, Gate silence/margin) run identically — so a semantic hit whose anchored file was deleted STILL gets `anchor_mult = 0.00` and is dropped by the Gate!

### Cross-Scope FTS5 IDF Drift Mitigation (`SRC-06`, `M3`)

SQLite FTS5 `bm25()` computes IDF globally across the base table, so adding rows in unrelated sibling `Scopes` inflates IDF and can push a silent turn across `score_threshold`.

- When `ScoringProfile.use_scope_local_idf == true` (enabled by default in `ScoringProfile::default()` and `coding_scoring_profile()`; `M5b` calibrates `score_threshold` and benchmarks scale-envelope latency, see *Default* below):
  - For each matched query term `t`, compute `df_local(t)` and `N_local` strictly inside the active `SandboxedReadHandle` (`scoped_items` / `scoped_events`), computing standard BM25 IDF $\ln\!\left(\frac{N_{\text{local}} - \text{df}_{\text{local}}(t) + 0.5}{\text{df}_{\text{local}}(t) + 0.5} + 1\right)$ over the fetched candidate set instead of relying on global FTS5 IDF.
  - Guarantee: adding arbitrary rows to an unrelated sibling `Scope` produces **zero change** (`0.0` delta) in candidate scores or Gate fire decisions inside the active `Scope` (`RT-43b`).
  - Computation (`M3` clarification): for EVERY scoped FTS5 match of the request's `MATCH` expression (per table, under the lexical path's `kind`, `exclude_pinned_items` and caller-Session filters), `cz-core` replaces FTS5's `bm25()` with $\text{mag} = \sum_{p} \text{idf}(p) \cdot \frac{F_p (k_1 + 1)}{F_p + k_1 (1 - b + b \cdot D / \text{avgdl})}$ over the `MATCH` phrases `p` (compound `code_tokens` phrases and kept `raw_terms`; the `SRC-01` 50%-df drop is unchanged), with `k1 = 1.2`, `b = 0.75`, and `raw_bm25 = -mag` feeding `bm25_norm = mag / (mag + 4)` unchanged. `N_local` = rows in `scoped_items` / `scoped_events`; `df_local(p)` = `COUNT(*)` of the FTS5 `MATCH` joined to the same scoped view (never `fts5vocab`, never FTS shadow tables). `F_p = \sum_{col} w_{col} \cdot tf_{col}(p)` uses the `SRC-02` weights (`events: entities 5.0, title 3.0, body 2.0, raw 0.5`; `items: tags 4.0, title 3.0, body 2.0`), counting phrase instances per column with FTS5 `highlight()` on a single-phrase `MATCH` joined to the same scoped view (so `porter unicode61` stemming applies exactly; that query's row count is `df_local(p)`). `D` is the row's token count over its indexed columns, counted in Rust as maximal runs of Unicode letters/numbers (approximating `unicode61`: Rust's Unicode tables stand in for SQLite's Unicode 6.1 categories and private-use `Co` characters count as separators); `avgdl` averages `D` over all filtered scoped matches of that table, not the whole scoped corpus. The table's lexical candidate set is then the top `40` of those matches by scope-local score (`raw_bm25 ASC`, ties `id ASC`), replacing the global-`bm25()` `LIMIT 40` pre-selection; with `<= 40` filtered matches the set and scores are identical to scoring the `LIMIT 40` rows. Cost when enabled: per table one unlimited fetch of the filtered scoped matches (with Event `raw`) plus one `highlight()` query per phrase (`<= 24`), each O(scoped matches) in rows and memory instead of O(40); zero extra queries and bit-identical scores when disabled.
  - *Exactness*: every input to the ranking, the `40`-row cut, `avgdl`, `N_local`, `df_local` and `F_p` is a function of rows visible in the active `SandboxedReadHandle` only, so the `RT-43b` zero-drift guarantee (identical candidate set, order and `f64` scores) holds for any number of scoped matches, not only `<= 40`.
  - *Default*: Both `ScoringProfile::default()` and `cz-coding`'s `coding_scoring_profile()` default `use_scope_local_idf = true` (explicit user confirmation). The frozen `v3` `pv2a_parity_golden` test explicitly pins `use_scope_local_idf = false` to guard the historical baseline (`VER-05`), while a companion parity test runs all 8 scenario groups under the default `true` and verifies identical `gate_fired` verdicts, Zone 1 compilation, and `mem replay`.
  - *`M4a` Shipped `fts5vocab` Performance Optimization (`8d9e62b`)*: Replaced per-phrase full-column `highlight()` text copying in `local_bm25.rs` with borrowed single-pass token counting and nonce-named `TEMP fts5vocab(instance)` tables joined to the scoped views (created only on `open_scoped_for_search` handles; loading only the top-`40` rows, with `highlight()` fallback when SQLite FTS5's 32 KiB term clip splits a multibyte UTF-8 scalar). Scores stay bit-identical to the `highlight()` oracle with `0.0` sibling-Scope drift (`RT-43b`).

### Temporal Range, Chronological Sort & Query-Adaptive MMR (`SRC-07`, `M4a`)

Closes the chronological ordering (`BEAM-100K event_ordering`) and list/counting (`ATM-Bench list_recall` / `number`) failure modes at `$0` cost:

1. **Time-Window Filtering**: Optional `since: Option<EpochMs>` and `until: Option<EpochMs>` on `SearchRequest` / `memory_search` push `event_time >= ?` / `event_time <= ?` (Events) and `updated_at >= ?` / `updated_at <= ?` (Items, or `[valid_from, valid_to)` overlap in `M4b`) directly into scoped SQL BEFORE `LIMIT`.
2. **Chronological Ordering**: `sort_by = SearchSortOrder::Chronological` orders surviving hits by `(timestamp_ms ASC, id ASC)` instead of relevance score so timeline and event-ordering queries return exact causal sequences.
3. **Deterministic `$0` Date-Range Hint Parser (`cz-coding`)**: When callers omit explicit `since`/`until`, an optional pure-Rust helper detects explicit ISO dates, month/year windows, and relative windows (*"last week"*, *"in March 2025"*) relative to `kernel.clock().now_ms()`.
4. **Query-Adaptive MMR (`mmr_mode: Auto | On | Off`)**: `MmrMode::Off` skips Jaccard diversity suppression completely; `MmrMode::Auto` (default) disables Jaccard diversity penalty whenever `sort_by == Chronological` or the query matches deterministic aggregation/list/counting cues (*"list all"*, *"how many"*, *"every"*, *"in order"*) so repeated matching records are never dropped for unrelated diverse items.

### `cz-embed` v2, 1-Hop Scoped `Links` Graph & Local Cross-Encoder Reranker (`SRC-05b`, `SRC-08`, `M4b`)

Optimizes foundational **memory quality** at **$0.00 API cost** (trading rigid `12 ms` latency caps for dramatically stronger retrieval precision and multi-hop recall):

1. **`SRC-05b` (8K Embedder, Passage Indexing, Quantized Scan & Exact-Identifier Floor)**:
   - Upgrade `cz-embed`'s recommended local profile to 8K-context models (`nomic-embed-text-v1.5`, `Qwen3-Embedding-0.6B`, or `bge-m3`), eliminating 512-token truncation on long Events, and support optional sub-record passage vectors for Events with `body > 2 KiB` (folding best-passage cosine back to the parent `EventId` before Kernel revalidation; never mutating L2).
   - Add int8/f16 quantized vector scanning (mmap in CLI, warm in-memory cache in `memd` in `M5a`) so 10K–100K vector Scopes never hit the linear BLOB scan timeout cliff, and lift `SemanticQuery`'s rigid `12 ms` clamp to a configurable `MEM_EMBED_TIMEOUT_MS` (default `50 ms`, up to `500 ms` with reranking).
   - **Lexical-exact floor when reranker is off**: In `fusion.rs`, prevent semantic-only hits from displacing exact `code_token` or numeric/identifier FTS5 matches (fixing the `-1.4 pt` ATM-Bench `number` dilution observed when `sem_norm` beat BM25).
2. **`SRC-08a` (1-Hop Scoped `Links` Entity Expansion — `$0`, Pure SQLite)**:
   - Untainted ingest extracts up to `16` deterministic entity keys (`entity:<norm>` for code symbols, paths, proper nouns, dates) into `links` (`rel = 'mentions'`); `M4c` Idle Curator adds typed associative links (`rel = 'about' | 'depends_on' | 'fixes'`).
   - When `SearchRequest.expand_links == true` (default on `search`), `cz-core` takes the top-`8` seed hits, traverses 1 hop through `scoped_links` (`STO-12`, automatically enforcing `_ctx_scopes`, taint isolation, and `Tombstone` filtering) to gather up to `24` linked `EventId`/`ItemId` neighbors, revalidates them inside the same `SandboxedReadHandle`, and merges them into the candidate pool before reranking.
3. **`SRC-08b` (Local Cross-Encoder `RecallReranker` Seam & Utility Salience — `$0` API Cost)**:
   - `cz-core` defines a zero-ML `RecallReranker` trait seam invoked after `SandboxedReadHandle` revalidation + `Origin Root` dedup over up to `80` surviving candidates (FTS5 + `cz-embed` + 1-hop `scoped_links`) and before final packing/MMR (`INV-05`).
   - `cz-embed` implements `Reranker` against a local loopback ONNX/Ollama cross-encoder (`bge-reranker-v2-m3` or `Qwen3-Reranker-0.6B`, `$0.00` API cost), blending calibrated cross-encoder relevance with `scope_bonus`, `trust_mult`, live `anchor_mult`, and opt-in `item_utility` salience (`TRC-02b`, ACT-R/FSRS decay favoring proven useful `Items` while demoting repeatedly ignored or `hurt` `Items`).

---

## 2. Calibrated Proactive Gate (`GAT-01`..`GAT-03`, `cz-coding`)

`CodingHarness::run_gate(req)` prioritizes **recall precision, silence on routine turns (`~80%`), and low reader token cost** over a hard `<50 ms` ceiling (zero write-time or Gate LLM calls; soft interactive target `<= 50 ms` p95 on FTS5-only and `<= 250 ms` p95 when hybrid + local cross-encoder reranking is enabled).

### `GatePolicy` (`GAT-01`)

```rust
pub struct GatePolicy {
    pub score_threshold: f64,             // default: 0.52 (calibrated in M5b via mem replay)
    pub margin_threshold: f64,            // default: 0.06
    pub mmr_lambda: f64,                  // default: 0.70
    pub max_card_tokens: u32,             // default: 180 (hard cap: 250; 400 w/ peer alerts)
    pub max_hits_in_card: usize,          // default: 3
    pub conflict_window_sec: u64,         // default: 1800 (30 min)
    pub conflict_min_authors: usize,      // default: 2
    pub conflict_min_alternations: usize, // default: 3 (A→B→A→B)
    pub cold_cache_ttl_sec: u64,          // default: 300 (5 min)
}
```

### Exact 5-Phase Gate Decision (`GAT-02`)

1. **Phase 1 — Collision & Watchlist (`M5a`, `WCH-01`..`WCH-03`)**: Check active peer `Claims` overlapping `open_files`/`active_resources` and reverse `Watchlist` peer `file_change`/`contract` Events since `last_watch_lamport_ts`. Any hit sets `gate_fired = true` immediately (bypassing recall silence).
2. **Phase 2 — Candidate Recall & Live Anchor Verification**:
   - Call `kernel.retrieve_recall_candidates` (with `exclude_caller_session_events = true`, `exclude_pinned_items = true`, optional `external_candidates` in `M3`).
   - In `M2+`, verify top `<= 12` item candidates via `cz-coding::anchors`, applying `anchor_mult` and dropping `missing` anchored items (`anchor_mult = 0.00`).
   - Recall fires iff `top.score >= policy.score_threshold` AND (`top.has_exact_entity_hit` OR `candidates.len() == 1` OR `top.score - second_unrelated_score >= policy.margin_threshold`, where `second_unrelated_score` is highest score with `Jaccard(top, c) < 0.30`).
3. **Phase 3 — Silence Is Default (`INV-02`)**: If neither Phase 1 nor Phase 2 triggers, emit `zone2_xml = None`, `injected_tokens = 0`, `gate_fired = false`, and still commit the Trace with top candidates for `mem replay`.
4. **Phase 4 — Token-Capped Zone-2 Packing**: Pack collision alerts first (never dropped), then up to `max_hits_in_card` pointer lines within `max_card_tokens`. Runtime invariant (`ENG-04`): `injected_tokens <= 250` (`400` with alerts) and ZERO tainted/quarantined/tombstoned/missing items.
5. **Phase 5 — Atomic Bounded Commit (`CON-06`, `RT-36`, `RT-40`)**:
   - Call `kernel.commit_recall` (RAII `busy_timeout = min(25, config.busy_timeout_ms)`).
   - On `ERR_CONFLICT`, drop the rejected snapshot and re-run Phases 1–4 from fresh reads (at most 4 attempts / 3 replans; propagate `Err(Conflict)` without rendering if exhausted).
   - Render `<mem-recall>` XML ONLY from committed `emitted_ids` (or on `Busy`, from the current unrejected snapshot with `trace_id: None, turn_id: None`).

### Canonical Zone-2 Gate Card (`GAT-03`)

```xml
<mem-recall op="gate" scope="ws:a1b2c3d4e5f6">
[ACTIVE CLAIM] agent:b editing file:src/auth/session.ts (4m left — "rate limiter")
[RECALL · it_01J8... · CURRENT] anti_pattern: Never add >2 auto-retries on JWT refresh (PgBouncer exhaustion; slice ev_01J8...)
[RECALL · it_01J7... · DRIFTED — re-check before trusting] fact: Auth middleware check in src/auth/session.ts:12-40
</mem-recall>
```

---

## 3. Two-Zone KV-Cache Compiler (`ZON-01`..`ZON-02`, `cz-coding`)

- **`ZON-01` (`L0 TOC` Compilation & Hard `<= 800` Token Cap)**:
  - Fetch visible `pinned = 1` items via keyset-paginated `kernel.list_items(pinned = Some(true))` ordered by `(scope_depth ASC, updated_at DESC, id ASC)`.
  - In `M2+`, verify anchored pinned items: if any anchor is `Missing`, exclude it from `## Hard Invariants`, set `critical_invalidation = true`, and append one `[INVALIDATED PIN]` line.
  - Render `## Hard Invariants` (greedy up to `680` tokens) and `## Memory Map` (`>= 120` tokens reserved; bucketed counts `0`/`1+`/`10+`/`100+`/`1k+` + top 5 tags/entities from `kernel.scope_stats` for compile determinism `P6`).
  - Always-on invariant (`ENG-04`): `token_count <= 800`. On overflow, populate `overflow_warning` with `omitted_pinned_ids` and `suggested_unpin_ids` (up to 5 lowest-cited pins in the last 30 days via `kernel.citation_counts_for_items`, scoped strictly to the caller's `Scope Chain`).
  - Compute `zone1_hash = sha256(placeholder_toc)` and persist via `commit_zone1` (standalone) or `commit_recall` (inside Gate).
- **`ZON-02` (Cold-Cache Refresh & Pull-Verified Pin Invalidation)**:
  - Warm state is inspected via `kernel.inspect_zone1_state(ctx, scope_chain)` over `session_state`. Recompile ONLY when:
    1. `zone1_hash` is absent (first turn / post-compaction);
    2. `any_rendered_pin_missing == true` (any previously rendered pin disappeared via `forget`, `corrects_id`, `quarantine_item`, unpin, or narrowed chain — `RT-29`) OR (`M2+`) a rendered pin's anchor flipped `Missing` (`critical_invalidation = true`);
    3. `scope_chain_hash` changed (any change to primary or `extra_roots` — `RT-26`);
    4. `clock.now_ms() - last_turn_at >= cold_cache_ttl_sec * 1000` (idle past KV TTL; measured from `last_turn_at`, not `zone1_compiled_at`);
    5. `force_cold_refresh == true`.
  - Otherwise return `recompiled = false` with frozen `zone1_hash` (zero KV prefix churn). Harnesses MUST NEVER mutate Git-tracked `AGENTS.md` or `CLAUDE.md`.

---

## 4. 4-Layer Parallel Collision Watchlist & Ping-Pong Breaker (`WCH-01`..`WCH-03`, `M5a`)

A peer has a distinct `AuthorId` (`author_id != ctx.author_id`). Uses native v3 `event_resources` joined with `scoped_events` (solving `PRV-11/12` & `RT-38` without wall-clock cursors).

- **`WCH-01` (Forward Awareness)**: On `run_gate` with `open_files`/`active_resources`, surface non-expired peer `Claims` overlapping those resources and the latest visible peer `file_change`/`contract` Event within `conflict_window_sec`.
- **`WCH-02` (Reverse Breakage Watchlist)**:
  - Harnesses call `Kernel::record_watched_resources` (deduped, capped at `256` most recent `ResourceKey`s in `session_state.watched_resources_json`).
  - On the next Gate, call `kernel.query_watched_peer_events` joining `event_resources` with `scoped_events`, filtering by `kind IN ('file_change', 'contract')`, `author_id != ctx.author_id`, and `(lamport_ts, event_id) > (last_watch_lamport_ts, '')` ordered strictly by `(lamport_ts ASC, event_id ASC)` BEFORE `LIMIT`, deduplicating multi-resource Events across pages with zero gaps (`RT-38`).
  - Advance `last_watch_lamport_ts` ONLY through processed Events inside `commit_recall` atomically with the Trace and turn. Emit `<mem-recall op="peer_change_alert">`.
- **`WCH-03` (Ping-Pong Conflict Escalation)**:
  - For each watched/open resource touched by a new peer `file_change`, inspect visible `file_change` events on that resource with `ingested_at` in `[now - conflict_window_sec, now]` (using `ingested_at`, never caller-supplied `event_time`), ordered by `lamport_ts ASC`.
  - Count consecutive author alternations (`A→B→A→B` = 3 alternations; ordinary handoff `A→B→A` = 2).
  - If `distinct_authors >= conflict_min_authors` (2) AND `alternations >= conflict_min_alternations` (3), emit `<mem-recall op="conflict_escalation">` with `[CONFLICT ESCALATION]` instructing the agent to pause and coordinate with the operator.
