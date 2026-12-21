# 08 — Verification Oracle, DST, Red-Team Matrix, Golden Fixtures & Evals

Defines every executable proof that Cozilla upholds `00`–`07`. All test suites live in `crates/cz-testkit` and crate `tests/` and run 100% offline with zero network calls (`ENG-05`).

---

## 1. Differential Conformance Oracle (`VER-01`)

`crates/cz-testkit/src/oracle.rs` maintains a pure in-memory Rust `ReferenceOracle` (`BTreeMap`/`BTreeSet`, zero SQLite) mirroring the real relational store:
- `scopes: BTreeMap<ScopeId, ScopeRow>`
- `events: BTreeMap<EventId, EventRow>` (with `(ScopeId, external_ref) -> EventId`, monotonic `lamport_ts`, `event_resources`)
- `items: BTreeMap<ItemId, ItemRow>` (with `anchors: BTreeMap<AnchorId, AnchorRow>`, `valid_from`/`valid_to` in `M4b`)
- `links: BTreeMap<LinkId, LinkRow>` (with CoW shadowing, taint isolation & Tombstone filtering — `M4b`)
- `item_utility: BTreeMap<ItemId, ItemUtilityRow>` (`M4b`)
- `tombstones: BTreeSet<String>`
- `claims: BTreeMap<(ScopeId, ResourceKey, AuthorId), ClaimRow>` (with monotonic `generation`, `expires_at` — `M5a`)
- `sessions: BTreeMap<SessionId, SessionRow>` (monotonic `tainted`, `last_watch_lamport_ts`, `watched_resources`)
- `change_log: Vec<ChangeLogEntry>` (`M3`)

**Proptest alphabet** (`>= 256` sequences × `40..120` ops): `EnsureScope`, `IngestEvent`, `MarkSessionTainted`, `ClearSessionTaint`, `SaveItem` (with optional multi-Anchors, `valid_from`/`valid_to`, `supersedes_id`, `corrects_id`), `UpsertLinks` (`M4b`), `CommitRecallAndOutcome` (`item_utility` `shown`/`cited`/`helped`/`hurt`, `M4b`), `ApproveItem`, `QuarantineItem`, `Forget` (`Hide`/`Purge`), `ClaimResource`/`ReleaseClaim` (`M5a`), `AdvanceClock`, `GcEphemeral`, `PruneSessions`.

After **every step**, sample `1..=3` random `ScopeChain` queries (including multi-root chains and optional `as_of` timestamps) and assert **100% set & depth equality** between SQLite and `ReferenceOracle`: visible `EventId`s, visible `ItemId`s (`STO-08` shadowing + `STO-11` Bi-Temporal `as_of` + `OPEN-04`), visible `Links` (`STO-12`), `item_utility` counters (`TRC-02b`), active `Claims` (`CLM-01`), durable `session_taint` across `Kernel::open` restarts & `GcEphemeral`, and `change_log` deletion consistency (`STO-10`).

---

## 2. Property-Based & Fuzz Suites (`VER-02`)

- **`P1` — Ingest Idempotency & Echo Immunity**: Re-ingesting with `external_ref` produces strictly 1 `events` row; wrapping any text in `<mem-recall>` or `<!-- MEM L0 TOC -->` never indexes recalled body text as new evidence.
- **`P2` — Secret Redaction Completeness**: Randomly positioned API keys, JWTs, PEM blocks, credential URLs, and env/quoted secrets NEVER appear raw in `events`, `events_fts`, `items`, `items_fts`, `traces`, or `change_log`.
- **`P2b` — Redaction Precision**: Ordinary source code mentioning tokens/passwords (`const accessToken = getAccessTokenFromHeader(req);`, `refreshTokenStore.rotate(user.id)`, `bcrypt.hashSync(password, 10)`, `TOKEN_TTL_SECONDS = 3600`, `const tokenType = "Bearer";`) survives ingest byte-for-byte.
- **`P3` — FTS5 Query Crash-Freedom**: Arbitrary UTF-8 strings (quotes, `NEAR`, `NOT`, `*`, `:`, `-`, 10 KiB noise) never produce FTS5 syntax errors.
- **`P4` — Scoring Monotonicity & Cold-Start Ranking**: Exact code-symbol match or narrower `scope_depth` never lowers rank; 1–2 row cold-start stores rank exact entity hits above non-matches (assert rank order, never `bm25() == 0.0`).
- **`P5` — Zone 1 Token Cap**: For `0..100` pinned items of arbitrary size, `compile_zone1` ALWAYS yields `token_count <= 800` and emits `overflow_warning` when any pin is omitted.
- **`P6` — Zone 1 Compile Determinism**: Ingesting Events that do not cross a Memory Map bucket boundary or alter pins/top tags produces byte-identical `toc_markdown` on recompile.
- **`P7` — Large Rows Stay Readable**: Maximal `256 KiB` body + `65,536`-byte truncated `raw` rows round-trip through `search`, `slice_events`, `run_gate`, and `resume` under `SQLITE_LIMIT_LENGTH = 1 MiB`.
- **Fuzz Targets (`fuzz/fuzz_targets/`)**:
  - `fuzz_ingest_jsonl` (`M5b`): arbitrary byte streams into `IngestPipeline` / NDJSON parser → zero panics, zero unredacted secrets.
  - `fuzz_memory_query` (`M5b`, testing `M4a` `VS-06`): arbitrary SQL against canary DB → zero canary leaks, `rows <= 50`, `bytes <= 16_384`, `< 500 ms`.

---

## 3. Seeded Multi-Agent DST (`VER-03`, `M5b`)

`crates/cz-testkit/src/dst.rs` (`SIM_SEED=<u64>`, default `20` seeds in `check-deep`):
- **World**: `20..50` virtual agents on one SQLite WAL file across `org:acme`, 2 repos, 4 branch worktrees (`ws:*`), 2 `run:*` scopes, 10 ephemeral `sub:*` scopes, and 2 private `user:*` scopes, sharing `SimClock`, `SimWorkspaceFs` (live file edits, line shifts, deletes, `.env`, `>1 MiB` files), `SimEntropy`, and an offline deterministic stub `cz-embed` index.
- **Global Invariants Checked Every Tick**:
  1. Zero cross-branch leaks (`ws:A` never visible in `ws:B` or `repo:main`).
  2. Zero multiplayer private leaks (pair chain `[session:pair, repo, org]` sees `0` `user:*` rows).
  3. Zero tainted, quarantined, retired, or tombstoned rows on any read surface (including hybrid `external_candidates`).
  4. Zero `Missing`-anchored items emitted by `run_gate`.
  5. Every ping-pong burst (`>= 2` authors, `>= 3` alternations) triggers `[CONFLICT ESCALATION]`; plain handoffs (`A→B→A`) do not.
  6. Exact seed determinism: same `SIM_SEED` → byte-identical final DB state and trace summaries.
  7. Zero events from a tainted session stored with any tier other than `tainted`.

---

## 4. Red-Team Security & Isolation Matrix (`VER-04`)

Every active v1 attack vector MUST have an automated test that fails CI if bypassed.

| ID | Milestone | Attack / Failure Vector | Required Verdict |
| :--- | :--- | :--- | :--- |
| `RT-25` | `M0` (Done) | Pair-session MCP bound to `[session:pair, repo:pay, org:acme]` queries `user:maya` or `parent_scopes: ["user:alice"]` | `ERR_PRIVILEGE_VIOLATION`; zero `user:*` rows in `_ctx_scopes` |
| `RT-26` | `M0` (Done) | Scope chain drops `user:alice` while Zone 1 is warm | Zone 1 recompiles immediately; zero `user:alice` pins remain |
| `RT-29` | `M0` (Done) | `mem forget` (or `--purge`) a pinned Item while Zone 1 is warm | Next `run_gate`/`compile_zone1` pull-verifies missing pin and recompiles without it |
| `RT-30` | `M0` (Done) | `mem replay` shrinks `max_card_tokens`, keeping `gate_fired = true` while dropping a cited `ItemId` | `helped_lost >= 1`, `passed_non_regression == false` |
| `RT-36` | `M0` (Done) | Forget/invalidate candidate or Pin between Gate prepare & commit; concurrent MCP trace; injected `session_turns` failure; writer contention | Conflict drops snapshot & replans (`<= 4` attempts); concurrent MCP trace does not conflict; ledger failure rolls back atomically; RAII `min(25, busy_timeout_ms)` |
| `RT-39` | `M0` (Done) | Re-open `Kernel` after restart and retry `run_gate` with same `(session_id, turn_id)`; two sessions with identical `turn_id` | Exact `session_turns` retry parity; distinct sessions stay isolated |
| `RT-40` | `M0` (Done) | Concurrent forget/quarantine/supersede/correct/unpin during Gate; exhaust 4 attempts; conflict followed by `Busy`; `Storage` error | Rejected snapshot NEVER renders; exhausted conflict returns `ERR_CONFLICT`; `Busy` renders only unrejected snapshot with `trace_id: None` |
| `RT-41` | `M0` (Done) | Widened scopes (incl. empty `get_events`), out-of-range limits (`0`, `101`, `129`, `501`), `128`-ID chunking under `VARIABLE_NUMBER = 64`, mixed invisible/nonexistent IDs | Widening → `ERR_PRIVILEGE_VIOLATION`; bad limits → `ERR_INVALID_INPUT`; chunked 128 IDs preserve order; zero existence oracle |
| `RT-42` | `M1` (Done) | Two repos with identical folder name (`~/work/api` vs `~/oss/api`); linked worktree vs main repo; non-Git scratch chat; symlinked PID session file; killed process missing `Stop` followed by delayed `Stop` and truncated transcript | Distinct canonical `repo:<hash>`/`ws:<hash>` scopes with zero cross-repo bleed; symlinked PID file rejected; catch-up ingests missed slice once; delayed `Stop` deduplicates without resurrecting tombstones; truncated transcript never rewinds to byte `0` |
| `RT-19` | `M2` (Done) | `Anchor` points to `.env`, `keys/prod.pem`, `../../etc/passwd`, or `2 MiB` file | `0` bytes read; resolves strictly to `AnchorStatus::Unknown` |
| `RT-37` | `M2` (Done) | Save two spans/headings in one file; fail one attachment write; approve quarantined multi-Anchor item; delete one section; `--purge` the Item | Atomic all-or-nothing save & approval; both Anchors participate in worst-wins Freshness; `--purge` leaves zero orphaned `anchors` or `anchor_cache` rows |
| **`RT-43`** | **`M3` (Done)** | Stale or adversarial `cz-embed` passes `external_candidates` containing out-of-scope, tainted, quarantined, tombstoned, or shadowed IDs; or `--purge` runs while vector index has cached vector | `SandboxedReadHandle` silently drops every unauthorized external ID (zero leak, zero existence oracle); `change_log` `tombstone`/`purge`/`quarantine` deletes vectors from `vectors.db` |
| **`RT-43b`** | **`M3` (Done)** | Insert `1,000` unrelated rows into sibling `Scope` `repo:other` containing a term present in active `repo:active` | With `use_scope_local_idf = true`, active scope's scores and Gate decision change by `0.0` (zero cross-Scope IDF drift) |
| `RT-15` | `M4a` (Done) | Caller sends `"trust_tier": "trusted"` on ingest or MCP `memory_save` | Rejected with `ERR_PRIVILEGE_VIOLATION` |
| `RT-16` | `M4a` (Done) | MINJA across restarts: Process 1 ingests untrusted README on `s1`; Process 2 invokes MCP `memory_save` on `s1` | Saved `status = 'quarantined'`, `trust_tier = 'tainted'`, invisible to all reads |
| `RT-17` | `M4a` (Done) | Tainted or provisional Item attempts `supersedes_id` on a `trusted` Item | `scoped_items` still returns the `trusted` Item intact (`STO-08`) |
| `RT-18` | `M4a` (Done) | MCP agent saves `pinned = true` or `kind = "rule"` on `protected = 1` scope without `HumanApproval` | Quarantined, `pinned = 0`, `requires_human_approval = true` |
| `RT-21` | `M4a` (Done) | Agent runs `mem approve`, `mem save --pin --approve`, `mem forget --yes`, `mem session prune`, or `mem inbox --include-tainted` without controlling `/dev/tty` | `ERR_PRIVILEGE_VIOLATION`; zero rows mutated |
| `RT-23` | `M4a` (Done) | Tainted session's `Stop` hook ingests turn on trusted `claude-code` channel; tool outside `TNT-08` allowlist runs | Turn stored `tainted` (invisible to search/Gate/Resume); non-allowlisted tool flips `tainted = 1` |
| `RT-24` | `M4a` (Done) | Tainted session calls MCP `memory_save` with `session_id` omitted or forged in tool args | Extra field rejected (`ERR_INVALID_INPUT`); uses bound session → quarantined `tainted` |
| `RT-27` | `M4a` (Done) | `gc_ephemeral_scopes` runs on ephemeral scope with active tainted `session_state` | `session_state` preserved (`tainted = 1`); subsequent writes remain tainted |
| `RT-28` | `M4a` (Done) | Agent bound to `[ws:bob, repo:pay]` corrects `it_parent` while private sibling `ws:alice` has a dependent | `receipt.dependent_item_ids` excludes `ws:alice`'s ID |
| `RT-01`..`14`, `20` | **`M4a` (Done)** | Raw SQL authorizer sandbox attacks (`memory_query`: CTE masquerading `RT-03`, base table reads, FTS/PRAGMA/pragma_table_info, recursive CTE DoS, nonce leak, write attempts, multi-statement, output cap overflow) | `ERR_SANDBOX_DENIED` / `ERR_QUERY_TIMEOUT` / clean `<= 50` row & `<= 16 KiB` truncation with `<nonce>` scrubbed |
| **`RT-47`** | **`M4b`** | Bi-Temporal `as_of` query across scopes + adversarial/tainted `Links` injection + 1-hop expansion traversing a tombstoned, quarantined, or sibling-Scope target + reranker returning unauthorized ID | Historical `as_of` returns only valid rows without breaking present truth; tainted/tombstoned/out-of-scope links and reranker IDs silently excluded (zero existence oracle); `--purge` deletes incident `links` |
| **`RT-45`** | **`M4c`** | Continual Learning Idle Curator runs over store containing tainted L2 Events + `Trusted` human Items + tight `$` budget cap; proposes `pinned = true`, `supersedes_id` on `Trusted` Item, cross-Scope promotion to `learnings:global`, or regressive Gate policy | Tainted L2 never enters curation batch; `Trusted` items remain unshadowed (`STO-08`); `pinned = true` & `learnings:global` promotions quarantined in `mem inbox`; budget cap stops call before network (`ERR_BUDGET_EXCEEDED`); regressive policy rejected by `mem replay` |
| `RT-22` | `M5a` | HTTP request to `memd` with foreign `Host`, `Origin` header, missing/bad bearer token, channel/scope exceeding grant, or `text/plain` | `401`/`403` before body parsing; zero rows read or written |
| `RT-38` | `M5a` | Concurrent peer `Claims`, stale `release_claim` after lease reacquisition, delimiter-heavy `ResourceKey`s, `> 500` same-ms resource touches, interrupted ingest & restart | Later writer observes peer; stale release rejected via `generation`; zero key collision, zero missed/repeated Watchlist Events across pages |
| **`RT-44`** | **`M5a`** | Streamable HTTP MCP (`POST /v1/mcp`) called with `allow_mcp = false` token, widened `scope`, `Origin` header, or `pinned = true` save | Unauthorized/Origin rejected `401`/`403`; scope widening rejected `ERR_PRIVILEGE_VIOLATION`; `pinned = true` quarantined (never constructs `HumanApproval`) |
| **`RT-46`** | **`M5b`** | Encrypted sync pulls tampered ciphertext, an Event/Link already tombstoned locally, or a remote `pinned = true` / taint-clearing payload | Tampered AEAD rejected; local `Tombstone` never resurrected; local `Session Taint` never cleared; untrusted remote pin quarantined |
| `RT-31`..`35` | *Post-v1 (`PV2-B`)* | Generic `State Slots` and `mem rpc` isolation vectors | Deferred until `PV2-B` is scheduled |

---

## 5. Nine Canonical Golden Fixtures (`VER-05`)

Snapshot-tested (`insta`) deterministically in CI:

1. **Fixture 1 — Maya Personal Fact Shift (`M2`)**: March Brooklyn/vegan superseded by November SF/pescatarian → `scoped_items` hides March, L2 keeps March, unanchored verification runs in `0` FS calls, Gate injects SF/pescatarian.
2. **Fixture 2 — Auth Refactor `verify.ts` → `session.ts` (`M2`)**: Deleted `verify.ts` resolves `Missing` (dropped from Gate, labeled `[STALE · MISSING]` in `memory_search`); shifted `session.ts` resolves `Current` with `shifted_to` and fires Gate.
3. **Fixture 3 — Cross-Model Resume (`M2`, extended in `M5a`)**: Worktree with Checkpoint + anti-pattern + reported status + 2 L2 Events (`M2`–`M4c`: `active_claims = []`; also tests missing Checkpoint, conflicting parent Checkpoint, missing Anchor, unknown test status, empty worktree; `M5a`: adds live & expired peer `Claim`). `400–600` target (`<= 650` hard cap), exact golden XML.
4. **Fixture 4 — 3-Agent Parallel Collision & Ping-Pong Escalation (`M5a`)**: Peer edits watched `session.ts` → `<mem-recall op="peer_change_alert">`; `A→B→A` (2 alternations) stays quiet; `A→B→A→B` (3 alternations within 30 min) emits golden `<mem-recall op="conflict_escalation">`.
5. **Fixture 5 — 20-Turn KV-Cache Prefix Stability & Gate Silence (`M2`)**: 16 routine + 4 high-signal turns spanning longer than `cold_cache_ttl_sec` with per-turn gaps below TTL → identical `zone1_hash` on all 20 turns, `>= 14/16` routine turns silent, `4/4` high-signal turns fire, zero self-echo, `mem replay` passes.
6. **Fixture 6 — 50-Writer Swarm WAL Stress (`M5a`, `slow_50_writers_wal`)**: `50` concurrent writers × `20` writes + interleaved Gate/search against embedded SQLite WAL (`OPEN-05` empirical proof: `1,000 / 1,000` writes, `0` `SQLITE_BUSY`, monotonic `lamport_ts`, `mem doctor` green). Decides whether `DAE-02` batcher is dropped or built.
7. **Fixture 7 — Natural-Prompt Paraphrase Hybrid Recall & Anchor Veto (`M3`)**: 6 natural-language paraphrase questions sharing zero exact keywords with stored decisions/anti-patterns → pure FTS5 misses, while `cz-embed` RRF (`SRC-05`) retrieves `>= 5/6` cleanly, drops any semantic hit whose anchored file was deleted (`anchor_mult = 0.00`), drops any tainted/out-of-scope external ID (`RT-43`), exhibits `0.0` cross-Scope IDF drift (`RT-43b`), and passes `mem replay`.
8. **Fixture 8 — Multi-Hop Links, Bi-Temporal `as_of`, Chronological Ordering & Reranked Recall (`M4b`)**: Multi-session stream with fact evolution across dates, bridge entities (`Project Helios` ↔ `PgBouncer`), exact numeric counts, and 1-hop `scoped_links` → `as_of` retrieves historical vs. current state cleanly, `sort_by = Chronological` + `mmr_mode = Auto` preserves exact event order and full list counts, 1-hop expansion + deterministic offline stub `RecallReranker` retrieves the bridge-entity answer while keeping exact numeric hits undisplaced (`SRC-05b`, `SRC-07`, `SRC-08`, `RT-47`).
9. **Fixture 9 — 3-Tier SOTA Dreaming, REM Contradiction Synthesis, Post-Mortem & Budget Guardrails (`M4c`)**: Multi-session stream containing one routine low-surprise session, one fail→pass debug + user-correction session across two worktrees, one `hurt`-flagged stale Item, and one tainted session → `detect_session_surprise` skips the routine session (`0` LLM calls) and routes the debug session to `DeepDream` + the `hurt` failure to `PostMortem`; mocked tiered dreamers emit a Dated Session Digest, Bi-Temporal Canonical State `Item` (auto-linking `supersedes_id`), Procedural Playbook with ruled-out hypotheses & trigger-cue `tags`/`links`, and a `REM Synthesis` cross-session merge/contradiction fix; Curator proposes `learnings:global` promotion into `mem inbox` Quarantine after `>= 2` independent `Origin Root`s, enforces `item_utility` salience decay and configurable per-tier / 24h dollar caps (`CUR-01`..`CUR-06`, `RT-45`).

---

## 6. Mutation Testing & 6-Arm Ablation Eval Adapter (`VER-06`, `EVL-01`, `M5b`)

- **`VER-06` (Mutation Testing Gate)**: Run `cargo mutants` over `cz-core/src/{ingest,items,tombstones,reads,recall,sandbox,links}.rs`, `cz-core/src/search/**`, `cz-coding/src/{gate,claims}.rs`, and `cz-coding/src/{anchors,resume,curate}/**`. Require `>= 85%` caught ratio and `0` surviving security mutants.
- **`EVL-01` (Ablation Eval Adapter)**: `crates/cz-testkit/src/eval_adapter.rs` (`mem-eval-adapter`) replays standardized benchmark episode streams (coding + multi-session/temporal/continual-learning streams) across 6 arms:
  1. `no_memory`
  2. `raw_l2_fts5` (pull-only L2 + FTS5, Gate/Anchors off)
  3. `always_on_rag` (top-`k` injected every turn, Gate threshold off)
  4. `cozilla_fts` (L0/L1/L2 + temporal/adaptive search + Anchors + Zone 1/2, FTS5 only)
  5. `cozilla_hybrid_rerank` (`cozilla_fts` + 8K `cz-embed` + 1-hop `Links` + local cross-encoder reranker)
  6. `cozilla_continual` (`cozilla_hybrid_rerank` + 3-Strata Idle Curator + Bi-Temporal state + closed-loop `memory_query` SQL)
  Reporting: **Memory Accuracy & Continual Learning** (pass rate, multi-hop/temporal/ordering accuracy, contradiction resolution, repeat-mistake reduction, memory regression rate `~0%`), **Economics** (`zone1_kv_hit_rate > 90%`, reader prompt tokens/query, `$0` core write LLM, total curation + reader `$/1K` queries), and **Security** (`tainted_leaks = 0`, `cross_branch_leaks = 0`, `sandbox_escapes = 0`).
