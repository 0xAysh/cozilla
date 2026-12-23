# 09 — Sequential Product Roadmap (`M0` → `M5b` + Post-v1)

Execute the milestones below **strictly in order (`M1 → M2 → M3 → M4a → M4b → M4c → M5a → M5b`)**. Each milestone is self-contained, builds directly on the previous milestone without destructive rewrites, and optimizes for **foundational memory quality, continual learning, and ultra-low dollar cost** (prioritizing recall depth and self-improving memory over a rigid `<50 ms` Gate target):

| Milestone | Deliverable | Schema | Product Checkpoint |
| :--- | :--- | :--- | :--- |
| **`M0`** *(Done)* | Embedded Kernel (`VS-01`) + `cz-coding` Extraction (`PV2-A`) | `v3` | Clean 2-layer Rust foundation (169/169 tests green on `main`) |
| **`M1`** *(Done)* | Zero-Friction Setup (`mem init`), Canonical Auto-Binding & Missing-`Stop` Catch-Up | `v3` | Zero-config onboarding across repos, worktrees & non-project chats |
| **`M2`** *(Done)* | Live Per-Worktree `Anchors`, `memory_verify`, `memory_resume` (5 MCP tools) & Local Connectors | `v3` | **Daily-Usable Solo Coding MVP** |
| **`M3`** *(Done)* | Hybrid Whole-Record Semantic Recall (`change_log`, RRF fusion, `cz-embed`) & Scope-Local IDF | `v4` | **Competitive Paraphrase Recall** (local `$0` hybrid baseline) |
| **`M4a`** *(Done)* | Trust, Taint, Sandboxed Read-Only SQL (`VS-06` `memory_query`) & Temporal/Adaptive Search (`VS-03`) | `v4` | **ASI06 Fortress + Closed-Loop SQL & Temporal Recall** (6 MCP tools, `$0` write cost) |
| **`M4b`** *(Done)* | Deep Retrieval Foundation: Bi-Temporal `Items`, Scoped `Links` 1-Hop Graph, Local 8K Embedder + Cross-Encoder Reranker & `item_utility` | `v5` | **Frontier Local Retrieval** (`$0` API cost multi-hop, bi-temporal & reranked recall) |
| **`M4c`** *(Next)* | Continual Learning Engine: 3-Tier SOTA Reasoning Dreaming (`Digest` / `DeepDream` / `PostMortem` / `REM Synthesis`), Trigger Cues, Auto-Supersession & Salience Decay | `v6` | **Self-Improving Continual Memory** (SOTA reasoning where it compounds, realistic `$` guardrails, `$0` local override) |
| **`M5a`** | Advisory `Claims` (7/7 MCP tools), 4-Layer `Watchlist`, `memd` + Streamable HTTP MCP + Warm Cache/Idle Trigger & Channel Sidecars (`VS-04`) | `v7` | **Complete Multi-Agent & Multi-Channel Product** (Claude/Codex/T3/Devin + Slack/Discord/GitHub/Obsidian) |
| **`M5b`** | Encrypted Delta Sync (`cz-sync`) & Verification Fortress (`ReferenceOracle`, DST, Fuzz, Mutants, 6-Arm Evals) (`VS-05`) | `v8` | **Release-Ready v1.0** (multi-device, formally verified, calibrated on real traces) |
| **`Post-v1`** | OS Touch ID Confirmation & Conditional External Non-Rust SDK (`PV2-B`) | — | Explicitly deferred; non-blocking for v1 |

---

## Rules That Apply to Every Milestone

- **Mandatory Reading**: Every milestone reads [CONTEXT.md](../CONTEXT.md), [00](00-INVARIANTS-AND-NON-GOALS.md), [01](01-CONTRACTS.md), and its own **Required Reading** block.
- **Contracts First**: Any change to schema, Rust types, wire payloads, or limits updates [01-CONTRACTS.md](01-CONTRACTS.md) first.
- **Boundary Discipline**: Zero `rusqlite` outside `cz-core` (except `cz-embed`'s separate `vectors*.db`); zero `HumanApproval` in `cz-mcp`, `cz-coding/src` (non-test), `cz-daemon`, or `cz-sync`; `dead_code = "deny"` and `unsafe_code = "forbid"` always green.
- **Non-Regression**: Any scoring, hybrid-fusion, Gate, Anchor, or Zone-1 change MUST pass `mem replay` (`TRC-03`) and all active `VER-05` golden fixtures.

---

## `M0` *(Done & Verified — Baseline `08d0ec7`)* — Embedded Kernel (`VS-01`) + `cz-coding` Split (`PV2-A`)

- **Verified Baseline**: `169/169` workspace tests passing (`--locked --offline`), schema `user_version = 3`, `make check-fast` & `make check-boundary` green, `crates/cz-coding/tests/parity_golden.rs` green across all 8 scenario groups.
- **Shipped**:
  - `cz-core`: SQLite WAL, CoW `Scopes`, L2 `Events` (`ING-01..06`), versioned L0/L1 `Items`, Hide/Purge `Tombstones` (`ADR-0007`), `SandboxedReadHandle` (`scoped_events`, `scoped_items`), 4-slot FTS5 + MMR, bounded scoped reads (`list_events`, `get_events`, `list_items`, `scope_stats`, `citation_counts_for_items`, `RT-41`), atomic `commit_zone1`/`commit_recall` (`RT-36`, `RT-39`, `RT-40`), `traces`, `diff`, `doctor`.
  - `cz-coding`: `CodingHarness` (`compile_zone1`, `run_gate`, `replay_traces`), coding `ScoringProfile` & `EchoMarker`s, zero `rusqlite`.
  - `cz-mcp`: 3-tool MCP stdio server (`memory_search`, `memory_slice`, `memory_save`, `RT-25`).
  - `cz-cli`: `mem` CLI, Claude Code hook (`examples/hooks/claude-code-hook.sh`), `pid_session.rs`, `RT-26`, `RT-29`, `RT-30`.

---

## `M1` *(Done & Verified — Baseline `0b91f6a`)* — Zero-Friction Setup, Canonical Auto-Binding & Missing-`Stop` Catch-Up

- **Verified Baseline**: `252/252` workspace tests passing (`--locked --offline`; incl. Codex final-review fixes), schema `user_version = 3`, `make check-fast` & `make check-boundary` green.
- **Depends on**: `M0`
- **Goal**: Make Cozilla effortless on Day 1 across Claude Code, Codex, and T3 Code with zero manual `MEM_SCOPE` env vars, zero same-name repository collisions, hardened PID session linkage, and automatic recovery when a session exits before `Stop` fires.
- **Required Reading**:
  - [06-SURFACES-AND-DAEMON.md](06-SURFACES-AND-DAEMON.md) (`CLI-05`, `CLI-06`, `MCP-05`, `CNN-01`)
  - [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) (`RT-42`)
- **Requirements Covered**: `CLI-05` (PID hardening), `CLI-06a` (`mem init`), `CLI-06b` (canonical Git-hash & scratch auto-binding), `CLI-06c` (missing-`Stop` transcript catch-up), `CON-11` (`mem init`, `mem scope resolve`, `mem catchup`), `RT-42`.
- **Owned Paths**:
  - `crates/cz-cli/src/{config.rs,commands/{mod.rs,trace.rs},hooks.rs,io.rs,mcp.rs,pid_session.rs,init/{mod.rs,targets.rs,guard.rs,json.rs,codex.rs,files.rs},auto_scope.rs,catchup.rs,turn.rs,local_files.rs,lib.rs}`
  - `crates/cz-cli/tests/{cli_commands.rs,cli_hooks.rs,auto_binding_and_catchup.rs,cli_init.rs,cli_process.rs}`
  - `crates/cz-core/src/sessions.rs` and `crates/cz-core/tests/recall_commit.rs` (review fix: `finalize_turn` retains `cursor_json` so late `Stop`s stay Scope-checked)
  - `crates/cz-coding/tests/pv2a_adversarial.rs` and `crates/cz-coding/tests/fixtures/{pv2a_parity_golden,rt39_cross_session,rt39_restart_retry}.json` (updated for retained `cursor_json`)
  - `examples/hooks/claude-code-hook.sh`
- **Verification Commands**:
  - `make check-fast`
  - `cargo test -p cz-cli --test auto_binding_and_catchup --locked`
  - `cargo test -p cz-cli --locked`
- **Exhaustive Completion Criteria**:
  - [x] `mem scope resolve` and `LaunchConfig` resolve canonical scopes deterministically with zero `git` subprocesses: `repo:<sha256(canonical_git_common_dir)[..12]>` for main repos, `ws:<sha256(canonical_worktree_root)[..12]>` with `parent = repo:<hash>` for linked worktrees, `scratch:<sha256(thread_id)[..12]>` (`ephemeral = true`, `parent = user:local`) or `user:local` outside Git.
  - [x] Explicit `--scope`/`MEM_SCOPE` overrides auto-binding; `--strict-scope`/`MEM_STRICT_SCOPE=1` rejects missing explicit scope; once bound at launch, LLM/hook calls cannot widen the binding (`RT-25`, `RT-42`).
  - [x] `mem init --harness claude|codex|t3` initializes `$MEM_HOME` (`0700`) and `store.db`, writes or prints (`--print`) valid harness hook/MCP config + deny rules without touching Git-tracked repo files.
  - [x] `$MEM_HOME/sessions/<pid>.session` rejects symlinks, enforces `0700` same-UID directory ownership, writes atomically, and checks process identity against PID reuse.
  - [x] Unfinalized prior turns with a valid `cursor_json` are recovered idempotently on the next `user-prompt-submit` (within `15 ms` hook budget) or `mem catchup`, never rewinding to byte `0` on truncation and never duplicating or resurrecting tombstoned events when a delayed `Stop` arrives (`RT-42`).
  - [x] All `M0` tests + `RT-42` pass green with zero warnings.

---

## `M2` *(Done & Verified — Baseline `8179389`)* — Live Per-Worktree `Anchors` & Explicit `memory_resume` (`VS-02`) → *Daily-Usable Solo MVP*

- **Verified Baseline**: `345/345` workspace tests passing (`--locked --offline`, `INSTA_UPDATE=no`; incl. two-axis final-review fixes), schema `user_version = 3`, `make check-fast`, `make check-boundary` and CI `ast-grep` green.
- **Known follow-ups** (deliberately not done in `M2`):
  - Items saved before `M2` may carry a caller-supplied `meta.author_id` that `resume` cannot distinguish from a kernel-stamped one (`CON-06a`).
  - `Fixture 5` showed little `score_threshold` headroom on small Scopes: an `anti_pattern`/`warning`/`rule` Item at `scope_depth = 0` starts at `0.33` (`scope_bonus + kind_bonus`), so one incidental term match can fire the Gate. Calibrate in `M5b` via `mem replay`.
  - `memory_verify` traces still drop concurrently tombstoned IDs silently; only `resume` replans on `ERR_CONFLICT`.
  - `OsWorkspaceFs` checks for a regular file before opening it; without `O_NONBLOCK` a file swapped for a FIFO in that window could still block.
- **Depends on**: `M1`
- **Goal**: Give every solo developer a complete, ground-truth coding memory tool: live per-worktree code/Markdown freshness checks (`memory_verify` + Gate/Zone-1 integration), cross-model `memory_resume` (even without a `Checkpoint`), 5 MCP tools, and local JSONL + Obsidian/Markdown ingestion.
- **Required Reading**:
  - [03-INGEST-AND-TAINT.md](03-INGEST-AND-TAINT.md) (`TNT-03` atomic multi-Anchors)
  - [04-SEARCH-GATE-AND-ZONES.md](04-SEARCH-GATE-AND-ZONES.md) (`SRC-03`, `GAT-02`, `ZON-01`, `ZON-02`)
  - [05-RESUME-AND-SIDECARS.md](05-RESUME-AND-SIDECARS.md) (`RES-01`..`RES-04`, `ANC-01`..`ANC-04`)
  - [06-SURFACES-AND-DAEMON.md](06-SURFACES-AND-DAEMON.md) (`MCP-01`, `CNN-02`, `CNN-03`)
  - [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) (`RT-19`, `RT-37`, `Fixtures 1, 2, 3, 5`)
- **Requirements Covered**: `RES-01`..`RES-04`, `ANC-01`..`ANC-04` (`OPEN-03`), `CON-06` (Anchor storage ops & `record_op_trace`), `CON-08` (`memory_resume`, `memory_verify` — 5 tools), `CNN-02`, `CNN-03`, `RT-19`, `RT-37`, `Fixtures 1, 2, 3, 5`.
- **Owned Paths**:
  - `crates/cz-core/src/{anchors.rs,items.rs,tombstones.rs,traces.rs,os_adapters.rs,seams.rs,kernel.rs,lib.rs,types/*.rs}` (atomic multi-Anchor persistence on v3 `anchors`/`anchor_cache`, Purge cleanup, linked `.git` worktree support in `OsWorkspaceFs`, `record_op_trace`)
  - `crates/cz-coding/src/{anchors/*.rs,resume/*.rs,gate.rs,zones.rs,harness.rs,types.rs,lib.rs}`
  - `crates/cz-mcp/src/{lib.rs,server.rs,tools.rs}` (5 advertised MCP tools)
  - `crates/cz-cli/src/{lib.rs,mcp.rs,commands/mod.rs}` (`mem resume`, `mem verify`, `mem save --anchor`)
  - `crates/cz-core/tests/{anchors_storage.rs,reads_rt41.rs,storage_and_tombstones.rs}`
  - `crates/cz-coding/tests/{anchors_and_resume.rs,anchors_gate_zone1.rs,golden_fixtures_m2.rs,fixtures/pv2a_parity_golden.json,snapshots/golden_fixtures_m2__*.snap}`
  - `crates/cz-mcp/tests/mcp_surface.rs` and `crates/cz-cli/tests/{cli_commands.rs,cli_resume_verify.rs}`
  - `examples/connectors/{jsonl-import.sh,markdown-watcher.py}`
- **Verification Commands**:
  - `make check-fast`
  - `cargo test -p cz-coding --test anchors_and_resume --locked`
  - `cargo test -p cz-coding --test golden_fixtures_m2 --locked`
  - `cargo test -p cz-mcp --locked`
  - Smoke test `examples/connectors/jsonl-import.sh` and `examples/connectors/markdown-watcher.py` against a temp DB
- **Exhaustive Completion Criteria**:
  - [x] `save_item` persists `Item` + all `anchors` (`<= 16`, supporting multiple spans/headings in one file) atomically in one transaction; `approve_item` promotes them atomically; `ForgetMode::Purge` removes all `anchors` and `anchor_cache` rows (`RT-37`).
  - [x] Unanchored items incur `0` FS calls; traversal/secret/`>1 MiB` paths read `0` bytes and resolve to `Unknown` (`RT-19`); `file_exists`, `code_span` (with `2 s` racy-clean fast path + O(lines) rolling-hash relocation), and `markdown_section` pass; worst-wins aggregation never mutates `items.status`.
  - [x] `run_gate` drops `Missing` anchored items (`anchor_mult = 0.00`), applies `0.55` to `Drifted`, and `compile_zone1` invalidates `Missing`-anchored pins immediately (`ZON-01`, `ZON-02`).
  - [x] `OsWorkspaceFs::workspace_snapshot` reads branch/HEAD for both standard `.git/` dirs and linked worktree `.git` files without spawning `git`.
  - [x] `memory_resume(scope)` produces a `<= 650`-token `<mem-recall op="resume">` packet in `< 25 ms` (snapshot supplied), working cleanly both with and without a `Checkpoint` and refusing ancestor task substitution (`RES-01`..`RES-04`).
  - [x] `mem mcp` advertises and serves 5 tools (`memory_search`, `memory_slice`, `memory_save`, `memory_resume`, `memory_verify`).
  - [x] Golden Fixtures 1 (`Maya`), 2 (`Auth Refactor`), 3 (`Resume`, `M2` mode), and 5 (`20-Turn KV Stability`) pass with locked `insta` snapshots, and `pv2a_parity_golden` + `mem replay` stay green.

---

## `M3` *(Done & Verified — Baseline `090551e`)* — Hybrid Whole-Record Semantic Recall (`cz-embed` + RRF) & Scope-Local IDF

- **Verified Baseline**: `451/451` workspace tests passing (`--locked --offline`, `INSTA_UPDATE=no`, plus the `slow_` suite; incl. two-axis final-review fixes), schema `user_version = 4`, `make check-fast`, `make check-boundary`, stable + nightly clippy and CI `ast-grep` green. `search.rs` now lives in `crates/cz-core/src/search/**`.
- **Known follow-ups** (deliberately not done in `M3`):
  - Paraphrase quality is unmeasured: `Fixture 7` proves the hybrid pipeline (sidecar → revalidation → RRF → Gate/Anchors → replay) with a test-only concept embedder; the built-in `hash` backend is lexical. Real-model recall belongs to `M4b` / `EVL-01` `cozilla_hybrid_rerank` (`M5b`).
  - Gate latency with external candidates and the default `use_scope_local_idf = true` is unmeasured at the `CON-13` scale envelope (`M4a`/`M4b` perf fixes & `M5b` `score_threshold` calibration).
  - `mem forget` racing a running `mem embed sync` can re-insert the forgotten vector until the next sync (query-time revalidation still hides it). A store recreated at the same path that reuses the old inode and has grown past the old cursor is not detected by the sidecar binding.
  - `ChangeLogEntry.target_id` / `IndexableRecord.id` are raw `String`s paired with `target_kind`; a typed `RecordRef { Event(EventId), Item(ItemId) }` needs a `CON-06` contract change.
  - `reads.rs` / `anchors.rs` keep hand-written `?1..?60` placeholder lists without compile-time ties to their constants; `items.rs` is just over the `ENG-01` 1,000-LOC review threshold.
  - The Codex final review was cut short by provider limits; the completed two-axis review ran on Claude. Re-run a Codex review when available.
- **Depends on**: `M2`
- **Goal**: Close the natural-language paraphrase recall gap (where FTS5 misses synonyms) and eliminate cross-Scope FTS5 IDF drift — strictly preserving `INV-05` (zero embeddings/ML inside `cz-core`), `INV-04` (`SandboxedReadHandle` revalidation), and `INV-02` (Anchor veto + `mem replay`).
- **Required Reading**:
  - [01-CONTRACTS.md](01-CONTRACTS.md) (`CON-02` §2.2 `v4`, `CON-06`, `CON-13`)
  - [02-STORAGE-AND-SANDBOX.md](02-STORAGE-AND-SANDBOX.md) (`STO-01`, `STO-10`)
  - [04-SEARCH-GATE-AND-ZONES.md](04-SEARCH-GATE-AND-ZONES.md) (`SRC-05`, `SRC-06`)
  - [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) (`RT-43`, `RT-43b`, `Fixture 7`)
- **Requirements Covered**: Schema `v4` (`change_log`), `STO-10`, `SRC-05`, `SRC-06`, `RT-43`, `RT-43b`, `Fixture 7`, `mem embed <sync|status|rebuild>`.
- **Owned Paths**:
  - `Cargo.toml`, `Makefile` (add `crates/cz-embed` workspace member; preserve `cz-core` zero-ML/zero-net check)
  - `crates/cz-core/src/{schema.sql,kernel.rs,search.rs,recall.rs,ingest.rs,items.rs,tombstones.rs,scopes.rs,types/*.rs}` (additive `v3 → v4` migration, `change_log`, `read_change_log`, `read_untainted_index_records`, `ExternalCandidate` RRF fusion, `use_scope_local_idf`)
  - `crates/cz-core/tests/hybrid_and_idf.rs`
  - `crates/cz-embed/**` (whole-record vector sidecar over `$MEM_HOME/vectors.db`, `Embedder` trait + offline deterministic test embedder + local HTTP/Ollama/ONNX adapter)
  - `crates/cz-coding/src/{gate.rs,harness.rs}` + `crates/cz-coding/tests/golden_fixture_7.rs`
  - `crates/cz-mcp/src/tools.rs`, `crates/cz-cli/src/commands.rs` (optional `<= 12 ms` `cz-embed` query hookup + `mem embed` CLI)
- **Verification Commands**:
  - `make check-fast`
  - `cargo test -p cz-core --test hybrid_and_idf --locked`
  - `cargo test -p cz-embed --locked`
  - `cargo test -p cz-coding --test golden_fixture_7 --locked`
- **Exhaustive Completion Criteria**:
  - [x] Additive `v3 → v4` migration preserves populated `v1`/`v2`/`v3` stores, passes `mem doctor`, and atomically appends `change_log` entries on every ingest, save, approve, quarantine, retire, Hide, Purge, and ephemeral GC (`STO-10`).
  - [x] `cz-core::search` / `retrieve_recall_candidates` revalidate EVERY `ExternalCandidate` ID through `SandboxedReadHandle` before RRF fusion, silently dropping out-of-scope, tainted, quarantined, shadowed, or tombstoned IDs (`RT-43`).
  - [x] `cz-embed` embeds whole active untainted L1 `Items` and compact L2 `Events` (zero chunk splitting, zero `raw` log dumps, zero tainted records), deletes vectors immediately on `change_log` `tombstone`/`purge`/`quarantine`/`retire`, and degrades cleanly to pure FTS5 if disabled or slower than `12 ms` (`mem forget` deletes immediately; quarantine/retire deletions apply on the next sync and are never re-indexed — see `SRC-05`).
  - [x] `use_scope_local_idf` produces `0.0` score delta inside an active Scope when `1,000` unrelated rows are added to a sibling Scope (`RT-43b`).
  - [x] `Fixture 7` (6 natural-language paraphrase prompts) retrieves `>= 5/6` cleanly, drops semantic hits with `Missing` anchors, and passes `mem replay` (`TRC-03`) + all prior golden fixtures (`Fixtures 1, 2, 3, 5`).
  - [x] `make check-boundary` confirms zero ML/vector/network dependencies in `cz-core` or `cz-coding`.

---

## `M4a` *(Done & Verified — Baseline `8d9e62b`)* — Trust, Taint, Sandboxed Read-Only SQL (`VS-06`) & Temporal/Adaptive Search (`VS-03`)

- **Verified Baseline**: `563/563` fast workspace tests passing (`--locked`, `3` `slow_` tests skipped; incl. Codex cross-verification fixes on `8d9e62b`), schema `user_version = 4` (zero migration), `make check-boundary` green, 6 MCP tools live (`memory_query` added).
- **Depends on**: `M3` (schema stays `v4` — zero migration required)
- **Goal**: Complete the OWASP ASI06 / MINJA security & sandbox fortress AND unlock Cozilla's highest-leverage `$0`-write retrieval upgrades right away: C-level authorizer-sandboxed read-only SQL (`memory_query`, closing the multi-hop/aggregation/ordering gap), temporal & chronological search with query-adaptive MMR (`SRC-07`), and replacing `local_bm25.rs`'s single-scope `highlight()` text-copy bottleneck with nonce-named `TEMP fts5vocab(instance)` tables.
- **Required Reading**:
  - [01-CONTRACTS.md](01-CONTRACTS.md) (`CON-05` `Clock::monotonic_reader`, `CON-06`, `CON-08` `memory_query`, `CON-13`)
  - [02-STORAGE-AND-SANDBOX.md](02-STORAGE-AND-SANDBOX.md) (`STO-07`, `STO-08`, `SBX-01`..`SBX-05`)
  - [03-INGEST-AND-TAINT.md](03-INGEST-AND-TAINT.md) (`TNT-01`..`TNT-08`)
  - [04-SEARCH-GATE-AND-ZONES.md](04-SEARCH-GATE-AND-ZONES.md) (`SRC-06`, `SRC-07`)
  - [06-SURFACES-AND-DAEMON.md](06-SURFACES-AND-DAEMON.md) (`CLI-02`, `MCP-01`, `MCP-05`)
  - [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) (`RT-01`..`RT-18`, `RT-20`, `RT-21`, `RT-23`, `RT-24`, `RT-27`, `RT-28`)
  - [docs/adr/0004-double-view-sqlite-authorizer-sandbox.md](../docs/adr/0004-double-view-sqlite-authorizer-sandbox.md)
- **Requirements Covered**: `TNT-01`..`TNT-08`, `STO-07`, `CLI-02`, `SBX-02`..`SBX-04` (`VS-06`), `SRC-07`, `SRC-06` `fts5vocab` perf fix, `CON-08` (`memory_query` — 6 MCP tools), `RT-01`..`RT-18`, `RT-20`, `RT-21`, `RT-23`, `RT-24`, `RT-27`, `RT-28`.
- **Owned Paths**:
  - `crates/cz-core/src/{taint.rs,sandbox.rs,query_sql.rs,seams.rs,os_adapters.rs,items.rs,tombstones.rs,traces.rs,recall.rs,kernel.rs,lib.rs,search/{mod.rs,external.rs,local_bm25.rs,local_bm25/tests.rs,mmr.rs},types/{config.rs,mod.rs,ops.rs,trace.rs}}`
  - `crates/cz-coding/src/{search_hints.rs,anchors/scoring.rs,harness.rs,lib.rs}` (deterministic `$0` date-range & aggregation hint parser)
  - `crates/cz-mcp/src/{lib.rs,server.rs,tools.rs}` (6 advertised MCP tools adding `memory_query` + temporal/adaptive `memory_search` args)
  - `crates/cz-cli/src/{approval.rs,commands/mod.rs,hooks.rs,io.rs,lib.rs,mcp.rs}` (`mem query`, `mem search --since/--until/--sort/--mmr`, `mem quarantine`, `mem session prune`, batch `mem approve`, `mem inbox --include-tainted`)
  - `crates/cz-core/tests/{taint_and_governance.rs,sql_sandbox_redteam.rs,temporal_search.rs}`
  - `crates/cz-coding/tests/temporal_search_coding.rs`
  - `crates/cz-cli/tests/{approval_redteam.rs,cli_search_temporal.rs}`
  - `crates/cz-mcp/tests/mcp_surface.rs` and `crates/cz-testkit/src/sim_clock.rs`
- **Verification Commands**:
  - `make check-fast`
  - `cargo test -p cz-core --test taint_and_governance --locked`
  - `cargo test -p cz-core --test sql_sandbox_redteam --locked`
  - `cargo test -p cz-core --test temporal_search --locked`
  - `cargo test -p cz-cli --test approval_redteam --locked`
- **Exhaustive Completion Criteria**:
  - [x] `ChannelTrustPolicy` (`TNT-01`, incl. `discord`/`slack`/`telegram`/`github-pr` default `tainted` + `trusted_authors` lift to `provisional`), TTY-gated `cli` vs `cli-unattended`, and default-taint `ToolTaintPolicy` (`TNT-08`, fail-closed on pathless file tools and case-insensitive excluded directories) live in tested Rust.
  - [x] `session_state.tainted` persists across fresh `Kernel::open` restarts (`RT-16`), forces subsequent Events and Items to `tainted` (`RT-23`), survives `gc_ephemeral_scopes` (`RT-27`), and clears/prunes ONLY via `HumanApproval` (`RT-21`).
  - [x] Blast-radius Case B governance (`TNT-05`), `corrects_id` visibility-filtered `dependent_item_ids` (`RT-28`), `quarantine_item` cascade ripple + supersession protection + preservation of already-retired echo copies (`TNT-07`), and `change_log` quarantine vector eviction all pass.
  - [x] `Kernel::query_sql`, `mem query`, and MCP `memory_query` (6th MCP tool) enforce `SBX-02`..`SBX-04` (`sqlite3_set_authorizer`, `500 ms` `progress_handler` via `Clock::monotonic_reader`, nonce-spelling guard, `<= 50` rows, complete serialized JSON `<= 16,384` UTF-8 bytes under `verify_invariant!`, zero `<nonce>` leak, zero `unsafe`) and pass every red-team test `RT-01`..`RT-14` and `RT-20`.
  - [x] `SearchRequest` / `memory_search` support `since`, `until`, `sort_by = Chronological`, and `mmr_mode = Auto | On | Off` (`SRC-07`), and `local_bm25.rs` uses nonce-named `TEMP fts5vocab(instance)` tables (with `highlight()` fallback on 32 KiB multibyte UTF-8 clips) preserving bit-identical scores, `0.0` sibling-Scope drift (`RT-43b`), `mem replay`, and all prior golden fixtures.
  - [x] Every red-team test `RT-01`..`RT-18`, `RT-20`, `RT-21`, `RT-23`, `RT-24`, `RT-27`, `RT-28` passes green.

---

## `M4b` *(Done & Verified — Baseline `e80759a`)* — Deep Retrieval Foundation: Bi-Temporal `Items`, Scoped `Links` Graph, Local 8K Embedder + Cross-Encoder Reranker & `item_utility`

- **Verified Baseline**: `640/640` fast workspace tests passing (`--locked`, `4` `slow_` tests skipped; incl. Codex two-axis cross-verification & re-check fixes on `e80759a`), schema `user_version = 5`, `make check-fast` & `make check-boundary` green, `Fixture 8` + `RT-47` + `oracle_m4b` green.
- **Depends on**: `M4a`
- **Goal**: Close the remaining `$0`-API-cost retrieval accuracy gaps (multi-hop entity bridging, historical vs. current state, long-Event truncation, RRF lexical dilution, and local reranking) and lay the exact storage foundation (`v5`: Bi-Temporal `Items`, Scoped `Links`, `item_utility`) that `M4c`'s Continual Learning Engine builds on.
- **Required Reading**:
  - [01-CONTRACTS.md](01-CONTRACTS.md) (`CON-02` §2.2 `v5`, `CON-03` `scoped_links`, `CON-06`, `CON-08`, `CON-13`)
  - [02-STORAGE-AND-SANDBOX.md](02-STORAGE-AND-SANDBOX.md) (`STO-11`, `STO-12`, `SBX-02`)
  - [04-SEARCH-GATE-AND-ZONES.md](04-SEARCH-GATE-AND-ZONES.md) (`SRC-05b`, `SRC-08`)
  - [05-RESUME-AND-SIDECARS.md](05-RESUME-AND-SIDECARS.md) (`TRC-02b`)
  - [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) (`RT-47`, `Fixture 8`)
- **Requirements Covered**: Schema `v5` (`items.valid_from`/`valid_to`, `links`, `item_utility`), `STO-11`, `STO-12`, `SRC-05b`, `SRC-08`, `TRC-02b`, `RT-47`, `Fixture 8`.
- **Owned Paths**:
  - `crates/cz-core/src/{schema.sql,kernel.rs,sandbox.rs,query_sql.rs,items.rs,links.rs,utility.rs,ingest.rs,tombstones.rs,recall.rs,traces.rs,search/{mod.rs,fusion.rs,graph.rs,rerank.rs},types/*.rs}` (additive `v4 → v5` migration in `kernel.rs`, `scoped_links` TEMP VIEW + `SBX-02` `query_sql.rs` update, `as_of` Bi-Temporal filtering, deterministic entity-mention extraction into `links`, 1-hop graph expansion, `RecallReranker` zero-ML seam, `item_utility` atomic counters, exact-identifier RRF guard)
  - `crates/cz-embed/src/{index.rs,ollama.rs,quantized.rs,passage.rs,rerank.rs,semantic_query.rs,lib.rs}` (8K-context default profile, optional long-Event passage indexing, int8/f16 quantized fast scan, local loopback cross-encoder `Reranker`, relaxed configurable query budget, semantic `similar_active` top-3 lookup)
  - `crates/cz-coding/src/{harness.rs,gate.rs,salience.rs,lib.rs}` (reranker wiring, opt-in ACT-R/FSRS utility salience scoring, semantic conflict hints on save)
  - `crates/cz-mcp/src/{lib.rs,server.rs,tools.rs}` (`McpServer::with_reranker` & `with_similar_item_lookup` seams keeping `cz-mcp` free of `cz-embed`, `as_of`/`include_historical`/`expand_links` on `memory_search`, `valid_from`/`valid_to` on `memory_save`, `as_of` on `memory_query`, `reranked` output field)
  - `crates/cz-cli/src/{config.rs,embedding.rs,mcp.rs,commands/*.rs}` (`MEM_EMBED_TIMEOUT_MS` lifted cap in `embedding.rs`, `MEM_RERANK_*` config, CLI flags)
  - `crates/cz-core/tests/{bitemporal_and_links.rs,schema_migrations.rs}`
  - `crates/cz-embed/tests/rerank_and_quantized.rs`
  - `crates/cz-coding/tests/{golden_fixture_8.rs,snapshots/golden_fixture_8__*.snap}`
- **Verification Commands**:
  - `make check-fast`
  - `cargo test -p cz-core --test bitemporal_and_links --locked`
  - `cargo test -p cz-core --test schema_migrations --locked`
  - `cargo test -p cz-embed --locked`
  - `cargo test -p cz-coding --test golden_fixture_8 --locked`
- **Exhaustive Completion Criteria**:
  - [x] Additive `v4 → v5` migration preserves populated `v1`–`v4` stores, passes `mem doctor`, and creates `items.valid_from`/`valid_to`, `links`, and `item_utility` cleanly.
  - [x] Bi-Temporal `as_of` queries return historical truth without breaking present-day recall, and `scoped_links` enforces `_ctx_scopes`, CoW shadowing, taint isolation, and `Tombstone`/`Purge` exclusion (`STO-11`, `STO-12`, `RT-47`).
  - [x] Untainted ingest populates deterministic entity `links` (`<= 16`/Event); `search` 1-hop graph expansion pulls `<= 24` linked neighbors revalidated through `SandboxedReadHandle`; `memory_query` exposes `scoped_links` under `SBX-02`.
  - [x] `cz-embed` supports 8K-context local embedders, optional long-Event passage indexing (folding back to `EventId` with zero L2 mutation), int8/f16 quantized scanning (avoiding the 12.5K-vector timeout cliff), a local cross-encoder `Reranker` injected through `RecallReranker` (`$0` API cost, zero ML in `cz-core`/`cz-coding`), lexical-exact RRF guard when reranker is off, and semantic `similar_active` write hints (`sim >= 0.78`).
  - [x] `item_utility` counters update atomically on `commit_recall`, `record_turn_outcome`, and `record_feedback` (`TRC-02b`).
  - [x] `Fixture 8` and `RT-47` pass green alongside `mem replay` + Fixtures 1, 2, 3, 5, 7, and `make check-boundary` confirms zero ML/network dependencies in `cz-core` or `cz-coding`.

---

## `M4c` *(Next)* — Continual Learning Engine: 3-Tier SOTA Reasoning Dreaming, REM Synthesis & Auto-Supersession → *Self-Improving Memory Checkpoint*

- **Depends on**: `M4b`
- **Goal**: Turn Cozilla into a true continual learning system by routing targeted **SOTA reasoning compute** where it compounds across hundreds of future turns (write-once, read-100×): Tier 0 (`$0`) surprise gating, Tier 1 (cheap/local) mechanical Dated Session Digests & archive compression, and Tier 2 (SOTA frontier with medium–high reasoning, prompt caching, optional 50%-off Batch API, or `$0` local Ollama) for **High-Surprise Deep Dreaming** (causal root-cause playbooks, ruled-out paths, trigger-cue dreaming), **Failure/`hurt` Post-Mortems**, and periodic **REM Cross-Session Synthesis** (contradiction surgery & playbook merging) — with realistic configurable `$` guardrails, outcome-driven salience decay, cross-Scope promotion, and progressive L1-first packing cutting reader tokens `60–75%`.
- **Required Reading**:
  - [01-CONTRACTS.md](01-CONTRACTS.md) (`CON-02` §2.2 `v6`, `CON-06`, `CON-11`, `CON-13`)
  - [05-RESUME-AND-SIDECARS.md](05-RESUME-AND-SIDECARS.md) (`CUR-01`..`CUR-06`, `TRC-02b`, `TRC-03`)
  - [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) (`RT-45`, `Fixture 9`)
- **Requirements Covered**: Schema `v6` (`curation_state`, `curation_budget_log` w/ `tier` + `reasoning_effort`), `CUR-01`..`CUR-06`, `RT-45`, `Fixture 9`.
- **Owned Paths**:
  - `Cargo.toml`, `Cargo.lock`, `crates/cz-cli/Cargo.toml` (add HTTP/TLS client dependency strictly to `cz-cli` for Tier 1/Tier 2 LLM backends + optional async Batch API alongside loopback Ollama; zero HTTP/TLS in `cz-core` or `cz-coding`)
  - `crates/cz-core/src/{schema.sql,curation.rs,scopes.rs,kernel.rs,types/*.rs}` (additive `v5 → v6` migration in `kernel.rs`, `read_curation_state`, `record_curation_run`, `curation_spend_since`, `list_child_scopes`, zero LLMs)
  - `crates/cz-coding/src/{curate/{mod.rs,surprise.rs,strata.rs,rem.rs,promote.rs,budget.rs},salience.rs,harness.rs,lib.rs}` (deterministic `$0` surprise detector & tier router, 3-strata prompt/delta validator with trigger cues & ruled-out paths, REM cross-session synthesis & post-mortem batch builders, auto-`supersedes_id`/`corrects_id` conflict linker accepting caller-injected `similar_active_hints`, ACT-R/FSRS salience decay, cross-scope promotion proposer, `mem replay` policy gate, progressive L1-first packing)
  - `crates/cz-cli/src/{config.rs,lib.rs,commands/{mod.rs,curate.rs}}` (`mem curate [--scope <id>] [--mode auto|digest|dream|rem|post-mortem] [--include-children] [--batch] [--dry-run] [--force] [--budget-usd <f>]` + tiered model/reasoning router + `cz-embed` conflict lookup strictly in `cz-cli`, keeping `cz-coding` zero-network and zero-`cz-embed` per `ENG-01`)
  - `crates/cz-coding/tests/{curator_safety.rs,golden_fixture_9.rs,snapshots/golden_fixture_9__*.snap}`
  - `crates/cz-core/tests/schema_migrations.rs`
- **Verification Commands**:
  - `make check-fast`
  - `cargo test -p cz-coding --test curator_safety --locked`
  - `cargo test -p cz-coding --test golden_fixture_9 --locked`
  - `cargo test -p cz-core --test schema_migrations --locked`
- **Exhaustive Completion Criteria**:
  - [ ] Additive `v5 → v6` migration preserves populated `v1`–`v5` stores and creates `curation_state` (incl. `last_rem_at`) + `curation_budget_log` (incl. `tier` and `reasoning_effort`).
  - [ ] `CodingHarness::detect_session_surprise` deterministically skips low-surprise routine sessions at `$0` (`0` LLM calls) and routes fail→pass arcs, explicit user corrections, repeated resource errors, and `hurt` traces to `DeepDream` / `PostMortem` (`CUR-04`).
  - [ ] 3-Tier Dreaming Engine (`CUR-01`..`CUR-03`) is opt-in (`false` by default), reads only untainted L2 `Events` / L1 `Items`, supports `Digest` (Tier 1), `DeepDream` (Tier 2 w/ causal abstraction, ruled-out paths, trigger-cue `tags`/`links`, bi-temporal `SUPERSEDE`/`CORRECT`), `PostMortem`, and `RemSynthesis` (contradiction surgery & playbook merging over `<= 200` L1 items/digests) with mandatory `source_ids`, never mutates L2, never shadows `Trusted` items, and routes `pinned = 1` or `protected = 1` (`learnings:global`) promotions to `mem inbox` Quarantine (`RT-45`).
  - [ ] Configurable runaway-safety guardrails (defaults: `<= $0.50` Deep Dream / Post-Mortem, `<= $2.50` REM Synthesis, `<= $5.00` rolling 24h; optional 50%-off Batch API; `$0.00` local Ollama) fail closed (`ERR_BUDGET_EXCEEDED`) before any paid LLM call and log per-tier token/cost ROI telemetry (`CUR-04`).
  - [ ] Outcome utility + ACT-R/FSRS salience decay + cross-Scope promotion (`>= 2` independent `Origin Root`s via `list_child_scopes`) + replay-gated policy tuning (`CUR-05`, `CUR-06`) pass `Fixture 9`, `RT-45`, `mem replay`, and `make check-boundary` (zero network/LLM crates in `cz-core` or `cz-coding`).

---

## `M5a` — Parallel Coordination, `memd` + Streamable HTTP MCP & Channel Sidecars (`VS-04`) → *Multi-Agent & Multi-Channel Checkpoint*

- **Depends on**: `M4c`
- **Goal**: Ship the complete multi-agent & multi-channel persistent memory product: advisory `Claims` (7/7 MCP tools), 4-layer causal `Watchlist` + ping-pong breaker, empirical `OPEN-05` WAL proof (`Fixture 6`), `memd` (UDS + token-HTTP + Streamable HTTP MCP `/v1/mcp` + warm quantized `cz-embed`/reranker cache + opt-in idle-curation scheduler), and thin channel connectors (Slack, Discord, GitHub PR).
- **Required Reading**:
  - [01-CONTRACTS.md](01-CONTRACTS.md) (`CON-02` §2.2 `v7`, `CON-08`, `CON-09`)
  - [04-SEARCH-GATE-AND-ZONES.md](04-SEARCH-GATE-AND-ZONES.md) (`WCH-01`..`WCH-03`, `GAT-02`)
  - [05-RESUME-AND-SIDECARS.md](05-RESUME-AND-SIDECARS.md) (`CLM-01`..`CLM-03`, `RES-01`)
  - [06-SURFACES-AND-DAEMON.md](06-SURFACES-AND-DAEMON.md) (`DAE-01`..`DAE-03`, `CNN-04`..`CNN-06`)
  - [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) (`RT-22`, `RT-38`, `RT-44`, `Fixture 3`, `Fixture 4`, `Fixture 6`)
- **Requirements Covered**: Schema `v7` (`claims.generation`, `claim_seq`), `CLM-01`..`CLM-03`, `WCH-01`..`WCH-03`, `CON-08` (`memory_claim` — 7/7 tools), `DAE-01`..`DAE-03` (`OPEN-05`), `CNN-04`..`CNN-06`, `RT-22`, `RT-38`, `RT-44`, `Fixtures 3, 4, 6`.
- **Owned Paths**:
  - `Cargo.toml`, `Cargo.lock`, `Makefile`, `ast-grep/rules/forbid-human-approval-in-daemon.yml`
  - `crates/cz-core/src/{schema.sql,claims.rs,watchlist.rs,recall.rs,kernel.rs,types/*.rs}` (additive `v6 → v7` migration in `kernel.rs`, `claims` generation ops, `query_watched_peer_events`, atomic `watch_cursor_advance` on `commit_recall`)
  - `crates/cz-core/tests/schema_migrations.rs` (`v6 → v7` migration fixture)
  - `crates/cz-coding/src/{claims.rs,watchlist.rs,gate.rs,resume/{mod.rs,render.rs},harness.rs,types.rs}`
  - `crates/cz-coding/tests/{claims_and_watchlist.rs,golden_fixtures_m2.rs,golden_fixture_4.rs}`
  - `crates/cz-mcp/src/{server.rs,tools.rs}` (all 7 v1 tools live + shared JSON-RPC dispatcher reusable by `cz-daemon`)
  - `crates/cz-daemon/**` (`memd`: UDS, token-bound loopback HTTP, Streamable HTTP MCP `POST /v1/mcp`, `POST /v1/query`, warm quantized `cz-embed`/reranker cache, opt-in idle curation scheduler, conditional `DAE-02` batcher ONLY if `Fixture 6` requires it)
  - `crates/cz-cli/src/commands/*.rs` (`mem claim`, optional UDS routing when `memd` is running)
  - `examples/connectors/{slack-connector.py,discord-connector.py,github-pr-connector.py}`
- **Verification Commands**:
  - `make check-fast`
  - `cargo test -p cz-coding --test claims_and_watchlist --locked`
  - `cargo test -p cz-coding --test golden_fixture_4 --locked`
  - `cargo test -p cz-daemon --locked`
  - `cargo test --workspace -- --ignored slow_50_writers_wal`
  - Smoke test `slack-connector.py`, `discord-connector.py`, `github-pr-connector.py` against a temp store / `memd`
- **Exhaustive Completion Criteria**:
  - [ ] Additive `v6 → v7` migration preserves existing stores and enforces monotonic `claims.generation` via `claim_seq`; `RT-38` passes (concurrent claims, stale release rejection, delimiter-heavy keys, `> 500` same-ms resource touches, restart recovery).
  - [ ] `Fixture 3` passes with live & expired peer `Claims` (while preserving `M2` no-claim resume); `Fixture 4` passes (`peer_change_alert`, quiet `A→B→A`, golden `[CONFLICT ESCALATION]` on `A→B→A→B`).
  - [ ] `mem mcp` advertises all 7 v1 tools (`memory_search`, `memory_slice`, `memory_save`, `memory_resume`, `memory_verify`, `memory_query`, `memory_claim`).
  - [ ] **Empirical `OPEN-05` verdict**: `Fixture 6` (`slow_50_writers_wal`) runs against embedded SQLite WAL and records latency + `SQLITE_BUSY` count; drop `DAE-02` batcher permanently if embedded WAL passes cleanly, or build & verify it if WAL fails.
  - [ ] `memd` passes `RT-22` (token/Host/Origin/Content-Type walls) and `RT-44` (Streamable HTTP MCP `POST /v1/mcp` token scoping, zero `HumanApproval`, usable by remote/cloud ADEs) and supports warm `cz-embed`/reranker caching + optional idle-curation triggers.
  - [ ] All three channel connectors (`slack`, `discord`, `github-pr`) ingest idempotently via `CON-07` envelopes with default `tainted` tier unless `trusted_authors` lifts the operator.

---

## `M5b` — Encrypted Delta Sync & Verification Fortress (`VS-05`) → *Release v1.0*

- **Depends on**: `M5a` (plus real `traces` and curation logs gathered from dogfooding `M1`–`M5a`)
- **Goal**: Ship optional client-side encrypted multi-device sync (`cz-sync`) and prove release-grade correctness, memory quality, continual-learning gain, and cost efficiency via `ReferenceOracle`, seeded DST, fuzzing (`ingest` + `memory_query`), `cargo-mutants >= 85%`, 6-arm `EVL-01` ablations, and real-trace calibration.
- **Required Reading**:
  - [01-CONTRACTS.md](01-CONTRACTS.md) (`CON-02` §2.2 `v8`)
  - [05-RESUME-AND-SIDECARS.md](05-RESUME-AND-SIDECARS.md) (`SYN-01`..`SYN-03`)
  - [07-ENGINEERING-STANDARDS.md](07-ENGINEERING-STANDARDS.md) (`ENG-03`..`ENG-05`)
  - [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) (`VER-01`..`VER-06`, `EVL-01`, `RT-46`)
- **Requirements Covered**: Schema `v8` (`replica_id`, `sync_watermarks`), `SYN-01`..`SYN-03`, `VER-01`..`VER-06`, `EVL-01`, `RT-46`.
- **Owned Paths**:
  - `Cargo.toml`, `Cargo.lock`, `Makefile`, `ast-grep/rules/forbid-human-approval-in-sync.yml` (add `cz-sync` workspace member & boundary/approval checks)
  - `crates/cz-core/src/{schema.sql,sync_delta.rs,kernel.rs,types/*.rs}` (additive `v7 → v8` migration in `kernel.rs` + `export_sync_delta` / `apply_sync_delta`, covering `events`, `items`, `tombstones`, and `links` via `link_change_log`, zero network)
  - `crates/cz-core/tests/schema_migrations.rs` (`v7 → v8` migration fixture)
  - `crates/cz-sync/**` (AEAD `XChaCha20-Poly1305` encrypted delta bundles over Git orphan ref / S3-R2 / local folder)
  - `crates/cz-cli/src/commands/{mod.rs,sync.rs}` (`mem sync <push|pull|status>`)
  - `crates/cz-testkit/src/{oracle.rs,dst.rs,proptests.rs,redteam.rs,eval_adapter.rs}` & `crates/cz-testkit/tests/**`
  - `fuzz/fuzz_targets/{fuzz_ingest_jsonl.rs,fuzz_memory_query.rs}`
  - `.github/workflows/ci.yml`
  - `docs/adr/0010-gate-and-retrieval-calibration.md`
- **Verification Commands**:
  - `make check-deep`
  - `make check-release`
  - `cargo test -p cz-sync --locked`
- **Exhaustive Completion Criteria**:
  - [ ] Additive `v7 → v8` migration + `cz-sync` (`SYN-01`..`SYN-03`) syncs AEAD-encrypted deltas (`events`, `items`, `tombstones`, `links`) across two simulated devices cleanly, enforces monotonic `Tombstones` and zero privilege/taint escalation, and passes `RT-46`.
  - [ ] `ReferenceOracle` differential proptest passes `>= 256` random sequences × `40..120` ops with 100% set-equality against SQLite (`VER-01`), including Bi-Temporal `as_of`, `scoped_links`, `item_utility`, and `Claims`.
  - [ ] Seeded single-threaded DST (`VER-03`) passes `>= 20` seeds (`20..50` agents) with byte-identical seed reproducibility and all 7 global invariants green.
  - [ ] Every active v1 red-team test (`RT-01`..`RT-30`, `RT-36`..`RT-47`) and both fuzz targets (`fuzz_ingest_jsonl`, `fuzz_memory_query`) pass.
  - [ ] `cargo mutants` clears `>= 85%` on `cz-core/src/{ingest,items,tombstones,reads,recall,sandbox,links}.rs`, `cz-core/src/search/**`, `cz-coding/src/{gate,claims}.rs`, and `cz-coding/src/{anchors,resume,curate}/**` with `0` surviving security mutants (`VER-06`).
  - [ ] All 9 golden fixtures + 6-arm `EVL-01` eval adapter pass (demonstrating measurable accuracy + continual-learning lift and lower total `$/1K` queries across `cozilla_fts` → `cozilla_hybrid_rerank` → `cozilla_continual`), and Gate/rerank/salience/curation defaults are calibrated from real traces via `mem replay` in `docs/adr/0010-gate-and-retrieval-calibration.md`.

---

## `Post-v1` *(Explicitly Deferred — Non-Blocking)*

1. **OS Confirmation for `HumanApproval`**: macOS `LocalAuthentication` / Touch ID confirmation alongside the `/dev/tty` challenge ([ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md)).
2. **`PV2-B` — External Non-Rust Generic SDK**: `mem rpc`, `sdk/ts`, generic `state_slots`, `RT-31`..`RT-35` — scheduled only if independent non-coding builders demonstrate demand (historical design inputs preserved in [PRE-VS-02-CORE-SDK-AND-CLEANUP.md](PRE-VS-02-CORE-SDK-AND-CLEANUP.md) and [PRE-VS-02-REVIEW.md](PRE-VS-02-REVIEW.md)). *(Note: `VS-06` `memory_query`, Bi-Temporal `Items`, and Scoped `Links` were promoted into v1 `M4a`/`M4b`.)*
