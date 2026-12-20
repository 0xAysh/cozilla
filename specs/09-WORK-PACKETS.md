# 09 — Sequential Product Roadmap (`M0` → `M5` + Post-v1)

Execute the milestones below **strictly in order (`M1 → M2 → M3 → M4a → M4b → M5`)**. Each milestone is self-contained, builds directly on the previous milestone without destructive rewrites, and ships concrete product value:

| Milestone | Deliverable | Schema | Product Checkpoint |
| :--- | :--- | :--- | :--- |
| **`M0`** *(Done)* | Embedded Kernel (`VS-01`) + `cz-coding` Extraction (`PV2-A`) | `v3` | Clean 2-layer Rust foundation (169/169 tests green on `main`) |
| **`M1`** *(Done)* | Zero-Friction Setup (`mem init`), Canonical Auto-Binding & Missing-`Stop` Catch-Up | `v3` | Zero-config onboarding across repos, worktrees & non-project chats |
| **`M2`** *(Done)* | Live Per-Worktree `Anchors`, `memory_verify`, `memory_resume` (5 MCP tools) & Local Connectors | `v3` | **Daily-Usable Solo Coding MVP** |
| **`M3`** *(Done)* | Hybrid Whole-Record Semantic Recall (`change_log`, RRF fusion, `cz-embed`) & Scope-Local IDF | `v4` | **Competitive Paraphrase Recall** (matches/beats cloud RAG locally) |
| **`M4a`** *(Next)* | Trust, Taint & Governance Fortress (`VS-03`) | `v4` | Full OWASP ASI06 / MINJA defense across CLI, hooks & MCP |
| **`M4b`** | Advisory `Claims` (6/6 MCP tools), 4-Layer `Watchlist`, `memd` + Streamable HTTP MCP & Channel Sidecars (`VS-04`) | `v5` | **Complete Multi-Agent & Multi-Channel Product** (Claude/Codex/T3/Devin + Slack/Discord/GitHub/Obsidian) |
| **`M5`** | Opt-In Idle Curator, Encrypted Delta Sync & Verification Fortress (`VS-05`) | `v6` | **Release-Ready v1.0** (self-improving, multi-device, DST/fuzz/mutants/calibrated) |
| **`Post-v1`** | Raw LLM SQL (`VS-06`) & Conditional External SDK (`PV2-B`) | — | Explicitly deferred; non-blocking for v1 |

---

## Rules That Apply to Every Milestone

- **Mandatory Reading**: Every milestone reads [CONTEXT.md](../CONTEXT.md), [00](00-INVARIANTS-AND-NON-GOALS.md), [01](01-CONTRACTS.md), and its own **Required Reading** block.
- **Contracts First**: Any change to schema, Rust types, wire payloads, or limits updates [01-CONTRACTS.md](01-CONTRACTS.md) first.
- **Boundary Discipline**: Zero `rusqlite` outside `cz-core` (except `cz-embed`'s separate `vectors.db`); zero `HumanApproval` in `cz-mcp`, `cz-coding/src` (non-test), or `cz-daemon`; `dead_code = "deny"` and `unsafe_code = "forbid"` always green.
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
  - `Fixture 5` showed little `score_threshold` headroom on small Scopes: an `anti_pattern`/`warning`/`rule` Item at `scope_depth = 0` starts at `0.33` (`scope_bonus + kind_bonus`), so one incidental term match can fire the Gate. Calibrate in `M5` via `mem replay`.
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
  - CLI degradation warning awaits sign-off: commit `19fd4df` (branch `t3/fix-m3-sidecar-cli-findings-cli-warnings`) prints `warning: semantic recall degraded: <reason>` on stderr from `mem search`, `mem gate` and the prompt-submit hook, but changes three `cli_embed.rs` assertions that currently require empty stderr. Until then only MCP (stderr) and the `SemanticOutcome` API report degradation.
  - Paraphrase quality is unmeasured: `Fixture 7` proves the hybrid pipeline (sidecar → revalidation → RRF → Gate/Anchors → replay) with a test-only concept embedder; the built-in `hash` backend is lexical. Real-model recall belongs to the `EVL-01` `cozilla_hybrid` arm (`M5`).
  - `use_scope_local_idf` ships default `false` (enabling it in the coding profile changes `pv2a_parity_golden`); calibrated in `M5`. Gate latency with external candidates and scope-local IDF enabled is unmeasured at the `CON-13` scale envelope (`M5` perf gate).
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

## `M4a` — Trust, Taint & Governance Fortress (`VS-03`)

- **Depends on**: `M3`
- **Goal**: Close every OWASP ASI06 / MINJA / MemoryGraft write and read path with fail-closed `ToolTaintPolicy`, durable `Session Taint`, blast-radius approval, and non-blocking `mem inbox` / `mem approve` / `mem quarantine` / `mem session prune`.
- **Required Reading**:
  - [02-STORAGE-AND-SANDBOX.md](02-STORAGE-AND-SANDBOX.md) (`STO-07`, `STO-08`)
  - [03-INGEST-AND-TAINT.md](03-INGEST-AND-TAINT.md) (`TNT-01`..`TNT-08`)
  - [06-SURFACES-AND-DAEMON.md](06-SURFACES-AND-DAEMON.md) (`CLI-02`, `MCP-05`)
  - [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) (`RT-15`..`RT-18`, `RT-21`, `RT-23`, `RT-24`, `RT-27`, `RT-28`)
- **Requirements Covered**: `TNT-01`..`TNT-08`, `STO-07`, `CLI-02`, `RT-15`..`RT-18`, `RT-21`, `RT-23`, `RT-24`, `RT-27`, `RT-28`.
- **Owned Paths**:
  - `crates/cz-core/src/{taint.rs,ingest.rs,items.rs,sessions.rs,scopes.rs,kernel.rs}`
  - `crates/cz-cli/src/{approval.rs,commands.rs,hooks.rs}` (`mem quarantine`, `mem session prune`, batch `mem approve`, `mem inbox --include-tainted`)
  - `crates/cz-core/tests/taint_and_governance.rs`
  - `crates/cz-cli/tests/approval_redteam.rs`
- **Verification Commands**:
  - `make check-fast`
  - `cargo test -p cz-core --test taint_and_governance --locked`
  - `cargo test -p cz-cli --test approval_redteam --locked`
- **Exhaustive Completion Criteria**:
  - [ ] `ChannelTrustPolicy` (`TNT-01`, incl. `discord`/`slack`/`telegram`/`github-pr` default `tainted` + `trusted_authors` lift to `provisional`), TTY-gated `cli` vs `cli-unattended`, and default-taint `ToolTaintPolicy` (`TNT-08`) live in tested Rust.
  - [ ] `session_state.tainted` persists across fresh `Kernel::open` restarts (`RT-16`), forces subsequent Events and Items to `tainted` (`RT-23`), survives `gc_ephemeral_scopes` (`RT-27`), and clears/prunes ONLY via `HumanApproval` (`RT-21`).
  - [ ] Blast-radius Case B governance (`TNT-05`), `corrects_id` visibility-filtered `dependent_item_ids` (`RT-28`), `quarantine_item` cascade ripple + supersession protection (`TNT-07`), and `change_log` quarantine vector eviction all pass.
  - [ ] Every red-team test `RT-15`..`RT-18`, `RT-21`, `RT-23`, `RT-24`, `RT-27`, `RT-28` passes green.

---

## `M4b` — Parallel Coordination, `memd` + Streamable HTTP MCP & Channel Sidecars (`VS-04`) → *Full Product Checkpoint*

- **Depends on**: `M4a`
- **Goal**: Ship the complete multi-agent & multi-channel persistent memory product: advisory `Claims` (6/6 MCP tools), 4-layer causal `Watchlist` + ping-pong breaker, empirical `OPEN-05` WAL proof (`Fixture 6`), `memd` (UDS + token-HTTP + Streamable HTTP MCP `/v1/mcp` for cloud ADEs like Devin), and thin channel connectors (Slack, Discord, GitHub PR).
- **Required Reading**:
  - [01-CONTRACTS.md](01-CONTRACTS.md) (`CON-02` §2.2 `v5`, `CON-08`, `CON-09`)
  - [04-SEARCH-GATE-AND-ZONES.md](04-SEARCH-GATE-AND-ZONES.md) (`WCH-01`..`WCH-03`, `GAT-02`)
  - [05-RESUME-AND-SIDECARS.md](05-RESUME-AND-SIDECARS.md) (`CLM-01`..`CLM-03`, `RES-01`)
  - [06-SURFACES-AND-DAEMON.md](06-SURFACES-AND-DAEMON.md) (`DAE-01`..`DAE-03`, `CNN-04`..`CNN-06`)
  - [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) (`RT-22`, `RT-38`, `RT-44`, `Fixture 3`, `Fixture 4`, `Fixture 6`)
- **Requirements Covered**: Schema `v5` (`claims.generation`, `claim_seq`), `CLM-01`..`CLM-03`, `WCH-01`..`WCH-03`, `CON-08` (`memory_claim` — 6/6 tools), `DAE-01`..`DAE-03` (`OPEN-05`), `CNN-04`..`CNN-06`, `RT-22`, `RT-38`, `RT-44`, `Fixtures 3, 4, 6`.
- **Owned Paths**:
  - `Cargo.toml`, `Makefile`, `ast-grep/rules/forbid-human-approval-in-daemon.yml`
  - `crates/cz-core/src/{schema.sql,claims.rs,watchlist.rs,recall.rs,kernel.rs,types/*.rs}` (additive `v4 → v5` migration, `claims` generation ops, `query_watched_peer_events`, atomic `watch_cursor_advance` on `commit_recall`)
  - `crates/cz-coding/src/{claims.rs,watchlist.rs,gate.rs,resume.rs,harness.rs,types.rs}`
  - `crates/cz-coding/tests/{claims_and_watchlist.rs,golden_fixture_4.rs}`
  - `crates/cz-mcp/src/{server.rs,tools.rs}` (all 6 v1 tools live + shared JSON-RPC dispatcher reusable by `cz-daemon`)
  - `crates/cz-daemon/**` (`memd`: UDS, token-bound loopback HTTP, Streamable HTTP MCP `POST /v1/mcp`, conditional `DAE-02` batcher ONLY if `Fixture 6` requires it)
  - `crates/cz-cli/src/commands.rs` (`mem claim`, optional UDS routing when `memd` is running)
  - `examples/connectors/{slack-connector.py,discord-connector.py,github-pr-connector.py}`
- **Verification Commands**:
  - `make check-fast`
  - `cargo test -p cz-coding --test claims_and_watchlist --locked`
  - `cargo test -p cz-coding --test golden_fixture_4 --locked`
  - `cargo test -p cz-daemon --locked`
  - `cargo test --workspace -- --ignored slow_50_writers_wal`
  - Smoke test `slack-connector.py`, `discord-connector.py`, `github-pr-connector.py` against a temp store / `memd`
- **Exhaustive Completion Criteria**:
  - [ ] Additive `v4 → v5` migration preserves existing stores and enforces monotonic `claims.generation` via `claim_seq`; `RT-38` passes (concurrent claims, stale release rejection, delimiter-heavy keys, `> 500` same-ms resource touches, restart recovery).
  - [ ] `Fixture 3` passes with live & expired peer `Claims` (while preserving `M2` no-claim resume); `Fixture 4` passes (`peer_change_alert`, quiet `A→B→A`, golden `[CONFLICT ESCALATION]` on `A→B→A→B`).
  - [ ] `mem mcp` advertises all 6 v1 tools (`memory_search`, `memory_slice`, `memory_save`, `memory_resume`, `memory_verify`, `memory_claim`).
  - [ ] **Empirical `OPEN-05` verdict**: `Fixture 6` (`slow_50_writers_wal`) runs against embedded SQLite WAL and records latency + `SQLITE_BUSY` count; drop `DAE-02` batcher permanently if embedded WAL passes cleanly, or build & verify it if WAL fails.
  - [ ] `memd` passes `RT-22` (token/Host/Origin/Content-Type walls) and `RT-44` (Streamable HTTP MCP `POST /v1/mcp` token scoping, zero `HumanApproval`, usable by remote/cloud ADEs).
  - [ ] All three channel connectors (`slack`, `discord`, `github-pr`) ingest idempotently via `CON-07` envelopes with default `tainted` tier unless `trusted_authors` lifts the operator.

---

## `M5` — Opt-In Idle Curator, Encrypted Delta Sync & Verification Fortress (`VS-05`) → *Release v1.0*

- **Depends on**: `M4b` (plus real `traces` gathered from dogfooding `M1`–`M4b`)
- **Goal**: Close the final two competitive gaps (opt-in closed-loop idle curation + encrypted multi-device sync) and prove release-grade correctness via `ReferenceOracle`, seeded DST, fuzzing, `cargo-mutants >= 85%`, 5-arm evals, and real-trace Gate calibration.
- **Required Reading**:
  - [01-CONTRACTS.md](01-CONTRACTS.md) (`CON-02` §2.2 `v6`)
  - [05-RESUME-AND-SIDECARS.md](05-RESUME-AND-SIDECARS.md) (`CUR-01`..`CUR-03`, `SYN-01`..`SYN-03`)
  - [07-ENGINEERING-STANDARDS.md](07-ENGINEERING-STANDARDS.md) (`ENG-03`..`ENG-05`)
  - [08-VERIFICATION-AND-EVALS.md](08-VERIFICATION-AND-EVALS.md) (`VER-01`..`VER-06`, `EVL-01`, `RT-45`, `RT-46`)
- **Requirements Covered**: Schema `v6` (`replica_id`, `sync_watermarks`), `CUR-01`..`CUR-03`, `SYN-01`..`SYN-03`, `VER-01`..`VER-06`, `EVL-01`, `RT-45`, `RT-46`.
- **Owned Paths**:
  - `crates/cz-core/src/{schema.sql,sync_delta.rs,kernel.rs,types/*.rs}` (additive `v5 → v6` migration + `export_sync_delta` / `apply_sync_delta`, zero network)
  - `crates/cz-coding/src/curate.rs` + `crates/cz-coding/tests/curator_safety.rs`
  - `crates/cz-sync/**` (AEAD `XChaCha20-Poly1305` encrypted delta bundles over Git orphan ref / S3-R2 / local folder)
  - `crates/cz-cli/src/commands.rs` (`mem curate`, `mem sync`)
  - `crates/cz-testkit/src/{oracle.rs,dst.rs,proptests.rs,redteam.rs,eval_adapter.rs}` & `crates/cz-testkit/tests/**`
  - `fuzz/fuzz_targets/fuzz_ingest_jsonl.rs`
  - `.github/workflows/ci.yml`
  - `docs/adr/0010-gate-policy-calibration.md`
- **Verification Commands**:
  - `make check-deep`
  - `make check-release`
  - `cargo test -p cz-coding --test curator_safety --locked`
  - `cargo test -p cz-sync --locked`
- **Exhaustive Completion Criteria**:
  - [ ] Idle Curator (`CUR-01`..`CUR-03`) is opt-in (`false` by default), reads only untainted L2 `Events`, emits provisional `curator`-channel deltas with mandatory `source_ids`, never mutates L2 or auto-pins, rejects regressive policies via `mem replay`, and passes `RT-45`.
  - [ ] Additive `v5 → v6` migration + `cz-sync` (`SYN-01`..`SYN-03`) syncs AEAD-encrypted deltas across two simulated devices cleanly, enforces monotonic `Tombstones` and zero privilege/taint escalation, and passes `RT-46`.
  - [ ] `ReferenceOracle` differential proptest passes `>= 256` random sequences × `40..120` ops with 100% set-equality against SQLite (`VER-01`).
  - [ ] Seeded single-threaded DST (`VER-03`) passes `>= 20` seeds (`20..50` agents) with byte-identical seed reproducibility and all 7 global invariants green.
  - [ ] Every active v1 red-team test (`RT-15`..`RT-19`, `RT-21`..`RT-30`, `RT-36`..`RT-46`) and `fuzz_ingest_jsonl` pass.
  - [ ] `cargo mutants` clears `>= 85%` on `cz-core/src/{ingest,items,tombstones,reads,recall,search}.rs` and `cz-coding/src/{gate,anchors,claims,resume}.rs` with `0` surviving security mutants (`VER-06`).
  - [ ] All 7 golden fixtures + 5-arm `EVL-01` eval adapter pass, Gate/scoring defaults (incl. `M3` RRF & `use_scope_local_idf`) are calibrated from real traces via `mem replay` in `docs/adr/0010-gate-policy-calibration.md`, and Gate p99 `< 50 ms` is benchmarked at the `CON-13` scale envelope.

---

## `Post-v1` *(Explicitly Deferred — Non-Blocking)*

1. **`VS-06` — Raw LLM SQL (`memory_query`) & OS Confirmation**: Enable `Kernel::query_sql`, MCP `memory_query`, C-level `sqlite3_set_authorizer` (`SBX-02`..`SBX-04`), `RT-01`..`RT-14`, `RT-20`, `fuzz_memory_query`, and macOS `LocalAuthentication` / Touch ID for `HumanApproval` ([ADR-0004](../docs/adr/0004-double-view-sqlite-authorizer-sandbox.md), [ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md)).
2. **`PV2-B` — External Non-Rust Generic SDK**: `mem rpc`, `sdk/ts`, generic `state_slots`, `links`, bi-temporal `valid_from`/`valid_to`/`as_of`, `RT-31`..`RT-35` — scheduled only if independent non-coding builders demonstrate demand (historical design inputs preserved in [PRE-VS-02-CORE-SDK-AND-CLEANUP.md](PRE-VS-02-CORE-SDK-AND-CLEANUP.md) and [PRE-VS-02-REVIEW.md](PRE-VS-02-REVIEW.md)).
