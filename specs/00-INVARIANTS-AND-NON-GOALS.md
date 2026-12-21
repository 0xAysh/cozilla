# 00 — Invariants, User Stories, and Non-Goals

## 1. Product Vision & Problem Statement

**Cozilla** is a local-first persistent memory engine for AI agents across coding harnesses (Claude Code, Codex, T3 Code, Cursor, cloud ADEs like Devin) and external knowledge channels (Obsidian/Markdown, Slack, Discord, GitHub PRs, JSONL).

Existing memory tools (Supermemory, Letta, Mem0, Zep) trade away local ground truth, verification, or security—causing five systemic failures that Cozilla solves by construction:

1. **Lossy write-time LLM extraction**: Summarizing turns at write time discards exact symbols, paths, and error text while multiplying token costs. Cozilla appends lossless L2 `Events` at `$0` write LLM cost and layers curated L0/L1 `Items` (plus surprise-gated, end-of-session continual learning) strictly on top.
2. **Stale-memory regressions**: Memory stores serve outdated facts after refactors because they never check live workspace files. Cozilla verifies opt-in per-worktree `Anchors` against disk and drops `missing` code items from proactive recall.
3. **Pull-skip cliff vs. noisy auto-RAG**: Pull-only tools get skipped on natural prompts, while naive always-on RAG injects noisy chunks every turn and busts LLM KV caches. Cozilla combines a frozen `Zone 1` `L0 TOC` (`<= 800` tokens), a calibrated `Zone 2` `Gate` (silent by default), local whole-record + reranked semantic recall (`cz-embed`), scoped `Links` 1-hop entity expansion, and sandboxed read-only SQL (`memory_query`) so natural paraphrases, timelines, and multi-hop aggregations resolve at near-zero dollar cost.
4. **Cross-branch leaks & parallel collisions**: Flat memory pools leak branch experiments onto `main` and blind parallel agents to peer edits. Cozilla uses Copy-on-Write hierarchical `Scopes` (auto-bound by canonical Git hashes), advisory `Claims`, and a 4-layer causal `Watchlist` with ping-pong escalation.
5. **Persistent memory poisoning (`OWASP ASI06`: `MINJA` / `MemoryGraft`)**: Prompt rules fail against untrusted web/README/Slack content. Cozilla enforces isolation in SQLite scoped `TEMP VIEW`s, a C-level read-only SQL authorizer (`memory_query`), deterministic channel/tool `Trust Tiers`, durable monotonic `Session Taint`, and blast-radius `Human Approval`.

---

## 2. Clean Layered Architecture

```text
Layer 1 — Embedded Memory Kernel (`crates/cz-core`)
  • Synchronous Rust + bundled SQLite WAL + FTS5 behind `Kernel<C, F, E>`
  • Owns ALL `rusqlite` access, Scopes, lossless L2 Events, versioned Bi-Temporal L0/L1 Items,
    Scoped Links (entity/associative graph), Item Utility counters, Tombstones/Purge,
    Scoped TEMP VIEWs + C-level read-only SQL sandbox (`query_sql`), Trust/Taint Wall,
    change_log, Traces, and external-candidate RRF/reranker revalidation.
    Zero network, zero LLMs, zero embeddings.

Layer 2 — Flagship Coding Vertical (`crates/cz-coding`)
  • Builds 100% on `cz-core`'s public Rust interface (ZERO `rusqlite`!)
  • Owns calibrated Gate, Zone 1/2 KV compiler, `memory_resume`, per-worktree `Anchors`,
    advisory `Claims`, 4-layer `Watchlist`, offline `mem replay`, and the opt-in
    3-Strata Surprise-Gated Idle Curator (Continual Learning Engine).

Layer 3 — Transport Surfaces & Optional Out-of-Core Sidecars
  • `crates/cz-mcp`     — 7-tool Coding-Agent MCP server (stdio + Streamable HTTP via `memd`)
  • `crates/cz-cli`     — `mem` binary (`mem init`, auto-binding, hooks, catch-up, query, curate, inbox, replay)
  • `crates/cz-embed`   — Optional local vector + cross-encoder reranker sidecar (`change_log` → RRF/rerank)
  • `crates/cz-daemon`  — `memd` UDS + token-bound loopback HTTP + Streamable HTTP MCP (`/v1/mcp`) + warm cache/idle trigger
  • `crates/cz-sync`    — Optional encrypted `replica_id` delta sync sidecar (Git refs / S3 / folder)
  • `examples/`         — Harness hooks (Claude/Codex/T3) + thin channel connectors (Obsidian, Slack, Discord, GitHub PR, JSONL)
```

---

## 3. The 5 Pre-Flight Invariants

Every milestone, refactor, and test MUST uphold these five invariants (`INV-01`, `INV-04`, `INV-05` govern `cz-core` and every sidecar; `INV-02`, `INV-03` govern `cz-coding`):

- **`INV-01` (Lossless L2 Ground Truth, `$0` Write LLM in Core)**:
  Core `events` MUST be append-only and recorded with zero LLM calls and zero embedding calls. Curated `items` sit above `events` with explicit `supersedes_id` or `corrects_id` links and `source_ids` provenance. Optional out-of-core sidecars (`cz-embed`, Idle Curator) read from L2 and NEVER mutate or delete L2 rows. Exactly three sanctioned lossy steps exist: secret redaction (`ING-03`), oversized-`raw` truncation (`ING-03`), and human-approved physical purge (`mem forget --purge`, `STO-09`, [ADR-0007](../docs/adr/0007-erasure-hide-vs-purge.md)).
- **`INV-02` (Non-Regression Is Law — `cz-coding`)**:
  The proactive `Gate` MUST stay silent on low-signal turns (target `~80%` silence on unrelated turns), live per-worktree `Anchors` MUST drop `missing` code items from proactive Zone 2 injection, and every change to scoring, hybrid fusion, gating, or Zone compilation MUST pass offline `mem replay` (all four `TRC-03` conditions, including zero dropped cited IDs) and the `VER-05` golden fixtures.
- **`INV-03` (Two-Zone KV Cache Stability, Zero Dirty Git — `cz-coding`)**:
  `Zone 1` (`L0 TOC`, hard cap `<= 800` estimated tokens) MUST be a deterministic function of the visible pinned set, bucketed Memory Map, and resolved `Scope Chain`, remaining byte-identical while the prompt KV cache is warm. It is injected via harness hooks or untracked local state—NEVER by mutating Git-tracked `AGENTS.md` or `CLAUDE.md`. `Zone 1` recompiles ONLY on cold-cache boundaries (idle time since `last_turn_at` >= `cold_cache_ttl_sec`, compaction, any `Scope Chain` change) or pull-verified critical invalidation when a rendered `Pin` disappears (`forget`, `corrects_id`, `quarantine_item`, unpin, or `Missing` anchor).
- **`INV-04` (Security Lives in SQLite + Kernel Taint, Never Prompts — Core)**:
  - *Read wall*: Every read runs on a per-request `SQLITE_OPEN_READONLY` `SandboxedReadHandle` (`PRAGMA query_only = ON`) over scoped `TEMP VIEW`s (`scoped_events`, `scoped_items`, and `M4b` `scoped_links`) enforcing `_ctx_scopes`, `tombstones`, `trust_tier != 'tainted'`, `status = 'active'`, and CoW shadowing (`STO-08`, `STO-12`), plus the C-level `sqlite3_set_authorizer` (`SBX-02..04`) on `M4a` `query_sql`. External vector/reranker candidates from `cz-embed` are untrusted hints and MUST be revalidated through `SandboxedReadHandle` before scoring (`SRC-05`, `RT-43`, `RT-47`).
  - *Write wall*: `Trust Tier` is assigned deterministically by Kernel channel policy (never caller-supplied `trusted`), with per-connector bearer tokens on HTTP/`memd` and TTY-gated `cli` ingest ([ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md)). Untrusted channel/tool inputs flip durable, monotonic `Session Taint` (immune to automated GC), forcing every subsequent Event and Item from that Session to `tainted` (`Items` also `quarantined`) until explicit `HumanApproval`. Writing `pinned = 1` or any Item on `protected = 1` scopes (such as the shared `learnings:global` scope) requires `HumanApproval`; ordinary unpinned writes on regular scopes are approval-free.
  - *Identity wall*: Edge adapters (`cz-mcp`, `mem`, `memd`) bind `session_id`, `author_id`, `binding`, and `workspace_root` (`RequestContext`) from launch/token configuration, never from LLM tool arguments; requests may only narrow `binding`. Neither `cz-mcp`, `cz-coding` (production), nor `memd` may ever construct `HumanApproval`.
- **`INV-05` (App-Blind, Offline Core & Out-of-Core Sidecars)**:
  `cz-core` MUST remain synchronous, offline, and domain-neutral: zero network I/O, zero async runtimes, zero LLM/embedding runtimes, zero external channel SDKs, zero shell subprocesses, and zero coding-agent XML/Markdown/Gate/Zone-1 formatting. Embeddings (`cz-embed`), remote/HTTP transport (`memd`), channel connectors, Idle Curator, and encrypted sync live strictly outside `cz-core` over its public interfaces, and `rusqlite` is forbidden outside `cz-core`.

---

## 4. User Stories (Complete Product Scope)

### Onboarding, Auto-Binding & Reliable Capture (`M1`)
- **`US-01`**: As a developer installing Cozilla on Claude Code, Codex, or T3 Code, I want `mem init --harness <name>` to wire hooks, MCP, and deny rules automatically so I never edit JSON configs or export `MEM_SCOPE` by hand.
- **`US-02`**: As a developer with two repos sharing the same folder name (`~/work/api` and `~/oss/api`), linked Git worktrees, and occasional non-project chats, I want canonical Git-hash auto-binding (`repo:<hash>`, `ws:<hash>`, `scratch:<thread>`/`user:local`) so scopes never collide and new chats continue or isolate predictably.
- **`US-03`**: As a developer whose coding session crashes or gets killed before `Stop` fires, I want the next prompt hook (or `mem catchup`) to recover missed transcript slices idempotently via `external_ref` without losing or duplicating turns.

### Personal & Coding Knowledge, Freshness & Continuity (`M0`, `M2`)
- **`US-04`**: As a user maintaining notes across channels (CLI, Obsidian, messaging, JSONL), I want idempotent `external_ref` ingestion so re-running any thin connector produces zero duplicate `Events`.
- **`US-05`**: As a user whose facts change over time (Maya moves Brooklyn/vegan → SF/pescatarian), I want a superseding `Item` (`supersedes_id`) to shadow the old `Item` automatically while preserving historical `Events` in L2.
- **`US-06`**: As a user storing unanchored personal facts, I want `memory_verify` and `Gate` to incur `0 ms` filesystem overhead on unanchored `Items`.
- **`US-07`**: As a user anchoring Markdown notes or source spans (`verify.ts` → `session.ts`), I want per-worktree `Anchors` (with `mtime+size` fast path, SHA-256 verification, and line-shift relocation) to drop `missing` code items from Gate, label `drifted` items, keep shifted lines `current`, and never read `.env`/keys/`>1 MiB` files (`Unknown`).
- **`US-08`**: As a developer switching models or harnesses mid-task (e.g., Codex → Claude Code) on a worktree, I want `memory_resume(scope)` to compile a `<= 650`-token `<mem-recall op="resume">` packet in `<25 ms` (working cleanly even without a `Checkpoint`, with linked `.git` worktree support and honest `unknown` status when unobserved).
- **`US-09`**: As a user erasing sensitive data, I want `mem forget <id>` to hide the record immediately (including evicting warm Zone 1 pins and blocking `external_ref` resurrection) and `mem forget <id> --purge` to scrub SQLite, FTS5, WAL, traces, anchors, and sidecar vectors ([ADR-0007](../docs/adr/0007-erasure-hide-vs-purge.md)).

### Deep Retrieval, Multi-Hop Reasoning & Cost Economics (`M3`, `M4a`, `M4b`)
- **`US-10`**: As a developer asking natural-language or multi-hop questions that share zero exact keywords with stored notes ("Why did the login retry loop break Postgres?"), I want local semantic recall (`cz-embed` with 8K-context models + local cross-encoder reranking) and 1-hop scoped `Links` entity expansion to retrieve the right L1 `Item` or L2 `Event` at `$0` API cost, while enforcing SQLite `Scopes`, `Session Taint`, `Tombstones`, and live `Anchors`.
- **`US-11`**: As a developer working across many repositories in one store, I want cross-Scope FTS5 IDF drift mitigated so adding unrelated repos never perturbs rankings or causes false Gate firings in the active repo.
- **`US-12`**: As a heavy agent user paying per-token prompt costs, I want `Zone 1` (`L0 TOC <= 800` tokens, with overflow suggestions ranked by lowest citation) to remain byte-identical across warm turns, `Zone 2` `Gate` (`<= 180` tokens) to stay silent on `~80%` of routine turns, and progressive L1-first retrieval to avoid dumping raw multi-kilobyte transcripts into reader prompts.
- **`US-20`**: As an agent answering chronological, aggregation, counting, or multi-session questions ("list every migration decision from March in order"), I want temporal range filters (`since`/`until`), chronological sorting, Bi-Temporal `as_of` queries, query-adaptive MMR, and sandboxed read-only SQL (`memory_query`) over `scoped_events`/`scoped_items`/`scoped_links` at `$0` write cost.

### Security, Continual Learning, Parallel Agents, Remote ADEs & Sync (`M4a`, `M4c`, `M5a`, `M5b`)
- **`US-13`**: As a user whose agent reads untrusted web pages, third-party READMEs, Slack messages, or GitHub issues, I want deterministic `ChannelTrustPolicy` + default-taint `ToolTaintPolicy` + durable monotonic `Session Taint` (surviving restarts and GC) to quarantine all subsequent saves and taint subsequent turns until explicit `mem approve`.
- **`US-14`**: As a user fixing a wrong fact, I want `corrects_id` and `mem quarantine` to retire echo copies and quarantine relying dependents without disturbing legitimate `Supersession`s or leaking sibling-Scope IDs (`RT-28`), and I want write-time semantic conflict hints (`similar_active`) so updated facts link `supersedes_id` cleanly.
- **`US-17`**: As a user who wants memory to continually learn and self-heal over weeks by investing targeted SOTA reasoning compute where it compounds (instead of wasting money on per-turn write extraction), I want an opt-in, surprise-gated **3-Tier Continual Learning / Dreaming Engine (`M4c`)** that uses Tier 0 (`$0`) surprise gating, Tier 1 (cheap/local) mechanical Dated Session Digests, and Tier 2 (**SOTA reasoning LLM**, prompt-cached / optional Batch API, or `$0` local Ollama) for High-Surprise Deep Dreaming (causal root-cause playbooks, ruled-out paths, trigger-cue dreaming), Failure/`hurt` Post-Mortems, and periodic REM Cross-Session Synthesis (contradiction surgery & playbook merging)—enforcing configurable dollar guardrails, outcome-driven utility & salience decay, cross-scope promotion (`ws` → `repo` → `learnings:global`), zero L2 mutation, zero self-pinning, and `mem replay` gating.
- **`US-15`**: As an orchestrator running parallel agents and ephemeral subagents under a shared `run:*` `Scope` (or pair-programming compartments excluding `user:*`), I want CoW branch isolation, advisory `Claims` (TTL + `expected_hash`), reverse `Watchlist` breakage alerts, and `[CONFLICT ESCALATION]` on `>= 3` edit alternations (`A→B→A→B`) (`M5a`).
- **`US-16`**: As a developer using both local harnesses (Claude Code, Codex, T3, Cursor) and cloud/remote ADEs (Devin) plus Slack, Discord, GitHub PRs, and Obsidian, I want one local `memd` server (`M5a`) exposing token-authenticated HTTP ingest + **Streamable HTTP MCP (`/v1/mcp`)**, warm local vector/reranker caches, optional idle-curation scheduling, and thin ~40-line connectors feeding the single local store.
- **`US-18`**: As a developer working across laptop and workstation, I want optional client-side encrypted `replica_id` delta sync (`M5b`) over my own Git ref, S3/R2 bucket, or shared folder without hosted cloud lock-in or resurrecting local `Tombstones`.
- **`US-19`**: As a maintainer, I want `ReferenceOracle` differential proptests, seeded DST, `cargo-fuzz` (ingest + `memory_query`), `cargo-mutants >= 85%`, 9 golden fixtures, 6-arm ablation evals (accuracy, continual learning, and token/dollar efficiency), and real-trace `mem replay` calibration (`M5b`) to guarantee zero silent regressions.

---

## 5. Explicit Non-Goals

- **Never inside `cz-core`**: Write-time LLMs, embedding/reranker runtimes, network sockets/HTTP clients, async runtimes, channel SDKs, shell subprocesses, or coding-agent formatting (`INV-05`).
- **Not in v1 (explicitly deferred to `Post-v1`)**:
  - OS Touch ID / `LocalAuthentication` confirmation for `HumanApproval` ([ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md)).
  - External non-Rust generic SDK (`mem rpc`, `sdk/ts`, generic `state_slots`, `RT-31..35`, `PV2-B`) until independent non-coding builders demonstrate demand.
  - AST parsers (`tree-sitter`) — `anchors.verifier` is an open string ready for a future `ast_symbol` plugin.
  - Hosted multi-tenant SaaS cloud database or agent task orchestrator (Cozilla is local-first memory, not a job scheduler).
  - Formal proof assistants (TLA+/Lean/Z3).
