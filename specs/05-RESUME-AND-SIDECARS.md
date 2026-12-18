# 05 — Resume, Anchors, Claims, Replay, Idle Curator & Encrypted Sync

Normative contracts live in [01-CONTRACTS.md](01-CONTRACTS.md) (`CON-02`, `CON-06`, `CON-08`, `CON-13`). Sections 1–3 (`RES-*`, `ANC-*`, `CLM-*`) and `TRC-03` live in `cz-coding` over `cz-core`'s typed interfaces; Sections 5–6 (`CUR-*`, `SYN-*`) are strictly opt-in out-of-core sidecars (`INV-05`).

---

## 1. Cross-Model `memory_resume(scope)` (`RES-01`..`RES-04`, `cz-coding`, `M2`)

Compiles a worktree-specific Zone-2 `<mem-recall op="resume">` packet targeting `<25 ms` (snapshot supplied), `400–600` tokens, hard cap `<= 650` tokens.

- **`RES-01` (Compilation Algorithm)**:
  1. **Worktree Checkpoint**: Select latest visible `kind = "checkpoint"` Item strictly in the requested **primary Scope** (never substitute an ancestor's or sibling's task state!). Verify its `Anchors` (`ANC-01..04`); withhold instructions anchored to `Missing` evidence and label `Drifted`/`Unknown`. If no Checkpoint exists, set `checkpoint = None` and surface the latest eligible primary-Scope Event labeled **last recorded turn** (never a verified outcome). If neither exists, state explicit absence—never infer a goal, passed test, or replacement file.
  2. **Workspace Reality (via `kernel.fs()`)**: Use caller-supplied `workspace_snapshot` labeled `[WORKSPACE (reported)]`, else call `kernel.fs().workspace_snapshot(root)` when `ctx.workspace_root` is bound. `OsWorkspaceFs` MUST handle both standard `<root>/.git/` directories and linked worktree `.git` (`gitdir: ...`) files without spawning `git` (`INV-05`). Missing status or absent tests mean **unknown**, never clean/passed. Without `workspace_root`, perform `0` FS calls.
  3. **Recent Anti-Patterns / Warnings**: Fetch up to `3` active items with `kind IN ('anti_pattern', 'warning')` across `scope_chain` via `list_items`, verifying anchors and excluding `Missing`-anchored items and duplicates already in the checkpoint body.
  4. **Active Peer Claims**: Empty (`[]`, section omitted) in `M2`; in `M4b`, fetch up to `5` non-expired `Claims` across `scope_chain` via `kernel.list_active_claims` prioritizing `author_id != ctx.author_id`.
  5. **L2 Drill-Down Pointers**: Recheck Checkpoint `source_ids` through `get_events`, plus up to `3` recent primary-Scope Events (`diff`, `file_change`, `outcome`, `turn`) via `list_events`, returning `(event_id, title, author_id, event_time)` for on-demand `memory_slice`. Label prompt-only events as such.
- **`RES-02` (Hard `<= 650` Token Budget & Packing Order)**:
  Always-on runtime invariant (`ENG-04`): `token_count <= 650`. Pack in strict priority (never drop earlier tiers for later ones): (1) `[CHECKPOINT]` (truncate body with `"...[cut by kernel]"` only if `> 320` tokens), (2) `[WORKSPACE ...]`, (3) `[ACTIVE CLAIMS]`, (4) `[ANTI-PATTERNS]`, (5) `[L2 POINTERS]`.
- **`RES-03` (Canonical Packet Format)**:
  ```xml
  <mem-recall op="resume" scope="ws:a1b2c3d4e5f6">
  [CHECKPOINT · it_01J8... · author: alice:codex · 4m ago]
    Title: Fix JWT refresh mutex
    Body: ...
  [WORKSPACE (reported)] branch: feat-jwt | M src/auth/session.ts (+38/-11) | tests: PASS
  [ACTIVE CLAIM] alice:claude editing file:src/auth/middleware.ts (4m left — "rate limit")
  [ANTI-PATTERNS]
    - [it_01J7...] Never add >2 auto-retries on JWT refresh (ev_01J6...)
  [L2 POINTERS]
    - memory_slice("ev_01J8...") — Added JWT refresh mutex in session.ts
  </mem-recall>
  ```
  - **Label & Variant Details**:
    - Checkpoint author renders `author: <author_id>` from the Kernel-stamped `ItemRecord.meta["author_id"]`, or `author: unknown` when absent or invalid. Relative age is computed from `kernel.clock().now_ms()`. *Known limitation*: a checkpoint saved before `M2` may carry a caller-supplied `meta.author_id` that resume cannot distinguish from a Kernel-stamped one, so its rendered author is unverified.
    - Non-`Current` checkpoint anchors append ` · anchor: drifted`, ` · anchor: unknown`, or ` · anchor: missing` (with `Body: [withheld: checkpoint anchors are missing in this worktree]`).
    - When no primary-Scope Checkpoint exists: emit `[CHECKPOINT] none (showing last recorded turn; unverified)` followed by `[LAST RECORDED TURN · <ev_id> · author: <author_id> · <age>]` (appending ` · prompt-only` when `prompt_only == true`), or `[CHECKPOINT] none (no checkpoint or recorded turns in primary scope)` if neither exists.
    - Workspace header uses `[WORKSPACE (reported)]` for caller-supplied snapshots, `[WORKSPACE (live)]` when read via `kernel.fs().workspace_snapshot(root)`, or `[WORKSPACE] unknown (no workspace root bound)` when neither is available. Missing `branch`+`head_sha`, `status_lines`, or `last_test_summary` render as `branch: unknown`, `status: unknown`, and `tests: unknown` respectively.
    - Non-`Current` anti-pattern anchors append ` · drifted` or ` · anchor: unknown` inside the `[it_...]` bracket; `Missing`-anchored anti-patterns are omitted. Prompt-only L2 pointers append ` [prompt-only]`.
    - `[ACTIVE CLAIM]` is omitted in `M2` (`M4b` adds live Claims). Empty `[ANTI-PATTERNS]` or `[L2 POINTERS]` sections are omitted.
- **`RES-04` (Mechanical vs. Semantic Updates)**: Post-turn hooks may refresh mechanical workspace/L2 pointers at `$0` LLM cost; semantic Goal / Ruled-Out / Next prose is written ONLY via explicit `memory_save(kind = "checkpoint")`.

---

## 2. Opt-In Per-Worktree Ground-Truth `Anchors` (`ANC-01`..`ANC-04`, `cz-coding`, `M2`)

Stored natively in v3 `anchors` (`id = "an_<ULID>"`, supporting multiple spans/headings in the same file, `RT-37`) and per-worktree `anchor_cache(anchor_id, workspace_root)`.

- **`ANC-01` (Zero-Cost Opt-In & Atomic Persistence)**:
  - Items with no `anchors` incur `0` filesystem calls.
  - Verify only on explicit `memory_verify` (`<= 50` items) or top `<= 12` item candidates in `memory_search`, `run_gate`, `resume`, and `compile_zone1`. Without `ctx.workspace_root`, anchored items resolve to `AnchorStatus::Unknown` with `0` FS calls.
  - `save_item` persists the `Item` and all its `anchors` (`<= 16`) in ONE transaction; any failure rolls back together (`RT-37`). `ForgetMode::Purge` deletes `anchors` and cascades `anchor_cache`.
- **`ANC-02` (Secret, Traversal & Size Guardrails — `RT-19`)**:
  Before any read via `kernel.fs()`:
  1. Reject paths with `..`, leading `/`, drive prefixes, or NUL → `AnchorStatus::Unknown`.
  2. Secret path patterns (`.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa*`, `id_ed25519*`, `*credentials*`, `*secrets*.json`, `*secrets*.yaml`, `.netrc`, `.npmrc`, `.aws/*`) → `ReadOutcome::SecretWithheld` → `AnchorStatus::Unknown` (`0` bytes read).
  3. Files `> 1,048,576` bytes → `ReadOutcome::TooLarge` → `AnchorStatus::Unknown`.
- **`ANC-03` (Day-1 Verifiers & Racy-Clean Fast Path)**:
  Unknown `verifier` strings resolve gracefully to `AnchorStatus::Unknown`.
  - **Racy-clean stat fast path**: trust `anchor_cache` `status == 'current'` on `cached_mtime_ms == meta.mtime_ms && cached_size == meta.size_bytes` ONLY when `checked_at - cached_mtime_ms >= 2000` (2 s Git racy-clean rule).
  - **O(lines) line-shift relocation**: hash each line once and slide a rolling hash over per-line hashes (up to `5,000` lines); tie-break nearest original `start_line`, then lower line.

  | Verifier | `ref_json` | Fingerprint | Algorithm |
  | :--- | :--- | :--- | :--- |
  | `file_exists` | `{"path":"src/a.ts"}` | `""` | Path/secret guardrails (`0` FS calls on unsafe/secret) → `fs.stat`: `size > 1 MiB` → `Unknown`; exists → `Current`; else → `Missing` (`0` file reads). |
  | `code_span` | `{"path":"src/a.ts","start_line":12,"end_line":40,"rolling"?: "<16 hex u64>"}` | SHA-256 of `\n`-joined `str::lines()` span (`\r\n`→`\n`, 1-based inclusive) | `stat` guardrails + racy-clean fast path → read capped `1 MiB` → check cached `shifted_ref_json` then `[start..=end]` → if `"rolling"` present, O(lines) FNV-1a + polynomial rolling-hash scan (`<= 5,000` lines, confirmed by SHA-256; match updates `shifted_ref_json` + returns `Current` with `shifted_to = {"path","start_line","end_line"}`) → else `Drifted`. Missing stored fingerprint → `Unknown`. |
  | `markdown_section` | `{"path":"notes/maya.md","heading":"## Diet"}` | SHA-256 of `\n`-joined `str::lines()` section body (`\r\n`→`\n`) up to next ATX heading of level `<=` | Same guardrails & fast path → match first line with equal trimmed text, hash following lines until next ATX heading of level `<= heading_level` or EOF → match `Current`, else `Drifted`. Missing stored fingerprint → `Unknown`. |

- **`ANC-04` (Worst-Wins Aggregation & Read-Time Only)**:
  - Multiple anchors on one Item aggregate by worst-wins: `Missing > Drifted > Unknown > Current`.
  - Persist cache deltas via `kernel.upsert_anchor_cache`. **NEVER mutate `items.status` on drift** (`OPEN-03`).

---

## 3. Advisory `Claims` & Optimistic Concurrency (`CLM-01`..`CLM-03`, `M4b`)

Stored natively in `claims` + additive `v5` `generation` column (`claim_seq` monotonic counter, resolving `PRV-09/10` & `RT-38`). Claims are advisory observations (the kernel does not OS-lock files).

- **`CLM-01` (Structured Identity & Monotonic Generations)**:
  - Keyed by `(scope_id, resource, author_id)` on the nearest bound non-ephemeral Scope (no delimiter concatenation collisions).
  - TTL `30..=3600 s` (default `300 s`). Expired rows (`expires_at <= now_ms`) are excluded on read and pruned opportunistically without ever reusing a prior `generation`.
- **`CLM-02` (OCC Hash Check & Atomic Peer Observation)**:
  - If `expected_hash` is supplied on a `file:` resource, first hash the file via `kernel.fs().read_capped` (obeying `ANC-02`): on mismatch or unreadable/secret file, return `{ granted: false, hash_conflict: Some(...) }` without registering (CLI exit `5`, HTTP `409`).
  - Otherwise, inside ONE `BEGIN IMMEDIATE` transaction: read all live peer claims (`author_id != ctx.author_id`, `expires_at > now_ms`) across `scope_chain`, then upsert/renew `(scope_id, resource, author_id)` allocating a strictly new `generation` from `claim_seq`. Return `granted = active_peer_claims.is_empty()` alongside `active_peer_claims` and the newly allocated `generation`.
  - `release_claim` deletes ONLY if `(scope_id, resource, author_id)` still matches `expected_generation` (preventing a stale release from deleting a reacquired lease, `RT-38`).
- **`CLM-03` (`check_only`)**: Performs the observation without registering, renewing, or advancing `claim_seq`.

---

## 4. Traces, `$0` Citation Check & Offline `mem replay` (`TRC-01`..`TRC-04`, `M0`)

- **`TRC-01`**: `search`, `slice`, `save`, `resume`, `verify`, and `claim` record `traces`; `run_gate` uses atomic `commit_recall` (`RT-36`) storing top `10` scored candidate summaries + `10×10` pairwise Jaccard matrix in `candidates_json`.
- **`TRC-02`**: `Kernel::record_turn_outcome(trace_id, assistant_text)` deterministically (`$0` LLM) matches `emitted_ids` / anchored file paths / distinctive `citation_tokens` against `assistant_text`, recording `cited` (`0`/`1`) and `cited_ids_json`.
- **`TRC-03` (4-Condition Non-Regression Replay — `cz-coding`)**:
  `CodingHarness::replay_traces` re-evaluates `GatePolicy` over stored `candidates_json` and sets `passed_non_regression = true` ONLY when ALL hold:
  1. `helped_lost <= max_allowed_helped_loss` (default `0`, counting both newly silenced `helped`/`cited` traces AND any trace where an ID in `cited_ids_json` drops out of `replayed_emitted_ids`, `RT-30`);
  2. `hurt_retained <= hurt_baseline`;
  3. `silence_rate_candidate >= silence_rate_baseline - max_silence_drop` (default `0.02`);
  4. `token_delta_total <= max_token_delta` (default `0`).
  Changes affecting candidate generation (tokenizer, FTS5, `cz-embed` RRF, IDF, Anchors, Zone 1) MUST also pass `VER-05` golden fixtures and `EVL-01`.
- **`TRC-04` (Retention & Purge)**: Lazily prune traces older than `trace_retention_days` (default `30` days); `ForgetMode::Purge` scrubs target IDs/tokens from `traces` regardless of age.

---

## 5. Opt-In Closed-Loop Idle Curator Sidecar (`CUR-01`..`CUR-03`, `M5`)

Closes the continual-learning / self-organizing memory gap **without violating `INV-01` or `INV-05`**:

- **`CUR-01` (Opt-In, Out-of-Core, Untainted Input Only)**:
  - Lives in `cz-coding/src/curate.rs` + `mem curate` CLI / optional idle trigger in `memd` (NEVER inside `cz-core`; disabled by default via `KernelFeatures.idle_curator_enabled = false`).
  - Reads ONLY **untainted** L2 `Events` (`list_events` via `SandboxedReadHandle`, capped at `<= 100` events per batch) since its last processed `lamport_ts` watermark. Tainted sessions and tainted events are strictly invisible to the curator (`RT-45`).
- **`CUR-02` (Surgical ACE-Style Provisional Deltas & Hard Safety Wall)**:
  - Calls the operator-configured LLM backend (local Ollama/llama.cpp or configured API key) to propose at most `10` structured JSON deltas per run: `ADD`, `SUPERSEDE` (`supersedes_id`), or `CORRECT` (`corrects_id`), each REQUIRED to carry non-empty `source_ids` pointing to visible L2 `EventId`s (and optional `Anchors`).
  - **Invariants (`RT-45`)**:
    1. NEVER mutates or deletes L2 `Events` (`INV-01`).
    2. Persists strictly under channel `curator` (`TrustTier::Provisional`) with `approval: None` — so curator writes can **NEVER shadow `Trusted` human Items** (`STO-08`) and can **NEVER self-pin** (`pinned = 1` or protected-scope rules go cleanly into `mem inbox` Quarantine for human review, `TNT-05`).
- **`CUR-03` (Replay-Gated Policy Tuning)**:
  - Any curator-proposed `GatePolicy` adjustment MUST pass `CodingHarness::replay_traces` (`TRC-03`, all 4 conditions) before being suggested or applied; regressions are discarded and logged.

---

## 6. Optional Encrypted Multi-Device Delta Sync Sidecar (`SYN-01`..`SYN-03`, `M5`)

Enables multi-machine memory (laptop ↔ workstation) with **zero hosted cloud lock-in** and **zero network code inside `cz-core`** (`INV-05`):

- **`SYN-01` (Schema `v6` `replica_id` & Incremental Export)**:
  - Each device generates a persistent random `replica_id` stored in `$MEM_HOME/replica.id` (mode `0600`). Schema `v6` tags `events`, `items`, and `tombstones` with `replica_id` and tracks per-peer sync offsets in `sync_watermarks`.
  - `cz-sync` (`mem sync push`) reads incremental `change_log` entries via `kernel.export_sync_delta(after_seq, limit)`, serializes JSONL delta bundles, and encrypts each bundle client-side with authenticated encryption (`XChaCha20-Poly1305`, key derived from operator passphrase/keyfile outside SQLite) before writing to a dumb transport: Git orphan ref (`refs/cozilla/sync`), S3/R2-compatible bucket, or local/Tailscale shared directory.
- **`SYN-02` (Deterministic Merge, Tombstone Dominance & Security Wall — `RT-46`)**:
  - `mem sync pull` decrypts remote bundles, verifies AEAD tag, and applies records through `kernel.apply_sync_delta`:
    - Causal tie-breaking uses `(lamport_ts, replica_id, id)` (`STO-03`).
    - All incoming payloads pass `ING-01..03` validation & secret redaction.
    - **Tombstones are monotonic**: a synced `Tombstone` hides (or purges) matching local rows, and a synced Event/Item NEVER resurrects a locally tombstoned record (`STO-09`).
    - **Zero privilege escalation**: Sync NEVER imports `HumanApproval`, NEVER clears local `Session Taint`, and downgrades untrusted/unknown remote `Items` to `Provisional` (or `Quarantined` if `pinned = 1` / protected scope) unless signed by an explicitly trusted device key (`RT-46`).
- **`SYN-03` (Offline-First & Zero Core Coupling)**:
  - Sync is 100% opt-in; disabling it leaves zero network binaries or background jobs active. `cz-sync` is a separate workspace crate depending only on `cz-core`'s public export/apply methods.
