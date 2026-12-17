# 06 — Outer Surfaces (`mem` CLI, Auto-Binding, Hooks, MCP, `memd` & Channel Sidecars)

Normative wire contracts live in [01-CONTRACTS.md](01-CONTRACTS.md) (`CON-01`, `CON-07`..`CON-13`). All outer transport adapters live strictly outside `cz-core` with zero `rusqlite` imports. Edge adapters (`cz-cli`, `cz-mcp`, `memd`) bind `RequestContext` from launch or token configuration—NEVER from LLM tool arguments. Neither `cz-mcp` nor `memd` may ever construct `HumanApproval` ([ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md)).

---

## 1. `mem` CLI, Zero-Friction Setup, Canonical Auto-Binding & Catch-Up (`CLI-01`..`CLI-06`)

- **`CLI-01` (Embedded Default & Optional Daemon Routing)**:
  - Runs directly against embedded `Kernel<OsClock, OsWorkspaceFs, OsEntropy>` by default (`M0`–`M5`).
  - When `memd` is running at `$MEM_SOCKET` / `$MEM_HOME/memd.sock` (`M4b`) and `--direct` is not passed, non-approval commands may forward over UDS with their launch-bound `RequestContext`.
  - Privileged approval commands (`mem approve`, `mem forget`, `mem save --pin`/`--approve`, `mem inbox --include-tainted`, `mem session prune`) ALWAYS execute locally in the CLI process after `CLI-02`.
- **`CLI-02` (Low-Friction Human Approval & TTY-Gated Ingest)**:
  - Everyday commands (`mem search`, `mem resume`, `mem save` unpinned on normal scopes, `mem trace`, `mem diff`, `mem inbox` untainted listing) require zero TTY challenge.
  - Privileged commands MUST open `/dev/tty` (failing with `ERR_PRIVILEGE_VIOLATION` if absent, `RT-21`), print a summary + random 4-word challenge to `/dev/tty`, and read the matching challenge back from `/dev/tty` (one challenge per `mem approve <id1> <id2> ...` batch).
  - `mem forget <id>` without `--yes` prints a redacted dry-run preview (withholding kind and title for tainted, tombstoned, or non-active targets) and exits `2`.
  - `mem ingest` grants `channel = "cli"` (`trusted`) ONLY on a controlling TTY; otherwise downgrades to `cli-unattended` (`provisional`).
- **`CLI-03` (Machine JSON & Exit Codes)**: `--json` emits one valid JSON object to `stdout` (NDJSON for streaming `mem ingest --json`), zero extra prose on `stdout`, diagnostics strictly to `stderr`, exit codes per `CON-11`.
- **`CLI-04` (`mem ingest` Streaming)**: Streams JSONL from `stdin` (or `--file`), applies CLI flag defaults, flushes in batches of `64` via `Kernel::ingest`, and reports `{ ingested, deduplicated, content_mismatch, skipped_echo_only, redactions, errors }`.
- **`CLI-05` (Hook Entry Points & PID Hardening)**:
  - `mem gate` reads prompt from `stdin`, never `argv`.
  - `mem hook <user-prompt-submit|post-tool-use|stop>` reads harness JSON from `stdin` and runs Gate/Zone compilation, `ToolTaintPolicy` (`TNT-08`) + watch recording, or turn ingest + `record_turn_outcome` (`TRC-02`). Hook errors exit `1`.
  - Enforce `cwd` containment within the launch `workspace_root` on submit and Stop; an unverifiable `PostToolUse` path taints the Session.
  - Generate Stop `external_ref` from length-framed `(session_id, turn_id)` (passing legacy turn-only key as `previous_ref`, `ING-05`). Store primary Scope and transcript byte offset in `session_turns.cursor_json`; reject Scope-mismatched Stop before reading; never rewind to byte `0` after transcript truncation.
  - **PID session-file hardening (`M1`)**: `$MEM_HOME/sessions/<pid>.session` (`OPEN-06` fallback) MUST reject symlinks, verify `$MEM_HOME/sessions` directory mode `0700` owned by current UID, write atomically (`O_NOFOLLOW` temp file + rename), and store `(pid, process_start_time, session_id)` to defend against PID reuse.
- **`CLI-06` (Zero-Friction Onboarding, Canonical Auto-Binding & Missing-`Stop` Catch-Up — `M1`)**:
  - **`CLI-06a` (`mem init`)**:
    - `mem init --harness claude|codex|t3` initializes `$MEM_HOME` (`0700`) and `store.db`, verifies `mem` binary path, installs or prints exact harness hook + MCP server configuration (`mem mcp`) + recommended permission deny rules for `mem approve*`/`mem forget*`/`mem session prune*`/`mem save*--pin`/`--approve`, and never mutates Git-tracked repo files (`INV-03`).
  - **`CLI-06b` (Deterministic Canonical Auto-Binding — `RT-42`)**:
    - Precedence at launch (in `cz-cli` `LaunchConfig`, NEVER inside `cz-core`, preserving `INV-05`):
      1. Explicit `--scope` / `MEM_SCOPE` ALWAYS wins (conflicts with launch binding fail with `ERR_PRIVILEGE_VIOLATION`). If `MEM_STRICT_SCOPE=1` or `--strict-scope` is set, missing explicit scope fails with `ERR_INVALID_INPUT`.
      2. Otherwise, derive a collision-proof canonical `Scope Chain` from `workspace_root` using pure filesystem inspection (zero `git` subprocesses):
         - Walk upward for `.git`: handle BOTH standard `.git/` directories and linked worktree `.git` (`gitdir: ...` → `commondir`) pointer files.
         - Canonicalize `git_common_dir` and `worktree_root`:
           - `repo_scope = format!("repo:{}", sha256_hex(canonical_git_common_dir)[..12])`
           - Main checkout: `primary = repo_scope`, `parent_scope = None`.
           - Linked worktree (`worktree_root != main_checkout_root`): `primary = format!("ws:{}", sha256_hex(canonical_worktree_root)[..12])`, `parent_scope = Some(repo_scope)`.
           - Two distinct repos with identical folder basenames (`~/work/api` vs `~/oss/api`) ALWAYS map to distinct hashes (`RT-42`).
         - Outside any Git repo ("no project selected" in T3/ADE or scratch terminal):
           - With a thread/session ID (`--thread-id`, `MEM_THREAD_ID`, or harness session ID): `primary = format!("scratch:{}", sha256_hex(thread_id)[..12])` (`ephemeral = true`, `parent_scope = Some("user:local")`).
           - Without a thread/session ID: `primary = "user:local"`, `parent_scope = None`.
    - Once resolved at launch, the auto-bound chain becomes the immutable `RequestContext.binding` ceiling—LLM tool calls still CANNOT widen it (`RT-25`). Expose inspection via `mem scope resolve`.
  - **`CLI-06c` (Missing-`Stop` Transcript Catch-Up — `RT-42`)**:
    - On `mem hook user-prompt-submit` (and explicit `mem catchup [--session <id>]`), check the latest unfinalized `session_turns` row for the current `session_id` whose `cursor_json.scope_id == current_primary_scope`.
    - If its recorded `transcript_path` exists and `file_len > cursor_json.byte_offset` (never rewinding to byte `0` on truncation!), read up to `2 MiB` past `byte_offset`, extract missed turn text, ingest via `Kernel::ingest_session_event` with the deterministic length-framed `external_ref`, and finalize the prior turn (within a `15 ms` hook catch-up budget; larger transcripts complete via `mem catchup`).
    - A subsequent delayed `Stop` hits `external_ref` dedup (`ING-05`) and never duplicates or resurrects tombstoned turns (`RT-42`).

---

## 2. Coding-Agent 6-Tool MCP Stdio Adapter (`MCP-01`..`MCP-05`)

`cz-mcp` (`mem mcp`) speaks newline-delimited JSON-RPC 2.0 on `stdin`/`stdout` (diagnostics strictly to `stderr`), delegating Core ops to `cz-core` and coding ops to `cz-coding`.

- **`MCP-01` (Progressive Tool Registration & Strict Schemas)**: Advertise only implemented `CON-08` tools (`M0`/`M1`: 3 tools; `M2`: 5 tools adding `memory_resume`, `memory_verify`; `M4b`: all 6 v1 tools adding `memory_claim`). Every tool schema sets `additionalProperties: false` and enforces `serde(deny_unknown_fields)` (`trust_tier` → `ERR_PRIVILEGE_VIOLATION`, other unknown keys → `ERR_INVALID_INPUT`).
- **`MCP-02` (Compile-Time Privilege Isolation)**: `cz-mcp` MUST NEVER reference or construct `HumanApproval` (enforced by `Makefile` + `ast-grep`).
- **`MCP-03` (Embedded Default + Optional `memd` / `cz-embed` Integration)**: Runs directly on embedded `Kernel` by default; queries optional `cz-embed` within `<= 12 ms` in `M3`; optionally routes over `$MEM_SOCKET` in `M4b`.
- **`MCP-04` (Structured Errors)**: Maps every `KernelError` to `{ "isError": true, "content": [{ "type": "text", "text": "{\"code\":\"ERR_...\",\"message\":\"...\"}" }] }` without panicking or dropping stdio.
- **`MCP-05` (Transport-Bound Identity)**: Binds immutable `author_id` (`MEM_AUTHOR`, required), `channel = "mcp-tool"`, `binding` (explicit `MEM_SCOPE` + `MEM_EXTRA_ROOTS`, or canonical auto-binding from `workspace_root` in `M1+` when `MEM_STRICT_SCOPE` is unset), and `workspace_root` at startup; resolves `session_id` from `MEM_SESSION_ID` or verified `$MEM_HOME/sessions/<harness_pid>.session` (`OPEN-06`). Never accepts identity fields from LLM arguments (`RT-24`, `RT-25`).

---

## 3. Local Daemon `memd` & Streamable HTTP MCP (`DAE-01`..`DAE-03`, `M4b`)

Single-agent local workflows need zero daemon (`M0`–`M4a`). In `M4b`, `crates/cz-daemon` (`memd`) provides unified UDS + loopback HTTP ingest + **Streamable HTTP MCP** for remote/cloud ADEs (e.g., Devin) and multi-channel connectors, while settling `OPEN-05` empirically via `Fixture 6`.

- **`DAE-01` (Transport Security & Token Binding — `RT-22`)**:
  - `$MEM_HOME` MUST be `0700`; refuse to start if group- or world-writable.
  - **UDS (`$MEM_HOME/memd.sock`, `0600`)**: Probe existing path (live listener → exit `2`; `ECONNREFUSED` → unlink stale; foreign UID → refuse). Edge adapters pass launch-bound `RequestContext` in `ctx`; `memd` NEVER accepts `HumanApproval`.
  - **Loopback HTTP (`--http 127.0.0.1:7742`, NEVER `0.0.0.0` by default)**: Every request MUST pass BEFORE body parsing:
    1. `Authorization: Bearer <token>` matched in constant time against `$MEM_HOME/connectors.toml` (mode `0600`), mapping each token to `(author_id, allowed_channels, allowed_scopes, workspace_root, allow_mcp)`. Exceeding channel/scope grant returns `403` (`ERR_PRIVILEGE_VIOLATION`).
    2. Exact `Host` matching bound `ip:port` / `localhost:port` (or explicitly configured Tailscale/tunnel hostname when opted in).
    3. No `Origin` header (`403` — blocks browser CSRF/DNS-rebinding).
    4. `Content-Type: application/json` or `application/x-ndjson`.
  - Max request body `4 MiB` (`413`); max NDJSON lines `500`.
- **`DAE-02` (Conditional 25 ms Group-Commit Batcher — `OPEN-05`)**:
  - Run `Fixture 6` (`50` writers × `20` writes) directly against embedded SQLite WAL first.
  - **Drop the 25 ms batcher permanently** if embedded WAL achieves `1,000 / 1,000` writes with `0` `SQLITE_BUSY` and acceptable p99 latency.
  - Build the on-demand 25 ms / 64-op / 512-queue batcher ONLY if embedded WAL fails `Fixture 6` (or for opt-in `synchronous = FULL`), with zero idle background timers, `SAVEPOINT`-isolated per-op errors, `503` backpressure on full queue, and `2 s` graceful shutdown drain.
- **`DAE-03` (Streamable HTTP MCP at `POST /v1/mcp` — `RT-44`)**:
  - Exposes the exact same 6-tool `cz-mcp` JSON-RPC 2.0 dispatcher over HTTP POST so remote/cloud ADEs (Devin, remote sandboxes over Tailscale/SSH tunnel) share the user's local Cozilla memory store securely.
  - Requires a bearer token with `allow_mcp = true` in `connectors.toml`; binds `RequestContext` strictly from the token's `(author_id, channel = "mcp-tool", allowed_scopes, workspace_root)` + optional `Mcp-Session-Id` header (never widening scopes, never constructing `HumanApproval`, enforcing `RT-24`/`RT-25`/`RT-44`).

---

## 4. Harness Hooks & Thin External Channel Sidecars (`CNN-01`..`CNN-06`)

All connectors live strictly outside `cz-core` under `examples/` (zero third-party SDK dependencies inside Rust crates, `INV-05`), piping standard `CON-07` envelopes into `mem ingest` or `POST /v1/ingest`:

1. **`CNN-01` Harness Hooks (`M0`+`M1`)**:
   - `examples/hooks/claude-code-hook.sh` (Claude Code `UserPromptSubmit`/`PostToolUse`/`Stop` + Zone 1 prefix docs + deny rules).
   - `mem init --harness codex|t3` configs wiring MCP + hooks cleanly for Codex CLI and T3 Code (`M1`).
2. **`CNN-02` `examples/connectors/jsonl-import.sh` (`M2`)**: Idempotent JSONL importer (`external_ref = <channel>:<file>:<line_sha>`).
3. **`CNN-03` `examples/connectors/markdown-watcher.py` (`M2`, Python stdlib)**: Watches Obsidian/Markdown folders, splits by `##` headings, attaches `markdown_section` anchors, and ingests with revision-hashed `external_ref = <file>#<heading>@<sha256[:12]>`.
4. **`CNN-04` `examples/connectors/slack-connector.py` (`M4b`, Python stdlib)**: Ingests Slack channel exports or Events API webhooks into `--channel slack` (`external_ref = slack:<channel>:<ts>@<sha[:8]>`, default `tainted` unless `trusted_authors`).
5. **`CNN-05` `examples/connectors/discord-connector.py` (`M4b`, Python stdlib)**: Ingests Discord channel exports or bot/webhook messages into `--channel discord` (`external_ref = discord:<channel>:<msg_id>@<sha[:8]>`, default `tainted` unless `trusted_authors`).
6. **`CNN-06` `examples/connectors/github-pr-connector.py` (`M4b`, Python stdlib + `gh`)**: Ingests PR descriptions and review threads into `--channel github-pr` (`external_ref = gh:<repo>:pr<num>:<comment_id>@<sha[:8]>`, default `tainted` unless `trusted_authors`).
