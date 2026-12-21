# 06 — Outer Surfaces (`mem` CLI, Auto-Binding, Hooks, MCP, `memd` & Channel Sidecars)

Normative wire contracts live in [01-CONTRACTS.md](01-CONTRACTS.md) (`CON-01`, `CON-07`..`CON-13`). All outer transport adapters live strictly outside `cz-core` with zero `rusqlite` imports. Edge adapters (`cz-cli`, `cz-mcp`, `memd`) bind `RequestContext` from launch or token configuration—NEVER from LLM tool arguments. Neither `cz-mcp` nor `memd` may ever construct `HumanApproval` ([ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md)).

---

## 1. `mem` CLI, Zero-Friction Setup, Canonical Auto-Binding & Catch-Up (`CLI-01`..`CLI-06`)

- **`CLI-01` (Embedded Default & Optional Daemon Routing)**:
  - Runs directly against embedded `Kernel<OsClock, OsWorkspaceFs, OsEntropy>` by default (`M0`–`M5b`).
  - When `memd` is running at `$MEM_SOCKET` / `$MEM_HOME/memd.sock` (`M5a`) and `--direct` is not passed, non-approval commands may forward over UDS with their launch-bound `RequestContext`.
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
  - Generate Stop `external_ref` from length-framed `(session_id, turn_id)` (resolving `turn_id` else `prompt_id`; passing legacy turn-only key as `previous_ref`, `ING-05`). Store primary Scope (`scope`), `transcript_path`, and `transcript_offset` in `session_turns.cursor_json` (retained across finalize); reject any resolved Stop (finalized or not) whose `cursor_json.scope` differs from the current primary Scope with `ERR_PRIVILEGE_VIOLATION` before reading; scan at most `2 MiB` from `[max(transcript_offset, file_len - 2 MiB), file_len)` and never rewind to byte `0` after transcript truncation.
  - **PID session-file hardening (`M1`)**: `$MEM_HOME/sessions/<pid>.session` (`OPEN-06` fallback, `<= 4 KiB`, `CON-13`) MUST reject symlinks, verify `$MEM_HOME/sessions` is a real directory owned by current UID with exact mode `0700` under `0o7777` (no special bits), write atomically (`O_NOFOLLOW` temp file mode `0600` + `renameat`, skipping atomic rewrite only when an existing valid secure file already maps `(pid, process_start, session_id)`), and store strict JSON `{"pid", "process_start", "session_id"}` verified against the live OS process-start token (Linux `/proc/<pid>/stat` field 22 rejecting `Z`/`X`/`x`; other Unix `ps -o stat=,lstart=` with `LC_ALL=C`/`TZ=UTC` rejecting `Z`/`X`; probed once at `mem mcp` startup) to defend against PID reuse.
- **`CLI-06` (Zero-Friction Onboarding, Canonical Auto-Binding & Missing-`Stop` Catch-Up — `M1`)**:
  - **`CLI-06a` (`mem init`)**:
    - `mem init [--harness claude|codex|t3] [--print]` creates/tightens `$MEM_HOME` (`0700`, own UID, non-symlink), ensures `store.db` exists (without creating scopes), verifies the running `mem` binary is executable, reports the canonical `Scope Binding`, and optionally installs (or prints with `--print`) user-level harness hooks, MCP server config (`mem mcp`), and shell deny rules with one-time `.mem-init.bak` backups:
      - `claude` (`MEM_AUTHOR=claude-code:agent`): merges shell-form hooks (`UserPromptSubmit`, `PostToolUse` with `matcher: "*"`, `Stop`) and 12 `permissions.deny` rules into `${CLAUDE_CONFIG_DIR:-$HOME/.claude}/settings.json`, and `mcpServers.mem` into `${CLAUDE_CONFIG_DIR:-$HOME}/.claude.json`.
      - `codex` (`MEM_AUTHOR=codex:agent`): appends `[mcp_servers.mem]` to `${CODEX_HOME:-$HOME/.codex}/config.toml` only when absent and safe (never rewrites existing TOML; if `mcp_servers` keys are inline/dotted at top level or contain escaped/uncertain quoted keys under `mcp_servers`, leaves it `unchanged` and prints the block in `snippet`), merges `hooks.json`, writes `rules/cozilla-mem.rules` (6 `prefix_rule`s), and emits the `/hooks` trust notice.
      - `t3` (`MEM_AUTHOR=t3:agent`): merges `mcpServers.mem` into `$HOME/.t3/userdata/settings.json`; because T3 Code has no native hooks or shell deny rules, conditionally writes Claude hooks/deny rules and/or Codex `hooks.json` + `rules/cozilla-mem.rules` for whichever provider config directories exist (without adding `mem` MCP to provider configs; warns if duplicate `mem` MCP is already configured).
    - Enforces `INV-03` regardless of how the Scope was bound (explicit or auto-bound): refuses (`ERR_PRIVILEGE_VIOLATION`, writes nothing) any target file, `$MEM_HOME`, or `store.db` whose canonical path or canonical parent lies inside the workspace's Git worktree, refuses a symlinked `store.db` or `$MEM_HOME`, and refuses symlinked harness targets in write mode (suggesting `--print`).
  - **`CLI-06b` (Deterministic Canonical Auto-Binding — `RT-42`)**:
    - Precedence at launch (in `cz-cli` `LaunchConfig`, NEVER inside `cz-core`, preserving `INV-05`; see `01-CONTRACTS.md` §4.6):
      1. Explicit `--scope` / `MEM_SCOPE` ALWAYS wins (conflicting primary or widened `extra_roots` fails with `ERR_PRIVILEGE_VIOLATION`; preserves existing CoW lineage). If `MEM_STRICT_SCOPE=1` or `--strict-scope` is set, missing explicit scope fails with `ERR_INVALID_INPUT`.
      2. Otherwise, derive a collision-proof canonical `Scope Chain` from canonicalized `workspace_root` using pure filesystem inspection (zero `git` subprocesses):
         - Walk upward for `.git`: handle standard `.git/` directories, linked worktree `.git` pointer files (`gitdir:` + `commondir`), and submodule/`--separate-git-dir` `.git` pointer files without `commondir`. Malformed `.git` / unreadable `gitdir` fails closed with `ERR_INVALID_INPUT`.
         - Canonicalize `git_common_dir` and `worktree_root`:
           - `repo_scope = format!("repo:{}", sha256_hex(canonical_git_common_dir)[..12])`
           - Main checkout or separate-git-dir/submodule: `primary = repo_scope`, `parent_scope = None`.
           - Linked worktree (`gitdir/commondir` present): `primary = format!("ws:{}", sha256_hex(canonical_worktree_root)[..12])`, `parent_scope = Some(repo_scope)`.
           - Two distinct repos with identical folder basenames (`~/work/api` vs `~/oss/api`) ALWAYS map to distinct hashes (`RT-42`).
         - Outside any Git repo ("no project selected" in T3/ADE or scratch terminal):
           - With a thread/session ID (`--thread-id` > `MEM_THREAD_ID` > `--session`/`MEM_SESSION_ID` > hook payload `session_id`): `primary = format!("scratch:{}", sha256_hex(thread_id)[..12])` (`ephemeral = true`, `parent_scope = Some("user:local")`).
           - Without a thread/session ID: `primary = "user:local"`, `parent_scope = None`.
         - Shared cross-repo learnings (`learnings:global`): auto-bound scopes (`repo:*`, `ws:*`, `scratch:*`, `user:local`) automatically append `learnings:global` (ensured with `protected = 1`) as the deepest `extra_root` unless `--no-shared-learnings` or `MEM_NO_SHARED_LEARNINGS=1` is set. Explicit `--scope` / `MEM_SCOPE` bindings NEVER auto-attach `learnings:global`, keeping compartment/pair-programming scopes strictly isolated (`RT-25`). Because `learnings:global` is `protected = 1`, unapproved writes targeting it enter `mem inbox` Quarantine (`TNT-05`) rather than leaking repo data across repos, while repo/worktree scopes remain private and IDF-isolated (`SRC-06`).
         - Auto-bound scopes fail closed with `ERR_PRIVILEGE_VIOLATION` if the scope already exists with a different `parent_id`.
    - Once resolved at launch, the auto-bound chain becomes the immutable `RequestContext.binding` ceiling—LLM tool calls still CANNOT widen it (`RT-25`). Expose read-only inspection via `mem scope resolve [--scope <id>] [--extra-roots <csv>]`.
    - **Known non-Git scratch limitation**: Outside Git, hooks auto-bind `scratch:<h(session_id)>` from the harness payload `session_id`, while a `mem mcp` server launched without `MEM_THREAD_ID` or `MEM_SESSION_ID` auto-binds `user:local` at startup, so MCP tools cannot read that session's `scratch:*` Scope. Set `MEM_THREAD_ID` on both processes to share the same `scratch:` Scope.
  - **`CLI-06c` (Missing-`Stop` Transcript Catch-Up — `RT-42`)**:
    - On `mem hook user-prompt-submit` (before `run_gate` starts the new turn, logging warnings without blocking prompts and always emitting a structured `"catchup"` object—using `status = "failed"` + `"error"` on recoverable errors rather than `null`—in `--json`) and explicit `mem catchup [--scope <id>] [--session <id>] [--transcript <path>]`, check the latest unfinalized `session_turns` row for `session_id`:
      - Skip untouched (`current_turn`) when an incoming `user-prompt-submit` carries a `turn_id`/`prompt_id` equal to the active unfinalized turn (harness retry; preserves original cursor and rejects cross-Scope or already-finalized retries per `01-CONTRACTS.md` §4.6).
      - On `cursor_json.scope != current_primary_scope` (or missing): `NextPrompt` (`user-prompt-submit`) finalizes the prior turn empty WITHOUT reading its transcript (`scope_mismatch`, `finalized: true`) so later prompts in the prior Scope cannot recover another Scope's reply; manual `mem catchup` reports `scope_mismatch` with `finalized: false`. Skip untouched (`no_transcript`) if `transcript_path`/`transcript_offset` are absent (never inventing byte `0`).
      - Open transcripts nonblocking (`O_NONBLOCK`), verify regular-file metadata on the opened handle (non-regular files such as FIFOs report `unreadable` without blocking), and scan at most `2 MiB` (`CON-13`) from the tail window `[max(transcript_offset, file_len - 2 MiB), file_len)` — never reading before `transcript_offset`, dropping a leading partial line when the window starts after `transcript_offset`, reporting `truncated` when `file_len < transcript_offset`, parsing both standard assistant and Codex `response_item` assistant envelopes, and leaving the turn unfinalized on I/O failure (`unreadable`). (The bounded reverse scan targets `< 15 ms` in release builds.)
      - When assistant text is found, ingest via `Kernel::ingest_session_event` with canonical title `"agent turn"` and the shared deterministic length-framed `external_ref` (`previous_ref = hook:stop:<turn_id>`) and finalize on `recovered` or `deduplicated` (leaving `tombstoned`, `conflict`, and `failed` unfinalized and never resurrecting tombstones).
      - **Trigger finalize rule**: `NextPrompt` (`user-prompt-submit`) also finalizes `scope_mismatch`, `truncated`, and `no_text` turns with empty text (proving the prior turn ended); manual `mem catchup` NEVER finalizes without recovered ingested text (leaving live, empty, mismatched, or truncated turns open).
    - A subsequent delayed `Stop` checks `cursor_json.scope` (retained on finalize; mismatch → `ERR_PRIVILEGE_VIOLATION`), validates any payload `external_ref` against the authoritative turn-derived reference (`ERR_INVALID_INPUT` on mismatch), uses canonical title `"agent turn"` (storing payload `title` in `meta.title`), leaves the turn open (`capture = "unreadable"`) if there is no inline assistant text and the recorded transcript is unreadable, hits `external_ref` dedup (`ING-05`), and never duplicates or resurrects tombstoned turns (`RT-42`).
    - **Known limitations (`M1`)**:
      - `Stop` without any turn id (legacy/custom harnesses; Claude Code sends `prompt_id`, Codex sends `turn_id`) is attributed to the newest open turn (pre-`M1` behaviour).
      - A `Stop` arriving after its `session_turns` row was pruned (`> 32` newer finalized turns in the `Session`) cannot be `Scope`-checked.
      - A complete record that starts exactly at a capped `2 MiB` window's first byte is treated as a partial leading line (the strict `2 MiB` window cap cannot inspect the preceding byte).
      - Hook `stdin` read is unbounded (pre-`M1`).

---

## 2. Coding-Agent 7-Tool MCP Stdio Adapter (`MCP-01`..`MCP-05`)

`cz-mcp` (`mem mcp`) speaks newline-delimited JSON-RPC 2.0 on `stdin`/`stdout` (diagnostics strictly to `stderr`), delegating Core ops to `cz-core` and coding ops to `cz-coding`.

- **`MCP-01` (Progressive Tool Registration & Strict Schemas)**: Advertise only implemented `CON-08` tools (`M0`/`M1`: 3 tools; `M2`: 5 tools adding `memory_resume`, `memory_verify`; `M4a`: 6 tools adding `memory_query`; `M5a`: all 7 v1 tools adding `memory_claim`). Every tool schema sets `additionalProperties: false` and enforces `serde(deny_unknown_fields)` (`trust_tier` → `ERR_PRIVILEGE_VIOLATION`, other unknown keys → `ERR_INVALID_INPUT`).
- **`MCP-02` (Compile-Time Privilege Isolation)**: `cz-mcp` MUST NEVER reference or construct `HumanApproval` (enforced by `Makefile` + `ast-grep`).
- **`MCP-03` (Embedded Default + Optional `memd` / `cz-embed` Integration)**: Runs directly on embedded `Kernel` by default; queries optional `cz-embed` (and `M4b` local cross-encoder reranker) through launch-injected seams (`cz-mcp` itself never depends on `cz-embed`, `ENG-01`); optionally routes over `$MEM_SOCKET` in `M5a`.
- **`MCP-04` (Structured Errors)**: Maps every `KernelError` to `{ "isError": true, "content": [{ "type": "text", "text": "{\"code\":\"ERR_...\",\"message\":\"...\"}" }] }` without panicking or dropping stdio.
- **`MCP-05` (Transport-Bound Identity)**: Binds immutable `author_id` (`MEM_AUTHOR` / `--author`, required), `channel = "mcp-tool"`, `binding` (resolved via `LaunchConfig::resolve_binding`: explicit `MEM_SCOPE` + `MEM_EXTRA_ROOTS`, else strict error when `--strict-scope`/`MEM_STRICT_SCOPE=1`, else canonical auto-binding from `workspace_root`), and `workspace_root` at startup; resolves `session_id` from `MEM_SESSION_ID` or verified `$MEM_HOME/sessions/<harness_pid>.session` (probing the harness PID's live start token once at startup, `OPEN-06`). Never accepts identity fields from LLM arguments (`RT-24`, `RT-25`).

---

## 3. Local Daemon `memd` & Streamable HTTP MCP (`DAE-01`..`DAE-03`, `M5a`)

Single-agent local workflows need zero daemon (`M0`–`M4c`). In `M5a`, `crates/cz-daemon` (`memd`) provides unified UDS + loopback HTTP ingest + **Streamable HTTP MCP** for remote/cloud ADEs (e.g., Devin) and multi-channel connectors, hosts warm quantized `cz-embed`/reranker caches and optional idle-curation scheduling, and settles `OPEN-05` empirically via `Fixture 6`.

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
  - Exposes the exact same 7-tool `cz-mcp` JSON-RPC 2.0 dispatcher over HTTP POST so remote/cloud ADEs (Devin, remote sandboxes over Tailscale/SSH tunnel) share the user's local Cozilla memory store securely.
  - Requires a bearer token with `allow_mcp = true` in `connectors.toml`; binds `RequestContext` strictly from the token's `(author_id, channel = "mcp-tool", allowed_scopes, workspace_root)` + optional `Mcp-Session-Id` header (never widening scopes, never constructing `HumanApproval`, enforcing `RT-24`/`RT-25`/`RT-44`).

---

## 4. Harness Hooks & Thin External Channel Sidecars (`CNN-01`..`CNN-06`)

All connectors live strictly outside `cz-core` under `examples/` (zero third-party SDK dependencies inside Rust crates, `INV-05`), piping standard `CON-07` envelopes into `mem ingest` or `POST /v1/ingest`:

1. **`CNN-01` Harness Hooks (`M0`+`M1`)**:
   - `examples/hooks/claude-code-hook.sh` (reference Claude Code hook adapter + Zone 1 prefix docs + deny rules; points to `mem init`).
   - `mem init --harness claude|codex|t3` installs user-level MCP, hooks, and deny rules for Claude Code, Codex CLI, and T3 Code (T3 MCP + conditional Claude/Codex provider hooks, since T3 has no native hooks).
2. **`CNN-02` `examples/connectors/jsonl-import.sh` (`M2`)**: Idempotent JSONL importer. Its only edit is filling a missing/empty `external_ref = <channel>:<file>:<line_sha>`; all other fields pass through untouched so `mem ingest` rejects unknown fields per `CON-07` (`ERR_INVALID_INPUT`, reported in `errors`). The effective channel (`--channel`, default `jsonl`, else the record's own `channel`) is always passed to `mem ingest --channel`, so the `external_ref` channel matches the stored Event channel.
3. **`CNN-03` `examples/connectors/markdown-watcher.py` (`M2`, Python stdlib)**: Watches Obsidian/Markdown folders, splits by `##` headings and ingests each section as an Event with revision-hashed `external_ref = <file>#<heading>@<sha256[:12]>` carrying an advisory `markdown_section` anchor in `meta.anchor` (`ref_json.heading` = the exact original heading line, trimmed of surrounding whitespace only); a user can promote it to a verified Item Anchor via `mem save --anchor '<that JSON>'` (verifiable Anchors exist only on curated Items). Sections over the `BODY_MAX_BYTES` cap are skipped with a warning, never truncated (`INV-01`), and a file whose sections `mem ingest --json` reports in `errors` is retried on the next poll.
4. **`CNN-04` `examples/connectors/slack-connector.py` (`M5a`, Python stdlib)**: Ingests Slack channel exports or Events API webhooks into `--channel slack` (`external_ref = slack:<channel>:<ts>@<sha[:8]>`, default `tainted` unless `trusted_authors`).
5. **`CNN-05` `examples/connectors/discord-connector.py` (`M5a`, Python stdlib)**: Ingests Discord channel exports or bot/webhook messages into `--channel discord` (`external_ref = discord:<channel>:<msg_id>@<sha[:8]>`, default `tainted` unless `trusted_authors`).
6. **`CNN-06` `examples/connectors/github-pr-connector.py` (`M5a`, Python stdlib + `gh`)**: Ingests PR descriptions and review threads into `--channel github-pr` (`external_ref = gh:<repo>:pr<num>:<comment_id>@<sha[:8]>`, default `tainted` unless `trusted_authors`).
