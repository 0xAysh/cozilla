# Cozilla

Cozilla helps a developer switch coding agents without losing the thread of unfinished work. The goal is to answer three questions in **this checkout**: What did we try? What failed? What evidence is still current?

**Available now (`M0`–`M1`, schema `v3`):** Zero-friction setup via `mem init --harness claude|codex|t3`, canonical Git-hash and non-Git Scope auto-binding (`mem scope resolve`), missing-`Stop` transcript catch-up (`mem catchup` and automatic recovery on the next prompt), hardened PID session linkage, Checkpoints, scoped FTS5 search, L2 slices, Gate/Zone 1/2, offline `mem replay`, and a 3-tool MCP stdio server (`memory_search`, `memory_slice`, `memory_save`). The CLI, hooks, and MCP server share a local Rust Kernel (`cz-core`, SQLite WAL + FTS5) and coding vertical (`cz-coding`) with no write-time model calls.

**Not available yet:** Live `Anchor` verification (`M2`), a verified `Resume Packet` (`M2`), hybrid semantic recall (`cz-embed`, `M3`), advisory `Claims` and `Watchlist` (`M4b`), the `memd` daemon (`M4b`), Idle Curator or encrypted sync (`M5`), `mem rpc` or a TypeScript SDK (`Post-v1`). Search results are recorded evidence, not proof that the code still matches.

## Quickstart

### Build & Verify

```bash
# Run formatting, clippy (-D warnings), fast test suite, and crate-boundary checks
make check-fast

# Optional: vendor dependencies locally for strictly offline builds
make vendor

# Build the `mem` CLI binary
cargo build --release --bin mem --locked
```

### Set up a coding harness

Run `mem init` with your harness (put `target/release/mem` on your `PATH` or invoke it directly):

```bash
# Preview target paths and config snippets without writing harness files
./target/release/mem init --harness claude --print

# Initialize $MEM_HOME (0700) + store.db and install user-level hooks, MCP, and deny rules
./target/release/mem init --harness claude   # or: --harness codex | --harness t3
```

`mem init` writes only user-level harness files (creating one-time `.mem-init.bak` backups before modifying existing configs) and refuses to write `$MEM_HOME`, `store.db`, or any target inside a Git worktree (`INV-03`) or through a symlink in write mode.
- **Claude Code (`--harness claude`)**: merges hooks and 12 shell deny rules into `${CLAUDE_CONFIG_DIR:-$HOME/.claude}/settings.json` and `mcpServers.mem` into `${CLAUDE_CONFIG_DIR:-$HOME}/.claude.json`.
- **Codex CLI (`--harness codex`)**: appends `[mcp_servers.mem]` to `${CODEX_HOME:-$HOME/.codex}/config.toml` (when safe; prints the block if `mcp_servers` keys are inline or escaped), merges `hooks.json`, and writes `rules/cozilla-mem.rules`. Run `/hooks` inside Codex to trust the installed hooks.
- **T3 Code (`--harness t3`)**: merges `mcpServers.mem` into `$HOME/.t3/userdata/settings.json` and installs hooks/deny rules for whichever Claude or Codex provider directories already exist (T3 has no native hooks).

### Automatic Scope binding & missing-`Stop` catch-up

No manual `MEM_SCOPE` export is needed. All scope-taking CLI commands, hooks, and `mem mcp` deterministically derive a collision-proof `Scope Binding` from the workspace filesystem with zero `git` subprocesses:
- Standalone Git checkout → `repo:<hash>`
- Linked Git worktree → `ws:<hash>` with CoW parent `repo:<hash>`
- Outside Git → `scratch:<hash>` (ephemeral, parent `user:local`) when `--thread-id`, `MEM_THREAD_ID`, or a session ID is present, else `user:local`

Inspect the resolved binding without modifying `store.db`:

```bash
mem scope resolve          # or: mem --json scope resolve
```

Explicit `--scope` / `MEM_SCOPE` still overrides auto-binding; pass `--strict-scope` or set `MEM_STRICT_SCOPE=1` to require an explicit Scope. Outside Git, hooks bind `scratch:<h(session_id)>` while `mem mcp` launched without `MEM_THREAD_ID` or `MEM_SESSION_ID` binds `user:local`; set `MEM_THREAD_ID` for both to share the same scratch Scope.

If a session crashes or exits before `Stop` fires, the next `user-prompt-submit` hook automatically recovers up to 2 MiB of missed transcript past the recorded byte offset, deduplicating cleanly if a delayed `Stop` arrives later. You can also run recovery directly:

```bash
mem catchup --session <session_id>
```

Manual `mem catchup` only finalizes a turn when assistant text is recovered, leaving live or empty turns open.

### Try a handoff with synthetic data

Run from the repository root. The first two Sessions share an explicit worktree Scope and use different Authors; the last command checks an unrelated Scope.

```bash
(
set -e
unset MEM_DB_PATH MEM_SCOPE MEM_EXTRA_ROOTS MEM_PARENT_SCOPE MEM_SESSION_ID MEM_WORKSPACE_ROOT
export PATH="$PWD/target/release:$PATH"
MEM_HOME="$(mktemp -d)"
export MEM_HOME

mem --author agent:first --session first save --scope ws:app-jwt \
  --kind checkpoint --title "verifySession timeout" \
  --body "Retrying exhausted the pool. Next: run the pool-limit test before editing."

mem --author agent:second --session second search verifySession \
  --scope ws:app-jwt --kind checkpoint --no-events --full
mem --json --author agent:other --session other hook user-prompt-submit \
  --scope ws:other <<< '{"prompt":"verifySession"}'
)
```

The second Session should find the Checkpoint. The hook creates the unrelated Scope and should emit no Checkpoint. Use `mem slice <event_id> --scope ws:app-jwt` to inspect a cited Event, `mem trace --stats` to inspect activity, and `mem replay --last 50` to check recorded Gate decisions. Replay cannot tell whether the next edit was correct.

### Manual MCP & security notes

When launching `mem mcp` directly (outside `mem init`), `MEM_AUTHOR` is required; `MEM_SCOPE` is optional (auto-bound from `MEM_WORKSPACE_ROOT` or `$PWD`):

```bash
MEM_AUTHOR=agent:second ./target/release/mem mcp
```

`mem mcp` exposes `memory_search`, `memory_slice`, and `memory_save`. Hooks record `$MEM_HOME/sessions/<pid>.session` (mode `0600` in a `0700` directory, verified against live OS process start time) so `mem mcp` can link to the harness Session when `MEM_SESSION_ID` is not set. See the [reference hook](examples/hooks/claude-code-hook.sh) for shell wrapper details.

Scope filtering controls which records can be returned. FTS5 still uses database-wide statistics until `M3` (`use_scope_local_idf`), so invisible records can affect ranking and whether the Gate fires. For projects that require independent ranking today, use separate `MEM_HOME` directories with `MEM_DB_PATH` unset.

Use synthetic or redacted data during evaluation. `mem forget` hides records via `Tombstone`; `--purge` scrubs local payloads, not old backups. The TTY challenge cannot defend against a process controlling a pseudo-terminal under the same account—keep the harness deny rules installed by `mem init`. See [erasure](docs/adr/0007-erasure-hide-vs-purge.md) and [Human Approval](docs/adr/0008-transport-bound-identity-and-approval.md).

## Architecture and roadmap

- **Layer 1 — Kernel ([cz-core](crates/cz-core))**: Synchronous, offline SQLite WAL + FTS5 engine owning `Scopes`, the `Ingest Pipeline`, `Session Taint`, `Quarantine`, provenance, `Correction`, `Tombstones`/purge, scoped `TEMP VIEW`s, `Traces`, and `session_turns`. Zero LLMs, zero network, zero coding-agent formatting.
- **Layer 2 — Coding vertical ([cz-coding](crates/cz-coding))**: `CodingHarness` (`Gate`, `Zone 1`/`Zone 2` compiler, offline `mem replay`) built strictly on `cz-core`'s public Rust interface with zero `rusqlite`.
- **Layer 3 — Surfaces ([cz-cli](crates/cz-cli), [cz-mcp](crates/cz-mcp))**: `mem` CLI (`mem init`, `mem scope resolve`, `mem catchup`, hooks, search/slice/save/forget/inbox/approve/trace/replay/doctor) and 3-tool `mem mcp` stdio server.
- **Next (`M2`)**: Live per-worktree `Anchors`, `memory_verify`, and `memory_resume` (5 MCP tools).

See [ADR-0009](docs/adr/0009-layered-memory-kernel-sdk-and-verticals.md), [work packets](specs/09-WORK-PACKETS.md), [contracts](specs/01-CONTRACTS.md), and the [glossary](CONTEXT.md).
