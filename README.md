# Cozilla

Cozilla helps a developer switch coding agents without losing the thread of unfinished work. The goal is to answer three questions in **this checkout**: What did we try? What failed? What evidence is still current?

**Available now (`M0`–`M4b`, schema `v5`):** Zero-friction setup via `mem init --harness claude|codex|t3`, canonical Git-hash and non-Git Scope auto-binding (`mem scope resolve`) with shared protected `learnings:global`, missing-`Stop` transcript catch-up (`mem catchup` and automatic recovery on the next prompt), hardened PID session linkage, live per-worktree `Anchors` (`mem verify` / `memory_verify`), cross-model `Resume Packet`s (`mem resume` / `memory_resume`), local 8K whole-record/passage semantic recall + int8/f16 quantized scanning + loopback cross-encoder reranker (`cz-embed` / `mem embed`), Bi-Temporal `Items` (`valid_from`/`valid_to`, `as_of`), Scoped `Links` 1-hop entity graph (`scoped_links`), `item_utility` counters & opt-in utility salience scoring, `fts5vocab` scope-local BM25 IDF (`0.0` cross-Scope drift), full Trust/Taint/Quarantine governance (`ToolTaintPolicy`, durable `Session Taint`, `mem quarantine`, `mem session prune`, batch `mem approve`), sandboxed read-only SQL (`mem query` / `memory_query`, C-level authorizer + `500 ms` timeout), temporal/chronological & query-adaptive MMR search (`--since`/`--until`/`--sort`/`--mmr`), offline `mem replay`, local JSONL + Obsidian/Markdown connectors, and a **6-tool MCP stdio server** (`memory_search`, `memory_slice`, `memory_save`, `memory_resume`, `memory_verify`, `memory_query`). The CLI, hooks, and MCP server share a local Rust Kernel (`cz-core`, SQLite WAL + FTS5) and coding vertical (`cz-coding`) with `$0` write-time LLM calls.

**Next / Not available yet:** 3-Tier SOTA Reasoning Dreaming & Continual Learning Engine (`mem curate`, `M4c`); advisory `Claims` (7th MCP tool), 4-layer `Watchlist`, `memd` daemon + Streamable HTTP MCP (`/v1/mcp`) & Slack/Discord/GitHub-PR connectors (`M5a`); encrypted multi-device sync (`cz-sync`) & verification fortress (`M5b`); OS Touch ID confirmation and `mem rpc` / TypeScript SDK (`Post-v1`).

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

`mem mcp` exposes 6 live tools (`memory_search`, `memory_slice`, `memory_save`, `memory_resume`, `memory_verify`, `memory_query`). Hooks record `$MEM_HOME/sessions/<pid>.session` (mode `0600` in a `0700` directory, verified against live OS process start time) so `mem mcp` can link to the harness Session when `MEM_SESSION_ID` is not set. See the [reference hook](examples/hooks/claude-code-hook.sh) for shell wrapper details.

Scope filtering controls which records can be returned, and `use_scope_local_idf = true` (default since `M3`, accelerated with nonce-named `TEMP fts5vocab` tables in `M4a`) guarantees `0.0` cross-Scope BM25 IDF drift when unrelated repositories share one `store.db`.

Use synthetic or redacted data during evaluation. `mem forget` hides records via `Tombstone`; `--purge` scrubs local payloads (and `vectors*.db` when `cz-embed` is enabled), warning if pre-migration `.v<N>.bak` snapshots exist. The TTY challenge cannot defend against a process controlling a pseudo-terminal under the same account—keep the harness deny rules installed by `mem init`. See [erasure](docs/adr/0007-erasure-hide-vs-purge.md) and [Human Approval](docs/adr/0008-transport-bound-identity-and-approval.md).

## Architecture and roadmap

- **Layer 1 — Kernel ([cz-core](crates/cz-core))**: Synchronous, offline SQLite WAL + FTS5 engine owning `Scopes`, the `Ingest Pipeline`, `Session Taint`, `Quarantine`, provenance, `Correction`, `Tombstones`/purge, Bi-Temporal `Items`, Scoped `Links`, `item_utility`, `change_log`, scoped `TEMP VIEW`s + C-level SQL authorizer (`query_sql`), `fts5vocab` scope-local IDF, temporal/adaptive & 1-hop graph search, `RecallReranker` seam, `Traces`, and `session_turns`. Zero LLMs, zero network, zero embeddings, zero coding-agent formatting.
- **Layer 2 — Coding vertical ([cz-coding](crates/cz-coding))**: `CodingHarness` (`Gate`, `Zone 1`/`Zone 2` compiler, live per-worktree `Anchors`, `Resume Packet`, deterministic date-range hints, opt-in utility salience scoring, semantic conflict hints, offline `mem replay`) built strictly on `cz-core`'s public Rust interface with zero `rusqlite`.
- **Layer 3 — Surfaces & Sidecars ([cz-cli](crates/cz-cli), [cz-mcp](crates/cz-mcp), [cz-embed](crates/cz-embed))**: `mem` CLI (`mem init`, `mem scope resolve`, `mem catchup`, hooks, `search`/`query`/`slice`/`save`/`resume`/`verify`/`embed`/`forget`/`inbox`/`approve`/`quarantine`/`session prune`/`trace`/`replay`/`doctor`), 6-tool `mem mcp` stdio server, optional local 8K/quantized vector & loopback cross-encoder reranker sidecar (`cz-embed`), and local JSONL + Obsidian/Markdown connectors (`examples/connectors/`).
- **Next (`M4c` → `M5a` → `M5b`)**: 3-Tier SOTA Reasoning Dreaming & Continual Learning Engine (`mem curate`) → multi-agent `Claims`/`Watchlist`/`memd` + Streamable HTTP MCP → encrypted delta sync & verification fortress.

See [ADR-0009](docs/adr/0009-layered-memory-kernel-sdk-and-verticals.md), [work packets](specs/09-WORK-PACKETS.md), [contracts](specs/01-CONTRACTS.md), and the [glossary](CONTEXT.md).
