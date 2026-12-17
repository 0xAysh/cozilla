# Cozilla

Cozilla helps a developer switch coding agents without losing the thread of unfinished work. The goal is to answer three questions in **this checkout**: What did we try? What failed? What evidence is still current?

**Available now (VS-01, schema v3):** Save a Checkpoint, search scoped Items and Events, inspect the surrounding Events, and review what the Gate emitted. The CLI, Claude Code hook and MCP adapter share a local Rust Kernel backed by SQLite WAL and FTS5. The Kernel makes no model calls on write.

**Not available yet:** automatic recovery of missing turns, live Anchor verification, a verified Resume Packet, Claims, `cz-coding` as a separate crate, `mem rpc` or a TypeScript SDK. Search results are recorded evidence, not proof that the code still matches.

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

### Try a handoff with synthetic data

Run from the repository root. The first two Sessions share a worktree Scope and use different Authors. The last command checks a different Scope.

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

### Bind hooks and MCP

Set the same **worktree-specific** `MEM_SCOPE`, `MEM_WORKSPACE_ROOT` and `MEM_AUTHOR` for the [reference hook](examples/hooks/claude-code-hook.sh) and its MCP process. Use a distinct Session per run and a distinct Author per concurrent agent. Set `MEM_SESSION_ID` to the harness's actual ID if available; otherwise see the hook's PID fallback. Do not put a fixed Session ID or worktree Scope in a global shell profile.

```bash
MEM_SCOPE=ws:app-jwt MEM_WORKSPACE_ROOT="$PWD" MEM_AUTHOR=agent:second \
  MEM_SESSION_ID=second ./target/release/mem mcp
```

MCP exposes `memory_search`, `memory_slice` and `memory_save`. The reference hook requires an explicit Scope and a Session from the launch or harness. Missing or conflicting bindings exit 1. Keep worktree-specific Checkpoints out of shared parent Scopes.

Use stable turn IDs for retries. `mem --json hook stop` reports whether it received assistant text, only a prompt, no content or a previously forgotten Event. A missing Stop leaves a gap. After upgrading, submit a new turn before relying on transcript capture because older cursors lack the Scope needed for verification.

Scope filtering controls which records can be returned. FTS5 still uses database-wide statistics, so invisible records can change ranking and whether the Gate fires. For projects that require independent ranking, use separate `MEM_HOME` directories with `MEM_DB_PATH` unset.

Use synthetic or redacted data during evaluation. `mem forget` hides records; `--purge` scrubs local payloads, not old backups. The TTY challenge cannot defend against a process controlling a pseudo-terminal under the same account. Use the hook's deny rules. See [erasure](docs/adr/0007-erasure-hide-vs-purge.md) and [Human Approval](docs/adr/0008-transport-bound-identity-and-approval.md).

## Architecture and roadmap

- **Foundation:** [cz-core](crates/cz-core) owns SQLite, Scope visibility, the Ingest Pipeline, Session Taint, Quarantine, provenance, Correction and erasure. Builders choose their own models and extraction policy. Today the Gate, Zones, turn ledger and replay still live here.
- **Product:** [mem](crates/cz-cli) and [MCP](crates/cz-mcp) are the current coding adapters. Next, compare a one-line evidence pointer with an explicit, verified handoff, native resume and the best installed alternative. Measure correct actions and repeated mistakes, not just hits.
- **Proposed split:** move coding policy into `cz-coding` over the same Rust interface, with [cz-testkit](crates/cz-testkit) and real SQLite regression tests. Publishing language adapters is a separate decision. The [PRE review](specs/PRE-VS-02-REVIEW.md) **blocks** the bundled v4 migration and SDK packet.

See [ADR-0009](docs/adr/0009-layered-memory-kernel-sdk-and-verticals.md), [work packets](specs/09-WORK-PACKETS.md), [validation and reproductions](docs/pre-vs-02-validation.md), [market research](docs/pre-vs-02-market-research.md) and the [glossary](CONTEXT.md).
