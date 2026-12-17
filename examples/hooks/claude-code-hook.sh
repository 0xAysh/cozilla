#!/usr/bin/env bash
# Reference Claude Code hook adapter for Cozilla (CNN-01, CLI-05, CLI-06a).
#
# Zero tracked repository files (such as AGENTS.md or CLAUDE.md) are ever modified (INV-03).
# All taint classification (TNT-08) and citation tracking (TRC-02) execute inside tested Rust.
#
# Recommended setup (`CLI-06a`):
#   Run `mem init --harness claude` (or `mem init --harness claude --print` to preview)
#   to install user-level hooks, shell deny rules (`~/.claude/settings.json`), and the
#   stdio MCP server (`~/.claude.json`) automatically without touching repository files.
#   Codex CLI and T3 Code are configured via `mem init --harness codex|t3`.
#
# Equivalent user-level `~/.claude/settings.json` snippet (shell form, portable across
# Claude Code versions; replace `/abs/path/to/mem` with your `mem` binary path):
#   {
#     "hooks": {
#       "UserPromptSubmit": [
#         {
#           "hooks": [
#             { "type": "command", "command": "MEM_AUTHOR=claude-code:agent '/abs/path/to/mem' hook user-prompt-submit", "timeout": 10 }
#           ]
#         }
#       ],
#       "PostToolUse": [
#         {
#           "matcher": "*",
#           "hooks": [
#             { "type": "command", "command": "MEM_AUTHOR=claude-code:agent '/abs/path/to/mem' hook post-tool-use", "timeout": 10 }
#           ]
#         }
#       ],
#       "Stop": [
#         {
#           "hooks": [
#             { "type": "command", "command": "MEM_AUTHOR=claude-code:agent '/abs/path/to/mem' hook stop", "timeout": 15 }
#           ]
#         }
#       ]
#     },
#     "permissions": {
#       "deny": [
#         "Bash(mem approve *)",
#         "Bash(mem forget *)",
#         "Bash(mem session prune *)",
#         "Bash(mem inbox *--include-tainted*)",
#         "Bash(mem save *--pin*)",
#         "Bash(mem save *--approve*)",
#         "Bash(/abs/path/to/mem approve *)",
#         "Bash(/abs/path/to/mem forget *)",
#         "Bash(/abs/path/to/mem session prune *)",
#         "Bash(/abs/path/to/mem inbox *--include-tainted*)",
#         "Bash(/abs/path/to/mem save *--pin*)",
#         "Bash(/abs/path/to/mem save *--approve*)"
#       ]
#     }
#   }
#
# Canonical Scope Auto-Binding & Cross-Process Session Linkage (CLI-06b, OPEN-06, ADR-0008):
#   No manual `MEM_SCOPE` is required: `mem` deterministically binds `repo:<hash>`,
#   `ws:<hash>` (with CoW parent `repo:<hash>`), `scratch:<hash>`, or `user:local` from
#   the workspace filesystem (`mem scope resolve` inspects the active Scope Binding).
#   `MEM_AUTHOR` is fixed in the hook/MCP launch config. When a harness cannot pass
#   `MEM_SESSION_ID` to `mem mcp`, `mem hook user-prompt-submit` atomically records
#   `$MEM_HOME/sessions/<harness_pid>.session` (mode 0600) so `mem mcp` resolves it via PPID.
#
# Zone 1 Prefix Injection Point (ZON-02):
#   `UserPromptSubmit` injects context near the turn (Zone 2). To keep Zone 1 in the cached
#   prompt prefix, capture the `<!-- MEM L0 TOC ... -->` block at session start (or on
#   `recompiled = true`) into an untracked local harness instructions file, never tracked Git files.

set -euo pipefail

EVENT="${1:-}"
if [ -z "$EVENT" ]; then
  echo "usage: claude-code-hook.sh <user-prompt-submit|post-tool-use|stop>" >&2
  # Never exit 2 in a Claude Code hook (exit 2 blocks prompts; CLI-05).
  exit 1
fi

MEM_BIN="${MEM_BIN:-mem}"
export MEM_HARNESS_PID="${MEM_HARNESS_PID:-$PPID}"

exec "$MEM_BIN" hook "$EVENT"
