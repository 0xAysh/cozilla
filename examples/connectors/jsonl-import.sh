#!/usr/bin/env bash
# Idempotent JSONL importer for Cozilla (CNN-02, CON-07, CLI-04).
#
# Never touches SQLite directly; pipes standard CON-07 JSONL envelopes to `mem ingest`.
#
# For every JSON object line lacking a non-empty `external_ref`, fills:
#   external_ref = <channel>:<file>:<line_sha>
# where:
#   - <channel>  is the record's own `channel`, else `--channel` (default "jsonl")
#   - <file>     is the input file's basename (`basename -- <path>`), or "stdin" for `-`
#   - <line_sha> is the first 16 lowercase hex chars of SHA-256 of the raw line (no CR/LF)
#
# That is the ONLY edit. Every other field is passed through untouched, so `mem ingest`
# rejects unknown fields with ERR_INVALID_INPUT (CON-07) and reports them in `errors`.
# The effective channel is always passed to `mem ingest --channel`, so the channel in the
# generated external_ref is the channel the Event is stored under.
#
# Requires `python3` (stdlib only) for JSON rewriting.
#
# Usage:
#   jsonl-import.sh [--mem <bin>] [--db <path>] [--scope <id>] [--channel <ch>] \
#                   [--parent <id>] [--author <id>] [--session <id>] [--workspace-root <dir>] \
#                   [--strict] [--json] [--file <path> | <path>]

set -euo pipefail

usage() {
  cat >&2 <<'EOF'
usage: jsonl-import.sh [options] [<file.jsonl | ->]

Options:
  --file <path>            Input JSONL file (or `-` for stdin; may also be positional)
  --mem <path>             Path to `mem` binary (default: $MEM_BIN or `mem` on PATH)
  --db <path>              SQLite store path (passed to `mem --db`)
  --scope <id>             Target Scope ID (passed to `mem ingest --scope`)
  --channel <ch>           Channel name (default: jsonl; passed to `mem ingest --channel`)
  --parent <id>            Parent Scope ID (passed to `mem ingest --parent`)
  --author <id>            Author ID (passed to `mem --author`)
  --session <id>           Session ID (passed to `mem --session`)
  --workspace-root <dir>   Workspace root (passed to `mem --workspace-root`)
  --strict                 Fail fast on first invalid line (`mem ingest --strict`)
  --json                   Emit machine-readable JSON summary (`mem --json`)
  -h, --help               Show this help
EOF
}

MEM_BIN="${MEM_BIN:-mem}"
INPUT_FILE=""
CHANNEL="jsonl"
GLOBAL_ARGS=()
INGEST_ARGS=()

require_arg() {
  if [ "$#" -lt 2 ] || [ -z "$2" ]; then
    echo "error: option '$1' requires a non-empty value" >&2
    exit 2
  fi
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --mem)
      require_arg "$@"
      MEM_BIN="$2"
      shift 2
      ;;
    --db)
      require_arg "$@"
      GLOBAL_ARGS+=(--db "$2")
      shift 2
      ;;
    --author)
      require_arg "$@"
      GLOBAL_ARGS+=(--author "$2")
      shift 2
      ;;
    --session)
      require_arg "$@"
      GLOBAL_ARGS+=(--session "$2")
      shift 2
      ;;
    --workspace-root)
      require_arg "$@"
      GLOBAL_ARGS+=(--workspace-root "$2")
      shift 2
      ;;
    --json)
      GLOBAL_ARGS+=(--json)
      shift
      ;;
    --scope)
      require_arg "$@"
      INGEST_ARGS+=(--scope "$2")
      shift 2
      ;;
    --channel)
      require_arg "$@"
      CHANNEL="$2"
      shift 2
      ;;
    --parent)
      require_arg "$@"
      INGEST_ARGS+=(--parent "$2")
      shift 2
      ;;
    --strict)
      INGEST_ARGS+=(--strict)
      shift
      ;;
    --file)
      require_arg "$@"
      if [ -n "$INPUT_FILE" ]; then
        echo "error: multiple input files specified" >&2
        exit 2
      fi
      INPUT_FILE="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      if [ "$#" -gt 0 ]; then
        if [ -n "$INPUT_FILE" ] || [ "$#" -gt 1 ]; then
          echo "error: expected at most one input file" >&2
          exit 2
        fi
        INPUT_FILE="$1"
      fi
      break
      ;;
    -)
      if [ -n "$INPUT_FILE" ]; then
        echo "error: multiple input files specified" >&2
        exit 2
      fi
      INPUT_FILE="-"
      shift
      ;;
    -*)
      echo "error: unknown option '$1'" >&2
      usage
      exit 2
      ;;
    *)
      if [ -n "$INPUT_FILE" ]; then
        echo "error: multiple input files specified" >&2
        exit 2
      fi
      INPUT_FILE="$1"
      shift
      ;;
  esac
done

if [ -z "$INPUT_FILE" ]; then
  if [ -t 0 ]; then
    echo "error: missing input JSONL file (pass <file>, --file <path>, or pipe stdin)" >&2
    usage
    exit 2
  fi
  INPUT_FILE="-"
fi

if [ "$INPUT_FILE" = "-" ]; then
  FILE_ID="stdin"
else
  if [ ! -f "$INPUT_FILE" ] || [ ! -r "$INPUT_FILE" ]; then
    echo "error: cannot read input file: $INPUT_FILE" >&2
    exit 2
  fi
  FILE_ID="$(basename -- "$INPUT_FILE")"
fi

stream_with_python() {
  local py_code
  py_code='
import hashlib
import json
import sys

channel, file_id = sys.argv[1], sys.argv[2]

for raw_in in sys.stdin:
    line = raw_in.rstrip("\r\n")
    if not line.strip():
        continue
    try:
        obj = json.loads(line)
    except Exception:
        obj = None
    if not isinstance(obj, dict):
        # Not a JSON object: let `mem ingest` report it.
        sys.stdout.write(line + "\n")
        continue
    ext = obj.get("external_ref")
    if ext is None or (isinstance(ext, str) and not ext.strip()):
        ch = obj.get("channel")
        ch = ch if isinstance(ch, str) and ch.strip() else channel
        sha = hashlib.sha256(line.encode("utf-8")).hexdigest()[:16]
        obj["external_ref"] = f"{ch}:{file_id}:{sha}"
    sys.stdout.write(json.dumps(obj, separators=(",", ":"), ensure_ascii=False) + "\n")
'
  python3 -c "$py_code" "$CHANNEL" "$FILE_ID"
}

run_stream() {
  if ! command -v python3 >/dev/null 2>&1; then
    echo "error: jsonl-import.sh requires python3" >&2
    exit 1
  fi
  stream_with_python
}

INGEST_ARGS+=(--channel "$CHANNEL")

if [ "$INPUT_FILE" = "-" ]; then
  run_stream | "$MEM_BIN" ${GLOBAL_ARGS[@]+"${GLOBAL_ARGS[@]}"} ingest ${INGEST_ARGS[@]+"${INGEST_ARGS[@]}"}
else
  run_stream < "$INPUT_FILE" | "$MEM_BIN" ${GLOBAL_ARGS[@]+"${GLOBAL_ARGS[@]}"} ingest ${INGEST_ARGS[@]+"${INGEST_ARGS[@]}"}
fi
