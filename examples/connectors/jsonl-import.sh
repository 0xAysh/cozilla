#!/usr/bin/env bash
# Idempotent JSONL importer for Cozilla (CNN-02, CON-07, CLI-04).
#
# Never touches SQLite directly; pipes standard CON-07 JSONL envelopes to `mem ingest`.
#
# For every JSON object line lacking a non-empty `external_ref`, fills:
#   external_ref = <channel>:<file>:<line_sha>
# where:
#   - <channel>  is the record's own `channel`, else `--channel`, else "jsonl"
#   - <file>     is the input file's basename (`basename -- <path>`), or "stdin" for `-`
#   - <line_sha> is the first 16 lowercase hex chars of SHA-256 of the raw line (no CR/LF)
#
# Loose JSON objects with keys outside CON-07 are normalized losslessly:
#   - `text` / `content` / `message` -> `body` (when `body`, `title`, and `raw` are absent/empty)
#   - `subject` -> `title` (when `title` is absent/empty)
#   - remaining non-CON-07 keys -> `meta` (never stripping `trust_tier`, which `mem ingest` rejects)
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
  --channel <ch>           Channel name (passed to `mem ingest --channel`)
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
CHANNEL=""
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
      INGEST_ARGS+=(--channel "$2")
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

DEFAULT_REF_CHANNEL="${CHANNEL:-jsonl}"

stream_with_python() {
  local py_code
  py_code='
import hashlib
import json
import sys

default_ch = sys.argv[1]
file_id = sys.argv[2]
allowed = {
    "scope", "parent_scope", "channel", "event_time", "author", "body",
    "external_ref", "entities", "title", "raw", "kind", "root_id",
    "session_id", "meta",
}

def non_empty_str(val):
    return isinstance(val, str) and bool(val.strip())

for raw_in in sys.stdin:
    raw_line = raw_in.rstrip("\r\n")
    if not raw_line.strip():
        continue
    sha = hashlib.sha256(raw_line.encode("utf-8")).hexdigest()[:16]
    try:
        obj = json.loads(raw_line)
    except Exception:
        sys.stdout.write(raw_line + "\n")
        continue
    if not isinstance(obj, dict):
        sys.stdout.write(raw_line + "\n")
        continue

    ch = obj["channel"] if non_empty_str(obj.get("channel")) else default_ch
    ext = obj.get("external_ref")
    if ext is None or (isinstance(ext, str) and not ext.strip()):
        obj["external_ref"] = f"{ch}:{file_id}:{sha}"

    extras = [k for k in obj.keys() if k not in allowed and k != "trust_tier"]
    if extras:
        has_content = (
            non_empty_str(obj.get("body"))
            or non_empty_str(obj.get("title"))
            or non_empty_str(obj.get("raw"))
        )
        body_alias = None
        if not has_content:
            for alias in ("text", "content", "message"):
                if non_empty_str(obj.get(alias)):
                    body_alias = alias
                    obj["body"] = obj[alias]
                    break
        title_alias = None
        if not non_empty_str(obj.get("title")) and non_empty_str(obj.get("subject")):
            title_alias = "subject"
            obj["title"] = obj["subject"]
        if not has_content and body_alias is None and title_alias is None:
            obj["raw"] = raw_line

        if "meta" not in obj or obj["meta"] is None:
            obj["meta"] = {}
        if isinstance(obj["meta"], dict):
            for k in extras:
                if k == body_alias or k == title_alias:
                    continue
                if k not in obj["meta"]:
                    obj["meta"][k] = obj[k]
                del obj[k]
        if body_alias is not None and body_alias in obj:
            del obj[body_alias]
        if title_alias is not None and title_alias in obj:
            del obj[title_alias]

    sys.stdout.write(json.dumps(obj, separators=(",", ":"), ensure_ascii=False) + "\n")
'
  python3 -c "$py_code" "$DEFAULT_REF_CHANNEL" "$FILE_ID"
}

run_stream() {
  if ! command -v python3 >/dev/null 2>&1; then
    echo "error: jsonl-import.sh requires python3" >&2
    exit 1
  fi
  stream_with_python
}

if [ "$INPUT_FILE" = "-" ]; then
  run_stream | "$MEM_BIN" ${GLOBAL_ARGS[@]+"${GLOBAL_ARGS[@]}"} ingest ${INGEST_ARGS[@]+"${INGEST_ARGS[@]}"}
else
  run_stream < "$INPUT_FILE" | "$MEM_BIN" ${GLOBAL_ARGS[@]+"${GLOBAL_ARGS[@]}"} ingest ${INGEST_ARGS[@]+"${INGEST_ARGS[@]}"}
fi
