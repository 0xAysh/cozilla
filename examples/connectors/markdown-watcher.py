#!/usr/bin/env python3
"""Obsidian / Markdown folder connector for Cozilla (CNN-03, CON-07, CLI-04).

Python 3 standard library only. Never touches SQLite directly; shells out
exclusively to `mem ingest` with CON-07 JSONL envelopes on stdin.

For each eligible `*.md` file under `--root`, splits the document by `##`
headings (content before the first `##` forms a preamble section keyed by the
file's `#` title or filename stem) and emits one Event per section:
  - external_ref: <relpath>#<heading>@<sha256(section_body)[:12]>
  - kind:         "note"
  - title:        <heading>
  - entities:     <relpath>
  - meta.anchor:  {"verifier": "markdown_section",
                   "ref_json": {"path": "<relpath>", "heading": "## <heading>"}}

Guardrails:
  - Skips hidden directories/files (`.obsidian/`, `.git/`, `.env`, etc.)
  - Skips symlinks that escape `--root` (or are broken / cyclic)
  - Skips non-regular files and files > 1 MiB (1,048,576 bytes)
  - Skips secret-like paths (`.env*`, `*.pem`, `*.key`, `id_rsa*`, `*credentials*`, `secrets.*`)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

MAX_FILE_BYTES = 1_048_576  # 1 MiB (CON-13, ANC-02)
MAX_EXTREF_BYTES = 512      # EXTREF_MAX_BYTES in cz-core
MAX_TITLE_BYTES = 4_096     # TITLE_MAX_BYTES in cz-core
MAX_BODY_BYTES = 262_144    # BODY_MAX_BYTES in cz-core

H1_RE = re.compile(r"^#[ \t]+(.+?)(?:[ \t]+#+)?[ \t]*$")
H2_RE = re.compile(r"^##[ \t]+(.+?)(?:[ \t]+#+)?[ \t]*$")
FENCE_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})")


def truncate_utf8(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    cut = encoded[:max_bytes]
    while cut:
        try:
            return cut.decode("utf-8")
        except UnicodeDecodeError:
            cut = cut[:-1]
    return ""


def make_external_ref(relpath: str, heading: str, body_hash: str) -> str:
    candidate = f"{relpath}#{heading}@{body_hash}"
    if len(candidate.encode("utf-8")) <= MAX_EXTREF_BYTES:
        return candidate
    suffix = f"@{body_hash}"
    prefix = f"{relpath}#"
    budget = MAX_EXTREF_BYTES - len(prefix.encode("utf-8")) - len(suffix.encode("utf-8"))
    if budget > 0:
        return f"{prefix}{truncate_utf8(heading, budget)}{suffix}"
    rel_digest = hashlib.sha256(f"{relpath}#{heading}".encode("utf-8")).hexdigest()[:32]
    return f"md:{rel_digest}{suffix}"


def is_hidden_segment(name: str) -> bool:
    return name.startswith(".")


def is_secret_like_path(rel_posix: str) -> bool:
    norm = rel_posix.replace("\\", "/").lstrip("./").lower()
    if not norm:
        return True
    parts = norm.split("/")
    for part in parts:
        if part.startswith(".") or part == ".obsidian":
            return True
    basename = parts[-1]
    if (
        basename == ".env"
        or basename.startswith(".env.")
        or ".env." in basename
        or basename.endswith(".env")
        or basename in (".netrc", ".npmrc")
        or basename.startswith("id_rsa")
        or basename.startswith("id_ed25519")
        or basename.endswith((".pem", ".key", ".p12", ".pfx", ".pem.md", ".key.md"))
        or "credentials" in norm
        or basename in ("secret.md", "secrets.md")
        or basename.startswith("secrets.")
    ):
        return True
    if "secrets" in basename and basename.endswith((".json", ".yaml", ".yml")):
        return True
    return False


def is_within_root(root_real: str, candidate_real: str) -> bool:
    try:
        return os.path.commonpath([root_real, candidate_real]) == root_real
    except ValueError:
        return False


def walk_markdown_files(root_dir: str) -> List[Tuple[str, str, os.stat_result]]:
    """Return sorted list of (relpath_posix, full_path, stat_result) for eligible *.md files."""
    root_real = os.path.realpath(root_dir)
    results: List[Tuple[str, str, os.stat_result]] = []
    visited_dirs: Set[Tuple[int, int]] = set()

    try:
        root_st = os.stat(root_real)
    except OSError:
        return results
    visited_dirs.add((root_st.st_dev, root_st.st_ino))

    def _scan(cur_dir: str, rel_prefix: str) -> None:
        try:
            entries = sorted(os.scandir(cur_dir), key=lambda e: e.name)
        except OSError:
            return

        for entry in entries:
            name = entry.name
            if is_hidden_segment(name) or name == ".obsidian":
                continue

            full_path = os.path.join(cur_dir, name)
            rel_posix = f"{rel_prefix}/{name}" if rel_prefix else name

            if is_secret_like_path(rel_posix):
                continue

            # Resolve symlinks and reject any target escaping root_real.
            try:
                is_link = entry.is_symlink()
            except OSError:
                continue

            target_real = os.path.realpath(full_path)
            if not is_within_root(root_real, target_real):
                continue

            real_rel = os.path.relpath(target_real, root_real).replace(os.sep, "/")
            if real_rel != "." and is_secret_like_path(real_rel):
                continue

            try:
                st = os.stat(target_real)
            except OSError:
                continue

            if stat.S_ISDIR(st.st_mode):
                dir_key = (st.st_dev, st.st_ino)
                if dir_key in visited_dirs:
                    continue
                visited_dirs.add(dir_key)
                _scan(full_path, rel_posix)
                continue

            if not stat.S_ISREG(st.st_mode):
                continue

            if not name.lower().endswith(".md"):
                continue

            if st.st_size > MAX_FILE_BYTES:
                continue

            # Reject broken symlinks or symlinks to non-markdown secret targets already handled above.
            _ = is_link
            results.append((rel_posix, target_real, st))

    _scan(root_real, "")
    results.sort(key=lambda item: item[0])
    return results


def read_capped_text(path: str) -> Optional[str]:
    """Read a regular UTF-8 file up to MAX_FILE_BYTES; return None if too large, binary, or unreadable."""
    try:
        with open(path, "rb") as fh:
            data = fh.read(MAX_FILE_BYTES + 1)
    except OSError:
        return None
    if len(data) > MAX_FILE_BYTES:
        return None
    if b"\x00" in data:
        return None
    return data.decode("utf-8", errors="replace")


def split_markdown_sections(relpath: str, text: str) -> List[Tuple[str, str, str]]:
    """Split markdown text into (heading_title, anchor_heading, section_body) tuples.

    Content before the first `##` heading is the preamble section keyed by the
    document's `#` H1 title (or filename stem if no H1 is present). If the
    preamble contains only an H1 heading and no body prose while `##` sections
    exist, the empty H1-only preamble is omitted.
    """
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")

    preamble_lines: List[str] = []
    h2_sections: List[Tuple[str, List[str]]] = []
    current_h2: Optional[Tuple[str, List[str]]] = None

    fence_char: Optional[str] = None
    fence_len = 0

    for line in lines:
        fence_match = FENCE_RE.match(line)
        if fence_match:
            marker = fence_match.group(1)
            ch = marker[0]
            if fence_char is None:
                fence_char = ch
                fence_len = len(marker)
            elif ch == fence_char and len(marker) >= fence_len and line.strip() == marker:
                fence_char = None
                fence_len = 0

        if fence_char is None:
            h2_match = H2_RE.match(line)
            if h2_match:
                if current_h2 is not None:
                    h2_sections.append(current_h2)
                current_h2 = (h2_match.group(1).strip(), [])
                continue

        if current_h2 is None:
            preamble_lines.append(line)
        else:
            current_h2[1].append(line)

    if current_h2 is not None:
        h2_sections.append(current_h2)

    sections: List[Tuple[str, str, str]] = []

    # Process preamble (before first `##`).
    file_stem = Path(relpath).stem or Path(relpath).name
    h1_title: Optional[str] = None
    h1_idx: Optional[int] = None
    pre_fence_char: Optional[str] = None
    pre_fence_len = 0
    for idx, line in enumerate(preamble_lines):
        fm = FENCE_RE.match(line)
        if fm:
            marker = fm.group(1)
            ch = marker[0]
            if pre_fence_char is None:
                pre_fence_char = ch
                pre_fence_len = len(marker)
            elif ch == pre_fence_char and len(marker) >= pre_fence_len and line.strip() == marker:
                pre_fence_char = None
                pre_fence_len = 0
            continue
        if pre_fence_char is None:
            m1 = H1_RE.match(line)
            if m1:
                h1_title = m1.group(1).strip()
                h1_idx = idx
                break

    if h1_title is not None and h1_idx is not None:
        body_lines = preamble_lines[:h1_idx] + preamble_lines[h1_idx + 1 :]
        preamble_title = h1_title
        preamble_anchor = f"# {h1_title}"
    else:
        body_lines = preamble_lines
        preamble_title = file_stem
        preamble_anchor = f"## {file_stem}"

    preamble_body = "\n".join(body_lines).strip()
    raw_preamble = "\n".join(preamble_lines).strip()

    if preamble_body or (not h2_sections and raw_preamble):
        sections.append((preamble_title, preamble_anchor, preamble_body))

    for heading, sec_lines in h2_sections:
        sec_body = "\n".join(sec_lines).strip()
        sections.append((heading, f"## {heading}", sec_body))

    return sections


def build_envelopes(
    files: Sequence[Tuple[str, str, os.stat_result]],
) -> List[Dict[str, object]]:
    envelopes: List[Dict[str, object]] = []
    for relpath, full_path, st in files:
        text = read_capped_text(full_path)
        if text is None:
            continue
        event_time = max(0, int(st.st_mtime * 1000))
        for heading, anchor_heading, body in split_markdown_sections(relpath, text):
            body_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()[:12]
            ext_ref = make_external_ref(relpath, heading, body_hash)
            title = truncate_utf8(heading, MAX_TITLE_BYTES)
            bounded_body = truncate_utf8(body, MAX_BODY_BYTES)
            envelopes.append(
                {
                    "external_ref": ext_ref,
                    "kind": "note",
                    "title": title,
                    "body": bounded_body,
                    "entities": relpath,
                    "event_time": event_time,
                    "meta": {
                        "anchor": {
                            "verifier": "markdown_section",
                            "ref_json": {
                                "path": relpath,
                                "heading": anchor_heading,
                            },
                        }
                    },
                }
            )
    return envelopes


def build_mem_ingest_cmd(args: argparse.Namespace) -> List[str]:
    cmd: List[str] = [args.mem]
    if args.json:
        cmd.append("--json")
    if args.db:
        cmd.extend(["--db", args.db])
    if args.author:
        cmd.extend(["--author", args.author])
    if args.workspace_root:
        cmd.extend(["--workspace-root", args.workspace_root])
    cmd.append("ingest")
    if args.scope:
        cmd.extend(["--scope", args.scope])
    if args.channel:
        cmd.extend(["--channel", args.channel])
    if args.parent:
        cmd.extend(["--parent", args.parent])
    if args.strict:
        cmd.append("--strict")
    return cmd


def ingest_envelopes(
    args: argparse.Namespace, envelopes: Sequence[Dict[str, object]]
) -> int:
    cmd = build_mem_ingest_cmd(args)
    payload = "".join(
        json.dumps(env, separators=(",", ":"), ensure_ascii=False) + "\n"
        for env in envelopes
    )
    try:
        proc = subprocess.run(cmd, input=payload, text=True, check=False)
    except FileNotFoundError:
        print(f"error: mem binary not found: {args.mem}", file=sys.stderr)
        return 127
    except OSError as exc:
        print(f"error: failed executing {args.mem}: {exc}", file=sys.stderr)
        return 1
    return proc.returncode


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="markdown-watcher.py",
        description="Watch or scan a Markdown / Obsidian folder and ingest sections via `mem ingest`.",
    )
    parser.add_argument(
        "root_positional",
        nargs="?",
        help="Markdown folder to scan (alternative to --root)",
    )
    parser.add_argument(
        "--root",
        dest="root",
        help="Markdown folder / Obsidian vault root directory",
    )
    parser.add_argument(
        "--mem",
        default=os.environ.get("MEM_BIN", "mem"),
        help="Path to `mem` binary (default: $MEM_BIN or `mem` on PATH)",
    )
    parser.add_argument("--db", help="SQLite store path (passed to `mem --db`)")
    parser.add_argument("--scope", help="Target Scope ID (passed to `mem ingest --scope`)")
    parser.add_argument(
        "--channel",
        default="markdown",
        help="Channel name (default: markdown; passed to `mem ingest --channel`)",
    )
    parser.add_argument("--parent", help="Parent Scope ID (passed to `mem ingest --parent`)")
    parser.add_argument("--author", help="Author ID (passed to `mem --author`)")
    parser.add_argument(
        "--workspace-root",
        help="Workspace root (passed to `mem --workspace-root`)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON summary (`mem --json`)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail fast on first invalid line (`mem ingest --strict`)",
    )

    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--once",
        action="store_true",
        help="Scan once and exit (default)",
    )
    mode.add_argument(
        "--watch",
        action="store_true",
        help="Poll file mtimes continuously and ingest changed files",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=5.0,
        help="Polling interval in seconds for --watch mode (default: 5.0)",
    )

    args = parser.parse_args(argv)
    if args.root and args.root_positional:
        parser.error("specify root via --root or positional argument, not both")
    args.root = args.root or args.root_positional
    if not args.root:
        parser.error("--root <dir> is required")
    if not os.path.isdir(args.root):
        parser.error(f"root directory does not exist or is not a directory: {args.root}")
    if args.interval <= 0:
        parser.error("--interval must be > 0")
    return args


def run_once(args: argparse.Namespace) -> int:
    files = walk_markdown_files(args.root)
    envelopes = build_envelopes(files)
    return ingest_envelopes(args, envelopes)


def run_watch(args: argparse.Namespace) -> int:
    stop_requested = False

    def _handle_stop(_signum: int, _frame: object) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGTERM, _handle_stop)
    signal.signal(signal.SIGINT, _handle_stop)

    seen_state: Dict[str, Tuple[int, int]] = {}
    first_pass = True

    while not stop_requested:
        files = walk_markdown_files(args.root)
        current_paths = {rel for rel, _, _ in files}
        for gone in list(seen_state.keys()):
            if gone not in current_paths:
                del seen_state[gone]

        changed = [
            (rel, full, st)
            for rel, full, st in files
            if seen_state.get(rel) != (st.st_mtime_ns, st.st_size)
        ]

        if changed or first_pass:
            envelopes = build_envelopes(changed)
            if envelopes or first_pass:
                rc = ingest_envelopes(args, envelopes)
                if rc == 0:
                    for rel, _, st in changed:
                        seen_state[rel] = (st.st_mtime_ns, st.st_size)
                else:
                    print(
                        f"warning: mem ingest exited with status {rc}; will retry changed files",
                        file=sys.stderr,
                    )
            else:
                for rel, _, st in changed:
                    seen_state[rel] = (st.st_mtime_ns, st.st_size)
            first_pass = False

        if stop_requested:
            break
        # Sleep in short slices so SIGTERM/SIGINT exits promptly.
        deadline = time.monotonic() + args.interval
        while not stop_requested:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(0.25, remaining))

    return 0


def main(argv: Sequence[str]) -> int:
    args = parse_args(argv)
    if args.watch:
        return run_watch(args)
    return run_once(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
