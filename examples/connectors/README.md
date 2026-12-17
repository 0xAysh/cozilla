# Cozilla Local Channel Connectors

Thin external connectors that pipe `CON-07` JSONL envelopes into `mem ingest` (never accessing SQLite directly).

## `jsonl-import.sh` (`CNN-02`)

Imports a JSONL file of `CON-07` envelopes or loose JSON objects idempotently using `jq` (or `python3` fallback). Records without `external_ref` receive `<channel>:<basename>:<sha256(raw_line)[:16]>`; re-running the same file ingests `0` new Events.

```bash
./examples/connectors/jsonl-import.sh --db /path/to/store.db --scope repo:demo --channel notes records.jsonl
./examples/connectors/jsonl-import.sh --mem /path/to/mem --scope user:local --json --file export.jsonl
```

Flags: `--file <path>` (or positional `<path>` / `-` for stdin), `--mem`, `--db`, `--scope`, `--channel`, `--parent`, `--author`, `--session`, `--workspace-root`, `--strict`, `--json`.

## `markdown-watcher.py` (`CNN-03`)

Python 3 stdlib-only scanner/watcher for Markdown folders and Obsidian vaults. Splits `*.md` files by `##` headings (preamble before the first `##` is keyed by the `#` title or filename stem) and ingests each section with `external_ref = <relpath>#<heading>@<sha256(body)[:12]>` and advisory `meta.anchor` (`markdown_section`).

```bash
./examples/connectors/markdown-watcher.py --root ~/notes --scope user:local --once
./examples/connectors/markdown-watcher.py --root ~/notes --scope user:local --watch --interval 5
```

Flags: `--root <dir>`, `--mem <path>` (default `mem`), `--db`, `--scope`, `--channel` (default `markdown`), `--parent`, `--author`, `--workspace-root`, `--json`, `--strict`, `--once` (default), `--watch`, `--interval <sec>`.
Skips hidden paths, `.obsidian/`, symlinks escaping `--root`, non-regular files, files `> 1 MiB`, and secret-like paths (`.env*`, `*.pem`, `*.key`, `*credentials*`, `secrets.*`).
