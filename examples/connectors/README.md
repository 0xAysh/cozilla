# Cozilla Local Channel Connectors

Thin external connectors that pipe `CON-07` JSONL envelopes into `mem ingest` (never accessing SQLite directly).

## `jsonl-import.sh` (`CNN-02`)

Imports a JSONL file of strict `CON-07` envelopes idempotently using `python3` (stdlib only). The only edit is filling a missing/empty `external_ref` with `<channel>:<basename>:<sha256(raw_line)[:16]>`; every other field passes through untouched, so `mem ingest` rejects unknown or misspelled fields with `ERR_INVALID_INPUT` and lists them in the report's `errors` (nothing is silently rewritten or moved into `meta`). The effective channel (`--channel`, default `jsonl`, or the record's own `channel`) is both the `external_ref` prefix and the channel `mem ingest` stores the Event under. Re-running the same file ingests `0` new Events.

```bash
./examples/connectors/jsonl-import.sh --db /path/to/store.db --scope repo:demo --channel notes records.jsonl
./examples/connectors/jsonl-import.sh --mem /path/to/mem --scope user:local --json --file export.jsonl
```

Flags: `--file <path>` (or positional `<path>` / `-` for stdin), `--mem`, `--db`, `--scope`, `--channel`, `--parent`, `--author`, `--session`, `--workspace-root`, `--strict`, `--json`.

## `markdown-watcher.py` (`CNN-03`)

Python 3 stdlib-only scanner/watcher for Markdown folders and Obsidian vaults. Splits `*.md` files by `##` headings (preamble before the first `##` is keyed by the `#` title or filename stem; a preamble without a `#` heading carries no `meta.anchor`, since there is no line to anchor) and ingests each section as an **Event** with `external_ref = <relpath>#<heading>@<sha256(body)[:12]>`.

Each Event carries an *advisory* `markdown_section` anchor in `meta.anchor` (`{"verifier": "markdown_section", "ref_json": {"path": "<relpath>", "heading": "<exact heading line>"}}`). `ref_json.heading` is the original heading line as written (trimmed of surrounding whitespace only, e.g. `##   Rules ##`), matching the verifier's exact trimmed-line comparison. Verifiable Anchors exist only on curated Items in M2, so the connector does not create them; promote one with `mem save --anchor '<that meta.anchor JSON>'`.

Nothing is ingested lossily: a section whose body exceeds 256 KiB (or whose heading exceeds 4 KiB) is skipped with a stderr warning and counted as `skipped_oversized` in the run summary, and files that are not valid UTF-8 are skipped. The watcher runs `mem ingest --json`; in `--watch` mode a file whose sections were reported in `errors` is not marked seen and is retried on the next poll.

```bash
./examples/connectors/markdown-watcher.py --root ~/notes --scope user:local --once
./examples/connectors/markdown-watcher.py --root ~/notes --scope user:local --watch --interval 5
```

Flags: `--root <dir>`, `--mem <path>` (default `mem`), `--db`, `--scope`, `--channel` (default `markdown`), `--parent`, `--author`, `--workspace-root`, `--json`, `--strict`, `--once` (default), `--watch`, `--interval <sec>`.
Skips hidden paths (any dot-segment, so `.env`, `notes/.env.local`, `./.env`), `.obsidian/`, symlinks escaping `--root`, non-regular files, files `> 1 MiB`, and secret-like paths (`.env*`, `*.pem`, `*.key`, `*credentials*`, `secrets.*`).
