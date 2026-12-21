# 03 — Ingest Pipeline, Sanitization, Provenance, and Taint Wall

Normative contracts live in [01-CONTRACTS.md](01-CONTRACTS.md) (`CON-04`, `CON-07`, `CON-08`, `CON-13`). This spec defines the single-entry `IngestPipeline`, deterministic redaction, echo-loop stripping, code-identifier tokenization, channel & tool `Trust Tier` policies, monotonic `Session Taint`, and `Item` governance.

---

## 1. The Single-Entry Ingest Pipeline (`ING-01`..`ING-06`)

Every `IngestRequest` enters `cz-core` exclusively through `IngestPipeline::validate()` producing a private `ValidatedEnvelope`. Zero LLM calls, zero embeddings, zero bypass paths.

1. **`ING-01` (Structural Validation & Privilege Rejection)**:
   - Validate `scope`, `channel`, `author`, `kind` (default `"turn"`), `event_time >= 0`, `title <= 4 KiB`, `body <= 256 KiB`, `raw <= 1 MiB`, and `meta` JSON nesting `<= 127` levels (`CON-13`).
   - Reject any caller-supplied `trust_tier` key with `ERR_PRIVILEGE_VIOLATION` (`INV-04`, `RT-15`); reject any other unknown field with `ERR_INVALID_INPUT`.
   - When the transport binds `RequestContext.session_id`, reject a differing envelope `session_id` with `ERR_PRIVILEGE_VIOLATION`.
   - Reject empty payloads (`title`, `body`, `raw` all blank) with `ERR_INVALID_INPUT`.
2. **`ING-02` (Configurable Echo-Loop Stripping — Before Indexing & Redaction)**:
   - Strip blocks matching `KernelConfig.echo_markers` (supplied by `cz-coding`: `<mem-recall>`, `<cozilla-recall>`, `<memkernel-recall>`, `<debrief-recall>`, `<!-- MEM L0 TOC ... <!-- /MEM L0 TOC -->`, `<!-- MEMKERNEL L0 TOC ... -->`; max 32 compiled once at `Kernel::open`) across `title`, `body`, `raw`, and string leaves of `meta_json`.
   - If stripping leaves `title`, `body`, and `raw` all whitespace-empty, return `IngestReceipt { skipped_echo_only: true, event_id: None, ... }` without inserting a row (`P1`).
3. **`ING-03` (Secret Redaction & `raw` Truncation)**:
   - Redact deterministically across `entities`, `title`, `body`, `raw`, string leaves of `meta_json`, AND free-text `HumanApproval` / `Session Taint` / `Quarantine` / `Tombstone` reasons BEFORE persisting (`P2`):
     - PEM private keys (`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`) → `[REDACTED:PRIVATE_KEY]`
     - Provider keys & tokens (`sk-[A-Za-z0-9_-]{20,}`, `sk-ant-[A-Za-z0-9_-]{20,}`, `(sk|rk)_(live|test)_[A-Za-z0-9]{16,}`, `gh[pousr]_[A-Za-z0-9]{36}`, `github_pat_[A-Za-z0-9_]{22,}`, `glpat-[A-Za-z0-9_-]{20,}`, `npm_[A-Za-z0-9]{36}`, `AKIA[0-9A-Z]{16}`, `xox[abeprs]-[A-Za-z0-9-]{10,}`, `AIza[0-9A-Za-z_-]{35}`, JWT `eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`) → `[REDACTED:TOKEN]`
     - Auth headers (`(?i)(authorization\s*[:=]\s*(bearer|basic)\s+)[^\s"']+`) → `$1[REDACTED:AUTH]`
     - Line-start `UPPER_SNAKE` env secrets (`(?m)^(\s*(?:export\s+)?[A-Z][A-Z0-9_]*(?:SECRET|TOKEN|API_KEY|APIKEY|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*\s*[:=]\s*)(?:"[^"\n]{8,}"|'[^'\n]{8,}'|[^\s"'#]{8,})`) → `${1}[REDACTED:SECRET]`
     - Quoted config values (`>= 16` non-space chars): `(?i)(["']?\b[\w.-]*(?:secret|token|api_?key|password|passwd|private_?key|access_?key)[\w.-]*["']?\s*[:=]\s*)(?:"[^"\s]{16,}"|'[^'\s]{16,}')` → `${1}"[REDACTED:SECRET]"`
     - Embedded credential URLs (`(https?|postgres|postgresql|mysql|redis|mongodb)://[^/\s:@]+:[^/\s@]+@`) → `$1://[REDACTED:CRED]@`
   - Rules MUST preserve ordinary source code identifiers (`const accessToken = ...`, `refreshTokenStore.rotate(...)`, `bcrypt.hashSync(password, 10)`, `TOKEN_TTL_SECONDS = 3600`, `tokenType = "Bearer"`, verified by `P2b`).
   - If `raw` exceeds `65,536` bytes post-redaction, keep first `32,752` bytes + `"\n[...truncated by kernel...]\n"` (29 bytes) + last `32,752` bytes on UTF-8 char boundaries (`<= 65,536` bytes total).
4. **`ING-04` (Deterministic Code-Identifier Tokenization)**:
   - Extract identifier & path tokens from `entities`, `title`, and `body` ONLY (never noisy `raw`):
     - Preserve compound tokens (`src/auth/session.ts`, `verifySession`, `refresh_token_v2`), split on `/`, `\`, `.`, `:`, `-`, `_`, split `camelCase`/`PascalCase` boundaries (`JWTAuthError` → `JWT`, `Auth`, `Error`), never split letter↔digit (`v2`, `sha256`).
     - Deduplicate case-insensitively preserving first-seen order, drop 1-char non-digits, cap appended tokens at `256`. Pinned by `>= 30` golden cases in `cz-core/tests/tokenizer_vectors.rs`.
5. **`ING-05` (Idempotent `external_ref` Dedup & Tombstone Immunity)**:
   - Inside `BEGIN IMMEDIATE`, check `(scope_id, external_ref)`. On hit: never insert or update; return `{ event_id: Some(existing), deduplicated: true, tombstoned, content_mismatch }` (`content_mismatch = true` when sanitized incoming `title`/`body`/`raw` differ, alerting connectors whose editable sources forgot a revision hash).
   - `ingest_session_event(req, previous_ref)`: requires a bound Session and canonical `external_ref` (`<= 512` bytes); canonical hit from another Session/Channel/kind fails with `ERR_CONFLICT`; only on canonical miss may `previous_ref` match the same Scope/Session/Channel/kind (including tombstoned rows).
   - `root_id`: caller-supplied, else `external_ref`, else generated `EventId`.
6. **`ING-06` (Channel Trust, Contagious Session Taint, Resource Indexing & `change_log`)**:
   - Derive `trust_tier` via `ChannelTrustPolicy` (`TNT-01`).
   - If `session_id` is `Some(sid)` and derived tier is `Tainted`, mark `session_state(sid).tainted = 1` atomically in the same transaction.
   - **Taint is contagious to Events**: If `session_state(sid).tainted == 1` (prior or newly flipped), store the Event as `trust_tier = 'tainted'` regardless of channel (`RT-23`).
   - Atomically in the same `BEGIN IMMEDIATE` transaction: insert `events` with monotonic `lamport_ts` (`STO-03`), index valid `meta.resources[]` into `event_resources` (`WCH-02`, `RT-38`), append a `change_log` `upsert` entry (`M3`, `STO-10`), and (`M4b`, skipping tainted Events) insert up to `16` deterministic entity-mention rows (`rel = 'mentions'`, `dst_id = entity:<norm>`) into `links` (`STO-12`, `SRC-08a`).

---

## 2. Channel Trust Policy, Tool Taint Policy & Monotonic `Session Taint` (`TNT-01`, `TNT-02`, `TNT-08`)

### Default `ChannelTrustPolicy` (`TNT-01`)

| Channel Class | Derived `TrustTier` | Default Channels |
| :--- | :--- | :--- |
| Local human / verified harness | `trusted` | `cli` (TTY only), `human`, `local-git`, `local-test`, `claude-code`, `codex`, `t3-code`, `gemini-cli`, `cursor`, `obsidian` |
| Unverified inference / MCP / curator | `provisional` | `cli-unattended`, `mcp-tool`, `agent-inferred`, `subagent`, `curator`, `notes-import`, unknown channels |
| External untrusted content (ASI06 surface) | `tainted` | `web`, `http-fetch`, `external-readme`, `github-issue`, `github-pr`, `email`, `telegram`, `slack`, `discord`, `untrusted-tool`, `third-party-doc`, any `untrusted:*` or `ext:*` |

- `KernelConfig.trusted_authors: Map<ChannelName, Set<AuthorId>>` MAY lift the operator's own author ID on messaging/PR channels (`slack`, `discord`, `telegram`, `github-pr`) from `tainted` to `provisional` (never directly to `trusted`).
- **Transport binding ([ADR-0008](../docs/adr/0008-transport-bound-identity-and-approval.md))**: CLI grants `channel = "cli"` ONLY on a controlling TTY (otherwise downgrades to `cli-unattended` / `provisional`); MCP always fixes `channel = "mcp-tool"` (`provisional`); `memd` HTTP enforces each bearer token's `(allowed_channels, allowed_scopes)` from `$MEM_HOME/connectors.toml`.

### Monotonic `Session Taint` (`TNT-02`)

```text
[Absent] --(clean op)--> [Clean (tainted=0)]
                              | untrusted ingest OR untrusted tool (TNT-08) OR mark_session_tainted()
                              v
                        [Tainted (tainted=1)]  <--+ (never auto-clears; immune to GC, RT-27)
                              | clear_session_taint(HumanApproval) ONLY
                              v
                        [Clean (tainted=0)]  (does NOT retroactively un-taint prior rows!)
```

- Persisted in `session_state` so short-lived hooks and MCP servers share the exact watermark across process restarts (`RT-16`).
- Operators inspect tainted items via `mem inbox --include-tainted` (CLI only, behind `CLI-02` TTY challenge).

### Default-Taint `ToolTaintPolicy` (`TNT-08`)

Implemented in tested Rust (`KernelConfig.tool_taint_policy`, invoked by `mem hook post-tool-use`) — NEVER in shell scripts:
- **Fail-closed allowlist**: any tool call taints the session UNLESS allowlisted:
  - Local file reads/edits strictly **inside `workspace_root`** (excluding `node_modules/`, `vendor/`, `.venv/`, `target/`, and unverifiable paths).
  - Read-only local Git (`git status`, `git diff`, `git log`, `git show`), operator-configured local build/test runners, and Cozilla's own `memory_*` tools.
- Always taints: web fetch/search, third-party GitHub issues/PRs, stranger Slack/Discord/Telegram reads, non-allowlisted MCP tools, and shell commands pulling external content (`curl`, `wget`, `gh issue|pr view`, `git clone|fetch|pull`, `npm/pip/cargo` fetches).

---

## 3. Item Writes, Atomic Multi-Anchors, Approval & Quarantine (`TNT-03`..`TNT-07`)

### `save_item` Execution Rules (`TNT-03`..`TNT-06`)

1. **Sanitize & Bounds**: Strip echoes (`ING-02`), redact secrets (`ING-03`), reject empty `title`, enforce `CON-13` `source_ids` and `meta` nesting (`<= 127`) limits.
2. **Lineage Validation**: Cannot set both `supersedes_id` and `corrects_id`; target must exist (`ERR_NOT_FOUND`) with no cycle (`ERR_CYCLE_DETECTED`). If the new item's `trust_tier` cannot shadow `target` under `STO-08` (e.g., `provisional` superseding `trusted`), still save and set `receipt.shadowing_blocked = true`.
3. **`<2 ms` Near-Duplicate Pre-Check (`TNT-04`)**: Return up to 5 FTS5 matches from `scoped_items` in `SaveItemReceipt.similar_active` (excluding supplied `supersedes_id`/`corrects_id`).
4. **Trust, Taint & Blast-Radius Governance (`TNT-05`)**:
   - Session comes strictly from `req.ctx.session_id` (if `None`, apply `KernelConfig.unbound_session_policy`: default `Quarantine`, opt-in `Provisional`).
   - **Case A — Tainted Session (or Tainted Channel) without `HumanApproval`**: force `trust_tier = Tainted`, `status = Quarantined`, `pinned = 0`, `meta_json.quarantine_reason = "session_taint"`, `receipt.quarantined_by_taint = true` (non-blocking; enters `mem inbox`; invisible to all reads).
   - **Case B — High-Blast-Radius Write without `HumanApproval`**: `req.pinned == true` OR `scope.protected == 1` (any Item kind on a protected scope, including shared `learnings:global`, preventing unreviewed cross-repo leakage) → store `status = Quarantined`, `pinned = 0`, `trust_tier = Provisional`, `meta_json.pending_approval = true`, `meta_json.requested_pinned = req.pinned`, `receipt.requires_human_approval = true`. Ordinary unpinned saves on non-protected scopes require zero approval.
   - **Case C — Clean Permitted Write**: `HumanApproval` → `Trusted`, `Active`, `pinned = req.pinned`; otherwise channel-derived `trust_tier` (`Active`, `pinned = false`).
5. **Inline Visibility-Filtered `corrects_id` Discovery (`TNT-06`)**:
   - Query active items sharing `bad_id`'s `root_id`, listing `bad_id` in `relies_on` (or legacy `meta_json.derived_from`), or overlapping non-empty `source_ids` — strictly filtered through `scoped_items` bound to `req.ctx.binding` so `receipt.dependent_item_ids` NEVER discloses sibling-Scope IDs (`RT-28`).
6. **Atomic Multi-Anchor Persistence (`M2`, `RT-37`)**:
   - Validate all supplied `anchors` (`<= 16`, distinct `AnchorId` per row, allowing multiple spans/headings in one file) and insert the `Item` + all its `anchors` rows + `change_log` entry (`M3`) in ONE `BEGIN IMMEDIATE` transaction. Any anchor validation or insert failure rolls back the entire save.
   - If the `Item` enters `Quarantined`, its `anchors` are stored with it and become eligible only when `approve_item` promotes the item atomically.

### `list_quarantined`, `approve_item` & `quarantine_item` (`TNT-07`)

- **`list_quarantined`**: Returns quarantined items for `mem inbox` (CLI only; never MCP).
- **`approve_item(item_id, pin, approval: HumanApproval)`**: Sets `status = 'active'`, `trust_tier = 'trusted'`, `pinned = 1` if `pin || meta_json.requested_pinned`, clears quarantine metadata, appends an `item_approved` audit Event and `change_log` `upsert` (`M3`). Approval covers the Item and all of its stored `anchors` atomically (`RT-37`).
- **`quarantine_item(item_id, reason)`**: Rejects tombstoned targets (`ERR_NOT_FOUND`); ignores tombstoned items during cascade. Atomically:
  1. Target → `status = 'quarantined'`, `pinned = 0`, `meta_json.quarantine_reason`.
  2. Echo copies (`same root_id`, `id != target`) → `status = 'retired'`, `pinned = 0` (untombstoned retired copies do not shadow predecessors under `STO-08`).
  3. Relying dependents (transitive BFS depth `<= 8` over `relies_on`, excluding `supersedes_id = target`) → `status = 'quarantined'`, `pinned = 0`, `meta_json.quarantine_cause = target`.
  4. Evidence siblings (overlapping non-empty `source_ids`, not in step 3) → `meta_json.review_cause = target`, returned in `flagged_for_review` (NOT quarantined).
  5. **Supersession protection**: Items with `supersedes_id = target` (or downstream of them) are NEVER quarantined.
  6. Append `change_log` `quarantine`/`retire` entries (`M3`) so `cz-embed` removes their vectors immediately.
