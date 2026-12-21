# Cozilla

Cozilla helps developers resume interrupted coding work across agents and worktrees. The embedded Memory Kernel is the foundation. This glossary covers both the current v4 implementation and the proposed architecture in [ADR-0009](docs/adr/0009-layered-memory-kernel-sdk-and-verticals.md). See the [roadmap](specs/09-WORK-PACKETS.md) for availability.

## Language

### Universal Core Memory Primitives (`cz-core`)

**Scope**:
A named isolation context arranged in a parent-child hierarchy (such as a user, personal space, repository, workstream, workflow run, or ephemeral subagent) that governs visibility and Copy-on-Write overrides across `Events`, `Items`, `State Slots`, and `Links`.
_Avoid_: Namespace, bucket, tenant, project, workspace (when referring to the hierarchy node)

**Scope Chain**:
The ordered set of `Scopes` visible to a single read operation, ranked by depth from most specific (depth 0) to broadest ancestor or secondary root.
_Avoid_: Visibility list, search path, context list

**Scope Binding**:
The widest `Scope Chain` a session may read and write, fixed by whoever launches the session rather than chosen by the agent; requests may only narrow it.
_Avoid_: Parent scopes, allowed scopes, ACL

**Event**:
An immutable, timestamped record of something that happened in a workspace, workflow, or channel, forming the lossless L2 ground-truth log (`$0` write-time LLM cost).
_Avoid_: Log entry, message, transcript row, episode

**Item**:
A curated, versioned unit of knowledge (such as a fact, rule, principle, anti-pattern, or checkpoint) derived above the `Event` log, living in L0 when pinned and L1 otherwise, with optional `Bi-Temporal Validity`.
_Avoid_: Memory, note, document, snippet, fact (when referring to the general record)

**L0 / L1 / L2**:
The three durable memory layers: L2 is the lossless `Event` log, L1 is every unpinned `Item`, and L0 is the pinned `Items` highlighted on every turn.
_Avoid_: Tier (reserved for `Trust Tier`), level, cache layer

**State Slot**:
A scoped, CoW-inherited JSON working-memory entry (`state_slots`) with monotonic optimistic-concurrency versioning (CAS `expected_version`), optional TTL, secret redaction, and `Trust Tier` taint isolation. Powers workflow state, advisory leases, caches, and agent working scratchpads.
_Avoid_: KV entry, cache key, scratch var, Redis key

**Link**:
A scoped, typed directed edge `(src_id, rel, dst_id, weight, meta)` connecting `Items`, `Events`, or external entity keys with CoW shadowing, taint isolation, and automatic `Tombstone` filtering.
_Avoid_: Relation row, foreign key, citation, graph node

**Bi-Temporal Validity**:
The optional `[valid_from, valid_to)` validity window on an `Item` (distinct from `updated_at` transaction time), filtered at read time via `as_of` so historical and current truths coexist without overwriting history.
_Avoid_: Expiry, TTL (reserved for `State Slots` and `Claims`), timestamp

**Pin**:
Promoting an `Item` into L0 so it appears in always-loaded invariants; always requires `Human Approval`.
_Avoid_: Sticky, favorite, star

**Supersession**:
Replacing an `Item` that was true in the past with a newer `Item` reflecting changed reality while preserving historical records and dependent `Items` intact.
_Avoid_: Overwrite, update, edit, correction

**Correction**:
Replacing an `Item` that was wrong when recorded, flagging dependent `Items` derived from it for review or quarantine.
_Avoid_: Supersession, patch, fix

**Quarantine**:
Holding an `Item` out of every agent read until a human approves it, because a tainted session wrote it, it requested privileges, or it relied on a corrected `Item`.
_Avoid_: Soft delete, hidden flag, pending

**Tombstone**:
A durable erasure marker that hides a forgotten `Event` or `Item` from all reads (and filters out any `Link` referencing it) and stops re-ingest of the same `external_ref` from resurrecting it.
_Avoid_: Soft delete, archive flag, purge (a `Tombstone` hides; `--purge` removes bytes)

**Recall Reranker**:
An optional, caller-supplied scoring seam (`RecallReranker`) invoked strictly after `SandboxedReadHandle` revalidation of FTS5, external vector (`cz-embed`), and 1-hop `scoped_links` candidates and `Origin Root` deduplication, and before final packing/MMR, enabling local cross-encoder reranking or utility salience without putting ML inside `cz-core`.
_Avoid_: Embedding plugin, RAG model, search filter

**Lifecycle Hook**:
A post-commit observer callback (`EventHook`) receiving `MemoryEvent` notifications strictly after the SQLite writer lock is released, enabling external vector indexers, Markdown projectors, or telemetry without write-time LLMs in `cz-core`.
_Avoid_: Trigger, webhook, middleware

**Vertical Pack**:
A domain-specific memory harness built strictly on top of `cz-core`'s public SDK (or `mem rpc`) with zero direct SQLite access—such as `cz-coding` (coding agents), a state-managing workflow agent, or a personal assistant.
_Avoid_: Plugin, microservice, extension backend

### Provenance and Security (`cz-core`)

**Channel**:
The named source an `Event`, `Item`, `State Slot`, or `Link` arrived through (such as `cli`, `sdk`, `rpc`, `mcp-tool`, `slack`, or `web`), and the input to its default `Trust Tier`.
_Avoid_: Source, connector, integration

**Author**:
One acting human or agent instance; parallel agents are distinct `Authors`, and a "peer" is always a different `Author`.
_Avoid_: User, owner, agent type

**Session**:
One continuous run of one agent in one harness, spanning many short-lived hook or RPC calls, to which monotonic `Session Taint` and generic per-session harness metadata attach.
_Avoid_: Conversation, thread, process

**Trust Tier**:
The kernel-assigned provenance rank of a record (`trusted`, `provisional`, or `tainted`), derived deterministically from channel policy and session state rather than caller assertions.
_Avoid_: Confidence, permission, safety level

**Origin Root**:
The identifier linking repeated copies or restatements of the same assertion back to its original source so repetition never inflates corroboration.
_Avoid_: Source ID, dedup key, parent event

**Session Taint**:
A durable watermark on a Session after it receives untrusted content. Subsequent Events are tainted and Items enter Quarantine until explicit Human Approval clears the watermark. Mutable State Slot and Link operations must refuse tainted writers. Clearing the watermark never promotes earlier records.
_Avoid_: Dirty flag, injection flag, warning state

**Human Approval**:
An explicit confirmation by the local human operator, required for high-blast-radius mutations: pinning into L0, writing rules to explicitly protected scopes, approving quarantined `Items`, clearing `Session Taint`, forgetting or purging records, pruning session state, or inspecting tainted rows.
_Avoid_: Consent, sign-off, admin override, `--yes`

**Sandbox**:
The read-only query environment (`SandboxedReadHandle`) that restricts reads and caller-supplied read-only SQL (`memory_query`, `M4a`) to scoped, non-tainted, non-tombstoned `TEMP VIEW`s under strict authorizer, time, and output limits.
_Avoid_: SQL filter, query validator, read mode

**Echo**:
Emitted recall text (`<mem-recall>` or `<!-- MEM L0 TOC -->`) that comes back through a transcript and is stripped at ingest so recall never corroborates itself.
_Avoid_: Duplicate, feedback loop, re-ingest

**Ingest Pipeline**:
The single entry path every `Event` passes through (validation, echo stripping, redaction, tokenization, trust assignment) before it is stored.
_Avoid_: Ingest gate, intake gate, 1-Gate

**Trace**:
A telemetry record of one kernel or vertical operation, later annotated with citation and `helped`/`hurt` feedback, used for observability and offline non-regression replay.
_Avoid_: Audit log, span, metric

### Flagship Coding-Agent Vertical (`cz-coding`)

**Checkpoint**:
An `Item` (`kind = "checkpoint"`) that records a `Scope`'s semantic working state (goal, ruled-out paths, next step), written only by an agent or human and used as the spine of a `Resume Packet`.
_Avoid_: Snapshot, save point, session summary

**L0 TOC**:
The compact, epoch-frozen Table of Contents of pinned invariants and memory-map signposts compiled by `cz-coding` for `Zone 1` to provide information scent without blowing token budgets.
_Avoid_: System prompt dump, memory block, summary file

**Zone 1**:
The prefix region of a prompt compiled by `cz-coding` that stays byte-identical across turns while the prompt KV cache is warm, refreshed only at cold-cache boundaries or on critical `Pin` invalidation.
_Avoid_: Static prompt, header, pinned context

**Zone 2**:
The dynamic tail region appended near the current turn for `Recall Cards`, `Resume Packets`, and collision alerts without invalidating the `Zone 1` KV cache.
_Avoid_: RAG injection, suffix, dynamic prompt

**Gate**:
The pre-turn decision step in `cz-coding` that evaluates candidate recalls, active `Claims`, and peer changes, emitting a compact `Zone 2` `Recall Card` only when confidence or collision rules clear their bar and staying silent otherwise.
_Avoid_: Auto-RAG, pre-fetch, router, ingest gate, verification gate (use `Ingest Pipeline` and verification commands)

**Recall Card**:
A compact `Zone 2` block emitted by the `Gate`, always marked with `<mem-recall>` so it is recognized as `Echo` if it is ever re-ingested.
_Avoid_: RAG chunk, snippet, injection, pointer card

**Resume Packet**:
A compact, live-verified working-state handoff compiled by `cz-coding` for a `Scope` so a fresh model or harness can continue work mid-stride without replaying raw transcripts.
_Avoid_: Bootstrap dump, session summary, transcript replay

**Anchor**:
An opt-in binding between an Item and a specific external reference, such as a code span or Markdown section. Each Anchor has an independent identity, even when several reference one file. Freshness is checked and cached per worktree.
_Avoid_: Citation, file link, mtime check

**Freshness**:
The verified per-worktree agreement between an `Anchor` and its ground truth: `current`, `drifted`, `missing`, or `unknown`.
_Avoid_: Staleness score, validity, age

**Claim**:
A short-lived advisory lease on the nearest permitted non-ephemeral Scope declaring that an Author is actively modifying a named resource, such as a file, symbol, task or port.
_Avoid_: Lock, mutex, reservation, assertion (a `Claim` is never a factual statement)

**Watchlist**:
The resources a Session has read or edited, paired with a causal cursor used to surface peer changes and detect repeated conflicting edits.
_Avoid_: Subscription, file watcher, feed

**Conflict Escalation**:
A `Zone 2` alert raised when two or more `Authors` keep alternating edits on one resource, telling the agents to stop and involve the human.
_Avoid_: Merge conflict, lock contention, collision (for the single-change peer alert)
