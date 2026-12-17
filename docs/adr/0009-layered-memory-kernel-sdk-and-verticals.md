---
status: accepted (2026-12-11)
---

# Layered Memory Kernel SDK (`cz-core`) and Vertical Separation (`cz-coding`)

Following `VS-01`, `cz-core` grew to `~11.9k LOC` by combining two distinct layers in one crate: (a) a `~5.0k LOC` universal embedded SQLite WAL + FTS5 memory kernel, and (b) `~3.1k LOC` of opinionated coding-agent harness logic (`<mem-recall>` XML, `Zone 1` `L0 TOC` Markdown, `<50 ms` `Gate`, `Replay`, and Claude Code `session_turns`) plus a `2,675 LOC` monolithic `types.rs`. Meanwhile, builders implementing custom agent memory systems (state-managing agents, personal assistants, custom coding harnesses) lacked universal scoped working state, typed graph links, bi-temporal validity, pluggable retrieval/lifecycle seams, and a language-agnostic RPC embedding surface.

**Decision**: Adopt a three-layer architecture modeled on `pi-mono` (`pi-ai` → `pi-agent-core` → `pi-coding-agent`):

1. **Layer 1 — Universal Memory Kernel (`cz-core`, target `5.5–6.5k LOC`)**:
   - Retains one deep SQLite WAL + FTS5 module behind `Kernel<C, F, E>` + an ergonomic `ScopeHandle` Rust SDK (`Kernel::open_local`).
   - Owns **8 universal Core tables** in schema `v4`: `scopes`, `events` (`+ events_fts`), `items` (`+ items_fts`, with bi-temporal `valid_from`/`valid_to`), `tombstones`, `state_slots` (CoW JSON KV with optimistic CAS & TTL), `links` (scoped typed directed edges with tombstone filtering), slim `session_state` (monotonic `tainted` watermark + generic CAS-guarded `meta_json`), and generic `traces`.
   - Exposes `RecallReranker` (hybrid retrieval/vector fusion seam) and post-commit `EventHook` (`MemoryEvent` lifecycle callbacks) without introducing write-time LLMs, network I/O, or coding-agent formatting into `cz-core`.
2. **Layer 2 — Headless Embedding Surface (`mem rpc` + Thin SDKs)**:
   - Exposes Layer 1 primitives over newline-delimited JSON-RPC 2.0 on stdio (`mem rpc`), preserving `ADR-0008` channel/scope security and compile-time `HumanApproval` isolation, wrapped by a zero-dependency TypeScript SDK (`sdk/ts/`) and runnable vertical recipes.
3. **Layer 3 — Flagship Coding-Agent Vertical (`cz-coding` + `cz-mcp` + `mem` CLI + hooks)**:
   - Extracts `Gate`, `Zone 1`/`Zone 2`, `Replay`, turn ledgers — and upcoming `VS-02` `Anchors`/`Resume` and `VS-04` `Claims`/`Watchlist` — into `crates/cz-coding/`.
   - `cz-coding` builds **100% on `cz-core`'s public SDK** with zero `rusqlite` dependency: Zone 1/turn/watchlist state lives in `session_state.meta_json` (CAS-guarded), `Anchors` and `Watchlist` resource edges live in `links`, and `anchor_cache` and `Claims` live in `state_slots` (native TTL + CAS).

## Product and sequencing amendment (2026-12-14, PRV-00)

**Build coding continuity on a reusable embedded Kernel.** The first user is a developer resuming an interrupted task in another agent. The product must help them take the right next action in the current checkout without repeating a failed approach. The Kernel owns the evidence and its visibility; the caller owns extraction, models and presentation. Keep `Kernel<C, F, E>` and SQLite exclusively in `cz-core`. The reason to extract `cz-coding` is to enforce that separation, not to prove SDK demand.

This amendment supersedes the original delivery order and storage assumptions below. The three layers are a target, not one release:

1. **PV2-A — internal Rust interface and parity.** Keep v3 storage private. Move coding policy only when typed Kernel operations preserve scoped reads, atomic writes, turn retries, erasure, Zone 1 stability and replay. No mandatory schema replacement or public protocol.
2. **VS-02 — explicit handoff first.** Compare a short evidence pointer and a verified Resume Packet against native resume, a local note and the best installed alternative. Prefer the simpler option on a tie. A manual Checkpoint helps but cannot be required. Keep automatic delivery, retrieval calibration and coordination separate.
3. **PV2-B — conditional external SDK.** Test a non-coding builder's existing persistence workflow from scoped write through restart, Correction, erasure and populated upgrade. Require two independent non-coding integrations to reuse the same interface without private SQL or a second correctness store before stabilizing it. Introduce a language adapter only for a demonstrated integration need. A successful coding trial does not meet this condition.

State Slots, Links, Bi-Temporal Validity and extension seams need individual use cases and tested contracts, not a bundled migration. Neither extraction nor the coding trial authorizes dropping populated tables. The [PRE review](../../specs/PRE-VS-02-REVIEW.md) still blocks execution; [09](../../specs/09-WORK-PACKETS.md) records the sequence. [Trial criteria](../pre-vs-02-market-research.md#two-experiments-one-product-decision) are hypotheses, not evidence of adoption or payment.

## Considered Options

- **Keep everything in one `cz-core` crate behind a Cargo feature flag**: rejected because Cargo features still encourage coding-vertical SQL queries and shared schema bloat inside `cz-core`, failing to dogfood whether `cz-core`'s public SDK is genuinely strong enough for third-party memory builders.
- **Abandon the coding-agent vertical and ship only a raw storage SDK**: rejected because our flagship coding-agent vertical (`Gate`, `Zone 1/2`, `Anchors`, `Resume`, `Claims`) is both a high-value product and the strictest real-world proving ground for `cz-core`'s SDK ergonomics and latency.

## Original target assumptions (subject to the amendment)

- `cz-core` stays lean (`5.5–6.5k LOC`), boring, and embeddable by any Rust, TypeScript, or Python memory builder.
- `store.sql` shrinks from 10 tables (5 core + 5 coding sidecars) to 8 universal Core tables; `VS-02` (`Anchors`, `Resume`) and `VS-04` (`Claims`, `Watchlist`) require zero schema migrations to `cz-core`.
- `cz-coding` must remain strictly deterministic by routing clock, filesystem, and entropy access through `kernel.clock()`, `kernel.fs()`, and `kernel.entropy()`.
- `ast-grep` and `make check-boundary` enforce zero `rusqlite` outside `cz-core` and zero `HumanApproval` in `cz-mcp` or `mem rpc`.
