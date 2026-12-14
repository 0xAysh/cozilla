---
status: accepted
---

# Open-String Kinds and Sidecar Extension Tables Over Speculative Schema Columns

We keep the 5 core tables (`scopes`, `events`, `items`, `tombstones`, `traces`) minimal with open `TEXT` strings for `channel`, `events.kind`, `items.kind`, `anchors.verifier`, and `claims.resource` prefixes, and we place Day-1 optional capabilities (`anchors`, `claims`, `session_state`, `event_resources`) and all future extensions (`item_embeddings`, `links`, `macro_stats`, `scope_members`, sync relays) in independent sidecar tables joined by `item_id`, `scope_id`, or `event_id`. Pre-baking speculative columns or rigid SQL `CHECK` enums for future features freezes premature assumptions and forces destructive migrations, while open strings plus sidecar tables let new workflows snap on with zero edits to the core schema.

## Consequences

- Neutral wire names (`memory_*`, `POST /v1/ingest`, `<mem-recall>`, `mem`/`memd`) and a single centralized `BrandConfig` keep external protocols stable even if the repository or product is renamed later.
- Core validates structural invariants (non-empty bounded strings, valid UTF-8, valid JSON) while leaving domain taxonomy extensible.

## Amendment (2026-12-11)

- **Universal Core primitives graduate into schema `v4` ([ADR-0009](0009-layered-memory-kernel-sdk-and-verticals.md)).** Two general-purpose primitives—`state_slots` (scoped CoW JSON working memory with optimistic CAS and TTL) and `links` (scoped typed directed edges with automatic tombstone filtering)—graduate into the 8 universal Core tables alongside slim `session_state` (`meta_json` + `meta_version`) and `traces`. Coding-agent vertical features (`Anchors`, `anchor_cache`, `Claims`, `Watchlist` resource edges, and `TurnLedger`) are built in `cz-coding` directly on top of `links`, `state_slots`, and `session_state.meta_json` rather than dedicated coding-only SQLite tables, eliminating 5 single-vertical tables while giving every external vertical the exact same primitives.
