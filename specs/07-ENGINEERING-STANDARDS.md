# 07 — Engineering Standards (6 Active Pillars)

Non-negotiable engineering walls enforced continuously across the workspace via Rust types, `clippy.toml`, `Makefile check-boundary`, `ast-grep`, and hermetic CI.

---

## Pillar 1 — Codebase Shape & Physical Crate Seams (`ENG-01`)

```text
cozilla/
├── Cargo.toml                 # Workspace root + shared lints table
├── clippy.toml                # Disallowed OS clock/FS/RNG/env methods in cz-core & cz-coding
├── Makefile                   # check-fast, check-deep, check-release, check-boundary
├── ast-grep/rules/            # Structural invariant enforcement rules
├── examples/                  # Harness hooks + thin channel connectors (Obsidian, Slack, Discord, GitHub, JSONL)
└── crates/
    ├── cz-core/               # Layer 1: Embedded Memory Kernel (ALL rusqlite lives ONLY here; zero net/async/LLM/vectors)
    ├── cz-coding/             # Layer 2: Coding Vertical (depends ONLY on cz-core; ZERO rusqlite, ZERO HumanApproval in prod)
    ├── cz-mcp/                # Layer 3: 7-tool Coding MCP adapter (depends on cz-core + cz-coding; ZERO HumanApproval)
    ├── cz-cli/                # Layer 3: `mem` binary (`mem init`, auto-binding, hooks, catchup, query, curate, inbox, replay, mcp)
    ├── cz-embed/              # Layer 3 optional M3+M4b sidecar (depends on cz-core only): 8K vector index + local cross-encoder reranker (`change_log` → RRF/rerank); owns `vectors*.db` via rusqlite
    ├── cz-daemon/             # M5a sidecar: `memd` UDS + token-HTTP + Streamable HTTP MCP (`/v1/mcp`) + warm cache/idle trigger
    ├── cz-sync/               # Optional M5b sidecar: AEAD-encrypted `replica_id` delta sync
    └── cz-testkit/            # Dev/test harness: SimClock, SimWorkspaceFs, SimEntropy, ReferenceOracle, parity, DST, evals
```

- **Forbidden Reverse Dependencies (enforced by `make check-boundary` using `cargo tree --depth 1`)**:
  - `cz-core` MUST NOT depend on `cz-coding`, `cz-mcp`, `cz-cli`, `cz-embed`, `cz-daemon`, `cz-sync`, any async/HTTP runtime (`tokio`, `hyper`, `axum`, `reqwest`), any embedding/ML runtime, or any external channel SDK.
  - `cz-coding` MUST depend ONLY on `cz-core` (plus pure value/crypto crates `serde`, `serde_json`, `sha2`) — zero `rusqlite`, zero async/network crates, zero direct OS clock/FS/RNG calls (all time/FS/entropy reads flow through `kernel.clock()`, `kernel.fs()`, `kernel.entropy()`).
  - `cz-mcp` MUST NOT depend (normal edges, transitively) on `cz-embed`, `ureq`, or any HTTP/ML crate (`make check-boundary` runs `cargo tree -p cz-mcp -e normal`); optional semantic hints are injected by the launch adapter through `cz_mcp::SemanticCandidates`.
  - `cz-embed` depends on `cz-core` only among workspace crates.
  - Only `cz-core` may import `rusqlite` directly (except `cz-embed`'s own isolated local sidecar vector files `$MEM_HOME/vectors.db` / `vectors-<hash12>.db`, which NEVER opens `store.db` directly and reads Cozilla data strictly through `cz_core::Kernel`).
  - `cz-mcp`, `cz-coding/src` (non-test), `cz-daemon`, and `cz-sync` MUST NEVER reference or construct `HumanApproval` (enforced by `Makefile` + `ast-grep/rules/forbid-human-approval-*.yml`).
  - `cz-core/src` MUST contain zero coding-vertical formatting markers (`<mem-recall>`, `L0 TOC`, `anti_pattern`, enforced by `make check-boundary`).
- **Modularity & Zero Dead Code**:
  - Keep `cz-core/src/types/` partitioned by concern (`ids`, `context`, `config`, `records`, `ops`, `reads`, `recall`, `trace`); avoid monolithic files (`> 1,000 LOC` triggers splitting review).
  - Zero compatibility shims, zero dead code (`dead_code = "deny"`), zero `#[allow(dead_code)]` on unused APIs.

---

## Pillar 2 — Static Analysis & Seam Enforcement (`ENG-02`)

- **Workspace Rustc & Clippy Lints (`Cargo.toml`)**:
  - `unsafe_code = "forbid"` across the entire workspace (zero exceptions; `rusqlite` exposes all required sandbox/WAL primitives safely).
  - `dead_code = "deny"`, `unused_imports = "deny"`, `unused_must_use = "deny"`, `unreachable_pub = "warn"`.
  - `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, `clippy::panic = "deny"` in non-test library code (`#[cfg(not(test))]`).
- **`clippy.toml` Seam Walls (`cz-core` & `cz-coding`)**:
  - Outside `cz-core/src/os_adapters.rs` (`OsClock`, `OsWorkspaceFs`, `OsEntropy`), forbid `SystemTime::now`, `Instant::now`, `std::fs::*`, `std::process::Command::new`, `std::net::*`, `std::env::var*`, `std::thread::sleep`, `ulid::Ulid::new`, `ulid::Generator::generate`, `uuid::Uuid::new_v4`, `rand::thread_rng`, `rand::rng`, `getrandom::*`.
- **Format, Lint & Boundary Gate**: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `make check-boundary`, and `ast-grep scan --error` MUST all pass with zero warnings.

---

## Pillar 3 — Interface-First Testing Pyramid (`ENG-03`)

1. **Integration & E2E Tests (Primary)**: Test directly through `Kernel<C, F, E>`, `CodingHarness`, real SQLite WAL files, real `mem mcp` stdio pipes, real `mem` CLI invocations, and real `memd` UDS/HTTP listeners. Avoid brittle unit tests mocking internal helpers.
2. **Differential Model Testing (`ReferenceOracle`, `VER-01`)**: Pure in-memory `BTreeMap`/`BTreeSet` oracle checked step-by-step against SQLite across random `proptest` sequences (`>= 256` cases × `40..120` ops).
3. **Property-Based & Fuzz Testing (`VER-02`)**: `proptest` invariants (`P1`–`P7`) + `cargo-fuzz` (`fuzz_ingest_jsonl` and `fuzz_memory_query` in `M5b`).
4. **Golden Snapshots (`insta`, `VER-05`)**: Byte-exact snapshots across 9 canonical fixtures + `pv2a_parity_golden.json`.
5. **Mutation Testing (`cargo-mutants`, `VER-06`)**: `>= 85%` caught ratio on security and ranking hotspots with `0` surviving security mutants.

---

## Pillar 4 — Runtime Verification, DST & Feature Flags (`ENG-04`)

- **Always-On Fail-Closed Invariants (`verify_invariant!`)**:
  Never compiled out in `--release`; returns `Err(KernelError::InvariantViolation)` (`ERR_INTERNAL_INVARIANT`) instead of panicking in release builds (panics under `cfg(test)`/DST so tests fail loudly):
  1. `Zone 1` `L0 TOC` `token_count <= 800`; `Resume Packet` `<= 650`; `Gate` card `<= 250` (`<= 400` with alerts).
  2. Zero `tainted`, `quarantined`, `retired`, or `tombstoned` IDs emitted by `search`, `run_gate`, `resume`, `compile_zone1`, or `slice_events` (including after `SRC-05` hybrid fusion!).
  3. `lamport_ts` strictly increases on every persisted `Event`.
  4. `session_state.tainted` never transitions `1 -> 0` outside `clear_session_taint(HumanApproval)`.
  5. *(`M4a` `VS-06`)* `memory_query` `rows <= 50 && byte_count <= 16_384` and zero `<nonce>` bytes in error strings.
  6. *(`M4c` `CUR-04`)* Idle Curator never exceeds configured session/24h dollar or token caps and never mutates L2 `events`.
- **Deterministic Simulation Testing (DST, `VER-03`)**:
  Single-threaded seeded scheduler (`SIM_SEED=<u64>`) over `SimClock`, `SimWorkspaceFs`, `SimEntropy` proving exact byte-identical reproducibility. Multi-thread WAL contention is tested separately by `Fixture 6`.
- **Typed Feature Flags (`KernelFeatures`)**: Opt-in capabilities (`idle_curator_enabled`, `sync_enabled`) default to `false` until explicitly enabled by the operator. Hybrid embedding recall is NOT a `KernelFeatures` flag: its opt-in lives at the process edge (`MEM_EMBED_BACKEND`, default `off`, read by `cz-cli`), so `KernelFeatures` stays domain-neutral.

---

## Pillar 5 — Agent-Ergonomic Hermetic CI Tiers (`ENG-05`)

All `cz-core`, `cz-coding`, `cz-mcp`, `cz-cli`, `cz-embed`, `cz-daemon`, `cz-sync`, and `cz-testkit` tests run 100% offline (`cz-embed`'s Ollama/reranker and `cz-daemon`'s HTTP tests use in-test loopback servers) with `--locked` (and `--offline` whenever `vendor/` is present).

| Tier | Warm Target | Exact Commands | When Run |
| :--- | :--- | :--- | :--- |
| **Fast (`make check-fast`)** | `< 30 s` | `cargo fmt --all -- --check` && `cargo clippy --workspace --all-targets --locked [--offline] -- -D warnings` && `cargo test --workspace --lib --tests --locked [--offline] -- --skip slow_` && `make check-boundary` | Every edit & PR CI |
| **Deep (`make check-deep`)** | `< 3 min` | `check-fast` && `PROPTEST_CASES=256 cargo test --workspace --all-targets --locked [--offline]` (includes DST, red-team, `slow_50_writers_wal`) | End of `M5a` / `M5b` |
| **Release (`make check-release`)** | `< 15 min` | `check-deep` && `cargo build --release --workspace --locked [--offline]` (+ `cargo mutants` & 6-arm evals in `M5b`) | Release gate |

---

## Pillar 6 — Minimal Agent Judgment (`ENG-06`)

- Keep [AGENTS.md](../AGENTS.md) short and pointer-driven.
- Whenever an architectural rule can be enforced by a Rust newtype, `clippy.toml`, `Makefile check-boundary`, `ast-grep`, or an integration test, enforce it mechanically instead of repeating prose.
