import ael
import ael.impl
import ael.ref

ael.Component("cz_core") {
    runtime = "embedded Rust crate"
    title = "Layer 1 memory kernel"
    statement = "The synchronous, app-blind Layer 1 design puts SQLite WAL and FTS5 behind Kernel<C, F, E>."
    description = "Cozilla uses this embedded Kernel to resume interrupted coding work across agents and worktrees. PV2-A moved the coding vertical into the separate cz-coding crate. The v3 store stays private to cz-core."
    forbids = [
        ael.Forbid(ref.component("cz_mcp")) { reason = "ENG-01 keeps stdio transport outside the Kernel." }
        ael.Forbid(ref.component("cz_cli")) { reason = "INV-05 excludes command parsing and operator interaction." }
        ael.Forbid(ref.component("cz_testkit")) { reason = "Simulation belongs in dev dependencies only." }
        ael.Forbid(ref.component("coding_vertical")) { per = [ref.decision("adr_0009")], reason = "ADR-0009 reserves Gate, Zone rendering and Replay for Layer 3." }
    ]
}

ael.Component("coding_vertical") {
    runtime = "Rust crate cz-coding"
    title = "Coding vertical crate"
    statement = "The cz-coding crate is Layer 3. It compiles Zone 1, emits Zone 2 Recall Cards and replays Gate decisions over the public Kernel interface."
    description = "CodingHarness binds one Kernel to a validated GatePolicy. zones.rs builds the L0 TOC. gate.rs scores candidates and emits the <mem-recall> Recall Card. replay.rs reuses the evaluator on stored Traces. policy.rs supplies coding kind bonuses and Echo markers as KernelConfig input. The crate never touches SQLite and routes time through Kernel::clock."
    uses = [
        ael.Use(ref.component("kernel")) { purpose = "Open the Kernel and use KernelError and runtime invariant checks.", via = [ref.interface("kernel_rust")] }
        ael.Use(ref.component("vocabulary")) { purpose = "Build typed scope chains, contexts and recall payloads." }
        ael.Use(ref.component("seams")) { purpose = "Measure Gate latency through the injected Clock." }
        ael.Use(ref.component("bounded_reads")) { purpose = "Read scoped Pins, Scope statistics and Trace citations." }
        ael.Use(ref.component("recall_seam")) { purpose = "Retrieve candidates, inspect warm Zone 1 and commit atomically." }
    ]
    forbids = [
        ael.Forbid(ref.component("rusqlite")) { per = [ref.constraint("sqlite_owner")], reason = "ADR-0009 requires the coding vertical to build on the public Kernel interface with zero rusqlite." }
        ael.Forbid(ref.component("cz_cli")) { reason = "The vertical is a library and must not depend on its launch adapters." }
        ael.Forbid(ref.component("cz_mcp")) { reason = "The vertical is a library and must not depend on transport adapters." }
    ]
    satisfies = [ref.requirement("scoped_recall")]
    implements = [ref.interface("recall_markup"), ref.interface("coding_harness")]
    consumes = [ref.interface("kernel_rust")]
}
impl.Bind(ref.component("coding_vertical")) {
    owns = [
        impl.glob("crates/cz-coding/src/**")
    ]
    code = [impl.symbol("CodingHarness"), impl.symbol("GatePolicyEvaluation")]
}

ael.Component("cz_mcp") {
    runtime = "Rust library served by mem mcp"
    title = "MCP stdio adapter"
    statement = "The JSON-RPC server dispatches three strict memory tools using the launch context and current Session."
    description = "The VS-01 surface excludes approval, raw SQL, Resume Packets, verification and Claims."
    uses = [
        ael.Use(ref.component("kernel")) { purpose = "Dispatch tools to the Kernel facade.", via = [ref.interface("kernel_rust")] }
        ael.Use(ref.component("vocabulary")) { purpose = "Build typed requests under RequestContext." }
        ael.Use(ref.component("seams")) { purpose = "Accept an injected Kernel for stdio." }
    ]
    forbids = [
        ael.Forbid(ref.component("rusqlite")) { per = [ref.constraint("sqlite_owner")], reason = "ENG-01 requires scoped Kernel operations for every tool." }
        ael.Forbid(ref.component("cz_cli")) { reason = "ADR-0008 keeps the CLI approval path unreachable from MCP." }
        ael.Forbid(ref.component("coding_vertical")) { reason = "MCP stays a thin Kernel adapter. Only the CLI hooks run the Gate, and PID Session reloads arrive through an injected resolver." }
    ]
    satisfies = [ref.requirement("scope_isolation"), ref.requirement("daily_saves")]
    implements = [ref.interface("mcp_stdio")]
    consumes = [ref.interface("kernel_rust")]
}
impl.Bind(ref.component("cz_mcp")) {
    owns = [
        impl.glob("crates/cz-mcp/**")
    ]
    code = [impl.symbol("McpServer")]
}

ael.Component("cz_cli") {
    runtime = "mem process"
    title = "Local mem binary"
    statement = "The mem binary binds launch identity and routes local commands, harness hooks and MCP stdio to the embedded Kernel and the coding harness."
    uses = [
        ael.Use(ref.component("coding_vertical")) { purpose = "Run the Gate, Zone 1 and Replay through CodingHarness and apply coding policy to KernelConfig.", via = [ref.interface("coding_harness")] }
        ael.Use(ref.component("kernel")) { purpose = "Open the Kernel and call typed operations.", via = [ref.interface("kernel_rust")] }
        ael.Use(ref.component("cz_mcp")) { purpose = "Serve mem mcp with an injected PID Session resolver." }
    ]
    forbids = [
        ael.Forbid(ref.component("rusqlite")) { per = [ref.constraint("sqlite_owner")], reason = "ENG-01 keeps transactions and Scope enforcement in cz-core." }
    ]
}
impl.Bind(ref.component("cz_cli")) {
    owns = [
        impl.glob("crates/cz-cli/**")
    ]
}

ael.Component("cz_testkit") {
    runtime = "Rust test support"
    title = "Simulation and reference model"
    statement = "SimClock, SimEntropy and SimWorkspaceFs drive deterministic inputs while ReferenceOracle independently models Scope visibility in memory."
    description = "The oracle compares logical visibility only. Physical erasure requires tests against real SQLite files."
    uses = [
        ael.Use(ref.component("kernel")) { purpose = "Reuse KernelError and public re-exports." }
        ael.Use(ref.component("vocabulary")) { purpose = "Model Scope and lineage with typed IDs." }
        ael.Use(ref.component("seams")) { purpose = "Implement all three simulation adapters." }
    ]
    forbids = [
        ael.Forbid(ref.component("rusqlite")) { per = [ref.constraint("sqlite_owner")], reason = "VER-01 requires an independent in-memory ReferenceOracle." }
    ]
}
impl.Bind(ref.component("cz_testkit")) {
    owns = [
        impl.glob("crates/cz-testkit/**")
    ]
    code = [
        impl.symbol("SimClock")
        impl.symbol("SimEntropy")
        impl.symbol("SimWorkspaceFs")
        impl.symbol("ReferenceOracle")
    ]
}

ael.Component("rusqlite") {
    runtime = "bundled SQLite in process"
    title = "Bundled SQLite driver"
    description = "Cargo enables bundled, limits and hooks with default features disabled. No authorizer callback is installed in v3."
    statement = "The bundled SQLite driver supplies WAL, FTS5 and connection limits through safe Rust bindings."
    external = True
}
impl.Bind(ref.component("rusqlite")) {
    packages = ["rusqlite"]
}

ael.Interface("sqlite_v3") {
    title = "SQLite v3 store"
    statement = "Kernel opens a WAL database with eleven ordinary tables and two external-content FTS5 indexes at user_version 3."
    description = "Version 2 added session_turns. Version 3 keys turns by Session and turn ID. CON-02 v4 remains blocked."
    mechanism = "format"
    compatibility = "STO-01 initializes version 0 from schema.sql and upgrades versions 1 and 2 forward to 3. Negative and future versions fail."
    delivery = "One immediate transaction publishes schema changes."
}
impl.Bind(ref.interface("sqlite_v3")) {
    code = [
        impl.file("crates/cz-core/src/schema.sql")
        impl.symbol("CURRENT_SCHEMA_VERSION")
        impl.symbol("MIGRATIONS")
        impl.symbol("Kernel::open", file="crates/cz-core/src/kernel.rs")
    ]
}

ael.Interface("kernel_rust") {
    title = "Embedded Rust interface"
    statement = "Kernel exposes synchronous typed operations over injected adapters and keeps SQLite connections private to cz-core."
    mechanism = "api"
    compatibility = "CON-06 describes additional proposals. V3 exposes typed bounded reads and the atomic recall commits that the coding vertical needs. It has no ScopeHandle, State Slots or Links, and no Gate, Zone 1 or Replay entry points."
    delivery = "In-process Result values carry KernelError on failure."
}
impl.Bind(ref.interface("kernel_rust")) {
    code = [
        impl.symbol("Kernel")
        impl.symbol("Kernel::inspect_forget_target", file="crates/cz-core/src/kernel.rs")
        impl.symbol("Kernel::ingest", file="crates/cz-core/src/kernel.rs")
        impl.symbol("Kernel::save_item", file="crates/cz-core/src/kernel.rs")
        impl.symbol("Kernel::forget", file="crates/cz-core/src/kernel.rs")
        impl.symbol("Kernel::approve_item", file="crates/cz-core/src/kernel.rs")
        impl.symbol("Kernel::search", file="crates/cz-core/src/kernel.rs")
        impl.symbol("Kernel::slice_events", file="crates/cz-core/src/kernel.rs")
        impl.symbol("Kernel::list_events", file="crates/cz-core/src/reads.rs")
        impl.symbol("Kernel::get_events", file="crates/cz-core/src/reads.rs")
        impl.symbol("Kernel::list_items", file="crates/cz-core/src/reads.rs")
        impl.symbol("Kernel::scope_stats", file="crates/cz-core/src/reads.rs")
        impl.symbol("Kernel::citation_counts_for_items", file="crates/cz-core/src/reads.rs")
        impl.symbol("Kernel::inspect_zone1_state", file="crates/cz-core/src/recall.rs")
        impl.symbol("Kernel::retrieve_recall_candidates", file="crates/cz-core/src/recall.rs")
        impl.symbol("Kernel::commit_zone1", file="crates/cz-core/src/recall.rs")
        impl.symbol("Kernel::commit_recall", file="crates/cz-core/src/recall.rs")
        impl.symbol("Kernel::finalize_turn", file="crates/cz-core/src/kernel.rs")
        impl.symbol("Kernel::clear_session_taint", file="crates/cz-core/src/kernel.rs")
    ]
}

ael.Interface("mcp_stdio") {
    title = "MCP stdio protocol"
    statement = "McpServer dispatches newline-delimited JSON-RPC 2.0 requests to memory_search, memory_slice and memory_save using launch-bound identity."
    description = "Protocol failures return JSON-RPC errors. Tool failures carry isError and structured error content. Tool requests may only narrow Scope Binding."
    mechanism = "wire"
    compatibility = "CON-08 VS-01 advertises protocol 2024-11-05 and rejects unknown tool fields. Keep identity and approval outside tool arguments."
    delivery = "Sequential requests use stdout for replies and stderr for diagnostics."
}
impl.Bind(ref.interface("mcp_stdio")) {
    code = [
        impl.symbol("McpServer::handle_line", file="crates/cz-mcp/src/server.rs")
        impl.symbol("list_tools_json")
        impl.symbol("dispatch_tool_call")
    ]
}

ael.Interface("mem_cli") {
    title = "Local mem commands"
    statement = "The mem binary reads prompts from stdin and exposes local memory operations through typed commands and process exits."
    description = "V3 supports ingest, gate, hook, search, slice, save, forget, inbox, approve, trace, feedback, diff, replay, doctor and mcp. Quarantine and Session pruning remain Rust operations. Invalid input exits 2, denied access 3, missing records 4, conflicts 5, resource limits 6 and storage failures 10."
    mechanism = "wire"
    compatibility = "CON-11 and CON-12 preserve MEM_* names, JSON output and stable error codes. Hook runtime failures exit 1."
    delivery = "One process invocation per command or a persistent mem mcp stdio loop."
}
impl.Bind(ref.interface("mem_cli")) {
    code = [
        impl.symbol("Cli")
        impl.symbol("Commands")
        impl.symbol("format_cli_result")
        impl.symbol("KernelError::cli_exit_code", file="crates/cz-core/src/error.rs")
    ]
}

ael.Interface("hook_stdin") {
    title = "Harness stdin protocol"
    statement = "UserPromptSubmit, PostToolUse and Stop send JSON to mem hook to coordinate recall, Session Taint and turn capture."
    mechanism = "wire"
    compatibility = "CLI-05 requires explicit Scope and consistent Session. Stop reports assistant, prompt_only, none or tombstoned capture."
    delivery = "One payload per invocation. Stop can arrive late or more than once."
}
impl.Bind(ref.interface("hook_stdin")) {
    code = [
        impl.symbol("HookEvent")
        impl.symbol("parse_hook_stdin")
        impl.symbol("run_hook_with_payload")
        impl.file("examples/hooks/claude-code-hook.sh")
    ]
}

ael.Interface("ingest_jsonl") {
    title = "Ingest JSONL envelope"
    statement = "Each JSONL object supplies Event content and provenance while Kernel policy assigns Trust Tier and strips Echo."
    description = "V3 accepts parent_scope and permits omitted body when title or raw supplies content. Optional external_ref gives per-Scope idempotency. A supplied Session must agree with any bound Session."
    mechanism = "stream"
    compatibility = "CON-07 rejects trust_tier and unknown keys. Scope, Channel, Author and event_time may come from parser defaults."
    delivery = "CLI batches up to 64 records and, unless strict, retries failed batches by line. Earlier commits survive later failures."
}
impl.Bind(ref.interface("ingest_jsonl")) {
    code = [
        impl.symbol("parse_ingest_envelope_json")
        impl.symbol("IngestEnvelopeDefaults")
        impl.symbol("ingest_stream")
    ]
}

ael.Interface("recall_markup") {
    title = "Recall markup"
    statement = "The coding vertical renders Zone 1 as MEM L0 TOC Markdown and Zone 2 as a mem-recall element."
    description = "The cozilla-recall, memkernel-recall and debrief-recall aliases (ING-02) are coding policy supplied to the Kernel as EchoMarkers. The Kernel strips whatever markers its config carries and knows no Recall markup itself. Keep rendering and Echo removal compatible across upgrades."
    mechanism = "format"
    compatibility = "CON-10 preserves <!-- MEM L0 TOC ... --> through <!-- /MEM L0 TOC --> and <mem-recall> through </mem-recall>."
    delivery = "The harness places the stable prefix and appends the dynamic Recall Card."
}
impl.Bind(ref.interface("recall_markup")) {
    code = [
        impl.symbol("prepare_zone1")
        impl.symbol("stage_gate")
        impl.symbol("coding_echo_markers")
        impl.symbol("EchoStripper::strip_str", file="crates/cz-core/src/sanitize.rs")
        impl.symbol("EchoStripper::strip_json", file="crates/cz-core/src/sanitize.rs")
    ]
}

ael.Interface("coding_harness") {
    title = "Coding harness interface"
    statement = "CodingHarness exposes Zone 1 compilation, the pre-turn Gate and offline Replay over one Kernel and one validated GatePolicy."
    description = "Callers build the Kernel with coding_kernel_config so kind bonuses and Echo markers arrive as policy. An invalid GatePolicy cannot construct a harness. The crate re-exports no SQLite types."
    mechanism = "api"
    compatibility = "CON-06 and ADR-0009. Gate threshold, margin, MMR and card-budget changes must pass offline Replay (TRC-03). Scoring, tokenizer, Anchor and Zone changes also need the VER-05 golden fixtures."
    delivery = "In-process Result values carry KernelError on failure."
}
impl.Bind(ref.interface("coding_harness")) {
    code = [
        impl.symbol("CodingHarness::new", file="crates/cz-coding/src/harness.rs")
        impl.symbol("CodingHarness::compile_zone1", file="crates/cz-coding/src/harness.rs")
        impl.symbol("CodingHarness::run_gate", file="crates/cz-coding/src/harness.rs")
        impl.symbol("CodingHarness::replay_traces", file="crates/cz-coding/src/harness.rs")
        impl.symbol("coding_kernel_config")
    ]
}


ael.Decision("adr_0001") {
    motivated_by = [ref.constraint("rust_workspace")]
    title = "ADR-0001 Bundled SQLite"
    statement = "Rust links bundled SQLite through rusqlite so all supported platforms share FTS5, limits and hooks."
    rationale = "Safe native controls and reproducible SQLite behavior matter to read isolation."
    governs = [ref.component("cz_core"), ref.component("cz_cli"), ref.component("rusqlite")]
    rejected_alternatives = {
        typescript_node = "popular JS SQLite bindings do not expose native authorizer/progress/limits/`isexplain` reliably"
    }
}

ael.Decision("adr_0002") {
    title = "ADR-0002 Three real seams"
    statement = "Kernel uses SQLite directly and takes Clock, WorkspaceFs and Entropy as its three internal seams."
    rationale = "Each seam has production and simulation adapters. Typed operations preserve distinct read and write contracts."
    governs = [
        ref.component("kernel")
        ref.component("seams")
        ref.component("os_adapters")
        ref.component("cz_testkit")
    ]
    rejected_alternatives = {
        generic_storage_trait = "no second DB backend"
        single_command_bus = "discards static return types and read/write guarantees"
        seven_sibling_modules = "fragments invariants and encourages shallow mocking"
    }
}

ael.Decision("adr_0003") {
    motivated_by = [ref.tradeoff("extraction")]
    title = "ADR-0003 Lossless L2"
    statement = "The Ingest Pipeline records L2 Events without calling models or generating embeddings and leaves Item creation explicit."
    description = "The historical cost comparison is an ADR rationale. The validation audit found no general evidence for that multiplier."
    rationale = "Original identifiers and error text remain available to later readers after sanitization."
    governs = [ref.component("ingest_pipeline"), ref.component("memory_records")]
    rejected_alternatives = {
        open_loop_extraction_or_embeddings = "loses nuance and costs up to 20× more"
    }
}

ael.Decision("adr_0004") {
    motivated_by = [ref.invariant("scope_wall")]
    title = "ADR-0004 Nested scoped views"
    statement = "Each scoped connection layers stable TEMP views over nonce-named views and enables query_only after setup."
    rationale = "The extra layer addresses CTE masquerading. V3 accepts internal static SQL only. Raw SQL and the authorizer wait for VS-06."
    governs = [ref.component("read_sandbox")]
    rejected_alternatives = {
        single_temp_view_layer = "vulnerable to CTE masquerading"
        trusted_fts_join_authorizer = "impossible because SQLite authorizer sees one column read at a time, never join structure"
    }
}

ael.Decision("adr_0005") {
    motivated_by = [ref.invariant("pin_refresh")]
    title = "ADR-0005 Durable two-zone recall"
    statement = "Session state freezes the Zone 1 prefix while the Gate adds a dynamic Zone 2 tail."
    rationale = "Short-lived processes share Session Taint and cache state. Last-turn time and rendered Pin checks avoid unnecessary recompilation."
    governs = [ref.component("coding_vertical"), ref.component("sessions")]
    rejected_alternatives = {
        in_ram_session_state = "silently drops OWASP ASI06 taint and watch cursors across hook invocations"
        coldness_from_zone1_compiled_at = "recompiled busy sessions every 5 min"
        push_invalidation_from_every_write = "brittle across multi-root `extra_roots`"
    }
}

ael.Decision("adr_0006") {
    title = "ADR-0006 Open kinds and sidecars"
    statement = "Open string kinds and separate sidecar tables let the Kernel represent extensions without freezing their semantics."
    rationale = "Optional Anchor and Claim data can evolve independently from Event and Item payloads."
    governs = [ref.component("kernel"), ref.component("memory_records"), ref.component("vocabulary")]
    rejected_alternatives = {
        speculative_columns_or_rigid_enums = "freezes premature assumptions and forces destructive migrations"
    }
}

ael.Decision("adr_0007") {
    motivated_by = [ref.invariant("physical_purge")]
    title = "ADR-0007 Hide and Purge"
    statement = "Approved forget defaults to Hide and offers Purge for local payload removal while preserving identity and lineage."
    rationale = "Logical erasure is cheap. Physical cleanup needs index maintenance and WAL truncation and cannot reach earlier backups."
    governs = [ref.component("memory_records"), ref.component("cli_surface"), ref.component("tty_approval")]
    rejected_alternatives = {
        hide_only = "leaves leaked credentials on disk indefinitely"
        hard_delete = "breaks FKs, lineage, external-content FTS5, and causal replay"
        crypto_shredding = "adds encryption/key management to a boring local kernel"
    }
}

ael.Decision("adr_0008") {
    motivated_by = [ref.tradeoff("tty_risk")]
    title = "ADR-0008 Transport-bound authority"
    statement = "Launch adapters bind RequestContext and reserve privileged mutations for explicit Human Approval through the CLI."
    rationale = "MCP tools can narrow Scope Binding. A fixed mcp-tool Channel and Session propagation prevent self-certification through tool arguments."
    governs = [
        ref.component("launch_identity")
        ref.component("tty_approval")
        ref.component("lifecycle_hooks")
        ref.component("cz_mcp")
        ref.component("memory_records")
    ]
    rejected_alternatives = {
        llm_tool_argument_identity = "prompt injection escapes taint and compartments"
        parentless_means_protected = "`auto_create_scope` creates roots for ordinary repos"
        channel_from_client_info = "client can spoof `claude-code`"
    }
}

ael.Decision("adr_0009") {
    motivated_by = [ref.constraint("sqlite_owner")]
    title = "ADR-0009 Phased vertical extraction"
    statement = "The 2026-12-14 amendment sequences internal Rust extraction before VS-02 and makes external SDK publication conditional."
    description = "PV2-A landed: the coding vertical is the cz-coding crate and contains no SQL. PV2-B depends on at least two independent non-coding integrations. State Slots, Links, Bi-Temporal Validity and the v4 migration remain proposals."
    rationale = "Private v3 storage lets the coding vertical exercise typed operations before independent builders justify stable external contracts."
    governs = [
        ref.component("cz_core")
        ref.component("kernel")
        ref.component("coding_vertical")
        ref.component("cz_cli")
        ref.component("cz_mcp")
        ref.component("cz_testkit")
    ]
    rejected_alternatives = {
        single_crate_feature_flag = "encourages coding SQL & schema bloat inside core, fails to dogfood SDK"
        storage_sdk_only = "loses flagship product & strictest proving ground"
        bundled_pre_vs_02 = "superseded by 2026-12-14 `PRV-00` amendment"
    }
}

ael.Decision("open_03") {
    title = "OPEN-03 Per-worktree Freshness"
    statement = "Item lifecycle excludes Freshness so separate worktrees can observe different states of the same Anchor."
    rationale = "Branch changes would otherwise corrupt shared Item visibility. No runtime verifier reads anchor_cache today."
    governs = [ref.component("memory_records"), ref.component("seams"), ref.component("coding_vertical")]
    rejected_alternatives = {
        freshness_in_items_status = "corrupts global item lifecycle across worktrees"
    }
}

ael.Decision("open_04") {
    title = "OPEN-04 Forgotten successors still shadow"
    statement = "A retired tombstoned successor can still shadow an older Item under the depth and trust rules."
    rationale = "Forgetting an active replacement must preserve history without letting a quarantined successor suppress visible evidence."
    governs = [ref.component("read_sandbox"), ref.component("memory_records")]
    rejected_alternatives = {
        stop_shadowing_on_forget = "resurrects superseded fact"
    }
}

ael.Decision("con_01") {
    title = "CON-01 Neutral wire identifiers"
    statement = "The mem binary, MEM_* environment, memory_* tools and mem-recall markup keep transport names independent of product branding."
    rationale = "BrandConfig centralizes product defaults so renames leave harness integrations intact."
    governs = [
        ref.component("kernel")
        ref.component("cz_cli")
        ref.component("cz_mcp")
        ref.component("coding_vertical")
    ]
}

ael.Decision("tnt_08") {
    title = "TNT-08 Default tool taint"
    statement = "ToolTaintPolicy classifies tool input in Rust and taints unknown tools by default."
    rationale = "Exact tool and configured MCP server checks prevent permissive handling of unknown inputs."
    governs = [ref.component("vocabulary"), ref.component("lifecycle_hooks"), ref.component("sessions")]
    rejected_alternatives = {
        denylist_or_hook_script = "fails open on unknown tools"
    }
}

ael.Decision("eng_04") {
    title = "ENG-04 Fail closed"
    statement = "The verify_invariant macro returns KernelError::InvariantViolation outside test builds and panics under cfg(test)."
    rationale = "A failed invariant must stop the operation without taking down the MCP process."
    governs = [ref.component("kernel"), ref.component("coding_vertical")]
    rejected_alternatives = {
        release_mode_assert = "crashes daemon/MCP and risks FFI unwind"
    }
}

ael.Constraint("rust_workspace") {
    title = "Rust workspace rules"
    statement = "Rust 2024 targets MSRV 1.89.0 with resolver 2 and forbids unsafe code across the workspace."
    description = "Deny dead code, unused imports, ignored must-use values and Clippy unwrap, expect, panic, todo, unimplemented and dbg macros. CI treats warnings as errors."
    category = "platform"
    scope = [
        ref.component("cz_core")
        ref.component("coding_vertical")
        ref.component("cz_mcp")
        ref.component("cz_cli")
        ref.component("cz_testkit")
        ref.flow("workspace_checks")
    ]
}

ael.Constraint("os_access") {
    title = "ENG-02 OS isolation"
    statement = "Clippy restricts direct clock, filesystem and randomness calls inside cz-core and cz-coding to the OS adapters and the injected Kernel seams."
    description = "Process, network, environment, sleep and implicit entropy methods are restricted too. The Makefile separately checks environment reads in cz-core and cz-coding. cz-coding reaches time, workspace and entropy only through Kernel::clock, Kernel::fs and Kernel::entropy."
    category = "policy"
    scope = [ref.component("cz_core"), ref.component("coding_vertical"), ref.flow("workspace_checks")]
}

ael.Constraint("sqlite_owner") {
    title = "ENG-01 SQLite ownership"
    statement = "Only the cz-core crate may depend directly on rusqlite or issue SQLite statements."
    description = "make check-boundary and ast-grep check cz-coding, CLI and MCP for a direct rusqlite dependency or reference. VER-01 extends the ban to the testkit model here."
    category = "policy"
    scope = [
        ref.component("cz_core")
        ref.component("coding_vertical")
        ref.component("cz_cli")
        ref.component("cz_mcp")
        ref.component("cz_testkit")
        ref.flow("workspace_checks")
    ]
}

ael.Constraint("mcp_approval") {
    title = "INV-04 MCP privilege isolation"
    statement = "MCP and cz-coding production source must never reference HumanApproval or construct approval from a tool call."
    description = "The Makefile checks source text alongside the ast-grep constructor and type rules. Only tests.rs modules in cz-coding/src and integration tests can seed privileged fixtures."
    category = "security"
    scope = [ref.component("cz_mcp"), ref.component("coding_vertical"), ref.flow("workspace_checks")]
}

ael.Constraint("ci_checks") {
    title = "ENG-05 Workspace verification"
    statement = "CI checks formatting, Clippy with warnings denied, locked fast tests, dependency restrictions and ast-grep."
    description = "Pushes to main and pull requests run the Ubuntu stable Rust workflow. Fast tests skip slow_ cases."
    category = "policy"
    scope = [
        ref.component("cz_core")
        ref.component("coding_vertical")
        ref.component("cz_mcp")
        ref.component("cz_cli")
        ref.component("cz_testkit")
        ref.flow("workspace_checks")
    ]
}

ael.Measure("core_loc") {
    title = "Production Rust lines"
    statement = "CLN-02 counts production Rust lines in cz-core, excluding trailing #[cfg(test)] modules and the cz-coding crate."
    description = "PRV-19 measured 11,673 lines before extraction. After PV2-A, `find crates/cz-core/src -name '*.rs' | xargs wc -l` reports 12,424 raw lines and about 11,200 before each file's first #[cfg(test)] module. No automated verifier tracks the size target."
    scope = [ref.component("cz_core")]
    unit = "LOC"
}

ael.Constraint("core_size") {
    title = "CLN-02 Kernel size target"
    statement = "CON-13 targets 5,500–6,500 production Rust lines in cz-core after extraction, compared with 11,673 measured in PRV-19."
    description = "The review alarm starts above 7,000 lines. PV2-A moved Gate, Zone 1 and Replay out, yet cz-core still holds about 11,200 production lines because it gained bounded reads and atomic recall commits. The design budget remains unmet."
    category = "resource"
    scope = [ref.component("cz_core")]
    bounds = [ael.Bound { measure = ref.measure("core_loc"), op = ">=", limit = 5500 }, ael.Bound { measure = ref.measure("core_loc"), op = "<=", limit = 6500 }]
}

ael.Flow("workspace_checks") {
    title = "Workspace checks"
    statement = "Pull requests and main pushes run the workspace rules that enforce toolchain, dependency and privilege restrictions."
    mode = "pipeline"
    trigger = "Pull request or push to main"
    steps = ["Check formatting and Clippy using workspace lints and disallowed methods.","Run locked fast tests on stable Rust.","Run make check-boundary, then ast-grep with errors enabled."]
    effects = ["io", "blocking"]
}
impl.Bind(ref.flow("workspace_checks")) {
    code = [
        impl.file("Cargo.toml", purpose="Workspace toolchain, dependency features and lints.")
        impl.file("clippy.toml", purpose="ENG-02 restricted OS and nondeterministic methods.")
        impl.file("Makefile", purpose="check-boundary: crate graph (cz-core must not depend on cz-coding, cz-mcp or cz-cli), no rusqlite outside cz-core, env and approval source checks.")
        impl.file("ast-grep/rules/forbid-rusqlite-outside-core.yml", purpose="ENG-01 restrictions in cz-coding, CLI and MCP.")
        impl.file("ast-grep/rules/forbid-human-approval-in-mcp.yml", purpose="INV-04 production MCP privilege isolation.")
        impl.file("ast-grep/rules/forbid-human-approval-in-coding.yml", purpose="ADR-0008 production cz-coding privilege isolation.")
        impl.file(".github/workflows/ci.yml", purpose="ENG-05 checks on main and pull requests.")
    ]
}

ael.Requirement("offline_capture") {
    title = "Local Event capture"
    statement = "The Kernel records activity locally without model calls so connectors can retry ingestion cheaply."
}

ael.Requirement("curated_items") {
    title = "Explicit Item curation"
    statement = "Authors can promote useful evidence into durable Items with provenance and explicit lineage."
}

ael.Requirement("scoped_recall") {
    title = "Scoped search and recall"
    statement = "Callers retrieve visible evidence through scoped search and receive bounded prompt context through the Gate."
}

ael.Requirement("scope_isolation") {
    title = "Private Scope visibility"
    statement = "Scope Binding prevents agents from reading private evidence beyond their permitted Scope Chain."
}

ael.Requirement("write_throughput") {
    title = "Embedded transaction throughput"
    statement = "Local writers append directly to SQLite WAL without a separate process or background batcher."
}

ael.Requirement("durable_history") {
    title = "Recoverable local history"
    statement = "Committed WAL transactions survive process crashes and support a stronger synchronization mode for power loss."
}

ael.Requirement("daily_saves") {
    title = "Low-friction saves"
    statement = "Bound, untainted callers can save ordinary unpinned Items without an interactive challenge."
}

ael.Requirement("operator_control") {
    title = "Operator control"
    statement = "Privileged CLI actions require an explicit operator response on the controlling terminal."
}

ael.Assumption("gate_priors") {
    title = "Uncalibrated Gate priors"
    statement = "SRC-03 scoring weights and GAT-01 defaults approximate relevance until VS-05 obtains calibration data."
    if_broken = "The Gate can inject noise or miss helpful evidence despite deterministic Replay."
}

ael.Assumption("token_estimate") {
    title = "Estimated token budgets"
    statement = "CON-04 approximates token counts by rounding UTF-8 byte length divided by four upward."
    if_broken = "Code and CJK can exceed a model budget even when estimated limits hold."
}

ael.Assumption("single_store") {
    title = "Single-store Lamport sequence"
    statement = "STO-03 assumes all writers share one SQLite store when allocating the next Lamport timestamp."
    if_broken = "Independent replicas can reuse timestamps and need a replica identifier for deterministic merging."
}

ael.Assumption("open_05") {
    title = "OPEN-05 Embedded WAL capacity"
    statement = "Embedded WAL may sustain concurrent local writers without an additional daemon or batching layer."
    if_broken = "VS-04 Fixture 6 must measure busy failures and latency for 50 writers making 20 writes each before deciding on memd."
}

ael.Assumption("entropy_available") {
    title = "OS entropy availability"
    statement = "Production ID and nonce uniqueness relies on getrandom succeeding when OsEntropy fills buffers."
    if_broken = "The fallback derives repeatable bytes from a fixed seed and index. No verifier covers OS entropy failure."
}

ael.Tradeoff("corpus") {
    title = "Shared FTS5 statistics"
    statement = "Shared indexes simplify retrieval but allow invisible writes to influence visible ranking and Gate emission."
    rationale = "SQLite BM25 uses corpus-wide statistics. Separate MEM_HOME stores isolate rankings today."
    via = [ref.component("retrieval"), ref.component("coding_vertical")]
    assumes = [ref.assumption("gate_priors")]
    sides = [
        ael.TradeoffSide { item = ref.requirement("scoped_recall"), direction = "improves", explanation = "One index per record family serves all Scope Chains." }
        ael.TradeoffSide { item = ref.requirement("scope_isolation"), direction = "degrades", explanation = "Text remains filtered, but ranking is sensitive to other Scopes." }
    ]
}

ael.Tradeoff("wal_sync") {
    title = "WAL synchronization"
    statement = "NORMAL favors write throughput while FULL synchronizes the WAL on each commit."
    rationale = "NORMAL protects process-crash recovery but can lose recent transactions after power loss or OS failure."
    via = [ref.component("kernel")]
    assumes = [ref.assumption("open_05"), ref.assumption("single_store")]
    sides = [
        ael.TradeoffSide { item = ref.requirement("write_throughput"), direction = "improves", explanation = "NORMAL avoids a synchronization barrier at every commit." }
        ael.TradeoffSide { item = ref.requirement("durable_history"), direction = "degrades", explanation = "Power-loss durability needs FULL and storage that honors synchronization." }
    ]
}

ael.Tradeoff("tty_risk") {
    title = "Terminal approval limits"
    statement = "The controlling-terminal challenge leaves everyday saves prompt-free while relying on harness restrictions for same-UID agents."
    rationale = "A process controlling a pseudo-terminal can answer the challenge. OS confirmation remains deferred under ADR-0008."
    via = [ref.component("tty_approval"), ref.component("cli_surface")]
    sides = [
        ael.TradeoffSide { item = ref.requirement("daily_saves"), direction = "improves", explanation = "Ordinary saves avoid interaction." }
        ael.TradeoffSide { item = ref.requirement("operator_control"), direction = "degrades", explanation = "A matching response does not prove physical human presence." }
    ]
}

ael.Tradeoff("extraction") {
    title = "Explicit knowledge extraction"
    statement = "Keeping model calls off the write path preserves identifiers and shifts interpretation to Item authors."
    rationale = "The Kernel cannot recover evidence discarded by automatic summarization."
    via = [ref.component("ingest_pipeline"), ref.component("memory_records")]
    sides = [
        ael.TradeoffSide { item = ref.requirement("offline_capture"), direction = "improves", explanation = "Writes require no inference or embedding provider." }
        ael.TradeoffSide { item = ref.requirement("curated_items"), direction = "degrades", explanation = "A human or agent must explicitly produce each Checkpoint." }
    ]
}

ael.Invariant("lamport_order") {
    title = "INV-01 STO-03 Lamport ordering"
    statement = "The writer allocates increasing lamport_ts values for ordinary and audit Events under BEGIN IMMEDIATE."
    description = "idx_events_lamport enforces uniqueness and verify_invariant checks each increment. No verifier yet for concurrent allocation across processes. Fixture 6 is pending."
    category = "consistency"
    scope = [ref.component("ingest_pipeline"), ref.component("kernel")]
    assumes = [ref.assumption("single_store")]
}

ael.Invariant("scope_wall") {
    title = "INV-04 Scoped reads"
    statement = "Agent reads can narrow the launch Scope Binding but cannot widen it to another private Scope."
    description = "VER-01 covers copy-on-write visibility. V3 provides no caller-supplied SQL interface."
    category = "security"
    scope = [ref.component("read_sandbox"), ref.component("kernel"), ref.component("cz_mcp")]
    assumes = [ref.assumption("entropy_available")]
}
impl.Bind(ref.invariant("scope_wall")) {
    verified_by = [impl.symbol("rt_25_pair_session_mcp_blocks_scope_widening_into_private_user_scopes")]
}

ael.Invariant("session_contagion") {
    title = "ING-06 Session Taint propagates"
    statement = "Later Events in a tainted Session inherit the watermark even when the new Channel would otherwise allow recall."
    category = "security"
    scope = [ref.component("ingest_pipeline"), ref.component("sessions"), ref.component("kernel")]
}
impl.Bind(ref.invariant("session_contagion")) {
    verified_by = [impl.symbol("ing_06_taint_is_contagious_to_events_in_same_session")]
}

ael.Invariant("pin_authority") {
    title = "TNT-05 Pin authority"
    statement = "Unapproved Pin requests and protected rule or principle writes enter Quarantine without granting an active Pin."
    category = "security"
    scope = [ref.component("memory_records"), ref.component("kernel"), ref.component("cz_mcp")]
}
impl.Bind(ref.invariant("pin_authority")) {
    verified_by = [
        impl.symbol("mcp_02_save_search_slice_and_no_self_pinning")
        impl.symbol("protected_scope_case_b_and_ordinary_scope_low_friction")
    ]
}

ael.Invariant("physical_purge") {
    title = "STO-09 Physical Purge"
    statement = "Approved Purge scrubs target payloads and indexed terms before acknowledging a successful WAL truncation."
    description = "Hide retains bytes. Purge covers the local SQLite store and WAL. Existing backups remain outside its reach."
    category = "security"
    scope = [ref.component("memory_records"), ref.component("kernel")]
}
impl.Bind(ref.invariant("physical_purge")) {
    verified_by = [
        impl.symbol("sto_09_forget_purge_scrubs_sqlite_fts5_and_wal_bytes")
        impl.symbol("busy_checkpoint_purge_retry_is_idempotent_and_early_not_found_restores_secure_delete")
    ]
}

ael.Invariant("purge_traces") {
    title = "TRC-03 Purged evidence exclusion"
    statement = "Purge removes affected candidate references and excludes erasure-affected Gate Traces from offline Replay evidence."
    category = "security"
    scope = [ref.component("memory_records"), ref.component("traces"), ref.component("coding_vertical")]
}
impl.Bind(ref.invariant("purge_traces")) {
    verified_by = [
        impl.symbol("purge_compacts_gate_trace_clears_sole_cited_and_excludes_from_replay")
        impl.symbol("save_trace_drops_freeform_kind_hides_quarantined_id_and_purge_scrubs_search_and_save_traces")
    ]
}

ael.Invariant("busy_fallback") {
    title = "GAT-02 Busy fallback"
    description = "The busy-path test covers successful restoration. V3 ignores errors from the restoration PRAGMA."
    statement = "Gate attempts timeout restoration and returns prepared recall without Trace or turn IDs on SQLite contention."
    category = "liveness"
    scope = [ref.component("kernel"), ref.component("coding_vertical")]
}
impl.Bind(ref.invariant("busy_fallback")) {
    verified_by = [impl.symbol("gate_skips_trace_under_writer_contention_and_restores_busy_timeout")]
}

ael.Invariant("stop_attribution") {
    title = "TRC-02 Stop attribution"
    statement = "A late Stop finalizes only its own turn and repeated Stop cannot consume the next turn."
    category = "consistency"
    scope = [ref.component("lifecycle_hooks"), ref.component("sessions"), ref.component("traces")]
}
impl.Bind(ref.invariant("stop_attribution")) {
    verified_by = [
        impl.symbol("late_stop_for_turn_a_after_turn_b_starts_finalizes_only_turn_a")
        impl.symbol("session_turns_lifecycle_cursor_dedup_atomic_finalize_and_prune")
    ]
}

ael.Invariant("launch_session") {
    title = "OPEN-06 Shared Session"
    statement = "A server configured for PID fallback reloads the Session mapping through an injected resolver as harness Sessions start and rotate."
    category = "security"
    scope = [ref.component("launch_identity"), ref.component("cz_mcp"), ref.component("lifecycle_hooks")]
}
impl.Bind(ref.invariant("launch_session")) {
    verified_by = [
        impl.symbol("open_06_injected_session_resolver_reloads_dynamically_on_hook_start_and_rotation")
        impl.symbol("mcp_resolves_session_from_real_pid_session_file_written_by_hook")
    ]
}

ael.Invariant("human_challenge") {
    title = "CLI-02 Explicit Human Approval"
    description = "CLI command summaries may include the entered reason before Kernel redaction. Scripts must not assume a terminal challenge authenticates a distinct human."
    statement = "The CLI requires a matching controlling-terminal challenge for privileged actions even when confirmation flags are present."
    category = "security"
    scope = [ref.component("tty_approval"), ref.component("cli_surface")]
}
impl.Bind(ref.invariant("human_challenge")) {
    verified_by = [
        impl.symbol("save_tty_challenge_pass_mismatch_unattended_and_pin_without_tty")
        impl.symbol("forget_dry_run_exit_2_yes_tty_challenge_and_purge")
    ]
}

ael.Invariant("reason_redaction") {
    title = "ING-03 Redacted reasons"
    statement = "The Kernel redacts Human Approval, Quarantine, Session Taint and Tombstone reasons before audit formatting or persistence."
    category = "security"
    scope = [ref.component("sessions"), ref.component("memory_records"), ref.component("vocabulary")]
}
impl.Bind(ref.invariant("reason_redaction")) {
    verified_by = [impl.symbol("review_redacts_reasons_before_formatting_or_persisting_them")]
}
