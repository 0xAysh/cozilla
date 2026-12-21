import ael
import ael.impl
import ael.ref

ael.Component("kernel") {
    title = "Kernel facade and writer"
    statement = "Kernel serializes writes, migrates the v3 schema and exposes typed operations. It dispatches no Gate, Zone 1 or Replay."
    description = "Each instance owns one writer mutex. SQLite coordinates distinct processes. The Kernel never depends on cz-coding. The coding vertical enters through the public recall and bounded-read operations."
    parent = ref.component("cz_core")
    uses = [
        ael.Use(ref.component("rusqlite")) { purpose = "Configure WAL, migrate schema and serialize writes." }
        ael.Use(ref.component("vocabulary")) { purpose = "Expose typed requests and results." }
        ael.Use(ref.component("seams")) { purpose = "Inject and expose time, workspace and randomness." }
        ael.Use(ref.component("os_adapters")) { purpose = "Prepare the database directory and export production adapters." }
        ael.Use(ref.component("read_sandbox")) { purpose = "Resolve Scope Chains and open read handles." }
        ael.Use(ref.component("ingest_pipeline")) { purpose = "Validate batches before writer acquisition." }
        ael.Use(ref.component("memory_records")) { purpose = "Delegate Item governance and approved erasure." }
        ael.Use(ref.component("sessions")) { purpose = "Persist Session Taint and finalize turns." }
        ael.Use(ref.component("retrieval")) { purpose = "Execute scoped search, slice and diff." }
        ael.Use(ref.component("traces")) { purpose = "Commit read telemetry and record feedback." }
        ael.Use(ref.component("bounded_reads")) { purpose = "Expose bounded scoped reads." }
        ael.Use(ref.component("recall_seam")) { purpose = "Expose atomic recall commits." }
    ]
    satisfies = [ref.requirement("write_throughput"), ref.requirement("durable_history")]
    implements = [ref.interface("kernel_rust"), ref.interface("sqlite_v3")]
}
impl.Bind(ref.component("kernel")) {
    owns = [
        impl.glob("crates/cz-core/src/kernel.rs")
        impl.glob("crates/cz-core/src/lib.rs")
        impl.glob("crates/cz-core/src/error.rs")
        impl.glob("crates/cz-core/src/invariants.rs")
        impl.glob("crates/cz-core/src/brand.rs")
        impl.glob("crates/cz-core/src/doctor.rs")
    ]
    code = [impl.symbol("Kernel"), impl.symbol("KernelError"), impl.symbol("BrandConfig")]
}

ael.Component("vocabulary") {
    title = "Typed memory contracts"
    statement = "Newtype IDs, request and result records, and policy values carry authority and provenance across the Rust interface."
    description = "types/ splits into ids, context, records, config, ops, trace, reads and recall submodules. ScoringProfile and EchoMarker carry coding policy as neutral data. GatePolicy, Zone1Packet and Replay payloads now live in cz-coding."
    parent = ref.component("cz_core")
    uses = [
        ael.Use(ref.component("kernel")) { purpose = "Return typed construction errors." }
        ael.Use(ref.component("read_sandbox")) { purpose = "Reuse hex_lower to encode hashes." }
        ael.Use(ref.component("seams")) { purpose = "Generate ULIDs from Clock and Entropy." }
        ael.Use(ref.component("ingest_pipeline")) { purpose = "Redact Human Approval reasons." }
    ]
}
impl.Bind(ref.component("vocabulary")) {
    owns = [
        impl.glob("crates/cz-core/src/types/**")
    ]
    code = [
        impl.symbol("RequestContext")
        impl.symbol("HumanApproval")
        impl.symbol("TombstoneTarget")
        impl.symbol("ForgetMode")
        impl.symbol("ScoringProfile")
        impl.symbol("EchoMarker")
    ]
}

ael.Component("seams") {
    title = "Deterministic seams"
    statement = "Clock, WorkspaceFs and Entropy give the Kernel interchangeable production and simulation adapters."
    description = "Kernel stores WorkspaceFs and exposes fs(), but no production path calls its methods today."
    parent = ref.component("cz_core")
    uses = [
        ael.Use(ref.component("kernel")) { purpose = "Report workspace read errors." }
        ael.Use(ref.component("vocabulary")) { purpose = "Type roots and file timestamps." }
    ]
}
impl.Bind(ref.component("seams")) {
    owns = [
        impl.glob("crates/cz-core/src/seams.rs")
    ]
    code = [impl.symbol("Clock"), impl.symbol("WorkspaceFs"), impl.symbol("Entropy")]
}

ael.Component("os_adapters") {
    title = "Production OS adapters"
    statement = "Only this core module reaches the OS clock, filesystem and random source directly under the Clippy exceptions."
    description = "Database setup and harness PID Session files also live here. PRV-07 moves the latter to launch adapters."
    parent = ref.component("cz_core")
    uses = [
        ael.Use(ref.component("kernel")) { purpose = "Resolve product defaults and map OS failures." }
        ael.Use(ref.component("read_sandbox")) { purpose = "Format random file suffixes in hex." }
        ael.Use(ref.component("seams")) { purpose = "Implement all three production traits." }
        ael.Use(ref.component("vocabulary")) { purpose = "Validate Session IDs and workspace paths." }
    ]
}
impl.Bind(ref.component("os_adapters")) {
    owns = [
        impl.glob("crates/cz-core/src/os_adapters.rs")
    ]
    code = [impl.symbol("OsClock"), impl.symbol("OsWorkspaceFs"), impl.symbol("OsEntropy")]
}

ael.Component("read_sandbox") {
    title = "Scoped read isolation"
    statement = "Scope Chain resolution and nonce-backed TEMP views restrict each read-only connection to visible Events and Items."
    description = "TrustedSql accepts static internal SQL. No raw caller SQL or SQLite authorizer runs in v3."
    parent = ref.component("cz_core")
    uses = [
        ael.Use(ref.component("kernel")) { purpose = "Signal invalid narrowing and storage errors." }
        ael.Use(ref.component("seams")) { purpose = "Draw per-connection nonce bytes." }
        ael.Use(ref.component("vocabulary")) { purpose = "Resolve typed Scope requests." }
        ael.Use(ref.component("rusqlite")) { purpose = "Install TEMP views and connection limits." }
    ]
    satisfies = [ref.requirement("scope_isolation")]
}
impl.Bind(ref.component("read_sandbox")) {
    owns = [
        impl.glob("crates/cz-core/src/sandbox.rs")
        impl.glob("crates/cz-core/src/scopes.rs")
    ]
    code = [impl.symbol("SandboxedReadHandle"), impl.symbol("TrustedSql")]
}

ael.Component("ingest_pipeline") {
    title = "Ingest Pipeline"
    statement = "Validation strips Echo, redacts secrets and tokenizes identifiers before the writer assigns effective Trust Tier and persists Events."
    parent = ref.component("cz_core")
    uses = [
        ael.Use(ref.component("kernel")) { purpose = "Report validation and invariant failures." }
        ael.Use(ref.component("read_sandbox")) { purpose = "Ensure Scopes and validate Scope Binding." }
        ael.Use(ref.component("seams")) { purpose = "Timestamp Events and generate IDs." }
        ael.Use(ref.component("sessions")) { purpose = "Read and propagate Session Taint inside the write." }
        ael.Use(ref.component("vocabulary")) { purpose = "Decode envelopes and assign Trust Tier." }
        ael.Use(ref.component("rusqlite")) { purpose = "Append Events and resource keys atomically." }
    ]
    satisfies = [ref.requirement("offline_capture")]
    implements = [ref.interface("ingest_jsonl")]
    consumes = [ref.interface("recall_markup")]
}
impl.Bind(ref.component("ingest_pipeline")) {
    owns = [
        impl.glob("crates/cz-core/src/ingest.rs")
        impl.glob("crates/cz-core/src/sanitize.rs")
        impl.glob("crates/cz-core/src/tokenizer.rs")
    ]
    code = [impl.symbol("IngestPipeline"), impl.symbol("ValidatedEnvelope")]
}

ael.Component("memory_records") {
    title = "Item lineage and erasure"
    statement = "Item writes enforce Supersession, Correction, Quarantine and Pin policy while Tombstones govern Event and Item erasure."
    parent = ref.component("cz_core")
    uses = [
        ael.Use(ref.component("kernel")) { purpose = "Surface governance and storage failures." }
        ael.Use(ref.component("ingest_pipeline")) { purpose = "Sanitize payloads and append audit Events." }
        ael.Use(ref.component("read_sandbox")) { purpose = "Enforce Scope Binding and query visible dependents." }
        ael.Use(ref.component("seams")) { purpose = "Timestamp mutations and allocate IDs." }
        ael.Use(ref.component("sessions")) { purpose = "Check Session Taint before activating Items." }
        ael.Use(ref.component("traces")) { purpose = "Record save outcomes." }
        ael.Use(ref.component("vocabulary")) { purpose = "Require typed Tombstone targets and Human Approval." }
        ael.Use(ref.component("rusqlite")) { purpose = "Transact lineage changes, scrub FTS5 and truncate WAL." }
    ]
    satisfies = [ref.requirement("curated_items"), ref.requirement("daily_saves")]
}
impl.Bind(ref.component("memory_records")) {
    owns = [
        impl.glob("crates/cz-core/src/items.rs")
        impl.glob("crates/cz-core/src/tombstones.rs")
    ]
    code = [impl.symbol("SaveItemContext"), impl.symbol("forget_target")]
}

ael.Component("sessions") {
    title = "Durable Session state"
    statement = "Session Taint survives process exits alongside Zone 1 state, the turn ledger and Watchlist resources."
    description = "The security watermark stays in Layer 1 with private v3 storage. Zone 1 cache, turn ledger and Watchlist tables stay here as neutral Session state. Their coding policy lives in cz-coding."
    parent = ref.component("cz_core")
    uses = [
        ael.Use(ref.component("kernel")) { purpose = "Report invalid cursors and transaction errors." }
        ael.Use(ref.component("ingest_pipeline")) { purpose = "Redact reasons and append audit Events." }
        ael.Use(ref.component("read_sandbox")) { purpose = "Read cached Zone 1 through trusted SQL." }
        ael.Use(ref.component("seams")) { purpose = "Timestamp Session activity." }
        ael.Use(ref.component("traces")) { purpose = "Backfill models and record citations at Stop." }
        ael.Use(ref.component("vocabulary")) { purpose = "Represent Session state and turn receipts." }
        ael.Use(ref.component("rusqlite")) { purpose = "Update the watermark and turn ledger." }
    ]
}
impl.Bind(ref.component("sessions")) {
    owns = [
        impl.glob("crates/cz-core/src/sessions.rs")
    ]
    code = [impl.symbol("WarmZone1Row"), impl.symbol("Zone1WriteUpdate")]
}

ael.Component("retrieval") {
    title = "Scoped retrieval"
    statement = "Search ranks scoped FTS5 hits, slice expands Event windows and diff reports visible changes."
    description = "Kind bonuses come from the configured ScoringProfile and default to neutral, and cz-coding supplies the coding values. Anchor scoring remains neutral until Freshness verification lands."
    parent = ref.component("cz_core")
    uses = [
        ael.Use(ref.component("kernel")) { purpose = "Signal budget and query failures." }
        ael.Use(ref.component("read_sandbox")) { purpose = "Query scoped views via TrustedSql." }
        ael.Use(ref.component("ingest_pipeline")) { purpose = "Tokenize queries and compute lexical overlap." }
        ael.Use(ref.component("memory_records")) { purpose = "Decode Item rows for diff." }
        ael.Use(ref.component("vocabulary")) { purpose = "Return typed hits and causal windows." }
        ael.Use(ref.component("rusqlite")) { purpose = "Run FTS5 queries and decode results." }
    ]
    satisfies = [ref.requirement("scoped_recall")]
}
impl.Bind(ref.component("retrieval")) {
    owns = [
        impl.glob("crates/cz-core/src/search.rs")
        impl.glob("crates/cz-core/src/slice.rs")
        impl.glob("crates/cz-core/src/diff.rs")
    ]
    code = [impl.symbol("RetrieveOptions"), impl.symbol("compute_diff")]
}

ael.Component("traces") {
    title = "Trace attribution"
    statement = "Trace writes connect retrieval and Gate outcomes to turns for citation checks, feedback and offline Replay."
    parent = ref.component("cz_core")
    uses = [
        ael.Use(ref.component("kernel")) { purpose = "Report malformed and missing Traces." }
        ael.Use(ref.component("memory_records")) { purpose = "Remove tombstoned IDs at read commit." }
        ael.Use(ref.component("read_sandbox")) { purpose = "Read citation counts for visible Pins." }
        ael.Use(ref.component("seams")) { purpose = "Time operations and issue Trace IDs." }
        ael.Use(ref.component("sessions")) { purpose = "Attach Trace IDs to active turns." }
        ael.Use(ref.component("vocabulary")) { purpose = "Encode candidates, citations and feedback." }
        ael.Use(ref.component("rusqlite")) { purpose = "Insert, annotate and expire Traces." }
    ]
}
impl.Bind(ref.component("traces")) {
    owns = [
        impl.glob("crates/cz-core/src/traces.rs")
    ]
    code = [impl.symbol("NewTrace")]
}
