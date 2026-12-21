import ael
import ael.impl
import ael.ref

ael.Config(ref.component("kernel"), "synchronous") {
    title = "WAL synchronization"
    statement = "KernelConfig selects SQLite synchronization before migration and keeps it on the writer connection."
    values = ["NORMAL","FULL"]
    default = "NORMAL"
    set_at = "boot"
}
impl.Bind(ref.component("kernel").config("synchronous")) {
    code = [impl.symbol("Kernel::open", file="crates/cz-core/src/kernel.rs")]
}

ael.State(ref.component("kernel"), "writer") {
    title = "Single writer connection"
    statement = "Kernel protects its writable SQLite connection with a mutex while scoped reads open separate connections."
    form = "store"
    persistence = "memory"
    access = "owner_only"
    concurrency = "mutex"
    consistency = "One writer per Kernel. BEGIN IMMEDIATE serializes write transactions across processes."
    phases = ["closed","ready","writing"]
    transitions = [
        ael.Transition { from = "closed", to = "ready", via = [ref.component("kernel").operation("open")], condition = "WAL and foreign keys verified, schema current or migration committed." }
        ael.Transition { from = "ready", to = "writing", via = [ref.component("kernel").operation("ingest"), ref.component("kernel").operation("save_item"), ref.component("kernel").operation("forget"), ref.component("kernel").operation("search")], condition = "Acquire the mutex for persistence." }
        ael.Transition { from = "writing", to = "ready", via = [ref.component("kernel").operation("ingest"), ref.component("kernel").operation("save_item"), ref.component("kernel").operation("forget"), ref.component("kernel").operation("search")], condition = "Drop the guard after commit or error." }
    ]
}
impl.Bind(ref.component("kernel").state("writer")) {
    code = [impl.symbol("Kernel"), impl.symbol("Kernel::lock_writer", file="crates/cz-core/src/kernel.rs")]
}

ael.Invariant("schema_upgrade") {
    title = "STO-01 Forward-only v3 migration"
    statement = "Kernel upgrades supported older stores to v3 and refuses a future user_version before exposing a writer."
    category = "consistency"
    scope = [ref.component("kernel")]
}
impl.Bind(ref.invariant("schema_upgrade")) {
    verified_by = [
        impl.symbol("sto_01_migrates_v1_to_v2_and_rejects_future_version")
        impl.symbol("sto_01_init_doctor_and_scope_cycle_guard")
    ]
}

ael.Operation(ref.component("kernel"), "open") {
    title = "Open or migrate storage"
    statement = "Kernel verifies WAL and foreign keys before publishing the single writer and its three adapters."
    interface = ref.interface("sqlite_v3")
    writes = [ref.component("kernel").state("writer")]
    effects = ["io", "blocking"]
    pre = ["Supply a writable database path, valid ScoringProfile and EchoMarkers in KernelConfig, and all three adapters."]
    post = ["Apply busy timeout before WAL. Recheck user_version under BEGIN IMMEDIATE before initializing or migrating to v3."]
    errors = {
        Storage = "Reject negative or future versions and failed PRAGMA checks. An uncommitted migration rolls back."
        Busy = "Another writer can prevent migration. Retry open after contention subsides."
        InvalidInput = "Reject an invalid ScoringProfile or EchoMarker set before database setup."
    }
    preserves = [ref.invariant("schema_upgrade")]
}
impl.Bind(ref.component("kernel").operation("open")) {
    code = [
        impl.symbol("Kernel::open", file="crates/cz-core/src/kernel.rs")
        impl.symbol("MIGRATIONS")
        impl.symbol("CURRENT_SCHEMA_VERSION")
    ]
}

ael.Operation(ref.component("kernel"), "ingest") {
    title = "Ingest Event batches"
    statement = "Kernel validates every request before taking the writer and commits receipt-bearing Event batches atomically."
    interface = ref.interface("kernel_rust")
    calls = [
        ref.component("ingest_pipeline").operation("validate")
        ref.component("ingest_pipeline").operation("persist")
        ref.component("traces").operation("expire")
    ]
    writes = [ref.component("kernel").state("writer")]
    effects = ["io", "blocking"]
    pre = ["Supply typed Events. Session retries require matching bound Session and valid references."]
    post = ["Return ordered receipts after persistence and lazy Trace expiry. Echo-only and duplicate entries allocate no new Event."]
    errors = {
        PrivilegeViolation = "A mismatched Session rejects the request."
        Conflict = "A Session retry reference already identifies a different source."
        Storage = "A validation or transaction failure leaves the batch unapplied. Trace expiry can fail after commit. Reconcile by external_ref before retrying."
    }
    preserves = [
        ref.invariant("lamport_order")
        ref.invariant("session_contagion")
        ref.invariant("session_reference")
    ]
}
impl.Bind(ref.component("kernel").operation("ingest")) {
    code = [
        impl.symbol("Kernel::ingest", file="crates/cz-core/src/kernel.rs")
        impl.symbol("Kernel::ingest_session_event", file="crates/cz-core/src/kernel.rs")
        impl.symbol("Kernel::ingest_batch", file="crates/cz-core/src/kernel.rs")
    ]
}

ael.Operation(ref.component("kernel"), "save_item") {
    title = "Save a versioned Item"
    statement = "Kernel passes the bound request and writer to Item governance and returns the resulting status and provenance."
    interface = ref.interface("kernel_rust")
    calls = [ref.component("memory_records").operation("save_item")]
    writes = [ref.component("kernel").state("writer")]
    effects = ["io", "blocking"]
    pre = ["Supply a permitted Scope and at most one Supersession or Correction target."]
    post = ["The receipt distinguishes active, tainted and pending approval outcomes. Success alone does not imply visibility."]
    errors = {
        PrivilegeViolation = "Reject writes outside Scope Binding."
        ItemNotFound = "An inaccessible lineage target cannot serve as a predecessor."
    }
    preserves = [ref.invariant("pin_authority")]
}
impl.Bind(ref.component("kernel").operation("save_item")) {
    code = [impl.symbol("Kernel::save_item", file="crates/cz-core/src/kernel.rs")]
}

ael.Operation(ref.component("kernel"), "forget") {
    title = "Forget a typed target"
    statement = "Kernel serializes approved Hide or Purge with ordinary writes and returns the durable Tombstone."
    interface = ref.interface("kernel_rust")
    calls = [ref.component("memory_records").operation("forget")]
    writes = [ref.component("kernel").state("writer")]
    effects = ["io", "blocking"]
    pre = ["Inspect the masked preview first in the CLI. Supply a typed target, nonblank reason and Human Approval to mutate."]
    post = ["Hide excludes the target from scoped reads. Purge additionally requires successful WAL truncation."]
    errors = {
        Busy = "A blocked checkpoint may follow a committed scrub. Close readers and retry Purge."
        InvalidInput = "Reject blank reasons before mutation."
    }
    preserves = [ref.invariant("physical_purge")]
}
impl.Bind(ref.component("kernel").operation("forget")) {
    code = [impl.symbol("Kernel::forget", file="crates/cz-core/src/kernel.rs")]
}

ael.Operation(ref.component("kernel"), "search") {
    title = "Search scoped evidence"
    statement = "Kernel ranks hits through a scoped handle and releases it before committing the read Trace."
    interface = ref.interface("kernel_rust")
    calls = [
        ref.component("read_sandbox").operation("open_scoped")
        ref.component("retrieval").operation("rank")
        ref.component("retrieval").operation("diversify")
        ref.component("traces").operation("commit_read")
    ]
    writes = [ref.component("kernel").state("writer")]
    effects = ["io", "blocking"]
    pre = ["Supply the requested Scope Chain and bound RequestContext."]
    post = ["Clamp the limit to 1 through 25 and remove hits tombstoned during Trace commit."]
    errors = {
        PrivilegeViolation = "Reject widened Scope Chains before ranking."
        Storage = "Trace failure propagates to the caller even when retrieval succeeded."
    }
    preserves = [ref.invariant("scope_wall")]
}
impl.Bind(ref.component("kernel").operation("search")) {
    code = [impl.symbol("Kernel::search", file="crates/cz-core/src/kernel.rs")]
}

ael.Flow("storage_recovery") {
    title = "Recover a v3 store"
    statement = "Reopening lets SQLite recover WAL transactions and reruns version checks before diagnostic inspection."
    mode = "recovery"
    trigger = "Restart after interrupted writes or schema migration"
    recovers = [ref.component("kernel").state("writer"), ref.interface("sqlite_v3")]
    steps = [
        ref.component("kernel").operation("open")
        "Stop on an unsupported version. Never reset user_version to bypass the check."
        "Use mem doctor to check SQLite, foreign keys, both FTS5 indexes and empty scoped views. Report errors without rebuilding the store."
    ]
    effects = ["io", "blocking"]
}
impl.Bind(ref.flow("storage_recovery")) {
    code = [impl.symbol("run_doctor")]
}

ael.Invariant("session_reference") {
    title = "ING-05 Bound retry references"
    statement = "Session Event ingest requires a binding and accepts a previous reference only alongside a current reference."
    category = "security"
    scope = [ref.component("kernel")]
}
impl.Bind(ref.invariant("session_reference")) {
    verified_by = [impl.symbol("session_ingest_rejects_unbound_or_invalid_retry_references")]
}

ael.Constraint("normal_durability") {
    title = "STO-01 NORMAL durability"
    statement = "NORMAL mode promises recovery after process crashes while recent commits may disappear after sudden power loss."
    category = "resource"
    scope = [ref.component("kernel")]
    when = [ael.ConfigGate { config = ref.component("kernel").config("synchronous"), any_of = ["NORMAL"] }]
}
