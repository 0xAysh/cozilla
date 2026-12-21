import ael
import ael.impl
import ael.ref

ael.Component("bounded_reads") {
    title = "Bounded scoped reads"
    statement = "Typed list, batch and statistics reads give a vertical scoped evidence without exposing SQL or Trace side effects."
    description = "Every read opens a scoped handle, rejects widened Scope Chains and enforces explicit page and batch limits. Keyset cursors page descending Events and Pin-ordered Items. Citation counts omit Items the caller cannot see."
    parent = ref.component("cz_core")
    uses = [
        ael.Use(ref.component("kernel")) { purpose = "Report limit, privilege and storage errors." }
        ael.Use(ref.component("read_sandbox")) { purpose = "Open scoped handles and query visible views." }
        ael.Use(ref.component("ingest_pipeline")) { purpose = "Tokenize identifiers for Scope statistics." }
        ael.Use(ref.component("vocabulary")) { purpose = "Return typed pages, filters and statistics." }
        ael.Use(ref.component("rusqlite")) { purpose = "Run keyset and aggregate queries." }
    ]
    satisfies = [ref.requirement("scoped_recall"), ref.requirement("scope_isolation")]
}
impl.Bind(ref.component("bounded_reads")) {
    owns = [
        impl.glob("crates/cz-core/src/reads.rs")
    ]
    code = [impl.symbol("collect_scope_stats")]
}

ael.Invariant("bounded_reads") {
    title = "RT-41 Bounded scoped reads"
    statement = "Bounded reads reject Scope widening and oversized limits, then return only Events and Items that the scoped views expose."
    description = "Kind and ID filters apply before LIMIT. Cursors are exclusive and break ties by ID. Unseen internal source IDs stay hidden."
    category = "security"
    scope = [ref.component("bounded_reads"), ref.component("coding_vertical")]
}
impl.Bind(ref.invariant("bounded_reads")) {
    verified_by = [
        impl.symbol("rt41_scope_widening_fails_with_privilege_violation_even_for_empty_inputs")
        impl.symbol("rt41_limits_are_enforced_as_invalid_input")
        impl.symbol("rt41_list_events_never_returns_invisible_classes")
        impl.symbol("rt41_citation_counts_omit_foreign_and_invisible_item_ids")
    ]
}

ael.Operation(ref.component("bounded_reads"), "list") {
    title = "List scoped evidence"
    statement = "list_events, get_events and list_items page visible Events and Items with explicit bounds."
    interface = ref.interface("kernel_rust")
    calls = [ref.component("read_sandbox").operation("open_scoped")]
    reads = [
        ref.component("memory_records").state("items")
        ref.component("memory_records").state("tombstones")
    ]
    effects = ["io", "blocking"]
    pre = ["Supply a bound RequestContext, a Scope Chain narrower than the binding and a limit within the documented maximum."]
    post = ["Return Events by descending lamport and ID. Return Items in Zone 1 Pin order. Omit tombstoned, tainted and out-of-scope rows."]
    errors = {
        InvalidInput = "Reject zero or oversized limits, kind lists and ID batches."
        PrivilegeViolation = "Reject Scope Chains outside the Scope Binding."
        Storage = "Propagate failed scoped queries."
    }
    preserves = [ref.invariant("bounded_reads")]
}
impl.Bind(ref.component("bounded_reads").operation("list")) {
    code = [
        impl.symbol("Kernel::list_events", file="crates/cz-core/src/reads.rs")
        impl.symbol("Kernel::get_events", file="crates/cz-core/src/reads.rs")
        impl.symbol("Kernel::list_items", file="crates/cz-core/src/reads.rs")
    ]
}

ael.Operation(ref.component("bounded_reads"), "statistics") {
    title = "Summarize Scopes and citations"
    statement = "scope_stats counts visible rows and top tags per Scope, and citation_counts_for_items counts recent Trace citations of visible Items."
    interface = ref.interface("kernel_rust")
    calls = [ref.component("read_sandbox").operation("open_scoped")]
    reads = [ref.component("traces").state("traces")]
    effects = ["io", "blocking"]
    pre = ["Supply a bound RequestContext and the resolved Scope Chain."]
    post = ["Exclude invisible rows from counts. Ignore Traces from sibling Scopes and omit foreign or invisible Item IDs."]
    errors = {
        PrivilegeViolation = "Reject Scope Chains outside the Scope Binding."
        Storage = "Propagate failed scoped queries."
    }
    preserves = [ref.invariant("bounded_reads")]
}
impl.Bind(ref.component("bounded_reads").operation("statistics")) {
    code = [
        impl.symbol("Kernel::scope_stats", file="crates/cz-core/src/reads.rs")
        impl.symbol("Kernel::citation_counts_for_items", file="crates/cz-core/src/reads.rs")
    ]
}

ael.Component("recall_seam") {
    title = "Typed recall seam"
    statement = "The recall seam retrieves trace-free candidates, inspects warm Zone 1 and commits Zone 1 and Gate turns atomically."
    description = "Visibility checks reuse the single SQL source in sandbox.rs, so the commit sees exactly what scoped reads see. The seam knows no Recall markup. A vertical supplies the rendered Pin IDs, candidates and payload."
    parent = ref.component("cz_core")
    uses = [
        ael.Use(ref.component("kernel")) { purpose = "Take the writer and report Conflict, Busy and invalid payloads." }
        ael.Use(ref.component("read_sandbox")) { purpose = "Revalidate Pins, candidates and sources with WriterVisibility inside the transaction." }
        ael.Use(ref.component("retrieval")) { purpose = "Run the same scored candidate retrieval as search." }
        ael.Use(ref.component("sessions")) { purpose = "Apply Zone 1 updates and register the turn ledger row." }
        ael.Use(ref.component("traces")) { purpose = "Insert the Gate Trace." }
        ael.Use(ref.component("seams")) { purpose = "Time the commit and issue Trace IDs." }
        ael.Use(ref.component("vocabulary")) { purpose = "Carry recall requests, receipts and warm state." }
        ael.Use(ref.component("rusqlite")) { purpose = "Run the BEGIN IMMEDIATE commit." }
    ]
    satisfies = [ref.requirement("scoped_recall")]
}
impl.Bind(ref.component("recall_seam")) {
    owns = [
        impl.glob("crates/cz-core/src/recall.rs")
    ]
    code = [impl.symbol("CommitBusyTimeout"), impl.symbol("revalidate_recall")]
}

ael.Invariant("atomic_recall") {
    title = "PRV-04 Atomic recall commit"
    statement = "commit_recall persists Zone 1, last turn time, Trace and turn ledger row together, or writes nothing when any referenced ID is no longer visible."
    description = "The writer revalidates payload candidates, rendered Pins and referenced source IDs through the shared visibility SQL. An invisible ID returns Conflict and the vertical re-plans from fresh reads. A failed ledger write rolls the whole commit back."
    category = "consistency"
    scope = [ref.component("recall_seam"), ref.component("coding_vertical")]
}
impl.Bind(ref.invariant("atomic_recall")) {
    verified_by = [
        impl.symbol("rt36_rt40_invalidation_between_retrieval_and_commit_conflicts_with_zero_writes")
        impl.symbol("rt36_failed_ledger_write_rolls_back_trace_zone1_and_last_turn_at")
        impl.symbol("commit_recall_rejects_inconsistent_inputs_before_locking")
        impl.symbol("rt40_threaded_writer_racing_gate_never_renders_unpersisted_ids")
    ]
}

ael.Operation(ref.component("recall_seam"), "retrieve") {
    title = "Retrieve recall candidates"
    statement = "retrieve_recall_candidates runs scoped FTS5 scoring and Origin-Root deduplication without writing a Trace."
    interface = ref.interface("kernel_rust")
    calls = [
        ref.component("read_sandbox").operation("open_scoped")
        ref.component("retrieval").operation("rank")
    ]
    effects = ["io", "blocking"]
    pre = ["Supply a limit from 1 through 50 and a Scope Chain within the binding."]
    post = ["Return candidates in rank order with word sets and citation tokens. Apply the configured ScoringProfile. Exclude caller Session Events and Pins on request."]
    errors = {
        InvalidInput = "Reject limits outside 1 through 50."
        PrivilegeViolation = "Reject widened Scope Chains."
        Storage = "Propagate failed queries."
    }
}
impl.Bind(ref.component("recall_seam").operation("retrieve")) {
    code = [impl.symbol("Kernel::retrieve_recall_candidates", file="crates/cz-core/src/recall.rs")]
    verified_by = [impl.symbol("retrieve_recall_candidates_reproduces_gate_trace_candidates")]
}

ael.Operation(ref.component("recall_seam"), "inspect_zone1") {
    title = "Inspect warm Zone 1"
    statement = "inspect_zone1_state reports the cached Zone 1 hash and the rendered Pins that this caller can still see."
    interface = ref.interface("kernel_rust")
    calls = [ref.component("read_sandbox").operation("open_scoped")]
    reads = [ref.component("sessions").state("session_state")]
    effects = ["io", "blocking"]
    pre = ["Supply the resolved Scope Chain. A bound Session is optional."]
    post = ["Expose only Pin IDs visible to the caller. Report any missing rendered Pin so the vertical recompiles."]
    errors = {
        PrivilegeViolation = "Reject widened Scope Chains."
        Storage = "Propagate failed scoped queries instead of reusing unverified Pins."
    }
    preserves = [ref.invariant("pin_refresh")]
}
impl.Bind(ref.component("recall_seam").operation("inspect_zone1")) {
    code = [impl.symbol("Kernel::inspect_zone1_state", file="crates/cz-core/src/recall.rs")]
    verified_by = [impl.symbol("inspect_zone1_state_returns_only_pins_visible_to_the_caller")]
}

ael.Operation(ref.component("recall_seam"), "commit_zone1") {
    title = "Commit Zone 1 state"
    statement = "commit_zone1 revalidates every rendered Pin and persists the Zone 1 cache row for a bound Session."
    interface = ref.interface("kernel_rust")
    calls = [ref.component("sessions").operation("apply_zone1")]
    writes = [ref.component("sessions").state("session_state")]
    effects = ["io", "blocking"]
    pre = ["Bind a Session and keep the update within its documented bounds."]
    post = ["Persist atomically under BEGIN IMMEDIATE or write nothing."]
    errors = {
        InvalidInput = "Reject a missing Session or oversized update."
        Conflict = "A rendered Pin is no longer visible."
        Busy = "The writer stayed locked past the short commit timeout."
    }
    preserves = [ref.invariant("pin_refresh"), ref.invariant("atomic_recall")]
}
impl.Bind(ref.component("recall_seam").operation("commit_zone1")) {
    code = [impl.symbol("Kernel::commit_zone1", file="crates/cz-core/src/recall.rs")]
    verified_by = [impl.symbol("commit_zone1_persists_the_same_session_state_as_compile_zone1")]
}

ael.Operation(ref.component("recall_seam"), "commit_recall") {
    title = "Commit a Gate turn"
    statement = "commit_recall atomically revalidates visibility, applies an optional Zone 1 update and records the Gate Trace and turn."
    description = "The commit caps SQLite busy timeout at 25 ms and restores the configured value on every exit path. A Busy error tells the vertical to render without Trace or turn IDs."
    interface = ref.interface("kernel_rust")
    calls = [
        ref.component("sessions").operation("apply_zone1")
        ref.component("sessions").operation("start_turn")
    ]
    reads = [ref.component("memory_records").state("tombstones")]
    writes = [
        ref.component("sessions").state("session_state")
        ref.component("sessions").state("session_turns")
        ref.component("traces").state("traces")
    ]
    effects = ["io", "blocking"]
    pre = ["Validate trigger, floats, turn ID, cursor and payload size before taking the writer."]
    post = ["Return the Trace ID, the turn ID and exactly the emitted IDs. Write nothing on Conflict, Busy or failure."]
    errors = {
        Conflict = "Any candidate, rendered Pin or source ID is no longer visible. Nothing is written."
        Busy = "The writer stayed locked past 25 ms."
        InvalidInput = "Reject inconsistent inputs before locking."
        Storage = "Other transaction failures propagate and roll back."
    }
    preserves = [ref.invariant("atomic_recall"), ref.invariant("busy_fallback")]
}
impl.Bind(ref.component("recall_seam").operation("commit_recall")) {
    code = [impl.symbol("Kernel::commit_recall", file="crates/cz-core/src/recall.rs")]
    verified_by = [impl.symbol("commit_recall_happy_path_writes_the_same_rows_as_run_gate")]
}
