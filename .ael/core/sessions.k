import ael
import ael.impl
import ael.ref

ael.State(ref.component("sessions"), "session_state") {
    title = "Session watermark and cache"
    statement = "Session state persists taint, first reason, Watchlist, last turn time, Scope Chain hash and rendered Pin IDs."
    description = "Ephemeral Scope collection retains this state. Explicit pruning has its own approval path. A warm hit returns the hash and Pin IDs with empty Markdown."
    form = "store"
    persistence = "disk"
    access = "shared_write"
    concurrency = "mvcc"
    consistency = "SQLite transaction snapshots"
    phases = ["clean","tainted"]
    transitions = [
        ael.Transition { from = "clean", to = "tainted", via = [ref.component("sessions").operation("mark_taint")], condition = "An untrusted Channel or tool taints the Session." }
        ael.Transition { from = "tainted", to = "clean", via = [ref.component("sessions").operation("clear_session_taint")], condition = "Explicit Human Approval clears the watermark for future writes." }
    ]
    preserves = [ref.invariant("session_contagion"), ref.invariant("warm_update")]
}
impl.Bind(ref.component("sessions").state("session_state")) {
    code = [
        impl.symbol("read_session_state")
        impl.symbol("mark_session_tainted_in_tx")
        impl.symbol("apply_zone1_update_in_tx")
    ]
}

ael.State(ref.component("sessions"), "session_turns") {
    title = "Session turn ledger"
    statement = "The composite Session and turn key separates overlapping prompts and stores transcript cursors and ordered Trace IDs."
    form = "store"
    persistence = "disk"
    access = "shared_write"
    concurrency = "mvcc"
    consistency = "SQLite transaction snapshots"
    phases = ["active","finalized"]
    transitions = [
        ael.Transition { from = "active", to = "finalized", via = [ref.component("sessions").operation("finalize_turn")], condition = "Stop consumes the specified turn or the newest active turn when unspecified." }
        ael.Transition { from = "finalized", to = "active", via = [ref.component("sessions").operation("start_turn")], condition = "A new start for the same key resets cursor and Trace IDs." }
    ]
    preserves = [ref.invariant("stop_attribution"), ref.invariant("turn_trace_cap")]
}
impl.Bind(ref.component("sessions").state("session_turns")) {
    code = [
        impl.symbol("start_session_turn_in_tx")
        impl.symbol("append_session_turn_trace_in_tx")
        impl.symbol("finalize_turn_in_tx")
    ]
}

ael.Invariant("warm_update") {
    title = "ZON-02 Concurrent cache updates"
    statement = "A staged Zone 1 update cannot overwrite a changed compilation whose timestamp is newer than the staged write."
    category = "consistency"
    scope = [ref.component("sessions")]
}
impl.Bind(ref.invariant("warm_update")) {
    verified_by = [impl.symbol("apply_zone1_update_in_tx_prevents_stale_lost_update")]
}

ael.Invariant("turn_trace_cap") {
    title = "TRC-02 Bounded Trace list"
    statement = "Ledger append deduplicates Trace IDs and preserves the first entry when trimming to 256 entries."
    category = "consistency"
    scope = [ref.component("sessions")]
}
impl.Bind(ref.invariant("turn_trace_cap")) {
    verified_by = [impl.symbol("append_session_turn_trace_dedups_and_caps_at_256_preserving_index_0")]
}

ael.Operation(ref.component("sessions"), "mark_taint") {
    title = "Mark Session Taint"
    statement = "The writer upserts the Session watermark and preserves the first recorded reason and time."
    writes = [ref.component("sessions").state("session_state")]
    effects = ["io", "blocking"]
    pre = ["Provide Session, Scope, Author and a nonblank reason in the active transaction."]
    post = ["The redacted reason survives process exits once the caller commits."]
    errors = {
        InvalidInput = "Reject blank reasons before writing."
    }
    preserves = [ref.invariant("session_contagion"), ref.invariant("reason_redaction")]
}
impl.Bind(ref.component("sessions").operation("mark_taint")) {
    code = [impl.symbol("mark_session_tainted_in_tx"), impl.symbol("is_session_tainted_in_tx")]
}

ael.Operation(ref.component("sessions"), "clear_session_taint") {
    title = "Clear Session Taint"
    statement = "Kernel::clear_session_taint clears the current watermark and appends a taint_cleared audit Event in one transaction."
    writes = [ref.component("sessions").state("session_state"), ref.component("ingest_pipeline").state("events")]
    effects = ["io", "blocking"]
    pre = ["Require an existing Session and Human Approval."]
    post = ["Clear reason and timestamp without promoting previously tainted records."]
    errors = {
        InvalidInput = "Reject an unknown Session."
        Storage = "An audit failure rolls back the clear."
    }
    preserves = [ref.invariant("reason_redaction")]
}
impl.Bind(ref.component("sessions").operation("clear_session_taint")) {
    code = [impl.symbol("clear_session_taint_in_tx")]
}

ael.Operation(ref.component("sessions"), "start_turn") {
    title = "Start a turn"
    statement = "The Gate commit installs the initial Trace ID and cursor for a Session-local turn."
    writes = [ref.component("sessions").state("session_turns")]
    effects = ["io", "blocking"]
    pre = ["Hold the Gate transaction and supply a valid turn ID."]
    post = ["Reset the ledger row for that key and prune older finalized rows."]
    errors = {
        InvalidInput = "An invalid ID aborts the enclosing transaction."
    }
}
impl.Bind(ref.component("sessions").operation("start_turn")) {
    code = [impl.symbol("start_session_turn_in_tx")]
}

ael.Operation(ref.component("sessions"), "finalize_turn") {
    title = "Finalize a turn"
    statement = "Kernel::finalize_turn backfills the model, evaluates citations and consumes the matching ledger row atomically."
    writes = [ref.component("sessions").state("session_turns"), ref.component("traces").state("traces")]
    effects = ["io", "blocking"]
    pre = ["Supply the Session and optional explicit turn, observed model and assistant text."]
    post = ["No matching or already finalized turn yields a no-op. Missing Traces do not invalidate other outcomes."]
    errors = {
        InvalidInput = "Reject malformed turn or model identity."
        Storage = "Uncommitted attribution rolls back with finalization."
    }
    preserves = [ref.invariant("stop_attribution")]
}
impl.Bind(ref.component("sessions").operation("finalize_turn")) {
    code = [impl.symbol("finalize_turn_in_tx")]
}

ael.Operation(ref.component("sessions"), "apply_zone1") {
    title = "Apply staged Zone 1"
    statement = "A guarded timestamp comparison protects newer Zone 1 cache metadata from an older staged compilation."
    writes = [ref.component("sessions").state("session_state")]
    effects = ["io", "blocking"]
    pre = ["Hold the writer transaction and pass the previously observed compilation time."]
    post = ["Store hash, Pin IDs and Scope Chain hash or skip a newer concurrent update."]
    errors = {
        Storage = "Propagate write failure to the enclosing transaction."
    }
    preserves = [ref.invariant("warm_update")]
}
impl.Bind(ref.component("sessions").operation("apply_zone1")) {
    code = [impl.symbol("apply_zone1_update_in_tx")]
}
