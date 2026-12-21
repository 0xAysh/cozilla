import ael
import ael.impl
import ael.ref

ael.Config(ref.component("memory_records"), "unbound_session") {
    title = "Unbound Session policy"
    statement = "KernelConfig decides whether ordinary saves without Session identity enter pending Quarantine by default."
    values = ["Quarantine","Provisional"]
    default = "Quarantine"
}

ael.State(ref.component("memory_records"), "items") {
    title = "Versioned Items"
    statement = "Items retain Origin Root, provenance and separate Supersession and Correction links for scoped visibility."
    description = "New saves may start active or quarantined. Freshness is separate from lifecycle. V3 has no Bi-Temporal Validity columns."
    form = "store"
    persistence = "disk"
    access = "shared_write"
    concurrency = "mvcc"
    consistency = "SQLite transaction snapshots"
    phases = ["quarantined","active","retired"]
    transitions = [
        ael.Transition { from = "quarantined", to = "active", via = [ref.component("memory_records").operation("approve_item")], condition = "Human Approval and no Tombstone." }
        ael.Transition { from = "active", to = "quarantined", via = [ref.component("memory_records").operation("quarantine")], condition = "A direct or dependent Quarantine blocks recall." }
        ael.Transition { from = "active", to = "retired", via = [ref.component("memory_records").operation("forget"), ref.component("memory_records").operation("quarantine")], condition = "Forget an active Item or retire a copy of a quarantined Origin Root." }
    ]
    preserves = [ref.invariant("pin_authority")]
}
impl.Bind(ref.component("memory_records").state("items")) {
    code = [impl.symbol("save_item"), impl.symbol("approve_item"), impl.symbol("quarantine_item")]
}

ael.State(ref.component("memory_records"), "items_fts") {
    title = "Item full-text index"
    statement = "The external-content FTS5 index uses porter unicode61 over tags, title and body with matching SQLite rowids."
    form = "cache"
    persistence = "disk"
    access = "shared_write"
    concurrency = "mvcc"
    derived_from = ref.component("memory_records").state("items")
    consistency = "Same transaction as the source mutation. Doctor compares index terms against external content."
    invalidation = "Insert, update and delete triggers replace terms. Purge also optimizes the index."
}

ael.State(ref.component("memory_records"), "tombstones") {
    title = "Erasure markers"
    statement = "A unique target ID preserves the first deletion time and reason across retries."
    description = "Ephemeral Scope collection can also insert markers. The marker itself does not certify checkpoint completion."
    form = "store"
    persistence = "disk"
    access = "shared_write"
    concurrency = "append_only"
    consistency = "SQLite transaction snapshots"
    phases = ["absent","present"]
    transitions = [
        ael.Transition { from = "absent", to = "present", via = [ref.component("memory_records").operation("forget")], condition = "Approved Hide or Purge inserts the marker." }
        ael.Transition { from = "present", to = "present", via = [ref.component("memory_records").operation("forget")], condition = "Repeat requests preserve the original marker and may complete physical cleanup." }
    ]
    preserves = [ref.invariant("physical_purge")]
}
impl.Bind(ref.component("memory_records").state("tombstones")) {
    code = [impl.symbol("forget_target_inner"), impl.symbol("filter_tombstoned_ids_in_tx")]
}

ael.State(ref.component("memory_records"), "anchors") {
    title = "Anchor sidecars"
    statement = "Item saves can insert Anchor references atomically and erasure removes them with cascading anchor_cache cleanup."
    description = "V3 has no runtime Freshness reader. anchor_cache is schema-only. The search multiplier stays neutral."
    form = "store"
    persistence = "disk"
    access = "shared_write"
    concurrency = "mvcc"
    consistency = "SQLite transaction snapshots"
}
impl.Bind(ref.component("memory_records").state("anchors")) {
    code = [impl.symbol("save_item"), impl.symbol("forget_target_inner")]
}

ael.Invariant("preview_mask") {
    title = "STO-09 Masked preview"
    statement = "Preview withholds tainted and already forgotten content before the operator chooses whether to proceed."
    category = "security"
    scope = [ref.component("memory_records")]
}
impl.Bind(ref.invariant("preview_mask")) {
    verified_by = [impl.symbol("review_forget_preview_withholds_tainted_and_forgotten_payloads")]
}

ael.Invariant("provenance_size") {
    title = "TNT-03 Bounded provenance"
    statement = "Item saves bound individual references and serialized source_ids so accepted records remain readable through sandbox limits."
    category = "safety"
    scope = [ref.component("memory_records")]
}
impl.Bind(ref.invariant("provenance_size")) {
    verified_by = [impl.symbol("review_provenance_limits_preserve_scoped_item_readability")]
}

ael.Operation(ref.component("memory_records"), "save_item") {
    title = "Govern Item creation"
    statement = "Item saves check lineage in scoped reads and evaluate Session Taint and protection inside the writer transaction."
    description = "TNT-05 quarantines tainted unapproved saves. Unbound Sessions default to pending Quarantine. Correction reports visible dependents separately from Supersession."
    calls = [ref.component("read_sandbox").operation("open_resolved"), ref.component("traces").operation("expire")]
    reads = [ref.component("sessions").state("session_state")]
    writes = [
        ref.component("memory_records").state("items")
        ref.component("memory_records").state("items_fts")
        ref.component("memory_records").state("anchors")
        ref.component("traces").state("traces")
    ]
    effects = ["io", "blocking"]
    pre = ["Provide validated identity, a bound Scope and at most one visible predecessor."]
    post = ["Commit the Item, optional Anchor rows and save Trace together. Explicit Human Approval takes precedence over ordinary taint and privilege branches."]
    errors = {
        InvalidInput = "Reject non-object metadata or incompatible lineage. Reserved keys are stripped."
        LineageCycle = "Abort cyclic lineage."
        PayloadTooLarge = "Reject excessive provenance before insertion."
        Storage = "Trace expiry can fail after the Item commit. Inspect the result before retrying."
    }
    preserves = [ref.invariant("pin_authority"), ref.invariant("provenance_size")]
}
impl.Bind(ref.component("memory_records").operation("save_item")) {
    code = [impl.symbol("save_item"), impl.symbol("check_lineage_acyclic"), impl.symbol("find_visible_dependents")]
}

ael.Operation(ref.component("memory_records"), "approve_item") {
    title = "Approve quarantined Item"
    statement = "Kernel::approve_item promotes a quarantined Item and honors a pending Pin request under Human Approval."
    reads = [ref.component("memory_records").state("tombstones")]
    writes = [ref.component("memory_records").state("items"), ref.component("ingest_pipeline").state("events")]
    effects = ["io", "blocking"]
    pre = ["Require a live quarantined Item and explicit Human Approval."]
    post = ["Clear pending metadata, activate the trusted Item and append an audit Event atomically."]
    errors = {
        ItemNotFound = "The ID is absent."
        InvalidInput = "A Tombstone or non-quarantined status prevents promotion."
    }
    preserves = [ref.invariant("pin_authority"), ref.invariant("reason_redaction")]
}
impl.Bind(ref.component("memory_records").operation("approve_item")) {
    code = [impl.symbol("approve_item")]
}

ael.Operation(ref.component("memory_records"), "quarantine") {
    title = "Quarantine unsafe lineage"
    statement = "Kernel::quarantine_item isolates the target, retires related copies and follows relying Items through a bounded traversal."
    reads = [ref.component("memory_records").state("tombstones")]
    writes = [ref.component("memory_records").state("items")]
    effects = ["io", "blocking"]
    pre = ["Require a nonempty reason and an existing target without a Tombstone."]
    post = ["Keep forgotten successor status intact and report the affected Items."]
    errors = {
        ItemNotFound = "Missing or forgotten targets cannot enter Quarantine."
        InvalidInput = "Reject empty reasons."
    }
    preserves = [ref.invariant("reason_redaction")]
}
impl.Bind(ref.component("memory_records").operation("quarantine")) {
    code = [impl.symbol("quarantine_item")]
}

ael.Operation(ref.component("memory_records"), "inspect") {
    title = "Preview erasure"
    statement = "Kernel::inspect_forget_target returns a masked preview without changing the target or issuing approval."
    reads = [
        ref.component("memory_records").state("items")
        ref.component("ingest_pipeline").state("events")
        ref.component("memory_records").state("tombstones")
    ]
    effects = ["io", "blocking"]
    pre = ["Identify an Event or Item with TombstoneTarget."]
    post = ["Withhold tainted or forgotten payloads before display."]
    errors = {
        EventNotFound = "No matching Event."
        ItemNotFound = "No matching Item."
    }
    preserves = [ref.invariant("preview_mask")]
}
impl.Bind(ref.component("memory_records").operation("inspect")) {
    code = [impl.symbol("inspect_forget_target")]
}

ael.Operation(ref.component("memory_records"), "forget") {
    title = "Hide or purge records"
    statement = "Approved erasure inserts a Tombstone and optionally scrubs content, associated Trace evidence and index terms."
    description = "Restore secure_delete on exit, including early failures. Keep forgotten active successors shadowing and quarantined successors quarantined."
    writes = [
        ref.component("memory_records").state("items")
        ref.component("memory_records").state("tombstones")
        ref.component("memory_records").state("anchors")
        ref.component("ingest_pipeline").state("events")
        ref.component("ingest_pipeline").state("events_fts")
        ref.component("memory_records").state("items_fts")
        ref.component("traces").state("traces")
    ]
    effects = ["io", "blocking"]
    pre = ["Supply Human Approval, target, mode and nonblank reason."]
    post = ["Keep identifiers and lineage. Purge enables secure_delete, optimizes affected FTS5 data, commits, then verifies wal_checkpoint(TRUNCATE)."]
    errors = {
        Busy = "A reader can block truncation after commit. Retry the same target once readers close."
        Storage = "A failed transaction rolls back. Post-commit errors require checking cleanup separately."
        InvalidInput = "An empty reason prevents mutation."
    }
    preserves = [ref.invariant("physical_purge"), ref.invariant("purge_traces"), ref.invariant("reason_redaction")]
}
impl.Bind(ref.component("memory_records").operation("forget")) {
    code = [
        impl.symbol("forget_target")
        impl.symbol("forget_target_inner")
        impl.symbol("scrub_purged_target_from_traces")
    ]
}

ael.Flow("purge_retry") {
    title = "Finish an interrupted Purge"
    statement = "A blocked WAL checkpoint leaves a committed Tombstone whose physical cleanup can be retried safely."
    mode = "recovery"
    trigger = "Purge returns Busy during WAL truncation"
    recovers = [ref.component("memory_records").state("tombstones"), ref.interface("sqlite_v3")]
    steps = [
        "Allow active readers to release snapshots. Keep the original target ID."
        ref.component("memory_records").operation("inspect")
        ref.component("tty_approval").operation("challenge")
        ref.component("kernel").operation("forget")
        "Report completion only after the truncating checkpoint succeeds."
    ]
    preserves = [ref.invariant("physical_purge")]
}

ael.Constraint("unbound_quarantine") {
    title = "TNT-05 Unbound Quarantine"
    statement = "Under the default policy, unapproved saves without a Session enter Quarantine even on otherwise clean Channels."
    description = "Explicit approval takes precedence. A tainted Channel already enters Quarantine. No dedicated verifier covers both settings."
    category = "security"
    scope = [ref.component("memory_records")]
    when = [ael.ConfigGate { config = ref.component("memory_records").config("unbound_session"), any_of = ["Quarantine"] }]
}

ael.Flow("item_approval") {
    title = "Promote a quarantined Item"
    statement = "The CLI checks operator intent before each requested Item enters its own Kernel approval transaction."
    mode = "pipeline"
    trigger = "mem approve with Item IDs"
    steps = [
        ref.component("tty_approval").operation("challenge")
        "Reuse the confirmed approval for this batch. Do not assume batch-wide rollback."
        ref.component("memory_records").operation("approve_item")
    ]
    preserves = [ref.invariant("human_challenge"), ref.invariant("pin_authority")]
}
impl.Bind(ref.flow("item_approval")) {
    code = [impl.symbol("Kernel::approve_item", file="crates/cz-core/src/kernel.rs"), impl.symbol("cmd_approve")]
    verified_by = [impl.symbol("inbox_and_batch_approve_flow_including_tainted_and_session_clear")]
}
