import ael
import ael.impl
import ael.ref

ael.State(ref.component("cz_testkit"), "oracle") {
    title = "Reference visibility model"
    statement = "ReferenceOracle maintains independent Scope, Event, Item and Tombstone collections for comparisons against scoped reads."
    form = "model"
    persistence = "memory"
    access = "owner_only"
    concurrency = "single_owner"
    consistency = "The test advances the model alongside successful Kernel mutations."
}
impl.Bind(ref.component("cz_testkit").state("oracle")) {
    code = [impl.symbol("ReferenceOracle")]
}

ael.Operation(ref.component("cz_testkit"), "record") {
    title = "Mirror logical mutations"
    statement = "The oracle records accepted Scope and record changes and treats both erasure modes identically for visibility."
    writes = [ref.component("cz_testkit").state("oracle")]
    effects = { has = ["allocates"], forbids = ["io", "blocking", "unsafe"] }
    pre = ["Feed the same typed identities and lineage used by the Kernel test."]
    post = ["The in-memory model reflects logical erasure without attempting physical scrubbing."]
    errors = {
        Scope = "Reject a self-parent or missing parent."
    }
}
impl.Bind(ref.component("cz_testkit").operation("record")) {
    code = [
        impl.symbol("ReferenceOracle::ensure_scope", file="crates/cz-testkit/src/oracle.rs")
        impl.symbol("ReferenceOracle::record_event", file="crates/cz-testkit/src/oracle.rs")
        impl.symbol("ReferenceOracle::record_item", file="crates/cz-testkit/src/oracle.rs")
        impl.symbol("ReferenceOracle::forget", file="crates/cz-testkit/src/oracle.rs")
    ]
}

ael.Operation(ref.component("cz_testkit"), "visible") {
    title = "Compute expected visibility"
    statement = "ReferenceOracle resolves ancestry and applies trust, Tombstone and successor precedence without using SQLite."
    reads = [ref.component("cz_testkit").state("oracle")]
    effects = { has = ["allocates"], forbids = ["io", "blocking", "unsafe"] }
    pre = ["Use the same requested Scope Chain as the real read."]
    post = ["Return expected visible IDs and depths for comparison."]
    preserves = [ref.invariant("oracle_visibility")]
}
impl.Bind(ref.component("cz_testkit").operation("visible")) {
    code = [
        impl.symbol("ReferenceOracle::visible_events", file="crates/cz-testkit/src/oracle.rs")
        impl.symbol("ReferenceOracle::visible_items", file="crates/cz-testkit/src/oracle.rs")
    ]
}

ael.Invariant("oracle_visibility") {
    title = "VER-01 Differential visibility"
    statement = "The reference model predicts forgotten successor visibility independently of the SQL implementation."
    category = "consistency"
    scope = [ref.component("cz_testkit")]
}
impl.Bind(ref.invariant("oracle_visibility")) {
    verified_by = [impl.symbol("sto_08_open_04_shadowing_matches_reference_oracle")]
}
