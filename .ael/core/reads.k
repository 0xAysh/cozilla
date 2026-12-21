import ael
import ael.impl
import ael.ref

ael.Invariant("local_df") {
    title = "SRC-01 Scope-local term filtering"
    statement = "High-frequency term filtering counts visible documents in the requested Scope Chain before ranking."
    description = "The drop decision is local. SQLite BM25 still uses global corpus statistics, which can move scores across the Gate threshold."
    category = "consistency"
    scope = [ref.component("retrieval")]
}
impl.Bind(ref.invariant("local_df")) {
    verified_by = [impl.symbol("src_01_df_drop_is_strictly_scope_local")]
}

ael.Invariant("rank_diversity") {
    title = "SRC-04 Lexical diversity"
    statement = "Greedy MMR balances lexical overlap and relevance with deterministic handling of near ties."
    category = "consistency"
    scope = [ref.component("retrieval")]
}
impl.Bind(ref.invariant("rank_diversity")) {
    verified_by = [impl.symbol("select_mmr_indices_diversifies_and_tiebreaks_within_1e_12")]
}

ael.Operation(ref.component("retrieval"), "rank") {
    title = "Rank scoped candidates"
    statement = "Search joins weighted FTS5 matches to scoped views and deduplicates candidates by Origin Root."
    effects = ["io", "blocking"]
    pre = ["Use an initialized scoped handle and typed retrieval options."]
    post = ["Return scored candidates with exact-entity and Scope bonuses. Anchor status stays unset in v3."]
    errors = {
        Storage = "Propagate query failure without broadening the Scope Chain."
    }
    preserves = [ref.invariant("local_df")]
}
impl.Bind(ref.component("retrieval").operation("rank")) {
    code = [
        impl.symbol("retrieve_scored_candidates")
        impl.symbol("build_fts5_match_expr")
        impl.symbol("compute_score")
    ]
}

ael.Operation(ref.component("retrieval"), "diversify") {
    title = "Diversify selected hits"
    statement = "Lexical MMR chooses among scored candidates without issuing another database query or consulting external models."
    effects = { has = ["allocates"], forbids = ["io", "blocking", "unsafe"] }
    pre = ["Provide ranked candidates, limit and MMR weight."]
    post = ["An empty input or zero limit yields no selection."]
    preserves = [ref.invariant("rank_diversity")]
}
impl.Bind(ref.component("retrieval").operation("diversify")) {
    code = [impl.symbol("select_mmr"), impl.symbol("select_mmr_indices")]
}

ael.Operation(ref.component("retrieval"), "slice") {
    title = "Expand a causal window"
    statement = "Slice resolves a visible center Event and reads neighboring Events in Lamport order through scoped views."
    effects = ["io", "blocking"]
    pre = ["Supply a scoped handle, center Event ID and window from zero through 20."]
    post = ["Return the center between earlier and later visible Events."]
    errors = {
        EventNotFound = "Missing and invisible centers produce the same error."
        InvalidInput = "Reject an oversized window before querying."
    }
}
impl.Bind(ref.component("retrieval").operation("slice")) {
    code = [impl.symbol("execute_slice")]
}

ael.State(ref.component("traces"), "traces") {
    title = "Trace evidence"
    statement = "Traces retain emitted IDs, candidate summaries, latency, citation outcomes and feedback for diagnostics and Replay."
    description = "TRC-01 stores up to ten Gate candidates and their pairwise Jaccard data. TRC-04 defaults to 30 days. Purge can compact evidence before expiry."
    form = "log"
    persistence = "disk"
    access = "shared_write"
    concurrency = "mvcc"
    consistency = "SQLite transaction snapshots"
    phases = ["recorded","annotated","expired"]
    transitions = [
        ael.Transition { from = "recorded", to = "annotated", via = [ref.component("sessions").operation("finalize_turn")], condition = "Stop supplies citation or model evidence." }
        ael.Transition { from = "recorded", to = "expired", via = [ref.component("traces").operation("expire")], condition = "Retention elapsed." }
        ael.Transition { from = "annotated", to = "expired", via = [ref.component("traces").operation("expire")], condition = "Retention elapsed." }
    ]
    preserves = [ref.invariant("purge_traces"), ref.invariant("stop_attribution")]
}
impl.Bind(ref.component("traces").state("traces")) {
    code = [impl.symbol("insert_trace"), impl.symbol("record_turn_outcome_in_tx"), impl.symbol("record_feedback")]
}

ael.Operation(ref.component("traces"), "commit_read") {
    title = "Commit read evidence"
    statement = "Search and slice recheck candidate Tombstones and attach the resulting Trace to the Session turn."
    reads = [ref.component("memory_records").state("tombstones")]
    writes = [ref.component("traces").state("traces"), ref.component("sessions").state("session_turns")]
    effects = ["io", "blocking"]
    pre = ["Release the scoped reader and supply collected candidates and emitted IDs."]
    post = ["Return the committed Trace ID and removed IDs so the caller filters its response."]
    errors = {
        Storage = "A failed transaction prevents a successful read receipt."
    }
    preserves = [ref.invariant("stop_attribution")]
}
impl.Bind(ref.component("traces").operation("commit_read")) {
    code = [impl.symbol("commit_read_trace")]
}

ael.Operation(ref.component("traces"), "expire") {
    title = "Expire old Traces"
    statement = "The writer lazily deletes Traces past the configured retention period outside the Gate commit path."
    writes = [ref.component("traces").state("traces")]
    effects = ["io", "blocking"]
    pre = ["Supply the writer, retention days and current time."]
    post = ["Return the number of expired Traces removed."]
    errors = {
        Storage = "Expiration failure can follow an already committed ingest or Item save."
    }
}
impl.Bind(ref.component("traces").operation("expire")) {
    code = [impl.symbol("purge_expired_traces")]
}
