import ael
import ael.impl
import ael.ref

ael.Config(ref.component("coding_vertical"), "policy") {
    title = "Gate policy"
    statement = "GatePolicy validates live thresholds, margin, MMR weight and Recall Card limits when CodingHarness is constructed."
    description = "An invalid policy cannot construct a harness. Replay accepts a separate candidate policy and validates it too. Neither path recalculates scores for a different tokenizer or corpus. The Kernel itself only validates the neutral ScoringProfile and EchoMarkers that policy.rs supplies."
    set_at = "boot"
}
impl.Bind(ref.component("coding_vertical").config("policy")) {
    code = [impl.symbol("GatePolicy::validate", file="crates/cz-coding/src/types.rs"), impl.symbol("evaluate_gate_policy")]
}

ael.Measure("zone1_tokens") {
    title = "Zone 1 size"
    statement = "TokenCount estimates the complete rendered L0 TOC including comment wrappers and Memory Map."
    unit = "estimated tokens"
    scope = [ref.component("coding_vertical")]
}
impl.Bind(ref.measure("zone1_tokens")) {
    verified_by = [impl.symbol("p5_zone1_800_token_cap_overflow_warning_and_p6_compile_determinism")]
}

ael.Measure("card_tokens") {
    title = "Recall Card size"
    statement = "TokenCount measures the entire Gate Recall Card including its opening and closing markup."
    unit = "estimated tokens"
    scope = [ref.component("coding_vertical")]
}
impl.Bind(ref.measure("card_tokens")) {
    verified_by = [impl.symbol("p4_scoring_monotonicity_cold_start_and_self_echo_exclusion")]
}

ael.Measure("gate_p99") {
    title = "Gate p99 latency"
    statement = "CON-13 targets end-to-end Gate latency at the provisional production scale envelope."
    description = "Unmeasured. gate_completes_under_50ms_on_seeded_store asserts the median on a smaller seeded store and cannot verify this percentile."
    unit = "ms"
    scope = [ref.component("coding_vertical")]
}

ael.Constraint("gate_latency") {
    title = "CON-13 Gate latency target"
    statement = "The Gate targets p99 below 50 ms at the provisional scale envelope. This remains unmeasured."
    category = "resource"
    scope = [ref.component("coding_vertical")]
    bounds = [ael.Bound { measure = ref.measure("gate_p99"), op = "<", limit = 50, workload = "1M Events and 50k Items on a laptop SSD with a 2 GB store" }]
}

ael.Invariant("zone1_budget") {
    title = "INV-03 ZON-01 Prefix budget"
    statement = "A cold compilation deterministically renders the bounded L0 TOC and reports omitted Pins on overflow."
    description = "Reserve room for the bucketed Memory Map. P5 also exercises p5_proptest_zone1_never_exceeds_800_tokens_and_is_deterministic inside proptest!, outside the symbol index."
    category = "budget"
    scope = [ref.component("coding_vertical")]
    assumes = [ref.assumption("token_estimate")]
    bounds = [ael.Bound { measure = ref.measure("zone1_tokens"), op = "<=", limit = 800 }]
}
impl.Bind(ref.invariant("zone1_budget")) {
    verified_by = [
        impl.symbol("p5_zone1_800_token_cap_overflow_warning_and_p6_compile_determinism")
        impl.symbol("p5_long_32_scope_chain_still_respects_800_token_zone1_cap")
    ]
}

ael.Invariant("pin_refresh") {
    title = "ZON-02 Warm Pin invalidation"
    statement = "A changed Scope Chain or vanished rendered Pin invalidates Zone 1 even during a warm Session."
    category = "security"
    scope = [ref.component("coding_vertical")]
}
impl.Bind(ref.invariant("pin_refresh")) {
    verified_by = [
        impl.symbol("rt_29_warm_zone1_pull_verified_pin_invalidation_on_forget_and_purge")
        impl.symbol("rt_26_scope_chain_change_forces_zone1_recompile_and_drops_private_pins")
    ]
}

ael.Invariant("gate_card") {
    title = "GAT-02 Bounded Recall Card"
    statement = "The live Gate counts wrapper bytes and emits no Recall Card when the selected material cannot fit."
    category = "budget"
    scope = [ref.component("coding_vertical")]
    assumes = [ref.assumption("token_estimate")]
    bounds = [ael.Bound { measure = ref.measure("card_tokens"), op = "<=", limit = 250 }]
}
impl.Bind(ref.invariant("gate_card")) {
    verified_by = [
        impl.symbol("p4_scoring_monotonicity_cold_start_and_self_echo_exclusion")
        impl.symbol("live_vs_replay_parity_for_token_budget_exceeded_and_margin_too_small")
    ]
}

ael.Invariant("decision_parity") {
    title = "INV-02 Gate decision parity"
    statement = "Live Gate and Replay use the same evaluator for score, margin, exact entities, Pins and token packing."
    category = "consistency"
    scope = [ref.component("coding_vertical")]
}
impl.Bind(ref.invariant("decision_parity")) {
    verified_by = [
        impl.symbol("evaluate_gate_policy_covers_all_eight_decision_reasons")
        impl.symbol("live_vs_replay_parity_for_token_budget_exceeded_and_margin_too_small")
        impl.symbol("legacy_pre_byte_cost_stored_trace_replays_cleanly")
    ]
}

ael.Invariant("cited_retention") {
    title = "TRC-03 Cited ID retention"
    statement = "Dropping any cited ID counts as helped loss even when the replayed Gate still fires."
    category = "safety"
    scope = [ref.component("coding_vertical")]
}
impl.Bind(ref.invariant("cited_retention")) {
    verified_by = [impl.symbol("rt_30_replay_fails_when_tighter_token_cap_drops_cited_id")]
}

ael.Operation(ref.component("coding_vertical"), "compile_zone1") {
    title = "Compile the L0 TOC"
    statement = "CodingHarness::compile_zone1 and Gate preparation share a bounded compiler that checks the previously rendered Pins."
    description = "The compiler reads through bounded scoped reads and inspect_zone1_state. A standalone call persists a recompile with Kernel::commit_zone1. The Gate hands the same update to commit_recall. TTL uses last_turn_at."
    interface = ref.interface("coding_harness")
    calls = [
        ref.component("bounded_reads").operation("list")
        ref.component("bounded_reads").operation("statistics")
        ref.component("recall_seam").operation("inspect_zone1")
        ref.component("recall_seam").operation("commit_zone1")
    ]
    effects = ["io", "blocking"]
    pre = ["Supply the resolved Scope Chain, cached Session metadata and cold refresh flag."]
    post = ["Warm reuse returns an empty Markdown field and existing hash. Recompile on first use, forced refresh, idle expiry, chain change or vanished Pin."]
    errors = {
        Storage = "Propagate a failed scoped query instead of reusing unverified Pins."
        InvariantViolation = "Reject oversized rendered output."
    }
    preserves = [ref.invariant("zone1_budget"), ref.invariant("pin_refresh")]
}
impl.Bind(ref.component("coding_vertical").operation("compile_zone1")) {
    code = [
        impl.symbol("CodingHarness::compile_zone1", file="crates/cz-coding/src/harness.rs")
        impl.symbol("prepare_zone1")
        impl.symbol("compile_zone1")
        impl.symbol("build_memory_map")
    ]
}

ael.Operation(ref.component("coding_vertical"), "prepare") {
    title = "Stage Gate recall"
    statement = "The Gate combines prompt and file hints, scores trace-free candidates from the Kernel and stages Zone 1 and Zone 2."
    interface = ref.interface("coding_harness")
    calls = [
        ref.component("coding_vertical").operation("compile_zone1")
        ref.component("recall_seam").operation("retrieve")
        ref.component("coding_vertical").operation("evaluate")
    ]
    effects = ["io", "blocking"]
    pre = ["Validate optional turn ID and cursor. Read on scoped handles without taking the writer."]
    post = ["Exclude self-Session Events and pinned Items from ordinary candidates. Build the same top-ten candidate universe for live decisions and Replay."]
    errors = {
        InvalidInput = "Invalid turn metadata prevents staging."
        InvariantViolation = "Fail on tainted emission, excessive size or mismatched token accounting."
    }
    preserves = [ref.invariant("gate_card"), ref.invariant("decision_parity")]
}
impl.Bind(ref.component("coding_vertical").operation("prepare")) {
    code = [impl.symbol("stage_gate")]
}

ael.Operation(ref.component("coding_vertical"), "evaluate") {
    title = "Evaluate Gate policy"
    statement = "One pure evaluator applies relevance, diversity and byte budgets to the stored candidate summaries."
    effects = { has = ["allocates"], forbids = ["io", "blocking", "unsafe"] }
    pre = ["Use ordered candidates and matching pairwise similarities under a validated policy."]
    post = ["Return a decision reason and ordered selected indices. Disabled, low-signal and over-budget decisions stay silent."]
    preserves = [ref.invariant("decision_parity"), ref.invariant("gate_card")]
}
impl.Bind(ref.component("coding_vertical").operation("evaluate")) {
    code = [impl.symbol("evaluate_gate_policy")]
}

ael.Operation(ref.component("coding_vertical"), "commit") {
    title = "Commit Gate evidence"
    statement = "The Gate hands the staged emission, Zone 1 update and candidates to Kernel::commit_recall and renders only the IDs it accepts."
    description = "A Conflict drops the snapshot unrendered and re-plans from fresh reads, at most three retries. A Busy error renders the read-consistent card without Trace or turn IDs."
    interface = ref.interface("coding_harness")
    calls = [ref.component("recall_seam").operation("commit_recall")]
    effects = ["io", "blocking"]
    pre = ["Complete staging on scoped read handles first. The vertical never holds the writer."]
    post = ["Render exactly receipt.emitted_ids. Verify the receipt matches the staged emission."]
    errors = {
        Conflict = "Retry staging up to three times, then return Conflict."
        Busy = "Return prepared recall without Trace or turn IDs."
        Storage = "Other failures propagate without rendering."
    }
    preserves = [ref.invariant("busy_fallback"), ref.invariant("atomic_recall")]
}
impl.Bind(ref.component("coding_vertical").operation("commit")) {
    code = [impl.symbol("run_gate_attempts")]
}

ael.Operation(ref.component("coding_vertical"), "run_gate") {
    title = "Run the Gate"
    statement = "CodingHarness::run_gate stages recall on scoped reads, commits it atomically through the Kernel and renders the accepted Recall Card."
    description = "The harness never takes the writer itself. A harness bound to a Kernel needs only the public Kernel interface."
    interface = ref.interface("coding_harness")
    calls = [
        ref.component("coding_vertical").operation("prepare")
        ref.component("coding_vertical").operation("commit")
    ]
    effects = ["io", "blocking"]
    pre = ["Pass the launch context, narrowed Scope Chain, prompt and optional turn metadata."]
    post = ["A successful commit can register a Trace and turn. A Busy fallback has neither ID."]
    errors = {
        PrivilegeViolation = "Invalid Scope widening fails before recall."
        Conflict = "Visibility kept changing across three retries."
        Storage = "Propagate non-Busy failures instead of reporting a recorded turn."
    }
    preserves = [ref.invariant("busy_fallback"), ref.invariant("gate_card")]
}
impl.Bind(ref.component("coding_vertical").operation("run_gate")) {
    code = [
        impl.symbol("CodingHarness::run_gate", file="crates/cz-coding/src/harness.rs")
        impl.symbol("run_gate", file="crates/cz-coding/src/gate.rs")
    ]
}

ael.Operation(ref.component("coding_vertical"), "replay_traces") {
    title = "Replay offline policy"
    statement = "CodingHarness::replay_traces evaluates recent Gate Traces under a candidate policy without reissuing retrieval or modifying evidence."
    description = "Default limits allow no helped loss, no increase in retained hurt, a silence drop of at most 0.02 and no token increase. Exclude erasure-affected Traces. Scoring, tokenizer, Anchor and Zone changes additionally require VER-05 fixtures."
    interface = ref.interface("coding_harness")
    calls = [ref.component("coding_vertical").operation("evaluate")]
    reads = [ref.component("traces").state("traces")]
    effects = ["io", "blocking"]
    pre = ["Validate policy and comparison limits. Use only structured candidate data with a valid pairwise matrix."]
    post = ["TRC-03 checks helped loss including cited IDs, retained hurt, silence drop and token delta. Require evaluable evidence and zero malformed Traces."]
    errors = {
        InvalidInput = "Reject non-finite or invalid knobs."
        Storage = "Query failure aborts Replay. A policy regression instead returns a failing report."
    }
    preserves = [ref.invariant("cited_retention"), ref.invariant("purge_traces"), ref.invariant("decision_parity")]
}
impl.Bind(ref.component("coding_vertical").operation("replay_traces")) {
    code = [
        impl.symbol("CodingHarness::replay_traces", file="crates/cz-coding/src/harness.rs")
        impl.symbol("replay_traces", file="crates/cz-coding/src/replay.rs")
    ]
}
