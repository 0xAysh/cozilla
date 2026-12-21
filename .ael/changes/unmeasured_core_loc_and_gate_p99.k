import ael.change
import ael.ref

change.Change("unmeasured_core_loc_and_gate_p99") {
    title = "Measure core size and Gate p99"
    statement = "PV2-A landed, but two bounded Measures still have no automated verifier: cz-core production size and Gate p99 latency."
    description = """cz-core still has about 11,200 production Rust lines against the 5,500 to 6,500 target, because it gained bounded reads, atomic recall commits and the single visibility SQL source while losing Gate, Zone 1 and Replay. Either add a CI size check or revise the CLN-02 target.

gate_completes_under_50ms_on_seeded_store in cz-coding asserts the median on a small seeded store and cannot verify the CON-13 p99 at 1M Events and 50k Items. A scale benchmark for VS-04 or VS-05 retires this waiver."""
    rationale = "Both measures are real design budgets. Dropping their bounds would hide an unmet target, so the gaps stay visible until a verifier or a revised target replaces them."
    base = "main"
    motivated_by = [ref.decision("adr_0009")]
    waivers = [
        change.Waiver {
            rule = "lint/unverified-measure"
            scope = [ref.measure("core_loc")]
            reason = "No CI step counts cz-core production lines. Add a size check or revise the target."
        }
        change.Waiver {
            rule = "lint/unverified-measure"
            scope = [ref.measure("gate_p99")]
            reason = "The seeded Gate test checks median latency only. Replace this waiver when a CON-13 scale benchmark measures p99."
        }
    ]
}
