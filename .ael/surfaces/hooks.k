import ael
import ael.impl
import ael.ref

ael.Invariant("hook_identity") {
    title = "CLI-05 Hook identity"
    statement = "Hooks require a consistent Session and explicit Scope. An unverifiable supplied cwd rejects prompt and Stop but taints PostToolUse."
    category = "security"
    scope = [ref.component("lifecycle_hooks")]
}
impl.Bind(ref.invariant("hook_identity")) {
    verified_by = [
        impl.symbol("hook_identity_requires_explicit_scope_and_consistent_session")
        impl.symbol("hook_identity_does_not_trust_a_payload_workspace_over_the_launch_root")
        impl.symbol("hook_identity_allows_subdirectories_but_rejects_a_different_checkout")
    ]
}

ael.Invariant("transcript_cursor") {
    title = "CLI-05 Transcript isolation"
    statement = "Stop refuses a conflicting Scope and never rereads a truncated transcript from byte zero."
    category = "security"
    scope = [ref.component("lifecycle_hooks")]
}
impl.Bind(ref.invariant("transcript_cursor")) {
    verified_by = [
        impl.symbol("stop_cannot_read_another_scopes_transcript_or_consume_its_turn")
        impl.symbol("hook_identity_never_restarts_at_byte_zero_after_transcript_truncation")
    ]
}

ael.Invariant("tool_taint") {
    title = "TNT-08 Tool observation"
    statement = "PostToolUse records watched resources and propagates unsafe tool exposure to the durable Session watermark."
    category = "security"
    scope = [ref.component("lifecycle_hooks")]
}
impl.Bind(ref.invariant("tool_taint")) {
    verified_by = [impl.symbol("hook_post_tool_use_taints_session_and_records_watchlist")]
}

ael.Invariant("stop_retry") {
    title = "ING-05 Session-local Stop retries"
    statement = "Stop separates Session-local turn references, rejects changed retries and preserves Tombstones across repeated capture."
    category = "consistency"
    scope = [ref.component("lifecycle_hooks")]
}
impl.Bind(ref.invariant("stop_retry")) {
    verified_by = [
        impl.symbol("hook_identity_separates_session_local_turns_and_rejects_changed_retries")
        impl.symbol("hook_identity_retries_previously_recorded_turns_even_after_purge")
    ]
}

ael.Operation(ref.component("lifecycle_hooks"), "run") {
    title = "Run a harness hook"
    statement = "The hook adapter validates identity before running Gate, classifying tool use or capturing a completed turn."
    interface = ref.interface("hook_stdin")
    calls = [
        ref.component("lifecycle_hooks").operation("transcript")
        ref.component("launch_identity").operation("bind_hook")
        ref.component("coding_vertical").operation("run_gate")
        ref.component("launch_identity").operation("publish_session")
        ref.component("vocabulary").operation("classify_tool")
        ref.component("kernel").operation("ingest")
    ]
    effects = ["io", "blocking"]
    pre = ["Provide one JSON payload and explicit Scope. A harness Session can supply missing launch identity but cannot override it."]
    post = ["Prompt submission runs Gate before publishing the PID mapping. PostToolUse may taint and update the Watchlist. Stop uses Session-bound ingest and finalization."]
    errors = {
        PrivilegeViolation = "Reject conflicting Scope or Session before capture."
        Conflict = "A changed Stop payload for the same immutable reference fails."
        Storage = "PID publication and turn finalization failures warn on stderr. Event capture and finalization commit separately."
    }
    preserves = [
        ref.invariant("launch_session")
        ref.invariant("hook_identity")
        ref.invariant("stop_attribution")
        ref.invariant("tool_taint")
        ref.invariant("stop_retry")
    ]
}
impl.Bind(ref.component("lifecycle_hooks").operation("run")) {
    code = [impl.symbol("run_hook_with_payload"), impl.symbol("parse_hook_stdin")]
}

ael.Operation(ref.component("lifecycle_hooks"), "transcript") {
    title = "Read new assistant text"
    statement = "Stop uses the recorded transcript cursor to extract assistant text only from the matching turn."
    effects = ["io", "blocking"]
    pre = ["Validate turn identity, Scope and cursor before reading the transcript."]
    post = ["Missing usable assistant evidence allows prompt_only or none without attributing a fabricated answer."]
    preserves = [ref.invariant("transcript_cursor")]
}
impl.Bind(ref.component("lifecycle_hooks").operation("transcript")) {
    code = [impl.symbol("transcript_cursor"), impl.symbol("extract_last_assistant_from_transcript_since")]
}

ael.Flow("turn_capture") {
    title = "Turn capture across processes"
    statement = "Prompt submission, intervening MCP reads and Stop share a durable ledger keyed by Session and turn."
    mode = "pipeline"
    trigger = "UserPromptSubmit followed by tool activity and Stop"
    steps = [
        ref.component("coding_vertical").operation("run_gate")
        ael.Step(ref.component("launch_identity").operation("publish_session")) { action = "Publish when a PID is available. A Busy Gate commit can leave no turn ID." }
        ael.Step(ref.component("traces").operation("commit_read")) { action = "Attach each mid-turn MCP read Trace to the newest active turn." }
        ref.component("lifecycle_hooks").operation("transcript")
        ael.Step(ref.component("kernel").operation("ingest")) { action = "Capture available content with a Session-framed external_ref. Preserve Tombstones and reject altered retries." }
        ael.Step(ref.component("sessions").operation("finalize_turn")) { action = "Finalize the resolved turn unless tombstoned. A warning here can follow successful Event capture." }
    ]
    preserves = [ref.invariant("stop_attribution"), ref.invariant("stop_retry")]
}
impl.Bind(ref.flow("turn_capture")) {
    code = [
        impl.symbol("Kernel::ingest_session_event", file="crates/cz-core/src/kernel.rs")
        impl.symbol("Kernel::finalize_turn", file="crates/cz-core/src/kernel.rs")
    ]
    verified_by = [
        impl.symbol("hook_stop_transcript_offset_model_backfill_double_stop_and_mcp_mid_turn_attribution")
        impl.symbol("mcp_search_registers_trace_in_shared_turn_ledger_and_stop_consumes_idempotently")
    ]
}
