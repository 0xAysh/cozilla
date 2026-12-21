import ael
import ael.impl
import ael.ref

ael.Invariant("operator_preview") {
    title = "CLI-02 Forget dry run"
    statement = "Without --yes the CLI previews the target and exits 2 before issuing an erasure request."
    category = "security"
    scope = [ref.component("cli_surface")]
}
impl.Bind(ref.invariant("operator_preview")) {
    verified_by = [impl.symbol("forget_dry_run_exit_2_yes_tty_challenge_and_purge")]
}

ael.Invariant("unattended_channel") {
    title = "INV-04 Unattended ingest"
    statement = "Without a controlling terminal the CLI downgrades trusted Channels from both defaults and per-line input."
    category = "security"
    scope = [ref.component("cli_surface")]
}
impl.Bind(ref.invariant("unattended_channel")) {
    verified_by = [impl.symbol("ingest_tty_downgrades_trusted_channels_default_and_per_line")]
}

ael.Invariant("batch_fallback") {
    title = "CLI-04 JSONL fallback"
    statement = "Default ingest retries failed batches by line while strict ingest stops at the failure."
    category = "consistency"
    scope = [ref.component("cli_surface")]
}
impl.Bind(ref.invariant("batch_fallback")) {
    verified_by = [impl.symbol("ingest_batch_64_per_line_fallback_and_strict_mode")]
}

ael.Invariant("mcp_launch") {
    title = "MCP-05 Launch binding"
    statement = "Starting MCP requires an explicit Author and primary Scope before constructing the tool context."
    category = "security"
    scope = [ref.component("launch_identity")]
}
impl.Bind(ref.invariant("mcp_launch")) {
    verified_by = [impl.symbol("launch_config_unified_env_precedence_and_mcp_requirements")]
}

ael.Operation(ref.component("launch_identity"), "bind_mcp") {
    title = "Bind MCP identity"
    statement = "LaunchConfig constructs RequestContext from explicit Author, MEM_SCOPE, extra roots, workspace root and optional Session."
    effects = ["io", "blocking"]
    pre = ["Resolve flags and environment before reading tool input."]
    post = ["Fix mcp-tool as Channel and leave dynamic Session lookup to the server."]
    errors = {
        InvalidInput = "Missing Author or Scope prevents startup."
    }
    preserves = [ref.invariant("mcp_launch"), ref.invariant("launch_session")]
}
impl.Bind(ref.component("launch_identity").operation("bind_mcp")) {
    code = [
        impl.symbol("LaunchConfig::from_env", file="crates/cz-cli/src/config.rs")
        impl.symbol("LaunchConfig::build_mcp_context", file="crates/cz-cli/src/config.rs")
    ]
}

ael.Operation(ref.component("launch_identity"), "bind_hook") {
    title = "Resolve hook Scopes"
    statement = "LaunchConfig checks explicit hook Scopes against the configured primary Scope and extra roots."
    effects = { has = ["allocates"], forbids = ["io", "blocking", "unsafe"] }
    pre = ["Supply a launch Scope or an explicit hook Scope."]
    post = ["Return a narrowed Scope Chain for the harness request."]
    errors = {
        InvalidInput = "No explicit Scope is available."
        PrivilegeViolation = "The hook conflicts with the bound primary or widens extra roots."
    }
}
impl.Bind(ref.component("launch_identity").operation("bind_hook")) {
    code = [impl.symbol("LaunchConfig::resolve_hook_scopes", file="crates/cz-cli/src/config.rs")]
}

ael.Operation(ref.component("tty_approval"), "challenge") {
    title = "Challenge the operator"
    statement = "OsTtyApproval reads a four-word Entropy challenge response from /dev/tty before constructing Human Approval."
    description = "ADR-0008 relies on harness restrictions against same-UID pseudo-terminal control. No OS confirmation exists in v3."
    calls = [ref.component("vocabulary").operation("approval")]
    effects = ["io", "blocking"]
    pre = ["Supply the Author, action summary and reason. Confirmation flags cannot replace terminal input."]
    post = ["Only a matching response reaches the public constructor. ScriptedTtyApproval supplies deterministic streams for tests."]
    errors = {
        PrivilegeViolation = "No controlling terminal or a mismatch denies approval."
        Storage = "Terminal write or read failure stops the command."
        InvalidInput = "The constructor rejects an empty reason."
    }
    preserves = [ref.invariant("human_challenge")]
}
impl.Bind(ref.component("tty_approval").operation("challenge")) {
    code = [
        impl.symbol("OsTtyApproval::require_human_approval", file="crates/cz-cli/src/io.rs")
        impl.symbol("run_challenge_protocol")
        impl.symbol("generate_challenge")
    ]
}

ael.Operation(ref.component("cli_surface"), "dispatch") {
    title = "Dispatch local commands"
    statement = "The process entry resolves launch overrides, opens Kernel with OS adapters and dispatches the selected command."
    interface = ref.interface("mem_cli")
    calls = [
        ref.component("kernel").operation("open")
        ref.component("cli_surface").operation("ingest")
        ref.component("cli_surface").operation("forget")
        ref.component("lifecycle_hooks").operation("run")
        ref.component("launch_identity").operation("bind_mcp")
        ref.component("cz_mcp").operation("serve")
    ]
    effects = ["io", "blocking"]
    pre = ["Parse command arguments and supply separate input, output and diagnostic streams."]
    post = ["Return the mapped process exit. Hook runtime failures use exit 1."]
    errors = {
        InvalidInput = "Report parsing or configuration failure before dispatch."
        Storage = "A startup error prevents command execution."
    }
}
impl.Bind(ref.component("cli_surface").operation("dispatch")) {
    code = [
        impl.symbol("execute_process_cli")
        impl.symbol("dispatch_cli_with_kernel")
        impl.symbol("run_cli_with_kernel")
    ]
}

ael.Operation(ref.component("cli_surface"), "ingest") {
    title = "Stream Event envelopes"
    statement = "CLI ingest parses JSONL and downgrades trusted Channels for unattended input before sending batches to Kernel."
    interface = ref.interface("ingest_jsonl")
    calls = [
        ref.component("tty_approval").operation("probe")
        ref.component("ingest_pipeline").operation("parse")
        ref.component("kernel").operation("ingest")
    ]
    effects = ["io", "blocking"]
    pre = ["Resolve defaults, controlling-terminal availability and strict mode."]
    post = ["Report accepted, deduplicated, skipped and failed lines. Earlier batch commits survive later failures."]
    errors = {
        InvalidInput = "Strict mode aborts on the first bad input. Default mode continues."
        Storage = "Non-strict fallback retries each failed batch by line. Use external_ref to guard against post-commit errors."
    }
    preserves = [ref.invariant("unattended_channel"), ref.invariant("batch_fallback")]
}
impl.Bind(ref.component("cli_surface").operation("ingest")) {
    code = [impl.symbol("cmd_ingest"), impl.symbol("ingest_stream"), impl.symbol("effective_cli_channel")]
}

ael.Operation(ref.component("cli_surface"), "forget") {
    title = "Confirm local erasure"
    statement = "The CLI previews a typed target and requires both --yes and a successful terminal challenge before erasure."
    interface = ref.interface("mem_cli")
    calls = [ref.component("tty_approval").operation("challenge"), ref.component("kernel").operation("forget")]
    effects = ["io", "blocking"]
    pre = ["Provide a target ID and reason. Choose --purge only for physical cleanup."]
    post = ["A dry run exits 2. Executing the command returns the committed Tombstone on success."]
    errors = {
        PrivilegeViolation = "A failed challenge prevents erasure."
        Busy = "After checkpoint contention retry Purge when readers close."
    }
    preserves = [ref.invariant("operator_preview"), ref.invariant("human_challenge")]
}
impl.Bind(ref.component("cli_surface").operation("forget")) {
    code = [impl.symbol("cmd_forget")]
}

ael.Operation(ref.component("cli_surface"), "approve") {
    title = "Approve Items or clear taint"
    statement = "One challenge authorizes a batch of Item promotions or an explicit Session Taint clear."
    interface = ref.interface("mem_cli")
    calls = [ref.component("tty_approval").operation("challenge")]
    effects = ["io", "blocking"]
    pre = ["Choose either Item IDs or a Session and establish operator intent."]
    post = ["Invoke the corresponding Kernel mutation with Human Approval. Individual Item transactions can commit independently."]
    errors = {
        PrivilegeViolation = "Without approval issue no privileged request."
        InvalidInput = "A rejected Item does not undo already committed approvals."
    }
    preserves = [ref.invariant("human_challenge")]
}
impl.Bind(ref.component("cli_surface").operation("approve")) {
    code = [impl.symbol("cmd_approve")]
}

impl.Bind(ref.component("cli_surface").operation("approve")) {
    verified_by = [impl.symbol("inbox_and_batch_approve_flow_including_tainted_and_session_clear")]
}

ael.Operation(ref.component("tty_approval"), "probe") {
    title = "Probe the controlling terminal"
    statement = "The CLI tests controlling-terminal availability before allowing trusted Channels during JSONL ingestion."
    effects = ["io", "blocking"]
    pre = ["Check the controlling terminal independently from the stdin data stream."]
    post = ["A failed probe returns false and grants no Human Approval."]
}
impl.Bind(ref.component("tty_approval").operation("probe")) {
    code = [impl.symbol("OsTtyApproval::has_controlling_tty", file="crates/cz-cli/src/io.rs")]
}

ael.Flow("clear_watermark") {
    title = "Clear the Session watermark"
    statement = "An approved Session clear changes future trust evaluation while earlier Events keep their stored Trust Tier."
    mode = "pipeline"
    trigger = "mem approve --session-id"
    steps = [
        ref.component("tty_approval").operation("challenge")
        ref.component("sessions").operation("clear_session_taint")
    ]
    preserves = [ref.invariant("human_challenge")]
}
impl.Bind(ref.flow("clear_watermark")) {
    code = [
        impl.symbol("Kernel::clear_session_taint", file="crates/cz-core/src/kernel.rs")
        impl.symbol("cmd_approve")
    ]
    verified_by = [impl.symbol("inbox_and_batch_approve_flow_including_tainted_and_session_clear")]
}
