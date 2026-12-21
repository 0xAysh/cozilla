import ael
import ael.impl
import ael.ref

ael.Component("cli_surface") {
    title = "Command dispatch"
    statement = "Clap dispatches commands over injected streams, maps Kernel errors to exits and starts MCP on request."
    parent = ref.component("cz_cli")
    uses = [
        ael.Use(ref.component("cz_mcp")) { purpose = "Start the stdio server." }
        ael.Use(ref.component("tty_approval")) { purpose = "Route streams and challenge privileged commands." }
        ael.Use(ref.component("launch_identity")) { purpose = "Resolve launch flags and ensure Scopes." }
        ael.Use(ref.component("lifecycle_hooks")) { purpose = "Parse harness events and run the chosen hook." }
        ael.Use(ref.component("kernel")) { purpose = "Open Kernel and map errors to exits." }
        ael.Use(ref.component("vocabulary")) { purpose = "Construct command requests and read receipts." }
        ael.Use(ref.component("seams")) { purpose = "Support injected and production Kernels." }
        ael.Use(ref.component("os_adapters")) { purpose = "Install OS adapters at startup." }
        ael.Use(ref.component("ingest_pipeline")) { purpose = "Decode JSONL into typed requests." }
    ]
    implements = [ref.interface("mem_cli")]
    consumes = [ref.interface("kernel_rust"), ref.interface("ingest_jsonl"), ref.interface("mcp_stdio")]
}
impl.Bind(ref.component("cli_surface")) {
    owns = [
        impl.glob("crates/cz-cli/src/main.rs")
        impl.glob("crates/cz-cli/src/lib.rs")
        impl.glob("crates/cz-cli/src/commands.rs")
        impl.glob("crates/cz-cli/src/mcp.rs")
    ]
    code = [impl.symbol("Cli"), impl.symbol("Commands")]
}

ael.Component("launch_identity") {
    title = "Launch identity"
    statement = "Flags, environment and PID Session files supply the RequestContext and Scope Binding before tool dispatch."
    parent = ref.component("cz_cli")
    visibility = "internal"
    uses = [
        ael.Use(ref.component("kernel")) { purpose = "Ensure launch Scopes and resolve brand defaults." }
        ael.Use(ref.component("vocabulary")) { purpose = "Seal Author, Session and Scope Binding." }
        ael.Use(ref.component("seams")) { purpose = "Support generic Kernel setup." }
        ael.Use(ref.component("os_adapters")) { purpose = "Draw nonce bytes from OsEntropy for private PID Session temp files." }
    ]
}
impl.Bind(ref.component("launch_identity")) {
    owns = [
        impl.glob("crates/cz-cli/src/config.rs")
        impl.glob("crates/cz-cli/src/pid_session.rs")
    ]
    code = [impl.symbol("LaunchConfig")]
}

ael.Component("tty_approval") {
    title = "Controlling terminal approval"
    statement = "The CLI challenges the operator through the controlling terminal before producing Human Approval for privileged commands."
    description = "This is the production approval path. Rust callers can invoke the public constructor and tests can script responses."
    parent = ref.component("cz_cli")
    visibility = "internal"
    uses = [
        ael.Use(ref.component("kernel")) { purpose = "Report privilege and I/O errors." }
        ael.Use(ref.component("vocabulary")) { purpose = "Seal Human Approval with the operator identity." }
        ael.Use(ref.component("seams")) { purpose = "Draw challenge words from Entropy." }
    ]
    satisfies = [ref.requirement("operator_control")]
}
impl.Bind(ref.component("tty_approval")) {
    owns = [
        impl.glob("crates/cz-cli/src/io.rs")
    ]
    code = [impl.symbol("TtyApproval"), impl.symbol("OsTtyApproval")]
}

ael.Component("lifecycle_hooks") {
    title = "Harness hook adapter"
    statement = "Harness stdin events drive Gate recall, tool observation and turn capture across short-lived mem processes."
    parent = ref.component("cz_cli")
    visibility = "internal"
    uses = [
        ael.Use(ref.component("launch_identity")) { purpose = "Validate harness Scope and Session against launch configuration." }
        ael.Use(ref.component("tty_approval")) { purpose = "Read and write injected CLI streams only." }
        ael.Use(ref.component("kernel")) { purpose = "Run Gate, mark taint and finalize turns." }
        ael.Use(ref.component("vocabulary")) { purpose = "Construct typed turn and resource requests." }
        ael.Use(ref.component("seams")) { purpose = "Run against injected Kernel adapters." }
        ael.Use(ref.component("coding_vertical")) { purpose = "Run the Gate through CodingHarness.", via = [ref.interface("coding_harness")] }
    ]
    implements = [ref.interface("hook_stdin")]
    consumes = [ref.interface("kernel_rust"), ref.interface("coding_harness"), ref.interface("recall_markup")]
}
impl.Bind(ref.component("lifecycle_hooks")) {
    owns = [
        impl.glob("crates/cz-cli/src/hooks.rs")
    ]
    code = [impl.symbol("HookEvent")]
}
