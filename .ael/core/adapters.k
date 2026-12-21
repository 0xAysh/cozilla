import ael
import ael.impl
import ael.ref

ael.Invariant("pid_handoff") {
    title = "OPEN-06 PID file handoff"
    statement = "The launch adapter publishes the Session file atomically so readers can resolve the harness identity."
    description = "PID session files are a harness launch concern at the cz-cli edge. cz-core no longer knows them, and cz-mcp receives only an injected resolver."
    category = "security"
    scope = [ref.component("launch_identity")]
}
impl.Bind(ref.invariant("pid_handoff")) {
    verified_by = [impl.symbol("os_home_and_atomic_pid_session_file_helpers")]
}

ael.Operation(ref.component("launch_identity"), "publish_session") {
    title = "Publish PID mapping"
    statement = "The launch adapter writes a private temporary Session file before renaming it over the PID mapping."
    effects = ["io", "blocking"]
    pre = ["Use the resolved harness PID and memory home."]
    post = ["PID fallback readers can observe the new Session on their next lookup."]
    errors = {
        Storage = "Propagate creation, write or rename failures. Readers return no mapping for unusable files."
    }
    preserves = [ref.invariant("pid_handoff")]
}
impl.Bind(ref.component("launch_identity").operation("publish_session")) {
    code = [
        impl.symbol("write_pid_session_file", file="crates/cz-cli/src/pid_session.rs")
        impl.symbol("read_pid_session_file", file="crates/cz-cli/src/pid_session.rs")
    ]
}

ael.Operation(ref.component("os_adapters"), "read_workspace") {
    title = "Read bounded workspace content"
    statement = "OsWorkspaceFs filters relative and secret paths and caps file reads under the supplied workspace root."
    description = "WorkspaceFs has no production method caller today. These guards do not imply live Anchor verification."
    effects = ["io", "blocking"]
    calls = [ref.component("seams").operation("safe_path"), ref.component("seams").operation("secret_path")]
    pre = ["Supply a WorkspaceRoot and a relative path."]
    post = ["Distinguish missing, withheld and oversized content from returned bytes."]
    errors = {
        Storage = "Propagate unexpected metadata and read errors."
    }
}
impl.Bind(ref.component("os_adapters").operation("read_workspace")) {
    code = [
        impl.symbol("OsWorkspaceFs::read_capped", file="crates/cz-core/src/os_adapters.rs")
        impl.symbol("OsWorkspaceFs::stat", file="crates/cz-core/src/os_adapters.rs")
    ]
}

ael.Operation(ref.component("vocabulary"), "approval") {
    title = "Construct Human Approval"
    statement = "The public Rust constructor validates the reason and seals a redacted approval with the supplied approver."
    effects = { has = ["allocates"], forbids = ["io", "blocking", "unsafe"] }
    pre = ["The calling adapter has already established operator intent."]
    post = ["Produce a typed token without independently authenticating a terminal."]
    errors = {
        InvalidInput = "Reject blank approval reasons."
    }
    preserves = [ref.invariant("reason_redaction")]
}
impl.Bind(ref.component("vocabulary").operation("approval")) {
    code = [impl.symbol("HumanApproval::from_explicit_human", file="crates/cz-core/src/types/context.rs")]
}

ael.Operation(ref.component("vocabulary"), "classify_tool") {
    title = "Classify tool exposure"
    statement = "Rust checks tool names and inputs against the configured allowlist before the hook updates Session Taint."
    effects = { has = ["allocates"], forbids = ["io", "blocking", "unsafe"] }
    pre = ["Use the tool payload and launch workspace root."]
    preserves = [ref.invariant("default_taint")]
    post = ["Unrecognized tools default to taint. Kernel MCP exemptions require matching names."]
}
impl.Bind(ref.component("vocabulary").operation("classify_tool")) {
    code = [impl.symbol("ToolTaintPolicy::should_taint", file="crates/cz-core/src/types/config.rs")]
}

ael.Invariant("default_taint") {
    title = "TNT-08 Tool allowlist"
    statement = "Tool policy rejects spoofed MCP identifiers and unsafe shell chains from the untainted allowlist."
    category = "security"
    scope = [ref.component("vocabulary")]
}
impl.Bind(ref.invariant("default_taint")) {
    verified_by = [impl.symbol("review_regressions_governance_taint_policy_and_trace_purge")]
}

ael.Operation(ref.component("seams"), "safe_path") {
    title = "Check relative paths"
    statement = "The workspace seam checks for absolute paths and traversal before adapters inspect local files."
    effects = { has = ["allocates"], forbids = ["io", "blocking", "unsafe"] }
    pre = ["Pass the relative path supplied to the workspace adapter."]
    post = ["Return false for unsafe paths without accessing the filesystem."]
}
impl.Bind(ref.component("seams").operation("safe_path")) {
    code = [impl.symbol("is_safe_relative_path")]
}

ael.Operation(ref.component("seams"), "secret_path") {
    title = "Identify sensitive paths"
    statement = "The workspace seam recognizes common credential filenames and directories before adapters return file content."
    effects = { has = ["allocates"], forbids = ["io", "blocking", "unsafe"] }
    pre = ["Check the relative path before opening a candidate file."]
    post = ["Classify matching names as sensitive without reading bytes."]
}
impl.Bind(ref.component("seams").operation("secret_path")) {
    code = [impl.symbol("is_secret_path")]
}

impl.Bind(ref.component("os_adapters")) {
    code = [impl.symbol("OsEntropy::fill", file="crates/cz-core/src/os_adapters.rs")]
}
impl.Bind(ref.component("vocabulary")) {
    code = [
        impl.symbol("KernelConfig")
        impl.symbol("ScoringProfile::validate", file="crates/cz-core/src/types/config.rs")
        impl.symbol("TokenCount::estimate", file="crates/cz-core/src/types/ids.rs")
        impl.symbol("SynchronousLevel")
        impl.symbol("UnboundSessionPolicy")
    ]
}
