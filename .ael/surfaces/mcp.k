import ael
import ael.impl
import ael.ref

ael.Invariant("tool_allowlist") {
    title = "MCP-01 Three strict tools"
    statement = "Tools/list advertises only the three VS-01 tools and deserialization rejects unknown tool arguments."
    category = "security"
    scope = [ref.component("cz_mcp")]
}
impl.Bind(ref.invariant("tool_allowlist")) {
    verified_by = [impl.symbol("mcp_01_tools_list_advertises_exact_3_vs01_tools_and_denies_unknown_fields")]
}

ael.Operation(ref.component("cz_mcp"), "serve") {
    title = "Serve JSON-RPC lines"
    statement = "McpServer processes stdio requests sequentially and separates framing failures from errors returned by individual tools."
    interface = ref.interface("mcp_stdio")
    calls = [ref.component("cz_mcp").operation("dispatch")]
    effects = ["io", "blocking"]
    pre = ["Start with a launch-bound context and buffered streams."]
    post = ["Preserve request IDs, omit replies to valid notifications and flush each response."]
    errors = {
        ParseError = "Malformed JSON produces a protocol error without invoking a tool."
        Storage = "A failed read, write or flush stops serving. A lost reply may follow a committed save."
    }
    preserves = [ref.invariant("tool_allowlist")]
}
impl.Bind(ref.component("cz_mcp").operation("serve")) {
    code = [
        impl.symbol("McpServer::serve_io", file="crates/cz-mcp/src/server.rs")
        impl.symbol("McpServer::handle_line", file="crates/cz-mcp/src/server.rs")
        impl.symbol("McpServer::handle_tools_call", file="crates/cz-mcp/src/server.rs")
    ]
}

ael.Operation(ref.component("cz_mcp"), "dispatch") {
    title = "Dispatch bound memory tools"
    statement = "McpServer resolves the current Session and dispatches memory_search, memory_slice or memory_save with the fixed mcp-tool Channel."
    description = "The exported Rust dispatch function trusts its supplied RequestContext. The stdio server fixes the Channel and reloads the PID mapping per call unless the Session is fixed."
    interface = ref.interface("mcp_stdio")
    calls = [ref.component("kernel").operation("search"), ref.component("kernel").operation("save_item")]
    effects = ["io", "blocking"]
    pre = ["Accept only JSON objects. The server supplies identity and Scope Binding independently of tool arguments."]
    post = ["Search and slice return scoped evidence. Save always supplies approval None and reports pending approval or taint in the receipt."]
    errors = {
        PrivilegeViolation = "Refuse trust_tier or a wider Scope before exposing data."
        InvalidInput = "Reject unknown fields, unknown tools and search limits outside 1 through 25."
        KernelError = "Return isError with the wire code. A successful quarantined save is a receipt."
    }
    preserves = [
        ref.invariant("tool_allowlist")
        ref.invariant("scope_wall")
        ref.invariant("pin_authority")
        ref.invariant("launch_session")
    ]
}
impl.Bind(ref.component("cz_mcp").operation("dispatch")) {
    code = [
        impl.symbol("McpServer::current_context", file="crates/cz-mcp/src/server.rs")
        impl.symbol("dispatch_tool_call")
        impl.symbol("MemorySaveArgs")
        impl.symbol("MemorySearchArgs")
        impl.symbol("MemorySliceArgs")
    ]
}

ael.Flow("mcp_request") {
    title = "MCP request lifecycle"
    statement = "The mem launcher establishes identity before the server accepts any tool invocation or emits protocol data."
    mode = "pipeline"
    trigger = "mem mcp"
    steps = [
        ref.component("launch_identity").operation("bind_mcp")
        "Ensure the launch Scopes before processing stdin. Abort startup if identity or Scope setup fails."
        ref.component("cz_mcp").operation("serve")
    ]
    preserves = [ref.invariant("scope_wall"), ref.invariant("pin_authority")]
}
impl.Bind(ref.flow("mcp_request")) {
    code = [impl.symbol("run_mcp_with_kernel")]
}

ael.Flow("mcp_slice") {
    title = "Read an Event window"
    statement = "MCP slice opens a narrowed reader before assembling a causal window and committing its Trace."
    mode = "pipeline"
    trigger = "memory_slice"
    steps = [
        ref.component("read_sandbox").operation("open_scoped")
        ref.component("retrieval").operation("slice")
        "Drop the reader before taking the writer. A missing or invisible center fails without revealing its existence."
        ref.component("traces").operation("commit_read")
    ]
    preserves = [ref.invariant("scope_wall")]
}
impl.Bind(ref.flow("mcp_slice")) {
    code = [
        impl.symbol("Kernel::slice_events", file="crates/cz-core/src/kernel.rs")
        impl.symbol("dispatch_tool_call")
    ]
    verified_by = [impl.symbol("mcp_02_save_search_slice_and_no_self_pinning")]
}
