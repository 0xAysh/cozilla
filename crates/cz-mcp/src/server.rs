//! JSON-RPC 2.0 MCP stdio server (`MCP-01`..`MCP-05`, `OPEN-06`).

use serde_json::{Value, json};
use std::io::{BufRead, Write};
use std::sync::Arc;

use crate::tools::{ToolServices, dispatch_tool_call, list_tools_json};
use crate::{SemanticCandidates, SimilarItemLookup};
use cz_core::{
    ChannelName, Clock, Entropy, Kernel, KernelError, RecallReranker, RequestContext, SessionId,
    WorkspaceFs,
};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Injected launch-adapter callback returning the live active `SessionId` (`OPEN-06`).
type SessionResolverFn = Box<dyn Fn() -> Option<SessionId> + Send + Sync>;

/// Dynamic session resolution strategy (`OPEN-06`).
enum SessionResolver {
    /// Static session ID fixed at launch (e.g. `MEM_SESSION_ID` or test context).
    Fixed(Option<SessionId>),
    /// Launch-adapter closure invoked on every tool call so first-launch timing and `/clear`
    /// session rotations always observe the active session and its taint state. `cz-mcp` itself
    /// performs no PID or file lookups.
    Dynamic(SessionResolverFn),
}

/// Pure JSON-RPC 2.0 MCP server bound to one `Kernel` and one immutable `RequestContext` identity.
pub struct McpServer<'a, C: Clock, F: WorkspaceFs, E: Entropy> {
    kernel: &'a Kernel<C, F, E>,
    base_ctx: RequestContext,
    session_resolver: SessionResolver,
    semantic: Option<Box<dyn SemanticCandidates<C, F, E>>>,
    reranker: Option<Arc<dyn RecallReranker>>,
    similar_items: Option<Box<dyn SimilarItemLookup<C, F, E>>>,
    debug: bool,
}

impl<'a, C: Clock, F: WorkspaceFs, E: Entropy> McpServer<'a, C, F, E> {
    /// Create a new `McpServer` bound to `ctx` (forcing `channel = "mcp-tool"` per `MCP-05`).
    pub fn new(kernel: &'a Kernel<C, F, E>, ctx: RequestContext) -> Result<Self, KernelError> {
        let base_ctx = ctx.with_channel(ChannelName::parse("mcp-tool")?);
        let resolver = SessionResolver::Fixed(base_ctx.session_id().cloned());
        Ok(Self {
            kernel,
            base_ctx,
            session_resolver: resolver,
            semantic: None,
            reranker: None,
            similar_items: None,
            debug: false,
        })
    }

    /// Create a new `McpServer` that invokes the injected `resolver` on every `tools/call` when
    /// `ctx` was not statically bound to a session (`OPEN-06`).
    pub fn new_with_session_resolver(
        kernel: &'a Kernel<C, F, E>,
        ctx: RequestContext,
        resolver: SessionResolverFn,
    ) -> Result<Self, KernelError> {
        let base_ctx = ctx.with_channel(ChannelName::parse("mcp-tool")?);
        let resolver = if base_ctx.session_id().is_some() {
            SessionResolver::Fixed(base_ctx.session_id().cloned())
        } else {
            SessionResolver::Dynamic(resolver)
        };
        Ok(Self {
            kernel,
            base_ctx,
            session_resolver: resolver,
            semantic: None,
            reranker: None,
            similar_items: None,
            debug: false,
        })
    }

    /// Enable or disable structured JSON diagnostics on `stderr` (never `stdout`, `MCP-04`).
    pub fn with_debug(mut self, enabled: bool) -> Self {
        self.debug = enabled;
        self
    }

    /// Inject optional semantic lookup from the transport's launch settings (MCP-03).
    pub fn with_semantic_candidates(
        mut self,
        semantic: Option<Box<dyn SemanticCandidates<C, F, E>>>,
    ) -> Self {
        self.semantic = semantic;
        self
    }

    /// Inject an optional local cross-encoder reranker seam (`MCP-03`, `SRC-08b`).
    pub fn with_reranker(mut self, reranker: Option<Arc<dyn RecallReranker>>) -> Self {
        self.reranker = reranker;
        self
    }

    /// Inject an optional semantic `similar_active` lookup for `memory_save` (`MCP-03`, `SRC-08b`).
    pub fn with_similar_item_lookup(
        mut self,
        lookup: Option<Box<dyn SimilarItemLookup<C, F, E>>>,
    ) -> Self {
        self.similar_items = lookup;
        self
    }

    /// Resolve the current `RequestContext` (invoking the injected session resolver when dynamic).
    pub fn current_context(&self) -> RequestContext {
        let session_id = match &self.session_resolver {
            SessionResolver::Fixed(sid) => sid.clone(),
            SessionResolver::Dynamic(resolve) => resolve(),
        };
        self.base_ctx.clone().with_session_id(session_id)
    }

    /// Borrow the base launch `RequestContext`.
    pub fn context(&self) -> &RequestContext {
        &self.base_ctx
    }

    /// Process one JSON-RPC 2.0 request line, returning `Some(response_json)` unless it is a notification.
    pub fn handle_line(&self, line: &str) -> Option<Value> {
        let raw_val: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(err) => {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32700,
                        "message": format!("Parse error: {err}")
                    }
                }));
            }
        };

        let Some(obj) = raw_val.as_object() else {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {
                    "code": -32600,
                    "message": "Invalid Request: expected JSON object"
                }
            }));
        };

        let has_id = obj.contains_key("id");
        let id_val = obj.get("id").cloned().unwrap_or(Value::Null);

        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "error": {
                    "code": -32600,
                    "message": "Invalid Request: jsonrpc must be '2.0'"
                }
            }));
        }

        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "error": {
                    "code": -32600,
                    "message": "Invalid Request: missing string 'method'"
                }
            }));
        };

        // Notifications strictly omit the `id` key; explicit `"id": null` is a request.
        if !has_id {
            return None;
        }

        let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

        let response = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "cozilla-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }),
            "ping" => json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "result": {}
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "result": {
                    "tools": list_tools_json()
                }
            }),
            "tools/call" => self.handle_tools_call(id_val, params),
            other => json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "error": {
                    "code": -32601,
                    "message": format!("Method not found: {other}")
                }
            }),
        };

        Some(response)
    }

    fn handle_tools_call(&self, id: Value, params: Value) -> Value {
        let call_start_us = self.kernel.clock().monotonic_us();
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": tool_error_payload(&KernelError::InvalidInput(
                    "tools/call missing string 'name'".to_owned()
                ))
            });
        };
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let ctx = self.current_context();

        let services = ToolServices {
            semantic: self.semantic.as_deref(),
            reranker: self.reranker.as_deref(),
            similar_items: self.similar_items.as_deref(),
        };
        match dispatch_tool_call(self.kernel, &ctx, name, args, services) {
            Ok(result_val) => {
                let duration_ms = self
                    .kernel
                    .clock()
                    .monotonic_us()
                    .saturating_sub(call_start_us) as f64
                    / 1000.0;
                debug_log_mcp(
                    self.debug,
                    name,
                    ctx.session_id().is_some(),
                    duration_ms,
                    None,
                );
                let text = serde_json::to_string(&result_val).unwrap_or_else(|_| "{}".to_owned());
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "isError": false,
                        "content": [
                            { "type": "text", "text": text }
                        ],
                        "structuredContent": result_val
                    }
                })
            }
            Err(err) => {
                let duration_ms = self
                    .kernel
                    .clock()
                    .monotonic_us()
                    .saturating_sub(call_start_us) as f64
                    / 1000.0;
                debug_log_mcp(
                    self.debug,
                    name,
                    ctx.session_id().is_some(),
                    duration_ms,
                    Some(&err),
                );
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": tool_error_payload(&err)
                })
            }
        }
    }

    /// Run the newline-delimited JSON-RPC 2.0 loop over arbitrary `BufRead` and `Write` streams (`MCP-04`).
    pub fn serve_io<R: BufRead, W: Write>(
        &self,
        mut reader: R,
        mut writer: W,
    ) -> Result<(), KernelError> {
        let mut line = String::new();
        loop {
            line.clear();
            let bytes = reader
                .read_line(&mut line)
                .map_err(|e| KernelError::Storage(format!("stdio read error: {e}")))?;
            if bytes == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(resp) = self.handle_line(trimmed) {
                let serialized = serde_json::to_string(&resp)?;
                writeln!(writer, "{serialized}")
                    .map_err(|e| KernelError::Storage(format!("stdio write error: {e}")))?;
                writer
                    .flush()
                    .map_err(|e| KernelError::Storage(format!("stdio flush error: {e}")))?;
            }
        }
        Ok(())
    }
}

fn tool_error_payload(err: &KernelError) -> Value {
    let body = json!({
        "code": err.wire_code(),
        "message": err.to_string()
    });
    let text = serde_json::to_string(&body).unwrap_or_else(|_| {
        r#"{"code":"ERR_STORAGE","message":"error serialization failed"}"#.to_owned()
    });
    json!({
        "isError": true,
        "content": [
            { "type": "text", "text": text }
        ]
    })
}

/// Optional structured JSON diagnostics strictly to `stderr` when debug logging is enabled (never `stdout`, `MCP-04`).
/// Uses a strict allowlisted tool label, omits raw identity strings, and uses fallible stderr writes.
fn debug_log_mcp(
    enabled: bool,
    tool_name: &str,
    has_session: bool,
    duration_ms: f64,
    err: Option<&KernelError>,
) {
    if !enabled {
        return;
    }
    let safe_tool = match tool_name {
        "memory_search" => "memory_search",
        "memory_slice" => "memory_slice",
        "memory_save" => "memory_save",
        "memory_resume" => "memory_resume",
        "memory_verify" => "memory_verify",
        "memory_query" => "memory_query",
        _ => "unknown_tool",
    };
    let record = json!({
        "surface": "cz-mcp",
        "tool": safe_tool,
        "has_session": has_session,
        "duration_ms": (duration_ms * 1000.0).round() / 1000.0,
        "ok": err.is_none(),
        "error_code": err.map(KernelError::wire_code),
    });
    let _ = writeln!(std::io::stderr(), "{record}");
}
