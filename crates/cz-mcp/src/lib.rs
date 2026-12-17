//! MCP stdio adapter crate (`cz-mcp`, `M2`: 5 tools).

pub mod server;
pub mod tools;

pub use server::McpServer;
pub use tools::{dispatch_tool_call, list_tools_json};
