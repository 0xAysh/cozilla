//! MCP stdio adapter crate (`cz-mcp`, `M4a`: 6 tools).

mod semantic;
pub mod server;
pub mod tools;

pub use semantic::{SemanticCandidates, SemanticHints};
pub use server::McpServer;
pub use tools::list_tools_json;
