//! MCP stdio adapter crate (`cz-mcp`, `M4b`: 6 tools).

mod semantic;
pub mod server;
pub mod tools;

pub use semantic::{SemanticCandidates, SemanticHints, SimilarItemHints, SimilarItemLookup};
pub use server::McpServer;
pub use tools::list_tools_json;
