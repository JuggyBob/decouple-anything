#![forbid(unsafe_code)]

//! Frozen MCP contract re-exports. This file intentionally contains no rmcp
//! handler implementation; `src/mcp` owns routing and protocol behavior.

pub use crate::contracts::mcp::{
    MCP_TOOL_NAMES, MCP_TOOLS, McpToolDefinition, PROMPT_NAMES, PromptContract,
    RESOURCE_TEMPLATE_URI, RESOURCE_URIS, RESOURCE_VIEWS, ResourceContract, SERVER_CAPABILITIES,
    SERVER_INSTRUCTIONS, SERVER_NAME, SERVER_VERSION, ServerCapabilitiesContract, ToolAnnotations,
};

const _: () = assert!(MCP_TOOL_NAMES.len() == 16);
const _: () = assert!(MCP_TOOLS.len() == 16);
const _: () = assert!(PROMPT_NAMES.len() == 5);
const _: () = assert!(RESOURCE_URIS.len() == 2);
const _: () = assert!(RESOURCE_VIEWS.len() == 5);
