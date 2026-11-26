#![forbid(unsafe_code)]

//! MCP stdio surface. Compiled as part of the `decouple-anything` library and
//! consumed by `src/bin/stdio.rs` as `decouple_anything::mcp`. Internal paths
//! use `crate::…` (BUG-009); no HTTP transport, auth or client lifecycle mode.

pub mod definitions;
pub mod envelope;
pub mod params;
pub mod server;

pub use server::DecoupleServer;

/// Frozen registration order of exactly 16 tools (no `session_status`).
pub fn contract_names() -> &'static [&'static str; 16] {
    &crate::contracts::mcp::MCP_TOOL_NAMES
}

/// Frozen advisory prompt names.
pub fn prompt_names() -> &'static [&'static str; 5] {
    &crate::contracts::mcp::PROMPT_NAMES
}

/// Frozen resource URIs plus the RFC 6570 template.
pub fn resource_uris() -> (&'static [&'static str; 2], &'static str) {
    (
        &crate::contracts::mcp::RESOURCE_URIS,
        crate::contracts::mcp::RESOURCE_TEMPLATE_URI,
    )
}

/// Complete surface inventory used by the `decouple://status` resource.
pub fn surface_inventory() -> serde_json::Value {
    let metadata = definitions::server_metadata();
    let (resources, template) = resource_uris();
    serde_json::json!({
        "server": metadata.get("name"),
        "version": metadata.get("version"),
        "contractVersion": metadata.get("contractVersion"),
        "tools": contract_names(),
        "prompts": prompt_names(),
        "resources": resources,
        "resourceTemplate": template,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn surface_counts_are_frozen() {
        assert_eq!(contract_names().len(), 16);
        assert_eq!(prompt_names().len(), 5);
        assert_eq!(resource_uris().0.len(), 2);
        assert_eq!(
            contract_names()[15],
            "export_report",
            "session_status is absent"
        );
        assert!(
            contract_names()
                .iter()
                .all(|name| *name != "session_status")
        );
    }
}
