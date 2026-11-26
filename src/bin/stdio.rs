#![forbid(unsafe_code)]

//! Pure stdio MCP entry point. JSON-RPC lives on stdout only; every diagnostic
//! goes to stderr. No HTTP transport, auth or client lifecycle mode is used.

use std::process::ExitCode;

use decouple_anything::mcp::DecoupleServer;
use rmcp::{ServiceExt, transport::io::stdio};

const USAGE: &str = "\
decouple-anything stdio MCP server (rmcp 3.11.0)

Usage:
  stdio            Serve compact NDJSON JSON-RPC on stdout; logs on stderr.
  stdio --help     Print this text to stdout and exit 0.
  stdio --version  Print the package version to stdout and exit 0.

The server accepts both legacy `initialize` / `notifications/initialized`
and modern `server/discover` lifecycles. There is no HTTP transport, auth,
batch support or session_status tool.
";

fn run() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let server = DecoupleServer::new()?;
    eprintln!(
        "mcp: stdio server ready; contract=v1.0.0; tools=16; jcs={}",
        server.pinned_digest()
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let service = server.serve(stdio()).await?;
        service.waiting().await?;
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    })
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments
        .iter()
        .any(|argument| argument == "--help" || argument == "-h")
    {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if arguments.iter().any(|argument| argument == "--version") {
        println!("0.1.0");
        return ExitCode::SUCCESS;
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("mcp: startup or transport failure: {failure}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_does_not_advertise_forbidden_features() {
        assert!(USAGE.contains("initialize"));
        assert!(USAGE.contains("discover"));
        assert!(!USAGE.to_lowercase().contains("http transport enabled"));
    }
}
