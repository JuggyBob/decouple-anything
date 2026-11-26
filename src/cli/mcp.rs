#![forbid(unsafe_code)]

//! Dispatch from the `mcp` canonical command to the stdio MCP server.
//!
//! The program is never selected by configuration, an environment value or a
//! flag. It is the sibling `stdio` executable of the running binary, resolved
//! from `current_exe()` only, validated as an absolute shell-free path, checked
//! with `symlink_metadata`, and spawned with a cleared environment plus a fixed
//! `PATH`. Stdin and stdout are inherited so the child owns the JSON-RPC
//! stream; the CLI writes no envelope and no log to that stream.

use std::path::Path;
use std::process::{Command, Stdio};

/// State-conflict exit used when the stdio server is unavailable.
pub const STDIO_UNAVAILABLE_EXIT: i32 = 6;

const WINDOWS_FIXED_PATH: &str = r"C:\Windows\System32;C:\Windows";
const UNIX_FIXED_PATH: &str = "/usr/bin:/bin";

const fn stdio_program_name() -> &'static str {
    if cfg!(windows) { "stdio.exe" } else { "stdio" }
}

/// Validate that a candidate program is absolute, shell-free and non-escaping.
pub fn is_safe_program(path: &Path) -> bool {
    let text = path.to_string_lossy();
    crate::util::args::validate_program(&text).is_ok()
}

/// Hand stdin/stdout to the stdio server and return its process exit code.
pub fn dispatch_stdio() -> i32 {
    let executable = match std::env::current_exe() {
        Ok(path) => path,
        Err(_) => return STDIO_UNAVAILABLE_EXIT,
    };
    let directory = match executable.parent() {
        Some(path) => path,
        None => return STDIO_UNAVAILABLE_EXIT,
    };
    let candidate = directory.join(stdio_program_name());
    if !is_safe_program(&candidate) {
        return STDIO_UNAVAILABLE_EXIT;
    }
    let metadata = match std::fs::symlink_metadata(&candidate) {
        Ok(metadata) => metadata,
        Err(_) => return STDIO_UNAVAILABLE_EXIT,
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return STDIO_UNAVAILABLE_EXIT;
    }
    let fixed_path = if cfg!(windows) {
        WINDOWS_FIXED_PATH
    } else {
        UNIX_FIXED_PATH
    };
    let status = Command::new(&candidate)
        .env_clear()
        .env("PATH", fixed_path)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status();
    match status {
        Ok(status) => status.code().unwrap_or(1),
        Err(_) => STDIO_UNAVAILABLE_EXIT,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_programs_are_rejected() {
        assert!(!is_safe_program(Path::new("stdio")));
        assert!(!is_safe_program(Path::new("stdio.exe")));
        assert!(!is_safe_program(Path::new(r"..\bin\stdio.exe")));
    }

    #[test]
    fn absolute_programs_are_accepted() {
        assert!(is_safe_program(Path::new("/usr/bin/stdio")));
        assert!(is_safe_program(Path::new(r"C:\bin\stdio.exe")));
    }

    #[test]
    fn stdio_name_is_fixed() {
        assert!(stdio_program_name().starts_with("stdio"));
    }
}
