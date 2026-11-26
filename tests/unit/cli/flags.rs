#![forbid(unsafe_code)]

//! Forbidden flags cannot appear anywhere on the CLI surface.

use serde_json::Value;

const CLI_MCP: &str = include_str!("../../../docs/contracts/cli-mcp-contract.json");
const CONFIG_SCHEMA: &str = include_str!("../../../contracts/config.schema.json");

const FORBIDDEN: [&str; 4] = [
    "--allow-shell",
    "--no-redact",
    "--include-pii",
    "--allow-local-db",
];

fn all_flags(frozen: &Value) -> Vec<String> {
    let mut flags = Vec::new();
    for flag in frozen["globalFlags"].as_array().expect("globalFlags") {
        flags.push(flag["name"].as_str().expect("name").to_owned());
    }
    for command in frozen["commands"].as_array().expect("commands") {
        for flag in command["flags"].as_array().expect("command flags") {
            flags.push(flag.as_str().expect("flag string").to_owned());
        }
    }
    flags
}

#[test]
fn forbidden_flag_list_is_exactly_the_four_security_escapes() {
    let frozen: Value = serde_json::from_str(CLI_MCP).expect("frozen CLI/MCP contract");
    let declared: Vec<&str> = frozen["forbiddenFlags"]
        .as_array()
        .expect("forbiddenFlags")
        .iter()
        .map(|value| value.as_str().expect("string"))
        .collect();
    assert_eq!(declared, FORBIDDEN);
}

#[test]
fn no_command_or_global_flag_matches_a_forbidden_flag() {
    let frozen: Value = serde_json::from_str(CLI_MCP).expect("frozen CLI/MCP contract");
    let flags = all_flags(&frozen);
    for flag in &flags {
        for forbidden in FORBIDDEN {
            assert_ne!(flag, forbidden, "forbidden flag {forbidden} is exposed");
        }
    }
    assert!(flags.contains(&"--help".to_owned()));
    assert!(flags.contains(&"--version".to_owned()));
}

#[test]
fn no_flag_name_enables_a_shell_network_or_redaction_escape() {
    let frozen: Value = serde_json::from_str(CLI_MCP).expect("frozen CLI/MCP contract");
    let escape_tokens = [
        "shell", "redact", "pii", "local-db", "url", "http", "executable", "token",
        "network", "auth",
    ];
    for flag in all_flags(&frozen) {
        for token in escape_tokens {
            assert!(
                !flag.contains(token),
                "flag {flag} contains security escape token {token}"
            );
        }
    }
}

#[test]
fn frozen_configuration_has_no_executable_shell_or_url_fields() {
    let frozen: Value = serde_json::from_str(CONFIG_SCHEMA).expect("config schema");
    let forbidden_keys = [
        "executable",
        "shell",
        "url",
        "auth",
        "token",
        "command",
        "endpoint",
        "host",
    ];
    fn visit(value: &Value, forbidden: &[&str], path: &str) {
        match value {
            Value::Object(map) => {
                for (key, child) in map {
                    for token in forbidden {
                        assert_ne!(key, token, "config field {path}.{key} is forbidden");
                    }
                    visit(child, forbidden, &format!("{path}.{key}"));
                }
            }
            Value::Array(items) => {
                for (index, child) in items.iter().enumerate() {
                    visit(child, forbidden, &format!("{path}[{index}]"));
                }
            }
            _ => {}
        }
    }
    visit(&frozen, &forbidden_keys, "Config");
    let output = &frozen["$defs"]["Output"]["properties"];
    assert_eq!(
        output["redact"]["const"].as_bool(),
        Some(true),
        "redaction cannot be relaxed"
    );
    assert_eq!(output["posted"]["const"].as_bool(), Some(false));
}
