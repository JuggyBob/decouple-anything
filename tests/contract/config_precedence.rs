#![forbid(unsafe_code)]

//! Configuration precedence is immutable and the schema cannot relax security.

use serde_json::Value;

const CLI_MCP: &str = include_str!("../../docs/contracts/cli-mcp-contract.json");
const CONFIG: &str = include_str!("../../contracts/config.schema.json");

#[test]
fn precedence_is_flags_env_project_user_defaults() {
    let frozen: Value = serde_json::from_str(CLI_MCP).expect("frozen CLI/MCP contract");
    let precedence: Vec<&str> = frozen["configurationPrecedence"]
        .as_array()
        .expect("configurationPrecedence")
        .iter()
        .map(|v| v.as_str().expect("string"))
        .collect();
    assert_eq!(
        precedence,
        vec![
            "command-line flags",
            "DECOUPLE_* environment variables",
            "project TOML",
            "user TOML",
            "compiled defaults"
        ]
    );
}

#[test]
fn no_config_field_selects_a_shell_executable_url_or_token() {
    let schema: Value = serde_json::from_str(CONFIG).expect("frozen config schema");
    let forbidden = [
        "executable", "shell", "url", "auth", "token", "command", "endpoint", "host",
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
    visit(&schema, &forbidden, "Config");
}

#[test]
fn config_closes_unknown_fields_and_pins_security_booleans() {
    let schema: Value = serde_json::from_str(CONFIG).expect("frozen config schema");
    assert_eq!(schema["type"].as_str(), Some("object"));
    assert_eq!(schema["additionalProperties"].as_bool(), Some(false));
    assert_eq!(schema["required"].as_array().expect("required").len(), 7);
    for (name, definition) in schema["$defs"].as_object().expect("$defs") {
        if definition.get("type").and_then(Value::as_str) == Some("object") {
            assert_eq!(
                definition["additionalProperties"].as_bool(),
                Some(false),
                "{name} allows unknown fields"
            );
        }
    }
    let output = &schema["$defs"]["Output"]["properties"];
    assert_eq!(output["redact"]["const"].as_bool(), Some(true));
    assert_eq!(output["posted"]["const"].as_bool(), Some(false));
    assert_eq!(schema["$defs"]["Project"]["properties"]["root"]["const"].as_str(), Some("."));
}

#[test]
fn relative_path_pattern_rejects_escapes_and_reserved_devices() {
    let schema: Value = serde_json::from_str(CONFIG).expect("frozen config schema");
    let pattern = schema["$defs"]["relativePath"]["pattern"].as_str().expect("pattern");
    for guard in [
        "(?!/)",
        "\\.\\.",
        "[\\\\:]",
        "CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]",
    ] {
        assert!(pattern.contains(guard), "missing path guard {guard}");
    }
}

#[test]
fn frozen_limits_cannot_be_raised_by_configuration() {
    let schema: Value = serde_json::from_str(CONFIG).expect("frozen config schema");
    let limits = &schema["$defs"]["Limits"]["properties"];
    let expected = [
        ("artifactBytes", 26_214_400i64),
        ("decompressedBytes", 104_857_600),
        ("entryBytes", 8_388_608),
        ("entries", 500),
        ("lineBytes", 16_384),
        ("capturedBytes", 1_048_576),
        ("emittedBytes", 8_192),
        ("runnerSeconds", 120),
        ("hardSeconds", 600),
        ("maxSpawns", 20),
    ];
    for (field, value) in expected {
        assert_eq!(limits[field]["const"].as_i64(), Some(value), "{field} drifted");
    }
    assert_eq!(limits["mode"]["const"].as_str(), Some("0700"));
    let parity = &schema["$defs"]["Parity"]["properties"];
    assert_eq!(parity["stabilizationReplays"]["const"].as_i64(), Some(2));
    assert_eq!(parity["adversarialCases"]["const"].as_i64(), Some(20));
    assert_eq!(parity["minimumKillRate"]["const"].as_f64(), Some(0.9));
    assert_eq!(parity["discloseMasks"]["const"].as_bool(), Some(true));
    let perf = &schema["$defs"]["Perf"]["properties"];
    assert_eq!(perf["runs"]["minimum"].as_i64(), Some(10));
    assert_eq!(perf["preferredRuns"]["const"].as_i64(), Some(20));
    assert_eq!(perf["warmupCount"]["const"].as_i64(), Some(3));
    assert_eq!(perf["blockPattern"]["const"].as_str(), Some("ABBA"));
    assert_eq!(perf["alpha"]["const"].as_f64(), Some(0.05));
    assert_eq!(perf["lowerRatio"]["const"].as_f64(), Some(0.95));
    assert_eq!(perf["upperRatio"]["const"].as_f64(), Some(1.05));
    assert_eq!(perf["hardUpperCiRatio"]["const"].as_f64(), Some(1.1));
    assert_eq!(perf["maxCv"]["const"].as_f64(), Some(0.1));
}
