#![forbid(unsafe_code)]

//! Frozen configuration precedence and non-escaping schema.

use serde_json::Value;

const CLI_MCP: &str = include_str!("../../../docs/contracts/cli-mcp-contract.json");
const CONFIG_SCHEMA: &str = include_str!("../../../contracts/config.schema.json");

#[test]
fn configuration_precedence_is_flags_env_project_user_defaults() {
    let frozen: Value = serde_json::from_str(CLI_MCP).expect("frozen CLI/MCP contract");
    let precedence: Vec<&str> = frozen["configurationPrecedence"]
        .as_array()
        .expect("configurationPrecedence")
        .iter()
        .map(|value| value.as_str().expect("string"))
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
fn config_root_and_every_definition_close_unknown_fields() {
    let frozen: Value = serde_json::from_str(CONFIG_SCHEMA).expect("config schema");
    assert_eq!(frozen["additionalProperties"].as_bool(), Some(false));
    assert_eq!(frozen["required"].as_array().expect("required").len(), 7);
    let defs = frozen["$defs"].as_object().expect("$defs");
    for (name, definition) in defs {
        if definition.get("type").and_then(Value::as_str) == Some("object") {
            assert_eq!(
                definition["additionalProperties"].as_bool(),
                Some(false),
                "{name} allows unknown fields"
            );
        }
    }
    assert_eq!(frozen["properties"]["languages"]["minItems"].as_i64(), Some(1));
    assert_eq!(frozen["properties"]["languages"]["uniqueItems"].as_bool(), Some(true));
}

#[test]
fn relative_path_pattern_rejects_absolute_traversal_and_device_names() {
    let frozen: Value = serde_json::from_str(CONFIG_SCHEMA).expect("config schema");
    let pattern = frozen["$defs"]["relativePath"]["pattern"]
        .as_str()
        .expect("relativePath pattern");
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
fn frozen_limits_and_perf_constants_cannot_be_raised_by_config() {
    let frozen: Value = serde_json::from_str(CONFIG_SCHEMA).expect("config schema");
    let limits = &frozen["$defs"]["Limits"]["properties"];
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

    let parity = &frozen["$defs"]["Parity"]["properties"];
    assert_eq!(parity["stabilizationReplays"]["const"].as_i64(), Some(2));
    assert_eq!(parity["adversarialCases"]["const"].as_i64(), Some(20));
    assert_eq!(
        parity["minimumKillRate"]["const"].as_f64(),
        Some(0.9)
    );
    assert_eq!(parity["discloseMasks"]["const"].as_bool(), Some(true));

    let perf = &frozen["$defs"]["Perf"]["properties"];
    assert_eq!(perf["preferredRuns"]["const"].as_i64(), Some(20));
    assert_eq!(perf["warmupCount"]["const"].as_i64(), Some(3));
    assert_eq!(perf["blockPattern"]["const"].as_str(), Some("ABBA"));
    assert_eq!(perf["alpha"]["const"].as_f64(), Some(0.05));
    assert_eq!(perf["hardUpperCiRatio"]["const"].as_f64(), Some(1.1));
    assert_eq!(perf["maxCv"]["const"].as_f64(), Some(0.1));
}
