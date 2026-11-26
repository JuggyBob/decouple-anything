#![forbid(unsafe_code)]

//! Every canonical command on every in-scope fixture returns an envelope whose
//! layer, verdict, process exit and honesty scope agree with the frozen
//! contract. `mcp` is excluded because it is a long-lived protocol server.

use crate::tests::e2e::{FIXTURES, assert_canonical_envelope};

use super::{COMMANDS, GATE_COMMANDS, PARITY_COMMANDS, PERF_COMMANDS, cli_json};

#[test]
fn all_commands_are_canonical_on_every_fixture() {
    for (name, _root) in FIXTURES {
        for command in COMMANDS {
            if command == "mcp" {
                continue;
            }
            let (code, value) = cli_json(&["--project", ".", command]);
            assert_canonical_envelope(code, &value);
            assert_eq!(
                value["data"]["command"].as_str().unwrap_or(""),
                command,
                "{name}/{command}"
            );
            let rendered = serde_json::to_string(&value).unwrap().to_ascii_lowercase();
            for forbidden in ["\"success\"", "\"pass\"", "\"ok\"", "\"green\"", "\"verified\""] {
                assert!(!rendered.contains(forbidden), "{name}/{command}: {forbidden}");
            }
        }
    }
}

#[test]
fn command_families_map_to_disjoint_layers() {
    for (name, _root) in FIXTURES {
        for command in PARITY_COMMANDS {
            let (code, value) = cli_json(&["--project", ".", command]);
            assert_eq!(value["layer"], serde_json::json!("parity"), "{name}/{command}");
            assert_eq!(code, 2, "{name}/{command}: parity INCONCLUSIVE exit");
        }
        for command in PERF_COMMANDS {
            let (code, value) = cli_json(&["--project", ".", command]);
            assert_eq!(value["layer"], serde_json::json!("perf"), "{name}/{command}");
            assert_eq!(code, 8, "{name}/{command}: perf INCONCLUSIVE exit");
        }
        for command in GATE_COMMANDS {
            let (code, value) = cli_json(&["--project", ".", command]);
            assert_eq!(value["layer"], serde_json::json!("gate"), "{name}/{command}");
            assert_eq!(code, 8, "{name}/{command}: gate INCONCLUSIVE exit");
        }
    }
}
