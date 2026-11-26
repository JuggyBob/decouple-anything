#![forbid(unsafe_code)]

//! Exit codes are disjoint across layers and owned by the frozen vocabulary.

use serde_json::{Value, json};

const VOCAB: &str = include_str!("../../contracts/status-vocabulary.json");

fn parse() -> Value {
    serde_json::from_str(VOCAB).expect("frozen status-vocabulary.json")
}

#[test]
fn parity_exit_map_is_exact_and_disjoint() {
    let vocab = parse();
    let exits = &vocab["exitCodes"]["parity"];
    assert_eq!(
        *exits,
        json!({
            "PARITY": 0,
            "DIFF": 1,
            "INCONCLUSIVE": 2,
            "STALE": 3,
            "TAMPERED": 4,
            "WEAK_LOCK": 5,
            "BLOCKED": 6
        })
    );
    let mut codes: Vec<i64> = exits.as_object().expect("object").values().map(|v| v.as_i64().expect("int")).collect();
    codes.sort_unstable();
    assert_eq!(codes, vec![0, 1, 2, 3, 4, 5, 6], "parity codes must be disjoint");
}

#[test]
fn perf_exit_map_is_exact() {
    let vocab = parse();
    assert_eq!(
        vocab["exitCodes"]["perf"],
        json!({"IMPROVED": 0, "UNCHANGED": 0, "REGRESSED": 7, "INCONCLUSIVE": 8})
    );
}

#[test]
fn gate_exit_map_is_exact() {
    let vocab = parse();
    assert_eq!(
        vocab["exitCodes"]["gate"],
        json!({
            "PASS": 0,
            "FAIL_PARITY": 4,
            "FAIL_PERF": 7,
            "FAIL_COUPLING": 9,
            "INCONCLUSIVE": 8
        })
    );
}

#[test]
fn cli_and_reserved_exit_maps_are_exact() {
    let vocab = parse();
    let exits = &vocab["exitCodes"];
    assert_eq!(
        exits["cli"],
        json!({
            "DECOUPLED": 0,
            "PARITY_FAILED": 4,
            "PERF_REGRESSED": 7,
            "STRUCTURE_FAILED": 9,
            "INCONCLUSIVE": 8,
            "BLOCKED": 6,
            "NEEDS_INPUT": 2,
            "UNSUPPORTED": 3
        })
    );
    assert_eq!(
        exits["reserved"],
        json!({
            "internal": 1,
            "usageOrConfig": 2,
            "unsupportedOrParse": 3,
            "stateConflictOrPartialApply": 6,
            "sigint": 130,
            "sigterm": 143
        })
    );
}

#[test]
fn no_layer_defines_a_negative_or_invented_exit_code() {
    let allowed: [i64; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 130, 143];
    let exits = parse()["exitCodes"].clone();
    for (layer, map) in exits.as_object().expect("exitCodes object") {
        for (verdict, code) in map.as_object().expect("layer exit map") {
            let code = code.as_i64().expect("integer exit code");
            assert!(code >= 0, "{layer}.{verdict} has a negative exit code");
            assert!(allowed.contains(&code), "{layer}.{verdict} invents exit code {code}");
        }
    }
}

#[test]
fn gate_mapping_is_total_fail_closed_and_ordered() {
    let vocab = parse();
    let mapping = &vocab["gateMapping"];
    assert_eq!(mapping["total"].as_bool(), Some(true));
    assert_eq!(mapping["failClosed"].as_bool(), Some(true));
    let rules = mapping["orderedRules"].as_array().expect("orderedRules");
    assert_eq!(rules.len(), 5, "gate mapping must be total over five ordered rules");
    for rule in rules {
        assert!(rule.get("when").is_some(), "rule missing when condition");
        assert!(rule["verdict"].as_str().is_some(), "rule missing verdict");
        assert!(rule["topLevelStatus"].as_str().is_some(), "rule missing top-level status");
    }
    assert_eq!(
        mapping["nonOverridableParityVerdicts"],
        json!(["TAMPERED", "WEAK_LOCK"])
    );
    // Rule precedence is evidence: coupling first, pass last.
    assert_eq!(rules[0]["verdict"].as_str(), Some("FAIL_COUPLING"));
    assert_eq!(rules[4]["verdict"].as_str(), Some("PASS"));
}
