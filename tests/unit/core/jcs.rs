#![forbid(unsafe_code)]

//! RFC 8785 canonical JSON, SHA-256 content ids and evidence fingerprints.

use crate::contracts::hash_chain::{ContentId, HashChain, is_valid};
use crate::model::jcs::{
    canonical_bytes, canonical_json, checksum_without_self, content_id_of,
    content_id_without_self, integrity_checksum, sha256_hex,
};
use crate::util::jcs::{
    EvidenceCommand, canonical_json as util_canonical_json, canonical_sha256_hex,
    escape_jcs_string, evidence_fingerprint, sha256_hex as util_sha256_hex,
};

#[test]
fn known_sha256_vectors_agree_across_both_implementations() {
    let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    assert_eq!(sha256_hex(b"abc"), expected);
    assert_eq!(util_sha256_hex(b"abc"), expected);
    assert_eq!(sha256_hex(b""), util_sha256_hex(b""));
}

#[test]
fn object_keys_are_sorted_by_utf16_code_units_not_utf8_bytes() {
    // U+1F600 is D83D DE00 in UTF-16 and sorts before U+E000, but sorts after
    // it in UTF-8 byte order. A wrong implementation flips these two.
    let value = serde_json::json!({"\u{e000}": 1, "\u{1f600}": 2, "z": 3});
    assert_eq!(
        canonical_json(&value).expect("canonical"),
        "{\"z\":3,\"\u{1f600}\":2,\"\u{e000}\":1}"
    );
    assert_eq!(canonical_json(&value).unwrap(), util_canonical_json(&value).unwrap());
}

#[test]
fn strings_use_minimal_rfc8785_escaping() {
    let value = "a\"b\\c\n\t\u{0001}\u{0008}\u{000c}\r";
    assert_eq!(
        canonical_json(&value).unwrap(),
        "\"a\\\"b\\\\c\\n\\t\\u0001\\b\\f\\r\""
    );
    assert_eq!(escape_jcs_string(value), canonical_json(&value).unwrap());
    // Non-ASCII characters are emitted literally, never as \u escapes.
    assert_eq!(canonical_json(&"\u{e9}").unwrap(), "\"\u{e9}\"");
}

#[test]
fn numbers_and_arrays_are_canonical() {
    let value = serde_json::json!({"b": [1, 2.0, 0.0, -0.0], "a": -7});
    assert_eq!(
        canonical_json(&value).unwrap(),
        "{\"a\":-7,\"b\":[1,2,0,0]}"
    );
    assert_eq!(
        canonical_bytes(&value).unwrap(),
        canonical_json(&value).unwrap().into_bytes()
    );
}

#[test]
fn content_ids_are_sha256_prefix_plus_64_lowercase_hex() {
    let value = serde_json::json!({"contractVersion": "v1.0.0", "kind": "graph"});
    let id = content_id_of(&value).expect("content id");
    assert_eq!(id.as_str().len(), 71);
    assert_eq!(&id.as_str()[..7], "sha256:");
    assert!(id.as_str()[7..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    assert_eq!(id, content_id_of(&value).unwrap());
    assert_ne!(id, content_id_of(&serde_json::json!({"kind": "plan"})).unwrap());
    assert_eq!(
        id.as_str(),
        format!("sha256:{}", canonical_sha256_hex(&value).expect("hex"))
    );
    assert_eq!(integrity_checksum(&value).unwrap(), &id.as_str()[7..]);
}

#[test]
fn content_id_without_self_excludes_self_fields() {
    #[derive(serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Stage {
        contract_version: &'static str,
        content_id: &'static str,
        integrity_checksum: &'static str,
    }
    let stage = Stage {
        contract_version: "v1.0.0",
        content_id: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        integrity_checksum: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    };
    let stripped = checksum_without_self(&stage).expect("checksum");
    let expected = sha256_hex(br#"{"contractVersion":"v1.0.0"}"#);
    assert_eq!(stripped, expected);
    assert_eq!(
        content_id_without_self(&stage).unwrap().as_str(),
        format!("sha256:{expected}")
    );
}

#[test]
fn content_id_parser_is_strict() {
    let valid = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    assert!(is_valid(valid));
    assert_eq!(ContentId::new(valid).unwrap().as_str(), valid);
    assert_eq!(ContentId::new(valid).unwrap().into_string(), valid);

    for bad in [
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "SHA256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "sha256:0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0",
        "sha256:zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        "",
    ] {
        assert!(!is_valid(bad), "must reject {bad:?}");
        assert!(ContentId::new(bad).is_err(), "must reject {bad:?}");
    }
}

#[test]
fn hash_chain_rejects_duplicate_stages() {
    let a = ContentId::new(super::cid_a()).unwrap();
    let b = ContentId::new(super::cid_b()).unwrap();
    let chain = HashChain {
        graph: a.clone(),
        plan: b.clone(),
        lock: a.clone(),
        baseline: b.clone(),
        proof: a.clone(),
    };
    assert_eq!(chain.stages().len(), 5);
    assert!(!chain.has_unique_stages());
    let unique = HashChain {
        graph: a,
        plan: b,
        lock: ContentId::new(super::cid_c()).unwrap(),
        baseline: ContentId::new(super::cid_d()).unwrap(),
        proof: ContentId::new(super::cid(0x55)).unwrap(),
    };
    assert!(unique.has_unique_stages());
}

#[test]
fn evidence_fingerprint_is_deterministic_and_jcs_ordered() {
    let runner = "& 'reports/config-core/w1a/run-verification.ps1'";
    let commands = vec![
        EvidenceCommand {
            command: runner.to_owned(),
            exit_code: 0,
            log_bytes: 1887,
            log_path: "reports/config-core/w1a/input-hashes.txt".to_owned(),
        },
        EvidenceCommand {
            command: runner.to_owned(),
            exit_code: 0,
            log_bytes: 385,
            log_path: "reports/config-core/w1a/cargo-fmt-apply.log".to_owned(),
        },
        EvidenceCommand {
            command: runner.to_owned(),
            exit_code: 0,
            log_bytes: 396,
            log_path: "reports/config-core/w1a/cargo-fmt-check.log".to_owned(),
        },
        EvidenceCommand {
            command: runner.to_owned(),
            exit_code: 0,
            log_bytes: 603,
            log_path: "reports/config-core/w1a/cargo-check-lib.log".to_owned(),
        },
        EvidenceCommand {
            command: runner.to_owned(),
            exit_code: 0,
            log_bytes: 619,
            log_path: "reports/config-core/w1a/cargo-clippy-lib.log".to_owned(),
        },
        EvidenceCommand {
            command: runner.to_owned(),
            exit_code: 0,
            log_bytes: 2718,
            log_path: "reports/config-core/w1a/cargo-test-lib.log".to_owned(),
        },
    ];
    assert_eq!(
        evidence_fingerprint(&commands).expect("fingerprint"),
        "3f742964b888d3475e8271b28ce8a055e0c0746050d5a710893d14a650917b3b"
    );
    // Reordering input records changes the digest: order is evidence, not data.
    let mut reordered = commands.clone();
    reordered.swap(0, 1);
    assert_ne!(evidence_fingerprint(&reordered).unwrap(), evidence_fingerprint(&commands).unwrap());
}
