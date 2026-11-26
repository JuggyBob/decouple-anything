//! Shared pure helpers for the security oracle suite.

use sha2::{Digest, Sha256};

/// SHA-256 of raw bytes, lower-case hexadecimal (64 chars).
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest.iter() {
        out.push(char::from_digit((byte >> 4) as u32, 16).unwrap());
        out.push(char::from_digit((byte & 0x0f) as u32, 16).unwrap());
    }
    out
}

/// Minimal RFC 8785 string escaping (control characters and the three
/// escapes that RFC 8785 requires; non-ASCII is emitted verbatim, which is
/// correct for the ASCII-only keys used by the frozen tool definitions).
pub fn jcs_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Canonical JSON object from already-encoded `(key, json_value)` pairs.
/// Keys are sorted by UTF-16 code units (identical to byte order for ASCII).
pub fn jcs_object(pairs: &[(&str, String)]) -> String {
    let mut sorted: Vec<(&str, &String)> = pairs.iter().map(|(k, v)| (*k, v)).collect();
    sorted.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
    let body = sorted
        .iter()
        .map(|(k, v)| format!("{}:{}", jcs_string(k), v))
        .collect::<Vec<_>>()
        .join(",");
    format!("{{{body}}}")
}

/// Assert a value is the `sha256:` + 64 lowercase hex content-id shape.
pub fn assert_content_id(value: &str) {
    assert!(value.starts_with("sha256:"), "missing sha256: prefix");
    let hex = &value[7..];
    assert_eq!(hex.len(), 64, "content id hex length");
    assert!(
        hex.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "content id hex must be lowercase"
    );
}

#[cfg(test)]
mod self_tests {
    use super::*;

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn jcs_object_sorts_keys() {
        let object = jcs_object(&[
            ("zeta", "1".to_string()),
            ("alpha", "2".to_string()),
            ("mid", "3".to_string()),
        ]);
        assert_eq!(object, "{\"alpha\":2,\"mid\":3,\"zeta\":1}");
    }

    #[test]
    fn content_id_shape() {
        assert_content_id(&format!("sha256:{}", sha256_hex(b"x")));
    }
}
