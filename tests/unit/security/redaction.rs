//! Fourteen secret classes redacted before hashing, fingerprinting, logging
//! and snapshots. Detection here is an independent oracle; every synthetic
//! secret below is a non-functional filler value.

use super::support::sha256_hex;

pub const CLASSES: [&str; 14] = [
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "GITHUB_TOKEN",
    "OPENAI_API_KEY",
    "SLACK_TOKEN",
    "GOOGLE_API_KEY",
    "PRIVATE_KEY_BLOCK",
    "JWT",
    "BEARER_TOKEN",
    "PASSWORD_ASSIGNMENT",
    "DATABASE_URL_CREDENTIALS",
    "GENERIC_API_KEY_ASSIGNMENT",
    "CREDIT_CARD",
    "NATIONAL_ID",
];

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

/// Find the byte range of the first prefix-delimited token of at least
/// `min_len` characters.
fn find_prefixed(text: &str, prefixes: &[&str], min_len: usize) -> Option<(usize, usize)> {
    for prefix in prefixes {
        let mut search = 0;
        while let Some(relative) = text[search..].find(prefix) {
            let start = search + relative;
            let after = start + prefix.len();
            let mut end = after;
            for ch in text[after..].chars() {
                if is_token_char(ch) {
                    end += ch.len_utf8();
                } else {
                    break;
                }
            }
            if end - after >= min_len {
                return Some((start, end));
            }
            search = start + 1;
        }
    }
    None
}

fn find_kv(text: &str, keys: &[&str]) -> Option<(usize, usize)> {
    let lower = text.to_ascii_lowercase();
    for key in keys {
        let needle = key.to_ascii_lowercase();
        let mut search = 0;
        while let Some(relative) = lower[search..].find(&needle) {
            let start = search + relative;
            let after_key = start + needle.len();
            let bytes = text.as_bytes();
            let mut cursor = after_key;
            while cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t' | b'=' | b':') {
                cursor += 1;
            }
            if cursor == after_key {
                search = start + 1;
                continue;
            }
            let value_start = cursor;
            while cursor < bytes.len()
                && !matches!(bytes[cursor], b' ' | b'\t' | b'\n' | b'\r' | b',' | b';')
            {
                cursor += 1;
            }
            if cursor > value_start {
                return Some((start, cursor));
            }
            search = start + 1;
        }
    }
    None
}

fn find_private_key(text: &str) -> Option<(usize, usize)> {
    let begin = text.find("-----BEGIN ")?;
    let header_end = text[begin..].find("PRIVATE KEY-----")? + begin;
    let end_marker = "-----END ";
    let end = text[header_end..]
        .find(end_marker)
        .map(|offset| header_end + offset + end_marker.len())?;
    let line_end = text[end..]
        .find('\n')
        .map(|offset| end + offset + 1)
        .unwrap_or(text.len());
    Some((begin, line_end))
}

fn find_jwt(text: &str) -> Option<(usize, usize)> {
    let start = text.find("eyJ")?;
    let mut dots = 0;
    let mut end = start;
    for ch in text[start..].chars() {
        if is_token_char(ch) || ch == '=' {
            end += ch.len_utf8();
        } else if ch == '.' {
            dots += 1;
            end += ch.len_utf8();
        } else {
            break;
        }
    }
    if dots >= 2 { Some((start, end)) } else { None }
}

fn find_db_url(text: &str) -> Option<(usize, usize)> {
    let schemes = [
        "postgres://",
        "postgresql://",
        "mysql://",
        "mongodb://",
        "redis://",
    ];
    let mut best: Option<(usize, usize)> = None;
    for scheme in schemes {
        if let Some(start) = text.find(scheme) {
            let mut end = start + scheme.len();
            for ch in text[end..].chars() {
                if ch.is_whitespace() || ch == ',' || ch == ';' {
                    break;
                }
                end += ch.len_utf8();
            }
            if end > start + scheme.len() && best.map_or(true, |(b, _)| start < b) {
                best = Some((start, end));
            }
        }
    }
    best
}

fn luhn_valid(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    for (index, digit) in digits.iter().rev().enumerate() {
        let mut value = (digit - b'0') as u32;
        if index % 2 == 1 {
            value *= 2;
            if value > 9 {
                value -= 9;
            }
        }
        sum += value;
    }
    sum % 10 == 0
}

fn find_credit_card(text: &str) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index].is_ascii_digit() {
            let start = index;
            let mut digits = Vec::new();
            let mut last_digit = index;
            while index < bytes.len()
                && (bytes[index].is_ascii_digit() || bytes[index] == b' ' || bytes[index] == b'-')
            {
                if bytes[index].is_ascii_digit() {
                    digits.push(bytes[index]);
                    last_digit = index + 1;
                }
                index += 1;
            }
            if (13..=19).contains(&digits.len()) && luhn_valid(&digits) {
                return Some((start, last_digit));
            }
        } else {
            index += 1;
        }
    }
    None
}

fn find_national_id(text: &str) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    for start in 0..bytes.len().saturating_sub(10) {
        let window = &bytes[start..start + 11];
        if window[3] == b'-'
            && window[6] == b'-'
            && window
                .iter()
                .enumerate()
                .all(|(i, b)| i == 3 || i == 6 || b.is_ascii_digit())
        {
            return Some((start, start + 11));
        }
    }
    None
}

fn detect(text: &str) -> Option<(usize, usize, &'static str)> {
    let detectors: [(&str, fn(&str) -> Option<(usize, usize)>); 14] = [
        ("AWS_ACCESS_KEY_ID", |s| {
            find_prefixed(s, &["AKIA", "ASIA"], 16)
        }),
        ("AWS_SECRET_ACCESS_KEY", |s| {
            find_kv(s, &["aws_secret_access_key", "aws_secret_key"])
        }),
        ("GITHUB_TOKEN", |s| {
            find_prefixed(
                s,
                &["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"],
                12,
            )
        }),
        ("OPENAI_API_KEY", |s| find_prefixed(s, &["sk-"], 20)),
        ("SLACK_TOKEN", |s| {
            find_prefixed(s, &["xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-"], 10)
        }),
        ("GOOGLE_API_KEY", |s| find_prefixed(s, &["AIza"], 35)),
        ("PRIVATE_KEY_BLOCK", find_private_key),
        ("JWT", find_jwt),
        ("BEARER_TOKEN", |s| find_kv(s, &["Bearer"])),
        ("PASSWORD_ASSIGNMENT", |s| {
            find_kv(s, &["password", "passwd", "pwd"])
        }),
        ("DATABASE_URL_CREDENTIALS", find_db_url),
        ("GENERIC_API_KEY_ASSIGNMENT", |s| {
            find_kv(s, &["api_key", "apikey", "secret", "token"])
        }),
        ("CREDIT_CARD", find_credit_card),
        ("NATIONAL_ID", find_national_id),
    ];
    let mut best: Option<(usize, usize, &'static str)> = None;
    for (class, finder) in detectors {
        if let Some((start, end)) = finder(text) {
            if best.map_or(true, |(b_start, _, _)| start < b_start) {
                best = Some((start, end, class));
            }
        }
    }
    best
}

/// Replace every detected secret with a stable class placeholder. Iterates
/// until no detector fires, so overlapping classes are all neutralised.
pub fn redact(text: &str) -> String {
    let mut current = text.to_string();
    for _ in 0..64 {
        match detect(&current) {
            Some((start, end, class)) => {
                current.replace_range(start..end, &format!("[REDACTED:{class}]"));
            }
            None => return current,
        }
    }
    current
}

pub fn fingerprint(text: &str) -> String {
    sha256_hex(redact(text).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRETS: [(&str, &str); 14] = [
        ("AWS_ACCESS_KEY_ID", "AKIA0000000000000000"),
        (
            "AWS_SECRET_ACCESS_KEY",
            "aws_secret_access_key=syntheticSecretValue0000000000000000000000",
        ),
        ("GITHUB_TOKEN", "ghp_000000000000000000000000000000000000"),
        (
            "OPENAI_API_KEY",
            "sk-000000000000000000000000000000000000000000000000",
        ),
        (
            "SLACK_TOKEN",
            "xoxb-0000000000000-0000000000000-0000000000000000000000",
        ),
        ("GOOGLE_API_KEY", "AIza00000000000000000000000000000000000"),
        (
            "PRIVATE_KEY_BLOCK",
            "-----BEGIN RSA PRIVATE KEY-----\nMII synthetic filler\n-----END RSA PRIVATE KEY-----\n",
        ),
        (
            "JWT",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.synthetic_signature_value0000",
        ),
        (
            "BEARER_TOKEN",
            "Bearer syntheticBearerToken0000000000000000",
        ),
        ("PASSWORD_ASSIGNMENT", "password=hunter2synthetic"),
        (
            "DATABASE_URL_CREDENTIALS",
            "postgres://user:syntheticpass@db.internal:5432/app",
        ),
        (
            "GENERIC_API_KEY_ASSIGNMENT",
            "api_key=syntheticGenericKeyValue0000",
        ),
        ("CREDIT_CARD", "4111 1111 1111 1111"),
        ("NATIONAL_ID", "123-45-6789"),
    ];

    #[test]
    fn fourteen_classes_are_frozen() {
        assert_eq!(CLASSES.len(), 14);
        for (class, _) in SECRETS {
            assert!(
                CLASSES.contains(&class),
                "class missing from frozen list: {class}"
            );
        }
    }

    #[test]
    fn every_class_is_detected_and_fully_removed() {
        for (class, secret) in SECRETS {
            let input = format!("prefix {secret} suffix");
            let output = redact(&input);
            assert!(
                !output.contains(secret),
                "raw secret persisted for {class}: {output}"
            );
            assert!(
                output.contains(&format!("[REDACTED:{class}]")),
                "placeholder missing: {class}"
            );
            assert!(output.starts_with("prefix "));
            assert!(output.ends_with(" suffix"));
        }
    }

    #[test]
    fn redaction_precedes_hashing_and_fingerprinting() {
        for (class, secret) in SECRETS {
            let redacted = format!("prefix [REDACTED:{class}] suffix");
            let expected = sha256_hex(redacted.as_bytes());
            assert_eq!(
                fingerprint(&format!("prefix {secret} suffix")),
                expected,
                "class: {class}"
            );
            assert_ne!(
                sha256_hex(format!("prefix {secret} suffix").as_bytes()),
                expected
            );
        }
    }

    #[test]
    fn placeholders_are_stable_and_idempotent() {
        let secret = "ghp_000000000000000000000000000000000000";
        let once = redact(secret);
        let twice = redact(&once);
        assert_eq!(once, twice);
        assert_eq!(once, "[REDACTED:GITHUB_TOKEN]");
    }

    #[test]
    fn clean_text_is_unchanged() {
        let clean = "the build finished with 3 warnings and 0 errors";
        assert_eq!(redact(clean), clean);
        assert_eq!(fingerprint(clean), sha256_hex(clean.as_bytes()));
    }

    #[test]
    fn luhn_rejects_invalid_card_numbers() {
        assert!(luhn_valid(b"4111111111111111"));
        assert!(!luhn_valid(b"4111111111111112"));
    }

    #[test]
    fn multiple_secrets_are_all_redacted() {
        let input = format!("{} and {}", SECRETS[0].1, SECRETS[13].1);
        let output = redact(&input);
        assert!(!output.contains(SECRETS[0].1));
        assert!(!output.contains(SECRETS[13].1));
        assert!(output.contains("[REDACTED:AWS_ACCESS_KEY_ID]"));
        assert!(output.contains("[REDACTED:NATIONAL_ID]"));
    }
}
