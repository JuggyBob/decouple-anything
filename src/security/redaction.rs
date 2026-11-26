#![forbid(unsafe_code)]

//! Fourteen secret classes are redacted before hashing, fingerprinting,
//! logging or snapshotting. Placeholders are stable; raw secret text never
//! survives into an artifact.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

pub const SECRET_CLASS_COUNT: usize = 14;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SecretClass {
    PrivateKey,
    Certificate,
    AwsAccessKey,
    AwsSecretKey,
    GitHubToken,
    OpenAIKey,
    AnthropicKey,
    BearerToken,
    Jwt,
    PasswordAssignment,
    ApiKeyAssignment,
    ConnectionString,
    TotpSeed,
    HighEntropyToken,
}

impl SecretClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PrivateKey => "PrivateKey",
            Self::Certificate => "Certificate",
            Self::AwsAccessKey => "AwsAccessKey",
            Self::AwsSecretKey => "AwsSecretKey",
            Self::GitHubToken => "GitHubToken",
            Self::OpenAIKey => "OpenAIKey",
            Self::AnthropicKey => "AnthropicKey",
            Self::BearerToken => "BearerToken",
            Self::Jwt => "Jwt",
            Self::PasswordAssignment => "PasswordAssignment",
            Self::ApiKeyAssignment => "ApiKeyAssignment",
            Self::ConnectionString => "ConnectionString",
            Self::TotpSeed => "TotpSeed",
            Self::HighEntropyToken => "HighEntropyToken",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redacted {
    pub text: String,
    pub classes: Vec<SecretClass>,
    pub redacted: bool,
}

fn assigned_value(line: &str, key: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let Some(index) = lower.find(key) else {
        return false;
    };
    let rest = &line[index + key.len()..];
    let Some(value) = rest
        .strip_prefix('=')
        .or_else(|| rest.strip_prefix(':'))
        .or_else(|| rest.trim_start().strip_prefix('='))
        .or_else(|| rest.trim_start().strip_prefix(':'))
    else {
        return false;
    };
    value.trim().len() >= 4
}

fn suffix_after(line: &str, marker: &str, minimum: usize) -> bool {
    let Some(index) = line.find(marker) else {
        return false;
    };
    let rest = &line[index + marker.len()..];
    rest.chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .count()
        >= minimum
}

fn aws_access_key(line: &str) -> bool {
    let bytes = line.as_bytes();
    for index in 0..bytes.len().saturating_sub(19) {
        if &bytes[index..index + 4] != b"AKIA" {
            continue;
        }
        if bytes[index + 4..index + 20]
            .iter()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

fn jwt(line: &str) -> bool {
    let segments: Vec<&str> = line.split_whitespace().collect();
    segments.iter().any(|segment| {
        let parts: Vec<&str> = segment.split('.').collect();
        parts.len() == 3
            && parts[0].starts_with("eyJ")
            && parts.iter().all(|part| part.len() >= 8)
            && parts.iter().all(|part| {
                part.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            })
    })
}

fn high_entropy_token(line: &str) -> bool {
    line.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|token| {
            token.len() >= 32
                && token.bytes().any(|b| b.is_ascii_uppercase())
                && token.bytes().any(|b| b.is_ascii_lowercase())
                && token.bytes().any(|b| b.is_ascii_digit())
        })
}

fn detect_classes(line: &str) -> Vec<SecretClass> {
    let mut found = Vec::new();
    let upper = line.to_ascii_uppercase();
    let lower = line.to_ascii_lowercase();

    if upper.contains("-----BEGIN") && upper.contains("PRIVATE KEY-----") {
        found.push(SecretClass::PrivateKey);
    }
    if upper.contains("-----BEGIN CERTIFICATE-----") {
        found.push(SecretClass::Certificate);
    }
    if aws_access_key(line) {
        found.push(SecretClass::AwsAccessKey);
    }
    if assigned_value(line, "aws_secret_access_key") {
        found.push(SecretClass::AwsSecretKey);
    }
    if ["ghp_", "gho_", "ghu_", "ghs_", "github_pat_"]
        .iter()
        .any(|marker| suffix_after(line, marker, 16))
    {
        found.push(SecretClass::GitHubToken);
    }
    if suffix_after(line, "sk-ant-", 20) {
        found.push(SecretClass::AnthropicKey);
    } else if suffix_after(line, "sk-", 20) {
        found.push(SecretClass::OpenAIKey);
    }
    if let Some(index) = lower.find("bearer ") {
        let rest = line[index + 7..].trim();
        if rest.len() >= 16 && !rest.chars().any(char::is_whitespace) {
            found.push(SecretClass::BearerToken);
        }
    }
    if jwt(line) {
        found.push(SecretClass::Jwt);
    }
    if assigned_value(line, "password")
        || assigned_value(line, "passwd")
        || assigned_value(line, "pwd")
    {
        found.push(SecretClass::PasswordAssignment);
    }
    if assigned_value(line, "api_key")
        || assigned_value(line, "apikey")
        || assigned_value(line, "api-key")
    {
        found.push(SecretClass::ApiKeyAssignment);
    }
    if lower.contains("://")
        && lower.contains('@')
        && (lower.contains("password=") || lower.contains("pwd="))
    {
        found.push(SecretClass::ConnectionString);
    }
    if lower.contains("otpauth://totp") || lower.contains("totp_secret") {
        found.push(SecretClass::TotpSeed);
    }
    if high_entropy_token(line) {
        found.push(SecretClass::HighEntropyToken);
    }
    found
}

/// Redact every line carrying a secret class before any hashing or logging.
pub fn redact(input: &str) -> Redacted {
    let mut lines = Vec::new();
    let mut classes = BTreeSet::new();
    for line in input.lines() {
        let detected = detect_classes(line);
        match detected.first().copied() {
            Some(class) => {
                for found in &detected {
                    classes.insert(*found);
                }
                lines.push(format!("[REDACTED:{}]", class.as_str()));
            }
            None => lines.push(line.to_owned()),
        }
    }
    let mut text = lines.join("\n");
    if input.ends_with('\n') {
        text.push('\n');
    }
    let found: Vec<SecretClass> = classes.into_iter().collect();
    Redacted {
        redacted: !found.is_empty(),
        classes: found,
        text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_fourteen_classes_are_closed() {
        assert_eq!(SECRET_CLASS_COUNT, 14);
        assert_eq!(
            [
                SecretClass::PrivateKey,
                SecretClass::Certificate,
                SecretClass::AwsAccessKey,
                SecretClass::AwsSecretKey,
                SecretClass::GitHubToken,
                SecretClass::OpenAIKey,
                SecretClass::AnthropicKey,
                SecretClass::BearerToken,
                SecretClass::Jwt,
                SecretClass::PasswordAssignment,
                SecretClass::ApiKeyAssignment,
                SecretClass::ConnectionString,
                SecretClass::TotpSeed,
                SecretClass::HighEntropyToken,
            ]
            .len(),
            SECRET_CLASS_COUNT
        );
    }

    #[test]
    fn every_class_redacts_its_line() {
        let cases = [
            ("-----BEGIN RSA PRIVATE KEY-----", SecretClass::PrivateKey),
            ("-----BEGIN CERTIFICATE-----", SecretClass::Certificate),
            ("AKIAIOSFODNN7EXAMPLE", SecretClass::AwsAccessKey),
            (
                "aws_secret_access_key=abcdEFGH1234abcdEFGH1234abcdEFGH1234",
                SecretClass::AwsSecretKey,
            ),
            (
                "token ghp_abcdefghijklmnopqrstuvwxyz1234",
                SecretClass::GitHubToken,
            ),
            (
                "key sk-abcdefghijklmnopqrstuvwxyz1234",
                SecretClass::OpenAIKey,
            ),
            (
                "key sk-ant-abcdefghijklmnopqrstuvwxyz1234",
                SecretClass::AnthropicKey,
            ),
            (
                "Authorization: Bearer abcdefghijklmnopqrstuvwxyz",
                SecretClass::BearerToken,
            ),
            (
                "Authorization: eyJhbGciOiJIUzI1NiJ9.abcdefgh.ijklmnop",
                SecretClass::Jwt,
            ),
            (
                "password=correcthorsebatterystaple",
                SecretClass::PasswordAssignment,
            ),
            ("api_key=abcdefghijklmnop", SecretClass::ApiKeyAssignment),
            (
                "postgres://user:password=@host/db",
                SecretClass::ConnectionString,
            ),
            (
                "otpauth://totp/example?secret=JBSWY3DPEHPK3PXP",
                SecretClass::TotpSeed,
            ),
            (
                "value AbCdEf0123456789AbCdEf0123456789AbCd",
                SecretClass::HighEntropyToken,
            ),
        ];
        for (line, expected) in cases {
            let result = redact(line);
            assert!(result.redacted, "not redacted: {line}");
            assert!(
                result.classes.contains(&expected),
                "class {expected:?} missing for {line}"
            );
            assert!(!result.text.contains(line), "raw secret survived: {line}");
        }
    }

    #[test]
    fn clean_text_is_unchanged_and_trailing_newline_preserved() {
        let input = "hello world\nsecond line\n";
        let result = redact(input);
        assert!(!result.redacted);
        assert_eq!(result.text, input);
    }
}
