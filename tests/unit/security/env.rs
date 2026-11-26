//! `env_clear()` + explicit fixed-map environment oracle.

use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvError {
    RelativeProgram,
    MissingPath,
    RelativePathEntry,
    ForbiddenKey,
    EmptyValue,
}

/// Rebuild a child environment from a fixed allowlist. Nothing from the
/// inherited environment survives; the program path and PATH are absolute.
pub fn build_env(
    inherited: &[(&str, &str)],
    fixed: &[(&str, &str)],
    program: &str,
) -> Result<BTreeMap<String, String>, EnvError> {
    let _ = inherited; // deliberately never read
    if !(program.starts_with('/')
        || (program.as_bytes().len() >= 2 && program.as_bytes()[1] == b':'))
    {
        return Err(EnvError::RelativeProgram);
    }
    let mut out = BTreeMap::new();
    for (key, value) in fixed {
        let upper = key.to_ascii_uppercase();
        if upper.contains("TOKEN")
            || upper.contains("SECRET")
            || upper.contains("PASSWORD")
            || upper.contains("CREDENTIAL")
            || upper.contains("KEY")
        {
            return Err(EnvError::ForbiddenKey);
        }
        if value.is_empty() {
            return Err(EnvError::EmptyValue);
        }
        out.insert((*key).to_string(), (*value).to_string());
    }
    let path = out.get("PATH").ok_or(EnvError::MissingPath)?;
    // Windows lists use `;` because drive letters already contain `:`;
    // POSIX lists use `:`.
    let separator = if path.contains(';') { ';' } else { ':' };
    for entry in path.split(separator) {
        if !(entry.starts_with('/') || (entry.as_bytes().len() >= 2 && entry.as_bytes()[1] == b':'))
        {
            return Err(EnvError::RelativePathEntry);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROGRAM: &str = "C:\\tools\\runner.exe";

    fn fixed() -> Vec<(&'static str, &'static str)> {
        vec![
            ("PATH", "C:\\Windows\\System32;C:\\tools"),
            ("LANG", "C"),
            ("TSLP_OFFLINE", "1"),
            ("TSLP_LANGUAGES", "javascript,typescript,tsx,python"),
            ("TSLP_LINK_MODE", "static"),
            ("CARGO_NET_OFFLINE", "true"),
        ]
    }

    #[test]
    fn inherited_secrets_never_survive_env_clear() {
        let inherited = [
            ("PATH", "C:\\malicious"),
            ("GITHUB_TOKEN", "ghp_synthetic"),
            ("AWS_SECRET_ACCESS_KEY", "synthetic"),
            ("OPENAI_API_KEY", "synthetic"),
            ("AZURE_CLIENT_SECRET", "synthetic"),
            ("SSH_AUTH_SOCK", "\\\\.\\pipe\\evil"),
            ("NODE_OPTIONS", "--require evil.js"),
        ];
        let result = build_env(&inherited, &fixed(), PROGRAM).expect("fixed env builds");
        for (key, _) in inherited {
            if key == "PATH" {
                assert_eq!(
                    result.get("PATH").unwrap(),
                    "C:\\Windows\\System32;C:\\tools"
                );
            } else {
                assert!(
                    !result.contains_key(key),
                    "inherited variable leaked: {key}"
                );
            }
        }
    }

    #[test]
    fn result_keys_exactly_match_fixed_map() {
        let result = build_env(&[], &fixed(), PROGRAM).unwrap();
        assert_eq!(result.len(), fixed().len());
        for (key, value) in fixed() {
            assert_eq!(result.get(key).map(String::as_str), Some(value));
        }
    }

    #[test]
    fn relative_program_refused_even_with_clean_env() {
        assert_eq!(
            build_env(&[], &fixed(), "runner.exe"),
            Err(EnvError::RelativeProgram)
        );
        assert_eq!(
            build_env(&[], &fixed(), "./runner"),
            Err(EnvError::RelativeProgram)
        );
    }

    #[test]
    fn explicit_absolute_path_required() {
        let no_path = vec![("LANG", "C")];
        assert_eq!(
            build_env(&[], &no_path, PROGRAM),
            Err(EnvError::MissingPath)
        );
        let relative_path = vec![("PATH", "tools/bin:./bin")];
        assert_eq!(
            build_env(&[], &relative_path, PROGRAM),
            Err(EnvError::RelativePathEntry)
        );
    }

    #[test]
    fn secret_like_fixed_key_refused() {
        for key in [
            "GITHUB_TOKEN",
            "AWS_SECRET",
            "DB_PASSWORD",
            "API_KEY",
            "CREDENTIAL",
        ] {
            let map = vec![("PATH", "C:\\tools"), (key, "value")];
            assert_eq!(
                build_env(&[], &map, PROGRAM),
                Err(EnvError::ForbiddenKey),
                "key: {key}"
            );
        }
    }

    #[test]
    fn empty_value_refused() {
        let map = vec![("PATH", "C:\\tools"), ("LANG", "")];
        assert_eq!(build_env(&[], &map, PROGRAM), Err(EnvError::EmptyValue));
    }

    #[test]
    fn unix_absolute_paths_accepted() {
        let map = vec![("PATH", "/usr/bin:/bin"), ("LANG", "C")];
        let result = build_env(&[], &map, "/usr/local/bin/runner").unwrap();
        assert_eq!(result.get("PATH").unwrap(), "/usr/bin:/bin");
    }
}
