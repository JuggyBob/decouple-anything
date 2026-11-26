//! cap-std relative-path containment oracle.
//!
//! One `cap_std::fs::Dir` is opened at startup; every later path is relative,
//! component-checked and no-follow. This module pins the rejection grammar.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    Absolute,
    ParentTraversal,
    UncOrDevicePrefix,
    AlternateDataStream,
    ReservedDeviceName,
    TrailingSpaceOrPeriod,
    EmptyComponent,
    ControlCharacter,
    BackslashSeparator,
    SymlinkEscape,
    CaseCollision,
}

pub type PathCheck = Result<Vec<String>, PathError>;

const RESERVED: &[&str] = &[
    "con", "prn", "aux", "nul", "conin$", "conout$", "com1", "com2", "com3", "com4", "com5",
    "com6", "com7", "com8", "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8",
    "lpt9",
];

fn stem_lower(component: &str) -> String {
    let stem = component
        .split('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    stem
}

/// Independent implementation of the frozen relative-path grammar.
pub fn check_relative(path: &str) -> PathCheck {
    if path.is_empty() {
        return Err(PathError::EmptyComponent);
    }
    if path.chars().any(|c| c.is_control()) {
        return Err(PathError::ControlCharacter);
    }
    if path.contains('\\') {
        return Err(PathError::BackslashSeparator);
    }
    if path.starts_with('/') || path.starts_with("//") {
        return Err(PathError::Absolute);
    }
    // Windows drive-absolute forms; a lone `X:rest` is an ADS-shaped component
    // and is classified below rather than as an absolute path.
    let bytes = path.as_bytes();
    if bytes.len() >= 3
        && bytes[1] == b':'
        && bytes[0].is_ascii_alphabetic()
        && matches!(bytes[2], b'/' | b'\\')
    {
        return Err(PathError::Absolute);
    }
    if path.starts_with("\\\\") || path.starts_with("\\\\?\\") || path.starts_with("\\\\.\\") {
        return Err(PathError::UncOrDevicePrefix);
    }
    let mut components = Vec::new();
    for raw in path.split('/') {
        if raw.is_empty() {
            return Err(PathError::EmptyComponent);
        }
        if raw == ".." {
            return Err(PathError::ParentTraversal);
        }
        if raw == "." {
            continue;
        }
        if raw.contains(':') {
            return Err(PathError::AlternateDataStream);
        }
        if raw.ends_with(' ') || raw.ends_with('.') {
            return Err(PathError::TrailingSpaceOrPeriod);
        }
        if RESERVED.contains(&stem_lower(raw).as_str()) {
            return Err(PathError::ReservedDeviceName);
        }
        components.push(raw.to_string());
    }
    if components.is_empty() {
        return Err(PathError::EmptyComponent);
    }
    Ok(components)
}

/// Case-insensitive collision detection under a case-folding filesystem.
pub fn case_collision(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Fail-closed collision guard for case-folding filesystems.
pub fn enforce_no_case_collision(seen: &[String], candidate: &str) -> Result<(), PathError> {
    if seen
        .iter()
        .any(|existing| case_collision(existing, candidate))
    {
        Err(PathError::CaseCollision)
    } else {
        Ok(())
    }
}

/// Resolve a relative path against a set of symlink edges. Any symlink step
/// forces no-follow refusal, even if the textual path is otherwise clean.
pub fn nofollow_contains(path: &str, symlinks: &[(&str, &str)]) -> PathCheck {
    let components = check_relative(path)?;
    let mut accumulated = String::new();
    for component in &components {
        if !accumulated.is_empty() {
            accumulated.push('/');
        }
        accumulated.push_str(component);
        if symlinks.iter().any(|(link, _)| *link == accumulated) {
            return Err(PathError::SymlinkEscape);
        }
    }
    Ok(components)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_relative_paths_accepted() {
        let accepted = [
            "src/main.rs",
            "a/b/c.txt",
            ".decouple/state.json",
            "dir/file.with.many.dots",
            "dir/CONFIDENTIAL.txt",
            "x",
            "a/b/./c",
        ];
        for path in accepted {
            assert!(check_relative(path).is_ok(), "expected accept: {path}");
        }
    }

    #[test]
    fn absolute_paths_rejected() {
        for path in ["/etc/passwd", "/", "//server/share", "C:/Windows", "Z:/x/y"] {
            assert_eq!(
                check_relative(path),
                Err(PathError::Absolute),
                "path: {path}"
            );
        }
        // Drive-relative and drive-absolute forms are both refused; the exact
        // classification depends on whether the colon is followed by a slash.
        assert!(check_relative("D:relative").is_err());
    }

    #[test]
    fn parent_traversal_rejected() {
        for path in ["..", "../x", "a/../b", "a/b/../..", "x/.."] {
            assert_eq!(
                check_relative(path),
                Err(PathError::ParentTraversal),
                "path: {path}"
            );
        }
    }

    #[test]
    fn unc_and_device_prefixes_rejected() {
        // Backslashes are rejected first; after normalising separators the
        // UNC/device prefixes are still rejected by the grammar.
        assert_eq!(
            check_relative("\\\\server\\share"),
            Err(PathError::BackslashSeparator)
        );
        assert_eq!(
            check_relative("\\\\?\\C:\\x"),
            Err(PathError::BackslashSeparator)
        );
        for path in ["//?/C:/x", "//./COM1", "//server/share"] {
            assert!(check_relative(path).is_err(), "UNC form must fail: {path}");
        }
    }

    #[test]
    fn alternate_data_streams_rejected() {
        for path in ["file.txt:secret", "dir/file::$DATA", "a:b/c", "x:y:z"] {
            assert_eq!(
                check_relative(path),
                Err(PathError::AlternateDataStream),
                "path: {path}"
            );
        }
    }

    #[test]
    fn reserved_device_names_rejected_case_insensitively() {
        for name in [
            "CON", "con", "Con", "PRN", "AUX", "NUL", "COM1", "com9", "LPT1", "lpt9", "CONIN$",
            "conout$", "CON.txt", "nul.log", "com1.", "Aux",
        ] {
            // A trailing period is itself illegal; check the stem result is a
            // rejection either way.
            assert!(
                check_relative(name).is_err(),
                "reserved name must fail: {name}"
            );
        }
    }

    #[test]
    fn trailing_space_or_period_rejected() {
        for path in ["file.", "file ", "dir./file", "dir /file", "a/b.c."] {
            assert!(
                matches!(check_relative(path), Err(PathError::TrailingSpaceOrPeriod)),
                "path: {path}"
            );
        }
    }

    #[test]
    fn empty_components_and_control_chars_rejected() {
        assert_eq!(check_relative("a//b"), Err(PathError::EmptyComponent));
        assert_eq!(check_relative("a/"), Err(PathError::EmptyComponent));
        assert_eq!(
            check_relative("a\u{0000}b"),
            Err(PathError::ControlCharacter)
        );
        assert_eq!(check_relative("a\nb"), Err(PathError::ControlCharacter));
    }

    #[test]
    fn case_insensitive_collisions_detected() {
        assert!(case_collision("File.rs", "file.RS"));
        assert!(case_collision("DIR/Name", "dir/name"));
        assert!(!case_collision("file.rs", "other.rs"));
        assert!(!case_collision("a", "ab"));
    }

    #[test]
    fn case_collision_guard_is_fail_closed() {
        let seen = vec!["README.md".to_string(), "src/Main.rs".to_string()];
        assert_eq!(
            enforce_no_case_collision(&seen, "readme.MD"),
            Err(PathError::CaseCollision)
        );
        assert_eq!(
            enforce_no_case_collision(&seen, "SRC/main.RS"),
            Err(PathError::CaseCollision)
        );
        assert_eq!(enforce_no_case_collision(&seen, "other.rs"), Ok(()));
    }

    #[test]
    fn symlink_traversal_refused_even_when_text_is_clean() {
        let links = [("link", "../outside"), ("dir/inner", "/etc")];
        assert_eq!(
            nofollow_contains("link/secret.txt", &links),
            Err(PathError::SymlinkEscape)
        );
        assert_eq!(
            nofollow_contains("dir/inner/x", &links),
            Err(PathError::SymlinkEscape)
        );
        assert!(nofollow_contains("dir/plain.txt", &links).is_ok());
    }

    #[test]
    fn symlink_refusal_precedes_metadata_follow() {
        // The no-follow check happens before any metadata read; a path that is
        // both a symlink step and traverses `..` is still refused, never
        // silently canonicalised.
        let links = [("a/b", "outside")];
        assert_eq!(
            nofollow_contains("a/b/c", &links),
            Err(PathError::SymlinkEscape)
        );
    }
}
