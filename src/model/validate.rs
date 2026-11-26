#![forbid(unsafe_code)]

//! Pure, side-effect-free validation helpers for canonical model fields.

use std::cmp::Ordering;

/// Reject empty, absolute, traversing, device-reserved, UNC/ADS and
/// trailing-space/period relative paths. No filesystem access is performed.
pub fn is_valid_relative_path(path: &str) -> bool {
    if path.is_empty() || path.len() > 4096 || path.starts_with('/') {
        return false;
    }
    if path.contains('\\') || path.contains(':') || path.contains('\0') {
        return false;
    }
    if path.chars().any(char::is_control) {
        return false;
    }
    path.split('/').all(|segment| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && !segment.ends_with(' ')
            && !segment.ends_with('.')
            && !is_reserved_device_name(segment)
    })
}

fn is_reserved_device_name(segment: &str) -> bool {
    let stem = segment.split('.').next().unwrap_or(segment);
    let upper = stem.to_ascii_uppercase();
    if matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return true;
    }
    upper.len() == 4
        && (upper.starts_with("COM") || upper.starts_with("LPT"))
        && matches!(upper.as_bytes()[3], b'1'..=b'9')
}

/// `^[A-Za-z0-9_.:@/-]+$`, length 1..=256.
pub fn is_valid_node_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 256
        && id.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b':' | b'@' | b'/' | b'-')
        })
}

/// Step and workload IDs: `^[a-z][a-z0-9-]*$`, max 128 bytes.
pub fn is_valid_kebab_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

/// Case IDs are exactly two decimal digits.
pub fn is_valid_case_id(id: &str) -> bool {
    id.len() == 2 && id.bytes().all(|byte| byte.is_ascii_digit())
}

/// Sample IDs: `^[A-Za-z0-9_.:-]+$`.
pub fn is_valid_sample_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b':' | b'-'))
}

/// Three or four octal digits.
pub fn is_valid_mode(mode: &str) -> bool {
    (mode.len() == 3 || mode.len() == 4) && mode.bytes().all(|byte| matches!(byte, b'0'..=b'7'))
}

/// Uppercase reason codes: `^[A-Z][A-Z0-9_]*$`.
pub fn is_valid_reason_code(code: &str) -> bool {
    let bytes = code.as_bytes();
    !bytes.is_empty()
        && bytes[0].is_ascii_uppercase()
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || *byte == b'_')
}

/// Strictly increasing keys: sorted with no duplicates. The comparator form
/// keeps borrowed key projections inside the call, avoiding escaped lifetimes.
pub fn is_sorted_unique_by<T, F>(items: &[T], compare: F) -> bool
where
    F: Fn(&T, &T) -> Ordering,
{
    items
        .windows(2)
        .all(|pair| compare(&pair[0], &pair[1]) == Ordering::Less)
}

/// Nondecreasing keys (duplicates allowed).
pub fn is_sorted_by<T, F>(items: &[T], compare: F) -> bool
where
    F: Fn(&T, &T) -> Ordering,
{
    items
        .windows(2)
        .all(|pair| compare(&pair[0], &pair[1]) != Ordering::Greater)
}

/// All string entries are unique and lexicographically sorted.
pub fn is_sorted_unique_strings(items: &[String]) -> bool {
    is_sorted_unique_by(items, |left, right| left.cmp(right))
}

/// Nearest-rank percentile on an already sorted sample slice; rank is
/// `ceil(percentile/100 * n)` with one-based indexing.
pub fn nearest_rank(sorted: &[u64], percentile: u8) -> Option<u64> {
    if sorted.is_empty() || percentile == 0 || percentile > 100 {
        return None;
    }
    let count = sorted.len() as u64;
    let rank = ((percentile as u64) * count).div_ceil(100);
    let rank = rank.clamp(1, count);
    Some(sorted[(rank - 1) as usize])
}

/// Finite value in the inclusive unit interval.
pub fn is_probability(value: f64) -> bool {
    value.is_finite() && (0.0..=1.0).contains(&value)
}

/// Finite value in the inclusive unit interval including zero.
pub fn is_unit_closed(value: f64) -> bool {
    value.is_finite() && (0.0..=1.0).contains(&value)
}

/// Finite, nonnegative value.
pub fn is_nonnegative(value: f64) -> bool {
    value.is_finite() && value >= 0.0
}
