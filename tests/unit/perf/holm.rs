#![forbid(unsafe_code)]

//! Holm step-down correction oracles at the frozen family-wise alpha.

use crate::perf::{ALPHA, holm_adjusted_alpha, holm_step_down};

#[test]
fn adjusted_alpha_is_alpha_over_remaining_hypotheses() {
    let total = 4;
    let expected = [ALPHA / 4.0, ALPHA / 3.0, ALPHA / 2.0, ALPHA];
    for (rank, value) in expected.iter().enumerate() {
        let actual = holm_adjusted_alpha(ALPHA, rank, total).expect("valid rank");
        assert!((actual - value).abs() < 1e-15);
    }
    assert_eq!(holm_adjusted_alpha(ALPHA, 3, 4), Some(ALPHA));
    assert_eq!(holm_adjusted_alpha(ALPHA, 0, 1), Some(ALPHA));
}

#[test]
fn step_down_orders_by_p_then_index_for_deterministic_ties() {
    let p_values = [0.03_f64, 0.01, 0.01, 0.04];
    let result = holm_step_down(&p_values, ALPHA).expect("valid p-values");
    // Ordered: index 1 (0.01), index 2 (0.01), index 0 (0.03), index 3 (0.04).
    assert_eq!(
        result,
        vec![
            (1, ALPHA / 4.0),
            (2, ALPHA / 3.0),
            (0, ALPHA / 2.0),
            (3, ALPHA),
        ]
    );
}

#[test]
fn correction_is_never_more_permissive_than_alpha() {
    let p_values = [0.9_f64, 0.4, 0.2, 0.05, 0.01];
    let result = holm_step_down(&p_values, ALPHA).expect("valid p-values");
    let mut previous = 0.0;
    for (index, adjusted) in result {
        assert!(adjusted <= ALPHA);
        assert!(adjusted >= previous, "Holm alphas must be non-decreasing by rank");
        assert!((p_values[index] >= 0.0 && p_values[index] <= 1.0));
        previous = adjusted;
    }
}

#[test]
fn holm_fails_closed_on_invalid_inputs() {
    assert_eq!(holm_adjusted_alpha(ALPHA, 0, 0), None);
    assert_eq!(holm_adjusted_alpha(ALPHA, 4, 4), None);
    assert_eq!(holm_adjusted_alpha(0.0, 0, 4), None);
    assert_eq!(holm_adjusted_alpha(1.0, 0, 4), None);
    assert_eq!(holm_adjusted_alpha(f64::NAN, 0, 4), None);
    assert_eq!(holm_step_down(&[], ALPHA), None);
    assert_eq!(holm_step_down(&[0.01, f64::NAN], ALPHA), None);
    assert_eq!(holm_step_down(&[0.01], 0.0), None);
}
