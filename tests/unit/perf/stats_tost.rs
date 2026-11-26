#![forbid(unsafe_code)]

//! Paired TOST bounds, the Student's t CDF and the `p > 0.05` prohibition.
//!
//! `statrs@0.18.0` is an independent pinned oracle; it is never used by the
//! product library.

use statrs::distribution::{ContinuousCDF, Normal, StudentsT};

use crate::perf::{
    ALPHA, HARD_UPPER_CI_CAP, LOWER_EQUIVALENCE_BOUND, UPPER_EQUIVALENCE_BOUND,
    difference_p_value, normal_cdf, paired_wilcoxon_sensitivity, students_t_cdf,
    students_t_inverse_cdf, tost_p_values, two_sided_t_p_value,
};

#[test]
fn frozen_bounds_are_the_exact_natural_logs() {
    assert!((LOWER_EQUIVALENCE_BOUND - 0.95_f64.ln()).abs() < 1e-12);
    assert!((UPPER_EQUIVALENCE_BOUND - 1.05_f64.ln()).abs() < 1e-12);
    assert!((HARD_UPPER_CI_CAP - 1.10_f64.ln()).abs() < 1e-12);
    assert!(LOWER_EQUIVALENCE_BOUND < 0.0);
    assert!(UPPER_EQUIVALENCE_BOUND > 0.0);
    assert!(HARD_UPPER_CI_CAP > UPPER_EQUIVALENCE_BOUND);
}

#[test]
fn students_t_cdf_matches_statrs_studentst_across_degrees_of_freedom() {
    for freedom in [1.0_f64, 2.0, 5.0, 10.0, 30.0] {
        let reference = StudentsT::new(0.0, 1.0, freedom).expect("valid statrs StudentsT");
        for x in [-3.0_f64, -1.0, -0.5, 0.0, 0.5, 2.5] {
            let actual = students_t_cdf(x, freedom);
            let expected = reference.cdf(x);
            assert!(
                (actual - expected).abs() < 5e-10,
                "cdf({x}, df={freedom}) = {actual}, statrs = {expected}"
            );
        }
    }
    assert!((students_t_cdf(0.0, 9.0) - 0.5).abs() < 1e-12);
    let left = students_t_cdf(-1.234, 9.0);
    let right = students_t_cdf(1.234, 9.0);
    assert!((left + right - 1.0).abs() < 1e-12);
}

#[test]
fn students_t_cdf_and_inverse_fail_closed_on_invalid_inputs() {
    assert!(students_t_cdf(f64::NAN, 9.0).is_nan());
    assert!(students_t_cdf(1.0, f64::NAN).is_nan());
    assert!(students_t_cdf(1.0, 0.0).is_nan());
    assert!(students_t_cdf(1.0, -1.0).is_nan());
    assert!(students_t_inverse_cdf(0.0, 9.0).is_nan());
    assert!(students_t_inverse_cdf(1.0, 9.0).is_nan());
    assert!(students_t_inverse_cdf(0.5, 0.0).is_nan());
}

#[test]
fn inverse_students_t_bisects_the_validated_cdf() {
    let reference = StudentsT::new(0.0, 1.0, 9.0).expect("valid statrs StudentsT");
    for probability in [0.90_f64, 0.95, 0.975] {
        let quantile = students_t_inverse_cdf(probability, 9.0);
        assert!((students_t_cdf(quantile, 9.0) - probability).abs() < 2e-4);
        assert!((quantile - reference.inverse_cdf(probability)).abs() < 2e-4);
    }
}

#[test]
fn tost_p_values_match_statrs_one_sided_tails() {
    let observation = 0.003_f64;
    let standard_error = 0.01_f64;
    let freedom = 11.0_f64;
    let (lower, upper) = tost_p_values(
        observation,
        standard_error,
        freedom,
        LOWER_EQUIVALENCE_BOUND,
        UPPER_EQUIVALENCE_BOUND,
    );
    let reference = StudentsT::new(0.0, 1.0, freedom).expect("valid statrs StudentsT");
    let expected_lower = 1.0 - reference.cdf((observation - LOWER_EQUIVALENCE_BOUND) / standard_error);
    let expected_upper = reference.cdf((observation - UPPER_EQUIVALENCE_BOUND) / standard_error);
    assert!((lower - expected_lower).abs() < 5e-10);
    assert!((upper - expected_upper).abs() < 5e-10);
    assert!((0.0..=1.0).contains(&lower) && (0.0..=1.0).contains(&upper));

    let invalid = tost_p_values(f64::NAN, standard_error, freedom, -0.05, 0.05);
    assert!(invalid.0.is_nan() && invalid.1.is_nan());
    let reversed = tost_p_values(observation, standard_error, freedom, 0.05, -0.05);
    assert!(reversed.0.is_nan() && reversed.1.is_nan());
}

#[test]
fn difference_p_value_is_sensitivity_evidence_and_matches_statrs() {
    let observation = -0.004_f64;
    let standard_error = 0.002_f64;
    let freedom = 9.0_f64;
    let actual = two_sided_t_p_value(observation, standard_error, freedom);
    assert_eq!(actual, difference_p_value(observation, standard_error, freedom));
    let reference = StudentsT::new(0.0, 1.0, freedom).expect("valid statrs StudentsT");
    let statistic = (observation / standard_error).abs();
    let expected = 2.0 * (1.0 - reference.cdf(statistic));
    assert!((actual - expected).abs() < 5e-10);
    assert!(two_sided_t_p_value(0.0, 0.0, freedom).is_nan());
    assert!(two_sided_t_p_value(0.0, standard_error, 0.0).is_nan());
}

#[test]
fn p_greater_than_alpha_never_establishes_equivalence() {
    // A zero-mean paired log ratio with a wide standard error gives a
    // non-significant difference test, but both TOST tails remain above alpha.
    // The ordinary p-value therefore proves nothing about equivalence.
    let observation = 0.0_f64;
    let standard_error = 0.05_f64;
    let freedom = 9.0_f64;
    let difference = two_sided_t_p_value(observation, standard_error, freedom);
    let (lower, upper) = tost_p_values(
        observation,
        standard_error,
        freedom,
        LOWER_EQUIVALENCE_BOUND,
        UPPER_EQUIVALENCE_BOUND,
    );
    assert!(difference > ALPHA, "difference p = {difference}");
    assert!(lower > ALPHA && upper > ALPHA, "TOST p = ({lower}, {upper})");
    assert!(
        !(lower < ALPHA && upper < ALPHA),
        "p > 0.05 must not be promoted to equivalence"
    );
}

#[test]
fn normal_cdf_matches_statrs_and_fails_closed() {
    let reference = Normal::new(0.0, 1.0).expect("valid statrs Normal");
    for x in [-2.5_f64, -1.0, 0.0, 1.0, 2.5] {
        assert!((normal_cdf(x) - reference.cdf(x)).abs() < 3e-7);
    }
    assert!(normal_cdf(f64::NAN).is_nan());
}

#[test]
fn wilcoxon_sensitivity_is_directional_evidence_only() {
    assert!(paired_wilcoxon_sensitivity(&[]).is_nan());
    assert!(paired_wilcoxon_sensitivity(&[0.1, 0.2, 0.3]).is_nan());
    let positives = [0.003_f64, 0.004, 0.005, 0.006, 0.007, 0.008, 0.009, 0.010];
    let p = paired_wilcoxon_sensitivity(&positives);
    assert!((0.0..=1.0).contains(&p));
    assert!(p < ALPHA, "all-positive ranks must be detectable as directional");
    assert!(paired_wilcoxon_sensitivity(&[f64::NAN; 8]).is_nan());
}
