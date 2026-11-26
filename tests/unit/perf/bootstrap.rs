#![forbid(unsafe_code)]

//! Deterministic block-bootstrap and SplitMix64 reproducibility oracles.

use crate::perf::{SplitMix64, block_bootstrap};

fn ratios() -> Vec<f64> {
    (0..12)
        .map(|index| {
            let sign = if index % 2 == 0 { 1.0 } else { -1.0 };
            sign * (0.001 + index as f64 * 0.0007)
        })
        .collect()
}

#[test]
fn same_seed_and_iterations_reproduce_the_entire_interval() {
    let values = ratios();
    let first = block_bootstrap(&values, 99, 2000).expect("valid bootstrap");
    let second = block_bootstrap(&values, 99, 2000).expect("valid bootstrap");
    assert_eq!(first, second);
    assert_eq!(first.seed, 99);
    assert_eq!(first.iterations, 2000);
}

#[test]
fn different_seed_changes_the_resample() {
    let values = ratios();
    let first = block_bootstrap(&values, 99, 2000).expect("valid bootstrap");
    let second = block_bootstrap(&values, 100, 2000).expect("valid bootstrap");
    assert_ne!(first, second);
    assert_eq!(second.seed, 100);
}

#[test]
fn interval_is_ordered_and_records_the_moving_block_length() {
    let values = ratios();
    let result = block_bootstrap(&values, 7, 3000).expect("valid bootstrap");
    // ceil(sqrt(12)) = 4 for the 12 paired ratios above.
    assert_eq!(result.block_length, 4);
    assert!(result.ci95_lower <= result.ci95_upper);
    assert!(result.ci95_lower.is_finite() && result.ci95_upper.is_finite());
    assert!(result.bootstrap_mean.is_finite());
    assert!(result.ci95_lower <= result.bootstrap_mean + (result.ci95_upper - result.ci95_lower));
}

#[test]
fn constant_ratios_produce_a_degenerate_interval() {
    let values = vec![0.0125_f64; 10];
    let result = block_bootstrap(&values, 5, 1000).expect("valid bootstrap");
    assert!((result.ci95_lower - 0.0125).abs() < 1e-12);
    assert!((result.ci95_upper - 0.0125).abs() < 1e-12);
    assert!((result.bootstrap_mean - 0.0125).abs() < 1e-12);
    assert_eq!(result.block_length, 4); // ceil(sqrt(10)) = 4
}

#[test]
fn bootstrap_fails_closed_on_missing_power_or_non_finite_input() {
    assert!(block_bootstrap(&[], 1, 100).is_none());
    assert!(block_bootstrap(&[0.01], 1, 100).is_none());
    assert!(block_bootstrap(&[0.01, 0.02], 1, 0).is_none());
    assert!(block_bootstrap(&[0.01, f64::NAN, 0.02], 1, 100).is_none());
    assert!(block_bootstrap(&[0.01, f64::INFINITY], 1, 100).is_none());
}

#[test]
fn splitmix64_is_seed_only_deterministic_and_rejection_bounded() {
    let mut left = SplitMix64::new(12345);
    let mut right = SplitMix64::new(12345);
    let mut other = SplitMix64::new(12346);
    let mut left_values = Vec::new();
    let mut right_values = Vec::new();
    let mut other_values = Vec::new();
    for _ in 0..64 {
        left_values.push(left.next_u64());
        right_values.push(right.next_u64());
        other_values.push(other.next_u64());
    }
    assert_eq!(left_values, right_values);
    assert_ne!(left_values, other_values);

    let mut generator = SplitMix64::new(0);
    assert_eq!(generator.next_index(0), None);
    assert_eq!(generator.next_index(1), Some(0));
    for _ in 0..1000 {
        let index = generator.next_index(12).expect("upper is nonzero");
        assert!(index < 12);
    }

    let mut zero = SplitMix64::new(0);
    let mut zero_again = SplitMix64::new(0);
    assert_eq!(zero.next_u64(), zero_again.next_u64());
}
