#![forbid(unsafe_code)]

//! Nearest-rank percentile and descriptive-statistics oracles.

use crate::perf::stats::{nearest_rank_index, sample_variance};
use crate::perf::{
    Sample, coefficient_of_variation, mean, nearest_rank_percentile, sample_standard_deviation,
    stats_from_samples,
};

#[test]
fn nearest_rank_index_is_ceil_clamped_and_zero_based() {
    // rank = ceil(p*n) in [1,n], returned as rank-1.
    assert_eq!(nearest_rank_index(20, 0.95), Some(18)); // ceil(19.0)=19
    assert_eq!(nearest_rank_index(20, 0.50), Some(9)); // ceil(10.0)=10
    assert_eq!(nearest_rank_index(20, 0.99), Some(19)); // ceil(19.8)=20
    assert_eq!(nearest_rank_index(10, 0.01), Some(0)); // ceil(0.1)=1, clamped
    assert_eq!(nearest_rank_index(10, 1.0), Some(9)); // last order statistic
    assert_eq!(nearest_rank_index(1, 0.95), Some(0));
}

#[test]
fn nearest_rank_index_fails_closed_on_invalid_inputs() {
    assert_eq!(nearest_rank_index(0, 0.95), None);
    assert_eq!(nearest_rank_index(10, 0.0), None);
    assert_eq!(nearest_rank_index(10, -0.1), None);
    assert_eq!(nearest_rank_index(10, 1.01), None);
    assert_eq!(nearest_rank_index(10, f64::NAN), None);
    assert_eq!(nearest_rank_index(10, f64::INFINITY), None);
}

#[test]
fn nearest_rank_percentile_returns_the_exact_order_statistic() {
    let values: Vec<f64> = (1..=20).map(|value| value as f64).collect();
    // Independently computed ranks: ceil(0.95*20)=19, ceil(0.50*20)=10,
    // ceil(0.99*20)=20; the 19th, 10th and 20th values are 19, 10 and 20.
    assert_eq!(nearest_rank_percentile(&values, 0.95), Some(19.0));
    assert_eq!(nearest_rank_percentile(&values, 0.50), Some(10.0));
    assert_eq!(nearest_rank_percentile(&values, 0.99), Some(20.0));
    assert_eq!(nearest_rank_percentile(&values[..10], 0.95), Some(10.0));
    assert_eq!(nearest_rank_percentile(&[], 0.95), None);
}

#[test]
fn stats_from_samples_uses_nearest_rank_without_interpolation() {
    let samples: Vec<Sample> = (1..=20u64)
        .enumerate()
        .map(|(index, nanoseconds)| Sample {
            sample_id: format!("s{index}"),
            block_index: index as u64 / 4,
            position: (index % 4) as u8,
            nanoseconds,
        })
        .collect();
    let stats = stats_from_samples(&samples);
    assert_eq!(stats.p50, 10);
    assert_eq!(stats.p95, 19);
    assert_eq!(stats.p99, 20);
    // A single-sample baseline must report that sample at every percentile,
    // never an interpolated or zero-filled value.
    let one = stats_from_samples(&[Sample {
        sample_id: "only".to_owned(),
        block_index: 0,
        position: 0,
        nanoseconds: 123,
    }]);
    assert_eq!((one.p50, one.p95, one.p99), (123, 123, 123));
}

#[test]
fn descriptive_stats_fail_closed_on_missing_power() {
    assert!(mean(&[]).is_nan());
    assert!(sample_variance(&[1.0]).is_nan());
    assert!(sample_standard_deviation(&[1.0]).is_nan());
    assert!(coefficient_of_variation(&[]).is_nan());
    assert!(coefficient_of_variation(&[-1.0, 1.0]).is_nan());
}

#[test]
fn descriptive_stats_match_hand_computed_values() {
    let values = [2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0];
    assert_eq!(mean(&values), 5.0);
    // Sum of squared deviations is 32; unbiased variance is 32/7.
    let variance = 32.0_f64 / 7.0;
    assert!((sample_variance(&values) - variance).abs() < 1e-12);
    assert!((sample_standard_deviation(&values) - variance.sqrt()).abs() < 1e-12);
    assert!((coefficient_of_variation(&values) - variance.sqrt() / 5.0).abs() < 1e-12);
    assert_eq!(coefficient_of_variation(&[7.0, 7.0, 7.0]), 0.0);
    assert!(mean(&[1.0, f64::NAN]).is_nan());
}
