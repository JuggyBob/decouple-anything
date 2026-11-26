#![forbid(unsafe_code)]

//! ABBA pairing and warmup-discard oracles, derived from ADR-0005 section 3.

use super::fixtures::{base_value, block, candidate_value, pair_with_ratios, sample};
use crate::perf::paired_log_ratios;

#[test]
fn paired_ratio_uses_positions_zero_three_for_a_and_one_two_for_b() {
    let base: Vec<crate::perf::Sample> = (0..3)
        .flat_map(|index| block("base", index, 1_000_000, 1_000_000, 1_000_000, 1_000_000))
        .collect();
    let candidate: Vec<crate::perf::Sample> = (0..3)
        .flat_map(|index| block("cand", index, 1_100_000, 1_100_000, 1_100_000, 1_100_000))
        .collect();
    let ratios = paired_log_ratios(&base, &candidate, 0);
    assert_eq!(ratios.len(), 3);
    for ratio in ratios {
        assert!((ratio - (1_100_000f64 / 1_000_000f64).ln()).abs() < 1e-12);
    }
}

#[test]
fn paired_ratio_is_a_p95_of_each_pair_not_a_mean() {
    // A positions 0/3 are 1_100_000 and 900_000; B positions 1/2 are
    // 1_000_000 and 800_000. Nearest-rank p95 of two readings is the maximum,
    // so the ratio must be ln(1_000_000/1_100_000), not a mean-based ratio.
    // All four positions must be present for a block to be paired; the
    // non-paired positions carry filler values that cannot affect either p95.
    let base = vec![
        sample("b", 0, 0, 1_100_000),
        sample("b", 0, 1, 1),
        sample("b", 0, 2, 1),
        sample("b", 0, 3, 900_000),
    ];
    let candidate = vec![
        sample("c", 0, 0, 1),
        sample("c", 0, 1, 1_000_000),
        sample("c", 0, 2, 800_000),
        sample("c", 0, 3, 1),
    ];
    let ratios = paired_log_ratios(&base, &candidate, 0);
    assert_eq!(ratios.len(), 1);
    let expected = (1_000_000f64 / 1_100_000f64).ln();
    assert!((ratios[0] - expected).abs() < 1e-12);
    assert!(ratios[0] < 0.0, "a B pair below its A pair must regress the log ratio");
}

#[test]
fn warmup_blocks_are_discarded_exactly() {
    let ratios_wanted = [0.01_f64, 0.02, 0.03, 0.04, 0.05];
    let (baseline, candidate) = pair_with_ratios("warmup", 2, &ratios_wanted);
    let all = paired_log_ratios(&baseline.samples, &candidate.samples, 0);
    assert_eq!(all.len(), 5);
    for (actual, expected) in all.iter().zip(ratios_wanted.iter()) {
        assert!((actual - expected).abs() < 1e-5);
    }

    let retained = paired_log_ratios(&baseline.samples, &candidate.samples, 2);
    assert_eq!(retained.len(), 3);
    assert_eq!(retained, all[2..].to_vec());
    assert!(paired_log_ratios(&baseline.samples, &candidate.samples, 5).is_empty());
    // Warmup is counted in ABBA blocks, not in individual samples.
    assert_eq!(baseline.warmup_count, 2);
    assert_eq!(baseline.samples.len(), 20);
}

#[test]
fn warmup_discard_drops_leading_blocks_not_trailing_blocks() {
    let wanted = [0.10_f64, -0.10, 0.10, -0.10, 0.10];
    let (baseline, candidate) = pair_with_ratios("warmup-order", 1, &wanted);
    let retained = paired_log_ratios(&baseline.samples, &candidate.samples, 1);
    let expected: Vec<f64> = wanted[1..]
        .iter()
        .enumerate()
        .map(|(index, ratio)| {
            let block = index + 1;
            ((candidate_value(block, *ratio) as f64) / (base_value(block) as f64)).ln()
        })
        .collect();
    assert_eq!(retained.len(), 4);
    for (actual, expected) in retained.iter().zip(expected.iter()) {
        assert!((actual - expected).abs() < 1e-12);
    }
}

#[test]
fn blocks_missing_a_position_are_skipped_never_synthesised() {
    let (mut baseline, mut candidate) = pair_with_ratios("missing", 0, &[0.01, 0.02, 0.03]);
    let complete = paired_log_ratios(&baseline.samples, &candidate.samples, 0);
    assert_eq!(complete.len(), 3);

    candidate
        .samples
        .retain(|value| !(value.block_index == 1 && value.position == 2));
    let reduced = paired_log_ratios(&baseline.samples, &candidate.samples, 0);
    assert_eq!(reduced.len(), 2);
    assert_eq!(reduced, vec![complete[0], complete[2]]);

    baseline.samples.retain(|value| value.block_index != 0);
    assert_eq!(paired_log_ratios(&baseline.samples, &candidate.samples, 0).len(), 1);
}

#[test]
fn out_of_range_positions_are_ignored_and_duplicates_are_last_wins() {
    let (baseline, mut candidate) = pair_with_ratios("positions", 0, &[0.02, 0.02]);
    let before = paired_log_ratios(&baseline.samples, &candidate.samples, 0);
    assert_eq!(before.len(), 2);

    candidate.samples.push(sample("cand", 0, 9, 1));
    assert_eq!(
        paired_log_ratios(&baseline.samples, &candidate.samples, 0),
        before
    );

    // A duplicate position 1 in block 0 overwrites the earlier reading; a
    // larger value must raise the two-reading p95 and therefore the ratio.
    candidate
        .samples
        .push(sample("cand", 0, 1, 2 * base_value(0)));
    let after = paired_log_ratios(&baseline.samples, &candidate.samples, 0);
    assert_eq!(after.len(), 2);
    assert!((after[0] - before[0]).abs() > 1e-6);
}

#[test]
fn nonpositive_readings_are_skipped_fail_closed() {
    let (mut baseline, candidate) = pair_with_ratios("zero", 0, &[0.01, 0.02, 0.03]);
    for value in &mut baseline.samples {
        if value.block_index == 1 && (value.position == 0 || value.position == 3) {
            value.nanoseconds = 0;
        }
    }
    let ratios = paired_log_ratios(&baseline.samples, &candidate.samples, 0);
    assert_eq!(ratios.len(), 2);
}
