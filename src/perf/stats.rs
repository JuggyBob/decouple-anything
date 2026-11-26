#![forbid(unsafe_code)]

//! Pure-Rust descriptive and inferential statistics used by the perf verdict.
//!
//! The Student's t distribution is evaluated with the regularized incomplete
//! beta function (Lentz continued fraction plus a Lanczos log-gamma). The
//! `#[cfg(test)]` suite cross-checks every result against the pinned
//! `statrs@0.18.0` `StudentsT`/`ContinuousCDF` implementation.

use std::f64::consts::PI;

const LANCZOS_G: u64 = 7;
const LANCZOS_COEFFICIENTS: [f64; 9] = [
    0.999_999_999_999_809_9,
    676.5203681218851,
    -1259.1392167224028,
    771.323_428_777_653_1,
    -176.615_029_162_140_6,
    12.507343278686905,
    -0.13857109526572012,
    9.984_369_578_019_572e-6,
    1.5056327351493116e-7,
];
const BETA_EPSILON: f64 = 3.0e-14;
const BETA_FLOOR: f64 = 1.0e-300;
const BETA_MAX_ITERATIONS: usize = 512;
const INVERSE_BRACKET: f64 = 1.0e6;
const INVERSE_ITERATIONS: usize = 220;

/// Arithmetic mean. Returns NaN for an empty input so that a missing power
/// condition can never be mistaken for a valid zero mean.
pub fn mean(values: &[f64]) -> f64 {
    if values.is_empty() {
        return f64::NAN;
    }
    values.iter().sum::<f64>() / values.len() as f64
}

/// Unbiased (n-1) sample variance. Returns NaN unless at least two values.
pub fn sample_variance(values: &[f64]) -> f64 {
    if values.len() < 2 {
        return f64::NAN;
    }
    let centre = mean(values);
    values
        .iter()
        .map(|value| (value - centre) * (value - centre))
        .sum::<f64>()
        / (values.len() - 1) as f64
}

/// Unbiased sample standard deviation.
pub fn sample_standard_deviation(values: &[f64]) -> f64 {
    sample_variance(values).sqrt()
}

/// Zero-based nearest-rank index for a percentile in `(0, 1]`.
///
/// The rank is `ceil(p * n)` clamped to `[1, n]`, which is the estimator
/// mandated by `contracts/perf-baseline.schema.json`.
pub fn nearest_rank_index(len: usize, percentile: f64) -> Option<usize> {
    if len == 0 || !percentile.is_finite() || percentile <= 0.0 || percentile > 1.0 {
        return None;
    }
    let rank = (percentile * len as f64).ceil() as usize;
    Some(rank.clamp(1, len) - 1)
}

/// Nearest-rank percentile of an **ascending-sorted** slice.
pub fn nearest_rank_percentile(sorted: &[f64], percentile: f64) -> Option<f64> {
    nearest_rank_index(sorted.len(), percentile).map(|index| sorted[index])
}

/// Coefficient of variation `stddev / mean`. Returns NaN when the mean is not
/// strictly positive, so the caller must default to INCONCLUSIVE.
pub fn coefficient_of_variation(values: &[f64]) -> f64 {
    let average = mean(values);
    if !average.is_finite() || average <= 0.0 {
        return f64::NAN;
    }
    sample_standard_deviation(values) / average
}

/// Natural log of the gamma function (Lanczos approximation, g=7, n=9).
pub fn ln_gamma(value: f64) -> f64 {
    if value < 0.5 {
        return PI.ln() - (PI * value).sin().ln() - ln_gamma(1.0 - value);
    }
    let shifted = value - 1.0;
    let mut series = LANCZOS_COEFFICIENTS[0];
    for (index, coefficient) in LANCZOS_COEFFICIENTS.iter().enumerate().skip(1) {
        series += coefficient / (shifted + index as f64);
    }
    let term = shifted + LANCZOS_G as f64 + 0.5;
    0.5 * (2.0 * PI).ln() + (shifted + 0.5) * term.ln() - term + series.ln()
}

/// Continued fraction for the incomplete beta function (modified Lentz).
fn beta_continued_fraction(a: f64, b: f64, x: f64) -> f64 {
    let qab = a + b;
    let qap = a + 1.0;
    let qam = a - 1.0;
    let mut c = 1.0;
    let mut d = 1.0 - qab * x / qap;
    if d.abs() < BETA_FLOOR {
        d = BETA_FLOOR;
    }
    d = 1.0 / d;
    let mut h = d;
    for iteration in 1..=BETA_MAX_ITERATIONS {
        let doubled = 2 * iteration;
        let doubled_f = doubled as f64;
        let numerator =
            (iteration as f64) * (b - iteration as f64) * x / ((qam + doubled_f) * (a + doubled_f));
        d = 1.0 + numerator * d;
        if d.abs() < BETA_FLOOR {
            d = BETA_FLOOR;
        }
        c = 1.0 + numerator / c;
        if c.abs() < BETA_FLOOR {
            c = BETA_FLOOR;
        }
        d = 1.0 / d;
        h *= d * c;

        let numerator = -(a + iteration as f64) * (qab + iteration as f64) * x
            / ((a + doubled_f) * (qap + doubled_f));
        d = 1.0 + numerator * d;
        if d.abs() < BETA_FLOOR {
            d = BETA_FLOOR;
        }
        c = 1.0 + numerator / c;
        if c.abs() < BETA_FLOOR {
            c = BETA_FLOOR;
        }
        d = 1.0 / d;
        let delta = d * c;
        h *= delta;
        if (delta - 1.0).abs() < BETA_EPSILON {
            break;
        }
    }
    h
}

/// Regularized incomplete beta function `I_x(a, b)`.
pub fn regularized_incomplete_beta(a: f64, b: f64, x: f64) -> f64 {
    if !a.is_finite() || !b.is_finite() || !x.is_finite() || a <= 0.0 || b <= 0.0 {
        return f64::NAN;
    }
    if x <= 0.0 {
        return 0.0;
    }
    if x >= 1.0 {
        return 1.0;
    }
    let front =
        (ln_gamma(a + b) - ln_gamma(a) - ln_gamma(b) + a * x.ln() + b * (1.0 - x).ln()).exp();
    if x < (a + 1.0) / (a + b + 2.0) {
        front * beta_continued_fraction(a, b, x) / a
    } else {
        1.0 - front * beta_continued_fraction(b, a, 1.0 - x) / b
    }
}

/// Student's t CDF with `freedom` degrees of freedom, location 0 and scale 1.
///
/// Mirrors `statrs::distribution::StudentsT::new(0.0, 1.0, freedom)` followed
/// by `ContinuousCDF::cdf`. For `x < 0` it is `0.5 * I_t(v/2, 1/2)`; otherwise
/// `1 - 0.5 * I_t(v/2, 1/2)` with `t = v / (v + x^2)`.
pub fn students_t_cdf(x: f64, freedom: f64) -> f64 {
    if !x.is_finite() || !freedom.is_finite() || freedom <= 0.0 {
        return f64::NAN;
    }
    let squared = x * x;
    let fraction = freedom / (freedom + squared);
    let half = 0.5 * regularized_incomplete_beta(freedom / 2.0, 0.5, fraction);
    if x < 0.0 { half } else { 1.0 - half }
}

/// Inverse Student's t CDF by deterministic bisection. Cross-checked against
/// `ContinuousCDF::inverse_cdf` from statrs in the test suite.
pub fn students_t_inverse_cdf(probability: f64, freedom: f64) -> f64 {
    if !probability.is_finite()
        || probability <= 0.0
        || probability >= 1.0
        || !freedom.is_finite()
        || freedom <= 0.0
    {
        return f64::NAN;
    }
    let mut low = -INVERSE_BRACKET;
    let mut high = INVERSE_BRACKET;
    for _ in 0..INVERSE_ITERATIONS {
        let middle = low + (high - low) / 2.0;
        if students_t_cdf(middle, freedom) < probability {
            low = middle;
        } else {
            high = middle;
        }
    }
    low + (high - low) / 2.0
}

/// Alias used by report code: the two-sided difference p-value is sensitivity
/// evidence only and never, by itself, establishes equivalence.
pub fn difference_p_value(observation: f64, standard_error: f64, freedom: f64) -> f64 {
    two_sided_t_p_value(observation, standard_error, freedom)
}

/// Two-sided p-value for the null hypothesis that the paired mean is zero.
pub fn two_sided_t_p_value(observation: f64, standard_error: f64, freedom: f64) -> f64 {
    if !observation.is_finite()
        || !standard_error.is_finite()
        || standard_error <= 0.0
        || !freedom.is_finite()
        || freedom <= 0.0
    {
        return f64::NAN;
    }
    let statistic = (observation / standard_error).abs();
    2.0 * (1.0 - students_t_cdf(statistic, freedom)).clamp(0.0, 1.0)
}

/// Paired TOST p-values `(lower, upper)` for equivalence bounds
/// `lower_bound < upper_bound`. Both must be below the Holm-adjusted alpha.
pub fn tost_p_values(
    observation: f64,
    standard_error: f64,
    freedom: f64,
    lower_bound: f64,
    upper_bound: f64,
) -> (f64, f64) {
    if !observation.is_finite()
        || !standard_error.is_finite()
        || standard_error <= 0.0
        || !freedom.is_finite()
        || freedom <= 0.0
        || !lower_bound.is_finite()
        || !upper_bound.is_finite()
        || lower_bound >= upper_bound
    {
        return (f64::NAN, f64::NAN);
    }
    let lower_statistic = (observation - lower_bound) / standard_error;
    let upper_statistic = (observation - upper_bound) / standard_error;
    let lower_tail = (1.0 - students_t_cdf(lower_statistic, freedom)).clamp(0.0, 1.0);
    let upper_tail = students_t_cdf(upper_statistic, freedom).clamp(0.0, 1.0);
    (lower_tail, upper_tail)
}

/// Standard normal CDF via the Abramowitz–Stegun 7.1.26 error-function
/// approximation. Cross-checked against statrs `Normal` in tests.
pub fn normal_cdf(value: f64) -> f64 {
    if !value.is_finite() {
        return f64::NAN;
    }
    let sign = if value < 0.0 { -1.0 } else { 1.0 };
    let x = (value * 0.5_f64.sqrt()).abs();
    let t = 1.0 / (1.0 + 0.3275911 * x);
    let polynomial = (((((1.061405429 * t - 1.453152027) * t) + 1.421413741) * t - 0.284496736)
        * t
        + 0.254829592)
        * t;
    let error_function = 1.0 - polynomial * (-x * x).exp();
    (0.5 * (1.0 + sign * error_function)).clamp(0.0, 1.0)
}

/// Two-sided paired Wilcoxon signed-rank p-value (normal approximation with a
/// tie correction). Sensitivity evidence only: it never establishes equality.
pub fn paired_wilcoxon_sensitivity(differences: &[f64]) -> f64 {
    let non_zero: Vec<f64> = differences
        .iter()
        .copied()
        .filter(|value| *value != 0.0 && value.is_finite())
        .collect();
    let count = non_zero.len();
    if count < 6 {
        return f64::NAN;
    }
    let mut ordered: Vec<(f64, bool)> = non_zero
        .iter()
        .map(|value| (value.abs(), *value > 0.0))
        .collect();
    ordered.sort_by(|left, right| left.0.total_cmp(&right.0));

    let mut positive_rank_sum = 0.0;
    let mut tie_correction = 0.0;
    let mut start = 0;
    while start < count {
        let mut end = start + 1;
        while end < count && ordered[end].0 == ordered[start].0 {
            end += 1;
        }
        let average_rank = ((start + 1 + end) as f64) / 2.0;
        for item in ordered.iter().take(end).skip(start) {
            if item.1 {
                positive_rank_sum += average_rank;
            }
        }
        let tie_size = (end - start) as f64;
        tie_correction += tie_size * tie_size * tie_size - tie_size;
        start = end;
    }

    let count_f = count as f64;
    let expected = count_f * (count_f + 1.0) / 4.0;
    let variance = count_f * (count_f + 1.0) * (2.0 * count_f + 1.0) / 24.0 - tie_correction / 48.0;
    if !variance.is_finite() || variance <= 0.0 {
        return f64::NAN;
    }
    let z_score = (positive_rank_sum - expected) / variance.sqrt();
    (2.0 * (1.0 - normal_cdf(z_score.abs()))).clamp(0.0, 1.0)
}
