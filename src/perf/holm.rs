#![forbid(unsafe_code)]

//! Holm step-down correction across workloads at family-wise alpha 0.05.

/// Holm-adjusted alpha for the hypothesis at zero-based `ascending_rank`.
///
/// The smallest p-value receives `alpha / m`, the next `alpha / (m-1)`, and
/// so on. Returns `None` for invalid inputs so a caller must stay
/// INCONCLUSIVE.
pub fn holm_adjusted_alpha(alpha: f64, ascending_rank: usize, total: usize) -> Option<f64> {
    if !alpha.is_finite() || alpha <= 0.0 || alpha >= 1.0 || total == 0 || ascending_rank >= total {
        return None;
    }
    Some(alpha / (total - ascending_rank) as f64)
}

/// Assign a Holm-adjusted alpha to every p-value, preserving the original
/// index. The returned pairs are sorted by ascending p-value, then by index
/// for deterministic tie-breaking.
pub fn holm_step_down(p_values: &[f64], alpha: f64) -> Option<Vec<(usize, f64)>> {
    if p_values.is_empty() || p_values.iter().any(|value| !value.is_finite()) {
        return None;
    }
    let mut ordered: Vec<(usize, f64)> = p_values.iter().copied().enumerate().collect();
    ordered.sort_by(|left, right| {
        left.1
            .total_cmp(&right.1)
            .then_with(|| left.0.cmp(&right.0))
    });
    let total = ordered.len();
    let mut result = Vec::with_capacity(total);
    for (rank, (index, _p_value)) in ordered.into_iter().enumerate() {
        result.push((index, holm_adjusted_alpha(alpha, rank, total)?));
    }
    Some(result)
}
