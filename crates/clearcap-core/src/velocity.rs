use serde::{Deserialize, Serialize};

use crate::validate::{micro_to_usdc, outflow_usdc_to_micro};

pub const WINDOW_60S_MS: u64 = 60_000;
pub const WINDOW_10M_MS: u64 = 600_000;
pub const WINDOW_24H_MS: u64 = 86_400_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpendRecord {
    pub timestamp_ms: u64,
    pub amount_usdc: f64,
    pub proposal_id: String,
}

/// Prunes records strictly older than `effective_now_ms - max_age_ms`.
/// Records at or after `cutoff` (including any future-dated records) are NEVER dropped.
pub fn prune_old(records: &mut Vec<SpendRecord>, effective_now_ms: u64, max_age_ms: u64) {
    let cutoff = effective_now_ms.saturating_sub(max_age_ms);
    records.retain(|r| r.timestamp_ms >= cutoff);
}

/// Counts calls at or after `effective_now_ms - window_ms` (clock rollback cannot hide recent calls).
pub fn calls_within(records: &[SpendRecord], effective_now_ms: u64, window_ms: u64) -> usize {
    let cutoff = effective_now_ms.saturating_sub(window_ms);
    records.iter().filter(|r| r.timestamp_ms >= cutoff).count()
}

/// Exact integer `u128` micro-USDC spend within `[effective_now_ms - window_ms, +inf)`.
/// Fails closed if any historical record contains a corrupted/non-finite/negative amount.
pub fn spend_within_micro(
    records: &[SpendRecord],
    effective_now_ms: u64,
    window_ms: u64,
) -> Result<u128, &'static str> {
    let cutoff = effective_now_ms.saturating_sub(window_ms);
    let mut total: u128 = 0;
    for r in records {
        if r.timestamp_ms >= cutoff {
            let micro = outflow_usdc_to_micro(r.amount_usdc)?;
            total = total.saturating_add(micro);
        }
    }
    Ok(total)
}

pub fn spend_within(records: &[SpendRecord], effective_now_ms: u64, window_ms: u64) -> f64 {
    match spend_within_micro(records, effective_now_ms, window_ms) {
        Ok(m) => micro_to_usdc(m),
        Err(_) => f64::INFINITY, // Fail-closed if called on corrupted history
    }
}

pub fn last_record_timestamp(records: &[SpendRecord]) -> Option<u64> {
    records.iter().map(|r| r.timestamp_ms).max()
}
