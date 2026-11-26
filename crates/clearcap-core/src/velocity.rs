use serde::{Deserialize, Serialize};

pub const WINDOW_60S_MS: u64 = 60_000;
pub const WINDOW_10M_MS: u64 = 600_000;
pub const WINDOW_24H_MS: u64 = 86_400_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpendRecord {
    pub timestamp_ms: u64,
    pub amount_usdc: f64,
    pub proposal_id: String,
}

pub fn prune_old(records: &mut Vec<SpendRecord>, now_ms: u64, max_age_ms: u64) {
    let cutoff = now_ms.saturating_sub(max_age_ms);
    records.retain(|r| r.timestamp_ms >= cutoff);
}

pub fn calls_within(records: &[SpendRecord], now_ms: u64, window_ms: u64) -> usize {
    let cutoff = now_ms.saturating_sub(window_ms);
    records.iter().filter(|r| r.timestamp_ms >= cutoff).count()
}

pub fn spend_within(records: &[SpendRecord], now_ms: u64, window_ms: u64) -> f64 {
    let cutoff = now_ms.saturating_sub(window_ms);
    records
        .iter()
        .filter(|r| r.timestamp_ms >= cutoff)
        .map(|r| r.amount_usdc)
        .sum()
}

pub fn last_record_timestamp(records: &[SpendRecord]) -> Option<u64> {
    records.iter().map(|r| r.timestamp_ms).max()
}
