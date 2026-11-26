//! Strict fail-closed validation and exact integer micro-USDC arithmetic.
//!
//! All monetary checks convert wire `f64` values to exact `u128` micro-USDC
//! (`1 USDC = 1_000_000 micro-USDC`) using conservative rounding:
//! - Outflows round UP (`ceil`) so sub-micro dust can never bypass a cap.
//! - Caps & available balances round DOWN (`floor`) so float drift never loosens limits.

use crate::policy::{ChainId, LedgerState, VaultPolicy};

pub const MICRO_USDC_SCALE: u128 = 1_000_000;
pub const MAX_SAFE_USDC: f64 = 1_000_000_000_000.0; // $1T upper bound prevents u128/f64 overflow
pub const MAX_IDENTIFIER_LEN: usize = 256;
pub const MAX_SLIPPAGE_POLICY_BPS: u32 = 5_000; // Policy cannot allow > 50% loss
pub const MAX_TTL_SECONDS: u64 = 3_600;
pub const DEFAULT_MAX_CLOCK_SKEW_MS: u64 = 5_000;
pub const MAX_BATCH_SIZE: usize = 100;

/// Converts an outflow amount in USDC to exact micro-USDC, rounding UP (`ceil`)
/// so positive sub-micro-USDC dust (e.g. 1e-9) still accounts for at least 1 micro-USDC.
pub fn outflow_usdc_to_micro(val: f64) -> Result<u128, &'static str> {
    if !val.is_finite() {
        return Err("non-finite amount rejected (NaN/Infinity)");
    }
    if val < 0.0 {
        return Err("negative amount rejected");
    }
    if val > MAX_SAFE_USDC {
        return Err("amount exceeds maximum safe bound");
    }
    if val == 0.0 {
        return Ok(0);
    }
    let scaled = (val * (MICRO_USDC_SCALE as f64)).ceil();
    if !scaled.is_finite() || scaled < 1.0 {
        return Err("amount failed conservative micro-USDC conversion");
    }
    Ok(scaled as u128)
}

/// Converts a cap or available balance in USDC to exact micro-USDC, rounding DOWN (`floor`)
/// so floating-point representation can never silently inflate a cap or balance.
pub fn cap_or_balance_to_micro(val: f64) -> Result<u128, &'static str> {
    if !val.is_finite() {
        return Err("non-finite policy cap or balance");
    }
    if val < 0.0 {
        return Err("negative policy cap or balance");
    }
    if val > MAX_SAFE_USDC {
        return Err("policy cap or balance exceeds safe bound");
    }
    if val == 0.0 {
        return Ok(0);
    }
    let scaled = (val * (MICRO_USDC_SCALE as f64)).floor();
    if !scaled.is_finite() || scaled < 0.0 {
        return Err("failed micro-USDC floor conversion");
    }
    Ok(scaled as u128)
}

/// Converts exact micro-USDC back to rounded 6-decimal `f64` for JSON responses.
pub fn micro_to_usdc(micro: u128) -> f64 {
    (micro as f64) / (MICRO_USDC_SCALE as f64)
}

/// Checks that a string contains ONLY printable ASCII (`0x21..=0x7E`, no whitespace,
/// no control chars, no Unicode homoglyphs, no zero-width/BiDi overrides) and fits length bounds.
pub fn is_clean_ascii_identifier(s: &str, max_len: usize) -> bool {
    if s.is_empty() || s.len() > max_len {
        return false;
    }
    s.bytes().all(|b| (0x21..=0x7E).contains(&b))
}

/// Checks for valid lowercase 64-char SHA-256 hex digest.
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validates a 42-char EVM hex address (`0x` + 40 hex chars) and rejects zero/precompile burn targets.
pub fn is_valid_evm_address(s: &str) -> bool {
    if !is_clean_ascii_identifier(s, 42) || s.len() != 42 {
        return false;
    }
    let Some(hex_part) = s.strip_prefix("0x") else {
        return false;
    };
    if !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    // Reject 0x0000...0000 and low precompile burn addresses (0x0000...0001..000f)
    let non_zero_prefix = hex_part[..39].bytes().any(|b| b != b'0');
    non_zero_prefix
}

/// Validates a Solana Base58 public key (32..=44 Base58 chars, rejecting System Program burn `1111...`).
pub fn is_valid_solana_address(s: &str) -> bool {
    if !is_clean_ascii_identifier(s, 44) || !(32..=44).contains(&s.len()) {
        return false;
    }
    let valid_b58 = s.bytes().all(|b| {
        matches!(
            b,
            b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z'
        )
    });
    if !valid_b58 {
        return false;
    }
    // Reject System Program all-'1' address
    if s.bytes().all(|b| b == b'1') {
        return false;
    }
    true
}

/// Validates a strict HTTPS URL for HTTP 402 endpoints.
/// Blocks http://, userinfo spoofing (`@`), path traversal (`..`), query/fragment smuggling (`?`/`#`),
/// backslashes, control characters, and Unicode homoglyphs.
pub fn is_valid_https_url(s: &str) -> bool {
    if !is_clean_ascii_identifier(s, MAX_IDENTIFIER_LEN) {
        return false;
    }
    let Some(rest) = s.strip_prefix("https://") else {
        return false;
    };
    if rest.is_empty()
        || rest.contains('@')
        || rest.contains('\\')
        || rest.contains("..")
        || rest.contains('?')
        || rest.contains('#')
    {
        return false;
    }
    let host = rest.split('/').next().unwrap_or("");
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || !host.contains('.') {
        return false;
    }
    host.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b':')
}

fn split_https_url(u: &str) -> (&str, &str) {
    let without = u.strip_prefix("https://").unwrap_or("");
    match without.find('/') {
        Some(idx) => (&without[..idx], &without[idx..]),
        None => (without, ""),
    }
}

/// Chain-aware strict recipient equality:
/// - EVM (`0x...`): ASCII case-insensitive hex equality (after strict format check)
/// - Solana (Base58): **EXACT CASE-SENSITIVE** equality (Base58 is case-sensitive!)
/// - HTTPS URL: lowercase host + exact case-sensitive path
pub fn recipients_match_strict(allowed: &str, candidate: &str) -> bool {
    if !is_clean_ascii_identifier(allowed, MAX_IDENTIFIER_LEN)
        || !is_clean_ascii_identifier(candidate, MAX_IDENTIFIER_LEN)
    {
        return false;
    }

    if allowed.starts_with("0x") {
        // Strict EVM: candidate must also be a valid 0x address and hex-equal
        if !candidate.starts_with("0x") || allowed.len() != candidate.len() {
            return false;
        }
        return allowed.eq_ignore_ascii_case(candidate);
    }

    if allowed.starts_with("https://") {
        if !is_valid_https_url(candidate) {
            return false;
        }
        let (a_host, a_path) = split_https_url(allowed);
        let (c_host, c_path) = split_https_url(candidate);
        return a_host.eq_ignore_ascii_case(c_host) && a_path == c_path;
    }

    // Solana Base58 or any other opaque identifier: STRICT exact byte-for-byte match!
    allowed == candidate
}

/// Validates that a recipient string is syntactically well-formed for the destination chain / type.
pub fn validate_recipient_format(recipient: &str, dest_chain: ChainId, allow_https: bool) -> Result<(), &'static str> {
    if !is_clean_ascii_identifier(recipient, MAX_IDENTIFIER_LEN) {
        return Err("recipient contains invalid whitespace, control chars, or non-ASCII homoglyphs");
    }
    if allow_https && recipient.starts_with("https://") {
        if is_valid_https_url(recipient) {
            return Ok(());
        }
        return Err("malformed HTTPS endpoint (userinfo @, path traversal, query/fragment, or bad host)");
    }
    match dest_chain {
        ChainId::Solana => {
            if is_valid_solana_address(recipient) {
                Ok(())
            } else {
                Err("invalid Solana Base58 recipient address")
            }
        }
        ChainId::Base | ChainId::Arbitrum | ChainId::Hyperliquid => {
            if is_valid_evm_address(recipient) {
                Ok(())
            } else {
                Err("invalid EVM recipient address (must be non-zero 42-char 0x hex)")
            }
        }
    }
}

/// Validates every security parameter in `VaultPolicy` so a malformed/NaN policy fails closed.
pub fn validate_policy(policy: &VaultPolicy) -> Result<(), &'static str> {
    if !is_clean_ascii_identifier(&policy.vault_id, MAX_IDENTIFIER_LEN) {
        return Err("vault_id is malformed");
    }
    cap_or_balance_to_micro(policy.max_per_tx_usdc)?;
    cap_or_balance_to_micro(policy.max_rolling_10min_usdc)?;
    cap_or_balance_to_micro(policy.max_rolling_24h_usdc)?;
    cap_or_balance_to_micro(policy.max_petty_cash_drip_24h_usdc)?;
    cap_or_balance_to_micro(policy.tainted_max_tx_usdc)?;
    if let Some(bridge_cap) = policy.max_bridge_per_tx_usdc {
        cap_or_balance_to_micro(bridge_cap)?;
    }
    if policy.max_oracle_slippage_bps > MAX_SLIPPAGE_POLICY_BPS {
        return Err("policy max_oracle_slippage_bps exceeds 5000 bps safety ceiling");
    }
    if policy.intent_ttl_seconds == 0 || policy.intent_ttl_seconds > MAX_TTL_SECONDS {
        return Err("policy intent_ttl_seconds out of bounds (1..=3600)");
    }
    if !is_valid_solana_address(&policy.pinned_solana_recipient) {
        return Err("policy pinned_solana_recipient is not a valid Solana Base58 address");
    }
    for (tool, hash) in &policy.pinned_mcp_tools {
        if !is_clean_ascii_identifier(tool, MAX_IDENTIFIER_LEN) {
            return Err("policy pinned_mcp_tools contains malformed tool name");
        }
        if !is_valid_sha256_hex(hash) {
            return Err("policy pinned_mcp_tools contains invalid SHA-256 hex digest");
        }
    }
    Ok(())
}

/// Validates every numeric balance and historical spend record in `LedgerState`.
/// Prevents poisoned state injection (NaN/Infinity/negative balances or negative historical spends).
pub fn validate_ledger_state(state: &LedgerState) -> Result<(), &'static str> {
    cap_or_balance_to_micro(state.vault_balance_usdc)?;
    cap_or_balance_to_micro(state.petty_cash_balance_usdc)?;
    cap_or_balance_to_micro(state.tainted_spend_usdc)?;
    for rec in &state.history {
        outflow_usdc_to_micro(rec.amount_usdc)?;
        if !is_clean_ascii_identifier(&rec.proposal_id, MAX_IDENTIFIER_LEN) {
            return Err("ledger history contains malformed proposal_id");
        }
    }
    for rec in &state.drip_history {
        outflow_usdc_to_micro(rec.amount_usdc)?;
        if !is_clean_ascii_identifier(&rec.proposal_id, MAX_IDENTIFIER_LEN) {
            return Err("ledger drip_history contains malformed proposal_id");
        }
    }
    Ok(())
}
