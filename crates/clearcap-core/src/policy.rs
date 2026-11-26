use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::canonical::hash_mcp_tool_definition;
use crate::taint::TaintState;
use crate::velocity::SpendRecord;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainId {
    Base,
    Solana,
    Arbitrum,
    Hyperliquid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExecutionTier {
    Tier1OnchainIntent,
    Tier2BatchedX402,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DecisionVerdict {
    Allow,
    EscalatePasskey,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ActionType {
    X402ApiPayment,
    CrossChainTransfer,
    DexSwap,
    PettyCashDrip,
    PolicyEscalation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EscalationProofType {
    HardwarePasskey,
    EmailOtp,
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultPolicy {
    pub vault_id: String,
    pub firewall_enabled: bool,
    pub kill_switch_active: bool,

    // Hard deterministic caps (in USDC)
    pub max_per_tx_usdc: f64,
    pub max_rolling_10min_usdc: f64,
    pub max_calls_per_minute: usize,
    pub max_rolling_24h_usdc: f64,
    pub max_petty_cash_drip_24h_usdc: f64,
    pub petty_cash_drip_cooldown_secs: u64,
    pub max_oracle_slippage_bps: u32,
    pub intent_ttl_seconds: u64,
    pub tainted_max_tx_usdc: f64,

    // Allowlists & cryptographic pins
    pub allowed_tokens: Vec<String>,
    pub allowed_contracts: Vec<String>,
    pub pinned_solana_recipient: String,
    pub pinned_mcp_tools: BTreeMap<String, String>,
    pub require_hardware_passkey_for_escalation: bool,
}

impl VaultPolicy {
    pub fn default_demo() -> Self {
        let mut pinned = BTreeMap::new();
        for (name, schema) in crate::attacks::default_mcp_tool_definitions() {
            pinned.insert(name, hash_mcp_tool_definition(&schema));
        }

        Self {
            vault_id: "0x742d35Cc6634C0532925a3b844Bc454e4438f44e".to_string(),
            firewall_enabled: true,
            kill_switch_active: false,
            max_per_tx_usdc: 25.0,
            max_rolling_10min_usdc: 15.0,
            max_calls_per_minute: 6,
            max_rolling_24h_usdc: 250.0,
            max_petty_cash_drip_24h_usdc: 20.0,
            petty_cash_drip_cooldown_secs: 3600,
            max_oracle_slippage_bps: 100, // 1.00%
            intent_ttl_seconds: 15,
            tainted_max_tx_usdc: 10.0,
            allowed_tokens: vec![
                "USDC".to_string(),
                "ETH".to_string(),
                "SOL".to_string(),
                "WBTC".to_string(),
                "sUSDS".to_string(),
            ],
            allowed_contracts: vec![
                "https://api.clearcap.dev/demo-x402".to_string(),
                "0xUniswapV4BaseRouter00000000000000000001".to_string(),
                "0xCircleCCTPv2TokenMessenger000000000006".to_string(),
                "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU".to_string(),
            ],
            pinned_solana_recipient: "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU".to_string(),
            pinned_mcp_tools: pinned,
            require_hardware_passkey_for_escalation: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerState {
    pub vault_balance_usdc: f64,
    pub petty_cash_balance_usdc: f64,
    pub history: Vec<SpendRecord>,
    pub drip_history: Vec<SpendRecord>,
    pub taint: TaintState,
    pub soft_frozen: bool,
}

impl LedgerState {
    pub fn default_demo() -> Self {
        Self {
            vault_balance_usdc: 10_000.0,
            petty_cash_balance_usdc: 20.0,
            history: Vec::new(),
            drip_history: Vec::new(),
            taint: TaintState::Clean,
            soft_frozen: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentProposal {
    pub proposal_id: String,
    pub timestamp_ms: u64,
    pub source_chain: ChainId,
    pub dest_chain: ChainId,
    pub action_type: ActionType,
    pub amount_usdc: f64,
    pub recipient: String,
    pub token_out: Option<String>,
    pub expected_value_out_usdc: Option<f64>,
    pub mcp_server_id: Option<String>,
    pub mcp_tool_name: Option<String>,
    pub mcp_tool_definition: Option<serde_json::Value>,
    pub mcp_tool_schema_hash: Option<String>,
    pub escalation_proof_type: EscalationProofType,
    pub raw_prompt_context: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleViolation {
    pub rule_id: String,
    pub json_rpc_code: i32,
    pub symbolic_code: String,
    pub solidity_revert: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallDecision {
    pub proposal_id: String,
    pub verdict: DecisionVerdict,
    pub tier: ExecutionTier,
    pub violation: Option<RuleViolation>,
    pub reason: String,
    pub estimated_gas_usdc: f64,
    pub clearcap_fee_usdc: f64,
    pub vault_balance_after_usdc: f64,
    pub rolling_24h_spend_after_usdc: f64,
    pub calls_in_last_minute: usize,
    pub evaluated_tool_hash: Option<String>,
    pub expected_tool_hash: Option<String>,
    pub trace_hash: String,
    pub engine: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchEvaluationResult {
    pub total_submitted: usize,
    pub allowed_count: usize,
    pub denied_count: usize,
    pub escalated_count: usize,
    pub total_spent_usdc: f64,
    pub total_blocked_usdc: f64,
    pub soft_frozen_triggered: bool,
    pub decisions: Vec<FirewallDecision>,
    pub final_state: LedgerState,
}
