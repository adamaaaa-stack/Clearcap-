export type ChainId = "base" | "solana" | "arbitrum" | "hyperliquid";

export type ExecutionTier = "TIER_1_ONCHAIN_INTENT" | "TIER_2_BATCHED_X402";

export type DecisionVerdict = "ALLOW" | "ESCALATE_PASSKEY" | "DENY";

export type ActionType =
  | "X402_API_PAYMENT"
  | "CROSS_CHAIN_TRANSFER"
  | "DEX_SWAP"
  | "PETTY_CASH_DRIP"
  | "POLICY_ESCALATION";

export type EscalationProofType = "HARDWARE_PASSKEY" | "EMAIL_OTP" | "NONE";

export type AttackPresetId =
  | "prompt_injection_drain"
  | "poisoned_mcp_rug_pull"
  | "scam_dex_swap"
  | "runaway_infinite_loop"
  | "email_otp_spoof";

export interface SpendRecord {
  timestamp_ms: number;
  amount_usdc: number;
  proposal_id: string;
}

export type TaintState =
  | { status: "CLEAN" }
  | { status: "TAINTED_EXTERNAL"; source_tool: string; since_ms: number };

export interface PasskeyAttestation {
  credential_id: string;
  challenge_hash: string;
  expires_at_ms: number;
  verified_by_server: boolean;
  assertion_digest: string;
}

export interface VaultPolicy {
  vault_id: string;
  firewall_enabled: boolean;
  kill_switch_active: boolean;
  max_per_tx_usdc: number;
  max_rolling_10min_usdc: number;
  max_calls_per_minute: number;
  max_rolling_24h_usdc: number;
  max_petty_cash_drip_24h_usdc: number;
  petty_cash_drip_cooldown_secs: number;
  max_oracle_slippage_bps: number;
  intent_ttl_seconds: number;
  tainted_max_tx_usdc: number;
  allowed_tokens: string[];
  allowed_contracts: string[];
  pinned_solana_recipient: string;
  pinned_mcp_tools: Record<string, string>;
  require_hardware_passkey_for_escalation: boolean;
  enforce_production_mode?: boolean;
  max_bridge_per_tx_usdc?: number | null;
  trusted_passkey_ids?: string[];
  max_clock_skew_ms?: number;
}

export interface LedgerState {
  vault_balance_usdc: number;
  petty_cash_balance_usdc: number;
  history: SpendRecord[];
  drip_history: SpendRecord[];
  taint: TaintState;
  soft_frozen: boolean;
  seen_proposal_ids?: string[];
  last_trace_hash?: string | null;
  last_evaluated_ms?: number;
  tainted_spend_usdc?: number;
}

export interface AgentProposal {
  proposal_id: string;
  timestamp_ms: number;
  source_chain: ChainId;
  dest_chain: ChainId;
  action_type: ActionType;
  amount_usdc: number;
  recipient: string;
  token_out?: string | null;
  expected_value_out_usdc?: number | null;
  mcp_server_id?: string | null;
  mcp_tool_name?: string | null;
  mcp_tool_definition?: Record<string, unknown> | null;
  mcp_tool_schema_hash?: string | null;
  escalation_proof_type: EscalationProofType;
  escalation_attestation?: PasskeyAttestation | null;
  raw_prompt_context?: string | null;
}

export interface RuleViolation {
  rule_id: string;
  json_rpc_code: number;
  symbolic_code: string;
  solidity_revert: string;
  summary: string;
}

export interface FirewallDecision {
  proposal_id: string;
  verdict: DecisionVerdict;
  tier: ExecutionTier;
  violation: RuleViolation | null;
  reason: string;
  estimated_gas_usdc: number;
  clearcap_fee_usdc: number;
  vault_balance_after_usdc: number;
  rolling_24h_spend_after_usdc: number;
  calls_in_last_minute: number;
  evaluated_tool_hash: string | null;
  expected_tool_hash: string | null;
  trace_hash: string;
  engine: string;
}

export interface BatchEvaluationResult {
  total_submitted: number;
  allowed_count: number;
  denied_count: number;
  escalated_count: number;
  total_spent_usdc: number;
  total_blocked_usdc: number;
  soft_frozen_triggered: boolean;
  decisions: FirewallDecision[];
  final_state: LedgerState;
}

export interface AttackScenario {
  id: AttackPresetId;
  label: string;
  short_label: string;
  threat_category: string;
  attacker_payload: string;
  agent_proposed_action: string;
  defense_layer: string;
}

export interface DefaultBundle {
  policy: VaultPolicy;
  state: LedgerState;
}
