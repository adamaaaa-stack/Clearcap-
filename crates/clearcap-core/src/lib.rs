#![forbid(unsafe_code)]

pub mod attacks;
pub mod canonical;
pub mod evaluator;
pub mod policy;
pub mod taint;
pub mod validate;
pub mod velocity;

pub use attacks::{
    AttackPresetId, AttackScenario, default_mcp_tool_definitions, get_attack_scenarios,
    parse_custom_prompt_attack,
};
pub use canonical::{
    CanonicalError, canonicalize_json, canonicalize_json_checked, constant_time_eq,
    hash_canonical_json, hash_canonical_json_checked, hash_mcp_tool_definition,
    hash_mcp_tool_definition_checked, reject_duplicate_json_keys, sha256_str,
};
pub use evaluator::{
    build_verified_passkey_attestation, compute_escalation_challenge, evaluate_batch,
    evaluate_batch_at, evaluate_proposal,
};
pub use policy::{
    ActionType, AgentProposal, BatchEvaluationResult, ChainId, DecisionVerdict,
    EscalationProofType, ExecutionTier, FirewallDecision, LedgerState, PasskeyAttestation,
    RuleViolation, VaultPolicy,
};
pub use taint::TaintState;
pub use velocity::SpendRecord;
