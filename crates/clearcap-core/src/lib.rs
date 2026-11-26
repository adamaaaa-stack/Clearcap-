#![forbid(unsafe_code)]

pub mod attacks;
pub mod canonical;
pub mod evaluator;
pub mod policy;
pub mod taint;
pub mod velocity;

pub use attacks::{
    AttackPresetId, AttackScenario, default_mcp_tool_definitions, get_attack_scenarios,
    parse_custom_prompt_attack,
};
pub use canonical::{canonicalize_json, hash_canonical_json, hash_mcp_tool_definition};
pub use evaluator::{evaluate_batch, evaluate_proposal};
pub use policy::{
    ActionType, AgentProposal, BatchEvaluationResult, ChainId, DecisionVerdict,
    EscalationProofType, ExecutionTier, FirewallDecision, LedgerState, RuleViolation, VaultPolicy,
};
pub use taint::TaintState;
pub use velocity::SpendRecord;
