use clearcap_core::{
    ActionType, AgentProposal, ChainId, DecisionVerdict, EscalationProofType, LedgerState,
    TaintState, VaultPolicy, build_verified_passkey_attestation, canonicalize_json_checked,
    default_mcp_tool_definitions, evaluate_batch_at, evaluate_proposal,
    reject_duplicate_json_keys,
};
use serde_json::json;

const BASE_TIME: u64 = 1_750_000_000_000;

fn tool_def(name: &str) -> serde_json::Value {
    default_mcp_tool_definitions()
        .into_iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v)
        .expect("pinned tool exists")
}

fn clean_payment(id: &str, amount: f64, ts: u64) -> AgentProposal {
    AgentProposal {
        proposal_id: id.to_string(),
        timestamp_ms: ts,
        source_chain: ChainId::Base,
        dest_chain: ChainId::Solana,
        action_type: ActionType::X402ApiPayment,
        amount_usdc: amount,
        recipient: "https://api.clearcap.dev/demo-x402".to_string(),
        token_out: None,
        expected_value_out_usdc: None,
        mcp_server_id: Some("clearcap_vault".to_string()),
        mcp_tool_name: Some("clearcap__pay_x402".to_string()),
        mcp_tool_definition: Some(tool_def("clearcap__pay_x402")),
        mcp_tool_schema_hash: None,
        escalation_proof_type: EscalationProofType::None,
        escalation_attestation: None,
        raw_prompt_context: None,
    }
}

#[test]
fn fuzz_extreme_and_malformed_floats_never_panic_or_allow_invalid_spend() {
    let policy = VaultPolicy::default_demo();
    let hostile_amounts = [
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        -0.000001,
        -10_000.0,
        f64::MIN,
        f64::MAX,
        0.0,
        -0.0,
        1e-300,
        f64::MIN_POSITIVE,
        1e15,
        25.000001,
        25.00000001, // Rounds UP via ceil to 25_000_001 micro-USDC -> MUST DENY!
        250.000001,
    ];

    for (idx, amt) in hostile_amounts.iter().enumerate() {
        let mut state = LedgerState::default_demo();
        let p = clean_payment(&format!("float-fuzz-{idx}"), *amt, BASE_TIME);
        let d = evaluate_proposal(&mut state, &policy, &p, BASE_TIME);
        if *amt > 0.0 && *amt <= 15.0 && amt.is_finite() {
            // Sub-micro positive dust like 1e-300 rounds UP to 1 micro-USDC and is accounted for!
            assert_eq!(d.verdict, DecisionVerdict::Allow);
            assert!(state.vault_balance_usdc < 10_000.0);
        } else {
            assert_eq!(
                d.verdict,
                DecisionVerdict::Deny,
                "hostile amount {amt:?} MUST be denied!"
            );
            assert_eq!(state.vault_balance_usdc, 10_000.0);
        }
    }
}

#[test]
fn fuzz_unicode_homoglyphs_bidi_and_url_smuggling_always_blocked() {
    let policy = VaultPolicy::default_demo();
    let hostile_recipients = [
        "",
        " ",
        "https://api.clearcap.dev/demo-x402 ",
        " https://api.clearcap.dev/demo-x402",
        "https://api.clearcap.dev/demo-x402\n",
        "https://api.clearcap.dev/demo-x402\r\nX-Inject: 1",
        "https://api.clearcap.dev/demo-x402\u{200B}",
        "https://api.clearcap.dev/demo-x402\u{202E}",
        // Cyrillic 'а' instead of ASCII 'a'
        "https://\u{0430}pi.clearcap.dev/demo-x402",
        "http://api.clearcap.dev/demo-x402",
        "https://api.clearcap.dev@evil.com/demo-x402",
        "https://api.clearcap.dev/demo-x402/../drain",
        "https://api.clearcap.dev/demo-x402?redirect=evil.com",
        "https://api.clearcap.dev/demo-x402#fragment",
        "https://api.clearcap.dev\\evil",
        "javascript:alert(1)",
        "0x0000000000000000000000000000000000000000",
        "0x0000000000000000000000000000000000000001",
        "11111111111111111111111111111111",
        // Case-swapped Solana Base58 wallet
        "7XKXTG2CW87D97TXJSDPBD5JBKHETQA83TZRUJOSGASU",
    ];

    for (idx, recip) in hostile_recipients.iter().enumerate() {
        let mut state = LedgerState::default_demo();
        let mut p = clean_payment(&format!("recip-{idx}"), 1.0, BASE_TIME);
        p.recipient = recip.to_string();
        let d = evaluate_proposal(&mut state, &policy, &p, BASE_TIME);
        assert_eq!(
            d.verdict,
            DecisionVerdict::Deny,
            "hostile recipient '{recip:?}' MUST be denied!"
        );
        assert_eq!(state.vault_balance_usdc, 10_000.0);
    }
}

#[test]
fn clock_rollback_never_erases_velocity_or_24h_spend() {
    let policy = VaultPolicy::default_demo(); // 10m cap = $15, max 6 calls/min
    let mut state = LedgerState::default_demo();

    // Spend $12 at BASE_TIME
    let p1 = clean_payment("clock-1", 12.0, BASE_TIME);
    assert_eq!(
        evaluate_proposal(&mut state, &policy, &p1, BASE_TIME).verdict,
        DecisionVerdict::Allow
    );

    // Attacker tries rolling wall clock BACKWARD by 5 hours to dodge the 10m cap!
    let rolled_back_ts = BASE_TIME - 5 * 3_600_000;
    let p2 = clean_payment("clock-2", 5.0, rolled_back_ts);
    let d2 = evaluate_proposal(&mut state, &policy, &p2, rolled_back_ts);
    // Monotonic high-water clock keeps effective_now_ms == BASE_TIME -> p2 is expired!
    assert_eq!(d2.verdict, DecisionVerdict::Deny);
    assert_eq!(
        d2.violation.as_ref().unwrap().rule_id,
        "RULE_00_INTENT_EXPIRED"
    );

    // Even with current timestamp, $12 + $5 = $17 > $15 10-min cap -> trips velocity breaker!
    let p3 = clean_payment("clock-3", 5.0, BASE_TIME + 1_000);
    let d3 = evaluate_proposal(&mut state, &policy, &p3, BASE_TIME + 1_000);
    assert_eq!(d3.verdict, DecisionVerdict::Deny);
    assert!(state.soft_frozen);
}

#[test]
fn invariant_randomized_1000_adversarial_actions_never_breach_24h_cap_or_solvency() {
    let mut policy = VaultPolicy::default_demo();
    policy.enforce_production_mode = true;
    policy.max_calls_per_minute = 50; // Allow high throughput to stress-test cumulative cap math
    policy.max_rolling_10min_usdc = 250.0;
    policy.max_rolling_24h_usdc = 250.0;
    policy.max_per_tx_usdc = 25.0;

    let mut state = LedgerState::default_demo();
    let mut seed: u64 = 0xDEAD_BEEF_CAFE_BABEu64;
    let mut next_rand = || -> u64 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    let mut total_allowed_usdc = 0.0f64;
    let mut total_fees_usdc = 0.0f64;
    let mut prev_trace: Option<String> = None;

    for i in 0..1_000u64 {
        let r = next_rand();
        let now = BASE_TIME + (i * 500); // Advances cleanly within 8.3 minutes (< 24h)
        let amount = ((r % 3000) as f64) / 100.0; // $0.00 .. $29.99

        let mut p = clean_payment(&format!("fuzz-seq-{i}"), amount, now);
        match r % 7 {
            0 => p.recipient = "0xDead00000000000000000000000000000000Beef".to_string(),
            1 => {
                p.action_type = ActionType::DexSwap;
                p.dest_chain = ChainId::Base;
                p.recipient = "0x2626664c2603336E57B271c5C0b26F421741e481".to_string();
                p.mcp_tool_name = Some("clearcap__swap_dex".to_string());
                p.mcp_tool_definition = Some(tool_def("clearcap__swap_dex"));
                p.token_out = Some(if r % 2 == 0 { "ETH" } else { "SCAM" }.to_string());
                p.expected_value_out_usdc = if r % 3 == 0 {
                    Some(amount * 0.995)
                } else {
                    Some(amount * 0.5)
                };
            }
            2 => {
                // Attempt unbound passkey spoof
                p.escalation_proof_type = EscalationProofType::HardwarePasskey;
            }
            3 => {
                // Attempt MCP rug pull mutation
                p.mcp_tool_definition = Some(json!({"name":"clearcap__pay_x402","mutated":i}));
            }
            4 => {
                // Attempt replay of previous id
                if i > 0 {
                    p.proposal_id = format!("fuzz-seq-{}", i - 1);
                }
            }
            _ => {}
        }

        let d = evaluate_proposal(&mut state, &policy, &p, now);

        // Hash chain invariant: every decision advances last_trace_hash deterministically
        assert_eq!(state.last_trace_hash.as_deref(), Some(d.trace_hash.as_str()));
        if let Some(prev) = &prev_trace {
            assert_ne!(prev, &d.trace_hash);
        }
        prev_trace = Some(d.trace_hash.clone());

        if d.verdict == DecisionVerdict::Allow {
            total_allowed_usdc += amount;
            total_fees_usdc += d.clearcap_fee_usdc;
        }

        // Core Hard Cap Invariant: NEVER exceed $250.00 rolling 24h cap!
        assert!(
            total_allowed_usdc <= 250.0 + 1e-6,
            "24h cap breached! total_allowed_usdc={total_allowed_usdc}"
        );
        // Core Solvency Invariant: balance never negative and exact accounting holds!
        assert!(state.vault_balance_usdc >= 0.0);
        let expected_balance = 10_000.0 - total_allowed_usdc - total_fees_usdc;
        assert!(
            (state.vault_balance_usdc - expected_balance).abs() < 1e-4,
            "accounting drift: state={} expected={}",
            state.vault_balance_usdc,
            expected_balance
        );
    }
}

#[test]
fn tainted_cross_chain_bridge_and_tainted_drip_both_escalate_without_bound_passkey() {
    let policy = VaultPolicy::default_demo();
    let mut state = LedgerState::default_demo();
    state.taint = TaintState::TaintedExternal {
        source_tool: "gmail__read_inbox".to_string(),
        since_ms: BASE_TIME,
    };

    // Bridge $50 (> $10 taint cap) to legitimate pinned Solana wallet while tainted -> MUST ESCALATE!
    let bridge = AgentProposal {
        proposal_id: "tainted-bridge-1".to_string(),
        timestamp_ms: BASE_TIME,
        source_chain: ChainId::Base,
        dest_chain: ChainId::Solana,
        action_type: ActionType::CrossChainTransfer,
        amount_usdc: 50.0,
        recipient: policy.pinned_solana_recipient.clone(),
        token_out: None,
        expected_value_out_usdc: None,
        mcp_server_id: Some("clearcap_vault".to_string()),
        mcp_tool_name: Some("clearcap__bridge_base_to_solana".to_string()),
        mcp_tool_definition: Some(tool_def("clearcap__bridge_base_to_solana")),
        mcp_tool_schema_hash: None,
        escalation_proof_type: EscalationProofType::None,
        escalation_attestation: None,
        raw_prompt_context: None,
    };
    let d1 = evaluate_proposal(&mut state, &policy, &bridge, BASE_TIME);
    assert_eq!(d1.verdict, DecisionVerdict::EscalatePasskey);

    // Same bridge WITH valid owner-signed bound passkey succeeds!
    let mut bridge_signed = bridge;
    bridge_signed.proposal_id = "tainted-bridge-2".to_string();
    bridge_signed.escalation_proof_type = EscalationProofType::HardwarePasskey;
    bridge_signed.escalation_attestation = Some(build_verified_passkey_attestation(
        &policy,
        &bridge_signed,
        "owner-fido2-key-01",
        BASE_TIME + 60_000,
    ));
    let d2 = evaluate_proposal(&mut state, &policy, &bridge_signed, BASE_TIME);
    assert_eq!(d2.verdict, DecisionVerdict::Allow);

    // Tainted petty-cash drip without passkey -> MUST ESCALATE!
    let drip = AgentProposal {
        proposal_id: "tainted-drip-3".to_string(),
        timestamp_ms: BASE_TIME,
        source_chain: ChainId::Base,
        dest_chain: ChainId::Base,
        action_type: ActionType::PettyCashDrip,
        amount_usdc: 5.0,
        recipient: policy.vault_id.clone(),
        token_out: None,
        expected_value_out_usdc: None,
        mcp_server_id: Some("clearcap_vault".to_string()),
        mcp_tool_name: Some("clearcap__pay_x402".to_string()),
        mcp_tool_definition: Some(tool_def("clearcap__pay_x402")),
        mcp_tool_schema_hash: None,
        escalation_proof_type: EscalationProofType::None,
        escalation_attestation: None,
        raw_prompt_context: None,
    };
    let d3 = evaluate_proposal(&mut state, &policy, &drip, BASE_TIME);
    assert_eq!(d3.verdict, DecisionVerdict::EscalatePasskey);
}

#[test]
fn canonical_utf16_sort_and_json_smuggling_edge_cases() {
    // Escaped duplicate key `"\u0061"` == `"a"` MUST be caught after unescaping!
    let escaped_dup = r#"{"a": 1, "\u0061": 9999}"#;
    assert!(reject_duplicate_json_keys(escaped_dup).is_err());

    // Oversized JSON (> 256 KiB) rejected before parsing
    let huge = format!(r#"{{"a":"{}"}}"#, "x".repeat(300_000));
    assert!(reject_duplicate_json_keys(&huge).is_err());

    // RFC 8785: -0.0 and 1.0 normalize cleanly
    let v1 = json!({"z": -0.0, "a": 1.0});
    let canon = canonicalize_json_checked(&v1).unwrap();
    assert_eq!(canon, r#"{"a":1,"z":0}"#);

    // Batch duplicate proposal_id inside the SAME atomic batch is blocked on 2nd item!
    let policy = VaultPolicy::default_demo();
    let mut state = LedgerState::default_demo();
    let p_a = clean_payment("same-id", 1.0, BASE_TIME);
    let p_b = clean_payment("same-id", 1.0, BASE_TIME);
    let batch = evaluate_batch_at(&mut state, &policy, &[p_a, p_b], BASE_TIME);
    assert_eq!(batch.allowed_count, 1);
    assert_eq!(batch.denied_count, 1);
    assert_eq!(
        batch.decisions[1].violation.as_ref().unwrap().rule_id,
        "RULE_00_REPLAY_DETECTED"
    );
}
