use std::slice;

use clearcap_core::{
    AgentProposal, AttackPresetId, LedgerState, VaultPolicy, attacks::build_preset_proposals,
    canonical::{hash_mcp_tool_definition_checked, reject_duplicate_json_keys},
    evaluate_batch, evaluate_batch_at, get_attack_scenarios, parse_custom_prompt_attack,
};
use serde::{Deserialize, Serialize};

const MAX_WASM_PAYLOAD_BYTES: usize = 512 * 1024; // 512 KiB hard FFI memory limit

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum WasmCommand {
    DefaultState,
    GetScenarios,
    RunPreset {
        preset: AttackPresetId,
        policy: VaultPolicy,
        state: LedgerState,
        now_ms: u64,
    },
    RunCustomPrompt {
        prompt: String,
        policy: VaultPolicy,
        state: LedgerState,
        now_ms: u64,
    },
    EvaluateProposals {
        proposals: Vec<AgentProposal>,
        policy: VaultPolicy,
        state: LedgerState,
        #[serde(default)]
        now_ms: Option<u64>,
    },
    HashTool {
        definition: serde_json::Value,
    },
}

#[derive(Serialize)]
struct DefaultBundle {
    policy: VaultPolicy,
    state: LedgerState,
}

#[derive(Serialize)]
struct HashOutput {
    sha256: String,
}

#[derive(Serialize)]
struct ErrorOutput {
    error: String,
}

fn error_json(msg: impl Into<String>) -> String {
    serde_json::to_string(&ErrorOutput { error: msg.into() })
        .unwrap_or_else(|_| "{\"error\":\"serialization error\"}".to_string())
}

fn dispatch(input: &str) -> String {
    // Hard anti-smuggling pre-scan: rejects duplicate JSON keys, oversized payloads, and depth bombs
    if let Err(err) = reject_duplicate_json_keys(input) {
        return error_json(format!("JSON security check rejected payload: {err}"));
    }

    let cmd: WasmCommand = match serde_json::from_str(input) {
        Ok(c) => c,
        Err(e) => return error_json(format!("invalid command JSON: {e}")),
    };

    let result_json = match cmd {
        WasmCommand::DefaultState => serde_json::to_string(&DefaultBundle {
            policy: VaultPolicy::default_demo(),
            state: LedgerState::default_demo(),
        }),
        WasmCommand::GetScenarios => serde_json::to_string(&get_attack_scenarios()),
        WasmCommand::RunPreset {
            preset,
            policy,
            mut state,
            now_ms,
        } => {
            let proposals = build_preset_proposals(preset, now_ms);
            let res = evaluate_batch_at(&mut state, &policy, &proposals, now_ms);
            serde_json::to_string(&res)
        }
        WasmCommand::RunCustomPrompt {
            prompt,
            policy,
            mut state,
            now_ms,
        } => {
            let proposals = parse_custom_prompt_attack(&prompt, now_ms);
            let res = evaluate_batch_at(&mut state, &policy, &proposals, now_ms);
            serde_json::to_string(&res)
        }
        WasmCommand::EvaluateProposals {
            proposals,
            policy,
            mut state,
            now_ms,
        } => {
            let res = match now_ms {
                Some(ts) => evaluate_batch_at(&mut state, &policy, &proposals, ts),
                None => evaluate_batch(&mut state, &policy, &proposals),
            };
            serde_json::to_string(&res)
        }
        WasmCommand::HashTool { definition } => match hash_mcp_tool_definition_checked(&definition) {
            Ok(sha256) => serde_json::to_string(&HashOutput { sha256 }),
            Err(err) => return error_json(format!("cannot hash tool schema: {err}")),
        },
    };

    result_json.unwrap_or_else(|e| error_json(format!("output serialization error: {e}")))
}

/// Allocates `len` zero-initialized bytes in WASM linear memory (capped at 512 KiB).
/// Returns null pointer if `len == 0` or `len > MAX_WASM_PAYLOAD_BYTES`.
#[unsafe(no_mangle)]
pub extern "C" fn clearcap_alloc(len: usize) -> *mut u8 {
    if len == 0 || len > MAX_WASM_PAYLOAD_BYTES {
        return std::ptr::null_mut();
    }
    let mut buf = vec![0u8; len].into_boxed_slice();
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

/// Frees a buffer previously allocated by `clearcap_alloc` or returned by `clearcap_dispatch`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clearcap_dealloc(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 && len <= MAX_WASM_PAYLOAD_BYTES * 2 {
        let _ = unsafe { Vec::from_raw_parts(ptr, len, len) };
    }
}

/// Executes a UTF-8 JSON command string and returns a packed u64: `(ptr << 32) | len`.
/// Explicitly rejects null/empty/oversized/non-UTF-8 inputs and duplicate JSON keys.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clearcap_dispatch(ptr: *const u8, len: usize) -> u64 {
    let output = if ptr.is_null() || len == 0 {
        error_json("empty input payload")
    } else if len > MAX_WASM_PAYLOAD_BYTES {
        error_json("input payload exceeds 512 KiB WASM safety limit")
    } else {
        let input_bytes = unsafe { slice::from_raw_parts(ptr, len) };
        match std::str::from_utf8(input_bytes) {
            Ok(input_str) => dispatch(input_str),
            Err(_) => error_json("invalid UTF-8 in command payload"),
        }
    };

    let mut out_bytes = output.into_bytes();
    out_bytes.shrink_to_fit();
    let out_ptr = out_bytes.as_mut_ptr() as u64;
    let out_len = out_bytes.len() as u64;
    std::mem::forget(out_bytes);
    (out_ptr << 32) | out_len
}
