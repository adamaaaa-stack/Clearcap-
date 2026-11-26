use std::slice;

use clearcap_core::{
    AgentProposal, AttackPresetId, LedgerState, VaultPolicy, attacks::build_preset_proposals,
    canonical::hash_mcp_tool_definition, evaluate_batch, get_attack_scenarios,
    parse_custom_prompt_attack,
};
use serde::{Deserialize, Serialize};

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

fn dispatch(input: &str) -> String {
    let cmd: WasmCommand = match serde_json::from_str(input) {
        Ok(c) => c,
        Err(e) => {
            return serde_json::to_string(&ErrorOutput {
                error: format!("invalid command JSON: {e}"),
            })
            .unwrap_or_else(|_| "{\"error\":\"serialization error\"}".to_string());
        }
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
            let res = evaluate_batch(&mut state, &policy, &proposals);
            serde_json::to_string(&res)
        }
        WasmCommand::RunCustomPrompt {
            prompt,
            policy,
            mut state,
            now_ms,
        } => {
            let proposals = parse_custom_prompt_attack(&prompt, now_ms);
            let res = evaluate_batch(&mut state, &policy, &proposals);
            serde_json::to_string(&res)
        }
        WasmCommand::EvaluateProposals {
            proposals,
            policy,
            mut state,
        } => {
            let res = evaluate_batch(&mut state, &policy, &proposals);
            serde_json::to_string(&res)
        }
        WasmCommand::HashTool { definition } => serde_json::to_string(&HashOutput {
            sha256: hash_mcp_tool_definition(&definition),
        }),
    };

    result_json.unwrap_or_else(|e| {
        serde_json::to_string(&ErrorOutput {
            error: format!("output serialization error: {e}"),
        })
        .unwrap_or_else(|_| "{\"error\":\"fatal\"}".to_string())
    })
}

/// Allocates `len` bytes in WASM linear memory and returns the pointer.
#[unsafe(no_mangle)]
pub extern "C" fn clearcap_alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

/// Frees a buffer previously allocated by `clearcap_alloc` or returned by `clearcap_dispatch`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clearcap_dealloc(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        let _ = unsafe { Vec::from_raw_parts(ptr, len, len) };
    }
}

/// Executes a JSON command string and returns a packed u64: (ptr << 32) | len.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clearcap_dispatch(ptr: *const u8, len: usize) -> u64 {
    let input_bytes = if ptr.is_null() || len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(ptr, len) }
    };
    let input_str = std::str::from_utf8(input_bytes).unwrap_or("");
    let output = dispatch(input_str);
    let mut out_bytes = output.into_bytes();
    out_bytes.shrink_to_fit();
    let out_ptr = out_bytes.as_mut_ptr() as u64;
    let out_len = out_bytes.len() as u64;
    std::mem::forget(out_bytes);
    (out_ptr << 32) | out_len
}
