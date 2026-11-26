import type {
  AgentProposal,
  AttackPresetId,
  AttackScenario,
  BatchEvaluationResult,
  DefaultBundle,
  LedgerState,
  VaultPolicy,
} from "./types";
import { type ClearcapWasmExports, dispatchWasmCommand } from "./wasm-dispatch";

let cachedBrowserExports: Promise<ClearcapWasmExports> | null = null;

async function getBrowserExports(): Promise<ClearcapWasmExports> {
  if (!cachedBrowserExports) {
    cachedBrowserExports = (async () => {
      const res = await fetch("/clearcap_core.wasm");
      if (!res.ok) {
        throw new Error(`Failed to fetch /clearcap_core.wasm (${res.status})`);
      }
      const bytes = await res.arrayBuffer();
      const { instance } = await WebAssembly.instantiate(bytes, {});
      return instance.exports as unknown as ClearcapWasmExports;
    })();
  }
  return cachedBrowserExports;
}

export async function getDefaultBundle(): Promise<DefaultBundle> {
  const exports = await getBrowserExports();
  return dispatchWasmCommand<DefaultBundle>(exports, { op: "default_state" }).data;
}

export async function getAttackScenarios(): Promise<AttackScenario[]> {
  const exports = await getBrowserExports();
  return dispatchWasmCommand<AttackScenario[]>(exports, { op: "get_scenarios" }).data;
}

export async function runPresetAttack(
  preset: AttackPresetId,
  policy: VaultPolicy,
  state: LedgerState,
  nowMs: number = Date.now()
): Promise<{ result: BatchEvaluationResult; elapsedMs: number }> {
  const exports = await getBrowserExports();
  const { data, elapsedMs } = dispatchWasmCommand<BatchEvaluationResult>(exports, {
    op: "run_preset",
    preset,
    policy,
    state,
    now_ms: nowMs,
  });
  return { result: data, elapsedMs };
}

export async function runCustomPromptAttack(
  prompt: string,
  policy: VaultPolicy,
  state: LedgerState,
  nowMs: number = Date.now()
): Promise<{ result: BatchEvaluationResult; elapsedMs: number }> {
  const exports = await getBrowserExports();
  const { data, elapsedMs } = dispatchWasmCommand<BatchEvaluationResult>(exports, {
    op: "run_custom_prompt",
    prompt,
    policy,
    state,
    now_ms: nowMs,
  });
  return { result: data, elapsedMs };
}

export async function evaluateProposals(
  proposals: AgentProposal[],
  policy: VaultPolicy,
  state: LedgerState
): Promise<{ result: BatchEvaluationResult; elapsedMs: number }> {
  const exports = await getBrowserExports();
  const { data, elapsedMs } = dispatchWasmCommand<BatchEvaluationResult>(exports, {
    op: "evaluate_proposals",
    proposals,
    policy,
    state,
  });
  return { result: data, elapsedMs };
}
