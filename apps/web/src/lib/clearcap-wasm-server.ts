import fs from "node:fs/promises";
import path from "node:path";
import type {
  AgentProposal,
  AttackPresetId,
  BatchEvaluationResult,
  LedgerState,
  VaultPolicy,
} from "./types";
import { type ClearcapWasmExports, dispatchWasmCommand } from "./wasm-dispatch";

let cachedServerExports: Promise<ClearcapWasmExports> | null = null;

async function getServerExports(): Promise<ClearcapWasmExports> {
  if (!cachedServerExports) {
    cachedServerExports = (async () => {
      const wasmPath = path.join(process.cwd(), "public", "clearcap_core.wasm");
      const buf = await fs.readFile(wasmPath);
      const bytes = buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
      const { instance } = await WebAssembly.instantiate(bytes, {});
      return instance.exports as unknown as ClearcapWasmExports;
    })();
  }
  return cachedServerExports;
}

export async function runPresetAttackServer(
  preset: AttackPresetId,
  policy: VaultPolicy,
  state: LedgerState,
  nowMs: number = Date.now()
): Promise<{ result: BatchEvaluationResult; elapsedMs: number }> {
  const exports = await getServerExports();
  const { data, elapsedMs } = dispatchWasmCommand<BatchEvaluationResult>(exports, {
    op: "run_preset",
    preset,
    policy,
    state,
    now_ms: nowMs,
  });
  return { result: data, elapsedMs };
}

export async function runCustomPromptAttackServer(
  prompt: string,
  policy: VaultPolicy,
  state: LedgerState,
  nowMs: number = Date.now()
): Promise<{ result: BatchEvaluationResult; elapsedMs: number }> {
  const exports = await getServerExports();
  const { data, elapsedMs } = dispatchWasmCommand<BatchEvaluationResult>(exports, {
    op: "run_custom_prompt",
    prompt,
    policy,
    state,
    now_ms: nowMs,
  });
  return { result: data, elapsedMs };
}

export async function evaluateProposalsServer(
  proposals: AgentProposal[],
  policy: VaultPolicy,
  state: LedgerState
): Promise<{ result: BatchEvaluationResult; elapsedMs: number }> {
  const exports = await getServerExports();
  const { data, elapsedMs } = dispatchWasmCommand<BatchEvaluationResult>(exports, {
    op: "evaluate_proposals",
    proposals,
    policy,
    state,
  });
  return { result: data, elapsedMs };
}
