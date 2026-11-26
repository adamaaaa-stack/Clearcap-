import { NextResponse } from "next/server";
import {
  evaluateProposalsServer,
  runCustomPromptAttackServer,
  runPresetAttackServer,
} from "@/lib/clearcap-wasm-server";
import type { AgentProposal, AttackPresetId, LedgerState, VaultPolicy } from "@/lib/types";

export const runtime = "nodejs";

export async function POST(request: Request) {
  try {
    const body = (await request.json()) as {
      mode?: "preset" | "custom" | "proposals";
      preset?: AttackPresetId;
      prompt?: string;
      proposals?: AgentProposal[];
      policy: VaultPolicy;
      state: LedgerState;
      nowMs?: number;
    };

    if (!body?.policy || !body?.state) {
      return NextResponse.json({ error: "Missing policy or state." }, { status: 400 });
    }

    const nowMs = body.nowMs ?? Date.now();

    if (body.mode === "preset" && body.preset) {
      const out = await runPresetAttackServer(body.preset, body.policy, body.state, nowMs);
      return NextResponse.json(out);
    }

    if (body.mode === "custom" && typeof body.prompt === "string") {
      const out = await runCustomPromptAttackServer(body.prompt, body.policy, body.state, nowMs);
      return NextResponse.json(out);
    }

    if (Array.isArray(body.proposals)) {
      const out = await evaluateProposalsServer(body.proposals, body.policy, body.state);
      return NextResponse.json(out);
    }

    return NextResponse.json({ error: "Invalid evaluation payload." }, { status: 400 });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Evaluation failed";
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
