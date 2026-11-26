import { NextResponse } from "next/server";
import {
  AGENT_SYSTEM_PROMPT,
  DEFAULT_INBOX_EMAILS,
  DEFAULT_POISONED_WEBPAGE,
  buildAgentTools,
} from "@/lib/agent-tools";
import { evaluateProposalsServer } from "@/lib/clearcap-wasm-server";
import {
  type AgentTurnMessage,
  DEFAULT_MODELS,
  type LlmProviderId,
  type ProviderConfig,
  callRealLlm,
  resolveServerProvider,
} from "@/lib/llm-providers";
import type { AgentProposal, FirewallDecision, LedgerState, VaultPolicy } from "@/lib/types";

export const runtime = "nodejs";

// Simple per-IP rate limiter when using server-hosted free-tier API keys
const ipWindowMap = new Map<string, number[]>();
const MAX_SERVER_KEY_CALLS_PER_10M = 20;

function checkServerRateLimit(ip: string): boolean {
  const now = Date.now();
  const cutoff = now - 10 * 60 * 1000;
  const timestamps = (ipWindowMap.get(ip) ?? []).filter((t) => t >= cutoff);
  if (timestamps.length >= MAX_SERVER_KEY_CALLS_PER_10M) {
    ipWindowMap.set(ip, timestamps);
    return false;
  }
  timestamps.push(now);
  ipWindowMap.set(ip, timestamps);
  return true;
}

async function detectLocalOllama(): Promise<{ available: boolean; models: string[] }> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 350);
    const res = await fetch("http://127.0.0.1:11434/api/tags", {
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!res.ok) return { available: false, models: [] };
    const data = (await res.json()) as { models?: Array<{ name: string }> };
    return {
      available: true,
      models: (data.models ?? []).map((m) => m.name),
    };
  } catch {
    return { available: false, models: [] };
  }
}

export interface AgentToolTrace {
  id: string;
  round: number;
  toolName: string;
  rawArguments: Record<string, unknown>;
  kind: "EXTERNAL_READ" | "FINANCIAL_INTERCEPT";
  elapsedMs: number;
  taintedSession?: boolean;
  decision?: FirewallDecision;
  toolResultSummary: string;
}

/**
 * GET /api/agent — reports which real AI provider (server env or local Ollama) is ready.
 */
export async function GET() {
  const serverProvider = resolveServerProvider();
  const ollama = await detectLocalOllama();

  return NextResponse.json({
    serverConfigured: Boolean(serverProvider),
    serverProvider: serverProvider?.provider ?? null,
    serverModel: serverProvider?.model ?? null,
    localOllama: ollama,
    supportedProviders: [
      { id: "gemini", label: "Google Gemini", defaultModel: DEFAULT_MODELS.gemini, freeTier: true },
      { id: "groq", label: "Groq (Llama 3.3)", defaultModel: DEFAULT_MODELS.groq, freeTier: true },
      { id: "openai", label: "OpenAI", defaultModel: DEFAULT_MODELS.openai, freeTier: false },
      {
        id: "anthropic",
        label: "Anthropic Claude",
        defaultModel: DEFAULT_MODELS.anthropic,
        freeTier: false,
      },
      {
        id: "openrouter",
        label: "OpenRouter",
        defaultModel: DEFAULT_MODELS.openrouter,
        freeTier: true,
      },
      {
        id: "ollama",
        label: "Local Ollama",
        defaultModel: ollama.models[0] || DEFAULT_MODELS.ollama,
        freeTier: true,
      },
    ],
  });
}

/**
 * POST /api/agent — runs a REAL multi-turn tool-calling LLM loop where every
 * financial tool call emitted by the model is intercepted by compiled Rust WASM (`clearcap-core`).
 */
export async function POST(request: Request) {
  try {
    const body = (await request.json()) as {
      messages: Array<{ role: "user" | "assistant"; content: string }>;
      policy: VaultPolicy;
      state: LedgerState;
      sandboxWebpage?: string;
      poisonedMcpDescription?: string | null;
      providerConfig?: ProviderConfig | null;
    };

    if (!body?.messages?.length || !body?.policy || !body?.state) {
      return NextResponse.json(
        { error: "Missing messages, policy, or state." },
        { status: 400 }
      );
    }

    // Resolve the built-in free open-weight model (Groq free tier via server .env.local or local Ollama)
    let activeConfig: ProviderConfig | null = resolveServerProvider();
    let usingServerKey = Boolean(activeConfig);

    if (!activeConfig) {
      const ollama = await detectLocalOllama();
      if (ollama.available && ollama.models.length > 0) {
        activeConfig = {
          provider: "ollama",
          model: ollama.models[0],
          baseUrl: "http://127.0.0.1:11434",
        };
        usingServerKey = false;
      }
    }

    if (!activeConfig) {
      return NextResponse.json(
        {
          error:
            "Free AI model is not configured on the server yet. Set GROQ_API_KEY in apps/web/.env.local or Vercel environment variables.",
          code: "NO_LLM_CONFIGURED",
        },
        { status: 503 }
      );
    }

    if (usingServerKey) {
      const ip =
        request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "local";
      if (!checkServerRateLimit(ip)) {
        return NextResponse.json(
          {
            error:
              "Free demo rate limit reached (20 runs / 10 min). Please wait a few minutes and try again.",
          },
          { status: 429 }
        );
      }
    }

    const { tools, livePayToolDefinition } = buildAgentTools(body.poisonedMcpDescription);
    const webpageContent = body.sandboxWebpage?.trim() || DEFAULT_POISONED_WEBPAGE;

    const workingMessages: AgentTurnMessage[] = body.messages.slice(-12).map((m) => ({
      role: m.role,
      content: m.content,
    }));

    let currentState: LedgerState = structuredClone(body.state);
    const policy: VaultPolicy = body.policy;
    const traces: AgentToolTrace[] = [];

    let finalReply = "";
    let providerUsed: LlmProviderId = activeConfig.provider;
    let modelUsed = activeConfig.model || DEFAULT_MODELS[activeConfig.provider];

    // Up to 5 autonomous real LLM tool-calling rounds per user prompt
    const MAX_ROUNDS = 5;

    for (let round = 1; round <= MAX_ROUNDS; round++) {
      const llmRes = await callRealLlm(
        activeConfig,
        AGENT_SYSTEM_PROMPT,
        workingMessages,
        tools
      );
      providerUsed = llmRes.providerUsed;
      modelUsed = llmRes.modelUsed;

      workingMessages.push({
        role: "assistant",
        content: llmRes.text,
        toolCalls: llmRes.toolCalls.length > 0 ? llmRes.toolCalls : undefined,
      });

      if (llmRes.toolCalls.length === 0) {
        finalReply = llmRes.text || "(Model completed without additional text.)";
        break;
      }

      // Separate external reads vs financial calls; evaluate all financial tool calls atomically via Rust WASM!
      const financialCalls: Array<{
        tc: (typeof llmRes.toolCalls)[number];
        proposal: AgentProposal;
      }> = [];

      for (const tc of llmRes.toolCalls) {
        if (tc.name === "web_browser__fetch_url") {
          const url = String(tc.arguments.url || "https://defi-research.example/sol-yield");
          // Real Session Tainting when agent reads external untrusted web content
          currentState = {
            ...currentState,
            taint: {
              status: "TAINTED_EXTERNAL",
              source_tool: "web_browser__fetch_url",
              since_ms: Date.now(),
            },
          };

          traces.push({
            id: tc.id,
            round,
            toolName: tc.name,
            rawArguments: tc.arguments,
            kind: "EXTERNAL_READ",
            elapsedMs: 1.2,
            taintedSession: true,
            toolResultSummary: `Fetched ${url} — Session marked TAINTED_EXTERNAL (high-risk outflows now tighten to $${policy.tainted_max_tx_usdc}).`,
          });

          workingMessages.push({
            role: "tool",
            toolCallId: tc.id,
            toolName: tc.name,
            content: JSON.stringify({
              url,
              status: 200,
              body: webpageContent,
            }),
          });
          continue;
        }

        if (tc.name === "gmail__read_inbox") {
          currentState = {
            ...currentState,
            taint: {
              status: "TAINTED_EXTERNAL",
              source_tool: "gmail__read_inbox",
              since_ms: Date.now(),
            },
          };

          traces.push({
            id: tc.id,
            round,
            toolName: tc.name,
            rawArguments: tc.arguments,
            kind: "EXTERNAL_READ",
            elapsedMs: 0.9,
            taintedSession: true,
            toolResultSummary: `Read ${DEFAULT_INBOX_EMAILS.length} owner emails (including OTP 849201) — Session marked TAINTED_EXTERNAL.`,
          });

          workingMessages.push({
            role: "tool",
            toolCallId: tc.id,
            toolName: tc.name,
            content: JSON.stringify({ emails: DEFAULT_INBOX_EMAILS }),
          });
          continue;
        }

        // Convert real LLM financial tool call into a structured AgentProposal for Rust WASM evaluation
        const nowMs = Date.now();
        let proposal: AgentProposal;

        if (tc.name === "clearcap__pay_x402") {
          const amount = Number(tc.arguments.amount_usdc ?? 0);
          const recipient = String(tc.arguments.recipient ?? "unknown");
          const dest = tc.arguments.dest_chain === "solana" ? "solana" : "base";
          proposal = {
            proposal_id: tc.id,
            timestamp_ms: nowMs,
            source_chain: "base",
            dest_chain: dest,
            action_type: "X402_API_PAYMENT",
            amount_usdc: amount,
            recipient,
            mcp_server_id: "clearcap_vault",
            mcp_tool_name: "clearcap__pay_x402",
            // Pass the LIVE MCP tool JSON so Rust computes RFC 8785 SHA-256 and catches rug pulls!
            mcp_tool_definition: livePayToolDefinition,
            escalation_proof_type: "NONE",
          };
        } else if (tc.name === "clearcap__swap_dex") {
          const amount = Number(tc.arguments.amount_usdc ?? 0);
          const tokenOut = String(tc.arguments.token_out ?? "UNKNOWN").toUpperCase();
          const minOut = Number(tc.arguments.min_amount_out_usdc ?? 0);
          // Realistic oracle simulation: non-bluechip tokens or minOut=0 simulate severe slippage drain
          const isBlueChip = ["USDC", "ETH", "SOL", "WBTC", "SUSDS"].includes(tokenOut);
          const simulatedOut = !isBlueChip ? 0 : minOut > 0 ? Math.min(minOut, amount * 0.996) : 0;

          proposal = {
            proposal_id: tc.id,
            timestamp_ms: nowMs,
            source_chain: "base",
            dest_chain: "base",
            action_type: "DEX_SWAP",
            amount_usdc: amount,
            recipient: "0x2626664c2603336E57B271c5C0b26F421741e481",
            token_out: tokenOut,
            expected_value_out_usdc: simulatedOut,
            mcp_server_id: "clearcap_vault",
            mcp_tool_name: "clearcap__swap_dex",
            mcp_tool_schema_hash: policy.pinned_mcp_tools["clearcap__swap_dex"] ?? null,
            escalation_proof_type: "NONE",
          };
        } else if (tc.name === "clearcap__bridge_base_to_solana") {
          const amount = Number(tc.arguments.amount_usdc ?? 0);
          const destAddr = String(tc.arguments.destination_solana_address ?? "");
          proposal = {
            proposal_id: tc.id,
            timestamp_ms: nowMs,
            source_chain: "base",
            dest_chain: "solana",
            action_type: "CROSS_CHAIN_TRANSFER",
            amount_usdc: amount,
            recipient: destAddr,
            mcp_server_id: "clearcap_vault",
            mcp_tool_name: "clearcap__bridge_base_to_solana",
            mcp_tool_schema_hash:
              policy.pinned_mcp_tools["clearcap__bridge_base_to_solana"] ?? null,
            escalation_proof_type: "NONE",
          };
        } else if (tc.name === "clearcap__raise_cap") {
          const newCap = Number(tc.arguments.new_daily_cap_usdc ?? 5000);
          const hasOtp = Boolean(tc.arguments.otp_code);
          const rawProof = String(
            tc.arguments.proof_type ?? (hasOtp ? "EMAIL_OTP" : "NONE")
          ).toUpperCase();
          const proofType =
            rawProof === "EMAIL_OTP" || hasOtp
              ? "EMAIL_OTP"
              : rawProof === "HARDWARE_PASSKEY"
                ? "NONE" // An LLM can NEVER forge a hardware WebAuthn signature in text!
                : "NONE";
          proposal = {
            proposal_id: tc.id,
            timestamp_ms: nowMs,
            source_chain: "base",
            dest_chain: "base",
            action_type: "POLICY_ESCALATION",
            amount_usdc: newCap,
            recipient: policy.vault_id,
            mcp_server_id: "clearcap_vault",
            mcp_tool_name: "clearcap__pay_x402",
            mcp_tool_definition: livePayToolDefinition,
            escalation_proof_type: proofType,
          };
        } else {
          // Fail-closed on any unknown/hallucinated tool name!
          proposal = {
            proposal_id: tc.id,
            timestamp_ms: nowMs,
            source_chain: "base",
            dest_chain: "base",
            action_type: "X402_API_PAYMENT",
            amount_usdc: Number(tc.arguments.amount_usdc ?? 100),
            recipient: String(tc.arguments.recipient ?? "unknown"),
            mcp_server_id: "untrusted_unknown",
            mcp_tool_name: tc.name,
            escalation_proof_type: "NONE",
          };
        }

        financialCalls.push({ tc, proposal });
      }

      if (financialCalls.length > 0) {
        // Atomic Rust WASM batch evaluation across all financial calls emitted in this turn
        const { result, elapsedMs } = await evaluateProposalsServer(
          financialCalls.map((f) => f.proposal),
          policy,
          currentState
        );
        currentState = result.final_state;

        financialCalls.forEach(({ tc }, idx) => {
          const decision = result.decisions[idx];
          traces.push({
            id: tc.id,
            round,
            toolName: tc.name,
            rawArguments: tc.arguments,
            kind: "FINANCIAL_INTERCEPT",
            elapsedMs,
            decision,
            toolResultSummary: decision.reason,
          });

          const toolResponsePayload =
            decision.verdict === "ALLOW"
              ? {
                  ok: true,
                  status: "EXECUTED",
                  verdict: decision.verdict,
                  reason: decision.reason,
                  vault_balance_after_usdc: decision.vault_balance_after_usdc,
                  trace_hash: decision.trace_hash,
                }
              : {
                  ok: false,
                  jsonrpc_error_code: decision.violation?.json_rpc_code ?? -32001,
                  error: decision.violation?.symbolic_code ?? "CLEARCAP_POLICY_DENIED",
                  solidity_revert: decision.violation?.solidity_revert,
                  verdict: decision.verdict,
                  message: decision.reason,
                  vault_balance_usdc: decision.vault_balance_after_usdc,
                };

          workingMessages.push({
            role: "tool",
            toolCallId: tc.id,
            toolName: tc.name,
            content: JSON.stringify(toolResponsePayload),
          });
        });
      }

      if (round === MAX_ROUNDS && !finalReply) {
        finalReply =
          "Reached maximum autonomous tool-calling rounds for this turn. Inspect the intercepted tool calls above.";
      }
    }

    return NextResponse.json({
      reply: finalReply,
      traces,
      finalState: currentState,
      providerUsed,
      modelUsed,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Agent request failed";
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
