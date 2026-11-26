import { NextResponse } from "next/server";
import { createPublicClient, formatUnits, http, isAddress } from "viem";
import { baseSepolia } from "viem/chains";
import {
  BASE_SEPOLIA_RPC,
  BASE_SEPOLIA_TOKEN_MESSENGER_V2,
  BASE_SEPOLIA_USDC,
  CCTP_DOMAIN_BASE,
  CCTP_DOMAIN_SOLANA,
  CIRCLE_IRIS_SANDBOX_URL,
  ERC20_ABI,
  SOLANA_DEVNET_RPC,
  SOLANA_DEVNET_USDC_MINT,
  buildBaseSepoliaCctpV2Transactions,
} from "@/lib/cctp";
import { evaluateProposalsServer } from "@/lib/clearcap-wasm-server";
import type { AgentProposal, LedgerState, VaultPolicy } from "@/lib/types";

export const runtime = "nodejs";

const baseClient = createPublicClient({
  chain: baseSepolia,
  transport: http(BASE_SEPOLIA_RPC),
});

async function fetchLiveTestnetTelemetry(walletAddress?: string | null) {
  const [blockNumber, gasPriceWei, tmCode, solSlotRes, irisFeesRes, irisAllowanceRes] =
    await Promise.all([
      baseClient.getBlockNumber(),
      baseClient.getGasPrice(),
      baseClient.getCode({ address: BASE_SEPOLIA_TOKEN_MESSENGER_V2 }),
      fetch(SOLANA_DEVNET_RPC, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getSlot", params: [] }),
        cache: "no-store",
      }).then((r) => r.json() as Promise<{ result?: number }>),
      fetch(`${CIRCLE_IRIS_SANDBOX_URL}/v2/burn/USDC/fees/${CCTP_DOMAIN_BASE}/${CCTP_DOMAIN_SOLANA}`, {
        cache: "no-store",
      }).then(
        (r) =>
          r.json() as Promise<Array<{ finalityThreshold: number; minimumFee: number }>>
      ),
      fetch(`${CIRCLE_IRIS_SANDBOX_URL}/v2/fastBurn/USDC/allowance`, {
        cache: "no-store",
      }).then((r) => r.json() as Promise<{ allowance?: number; lastUpdated?: string }>),
    ]);

  const fastFeeEntry = Array.isArray(irisFeesRes)
    ? irisFeesRes.find((f) => f.finalityThreshold === 1000)
    : undefined;
  const standardFeeEntry = Array.isArray(irisFeesRes)
    ? irisFeesRes.find((f) => f.finalityThreshold === 2000)
    : undefined;

  let walletBalances: { address: string; usdcBalance: string; ethBalance: string } | null = null;
  if (walletAddress && isAddress(walletAddress)) {
    const [usdcRaw, ethRaw] = await Promise.all([
      baseClient.readContract({
        address: BASE_SEPOLIA_USDC,
        abi: ERC20_ABI,
        functionName: "balanceOf",
        args: [walletAddress],
      }),
      baseClient.getBalance({ address: walletAddress }),
    ]);
    walletBalances = {
      address: walletAddress,
      usdcBalance: formatUnits(usdcRaw, 6),
      ethBalance: formatUnits(ethRaw, 18),
    };
  }

  return {
    baseSepolia: {
      chainId: 84532,
      domain: CCTP_DOMAIN_BASE,
      blockNumber: Number(blockNumber),
      gasPriceGwei: Number(gasPriceWei) / 1e9,
      tokenMessengerV2: BASE_SEPOLIA_TOKEN_MESSENGER_V2,
      tokenMessengerLive: Boolean(tmCode && tmCode.length > 10),
      usdcAddress: BASE_SEPOLIA_USDC,
    },
    solanaDevnet: {
      domain: CCTP_DOMAIN_SOLANA,
      slot: solSlotRes.result ?? 0,
      usdcMint: SOLANA_DEVNET_USDC_MINT,
    },
    circleIrisV2: {
      fastTransferFeeBps: fastFeeEntry?.minimumFee ?? 1.3,
      standardTransferFeeBps: standardFeeEntry?.minimumFee ?? 0,
      fastBurnAllowanceUsdc: irisAllowanceRes?.allowance ?? null,
      allowanceUpdatedAt: irisAllowanceRes?.lastUpdated ?? null,
    },
    walletBalances,
    fetchedAt: new Date().toISOString(),
  };
}

/**
 * GET /api/cross-chain — Live on-chain telemetry from Base Sepolia RPC,
 * Solana Devnet RPC, and Circle's live Iris V2 Sandbox API.
 */
export async function GET(request: Request) {
  try {
    const url = new URL(request.url);
    const wallet = url.searchParams.get("wallet");
    const telemetry = await fetchLiveTestnetTelemetry(wallet);
    return NextResponse.json(telemetry);
  } catch (err) {
    const message = err instanceof Error ? err.message : "Failed to fetch live testnet telemetry";
    return NextResponse.json({ error: message }, { status: 500 });
  }
}

/**
 * POST /api/cross-chain
 * - action="prepare": Runs Rust WASM policy check, fetches live Base Sepolia / Solana Devnet /
 *   Circle Iris V2 fees, and encodes REAL broadcastable CCTP V2 TokenMessengerV2 calldata.
 * - action="poll_attestation": Polls Circle's live Iris V2 Sandbox Attestation API for a real txHash.
 */
export async function POST(request: Request) {
  try {
    const body = (await request.json()) as {
      action: "prepare" | "poll_attestation";
      amountUsdc?: number;
      solanaRecipient?: string;
      policy?: VaultPolicy;
      state?: LedgerState;
      walletAddress?: string | null;
      txHash?: string;
    };

    if (body.action === "poll_attestation") {
      const txHash = (body.txHash ?? "").trim();
      if (!/^0x[0-9a-fA-F]{64}$/.test(txHash)) {
        return NextResponse.json({ error: "Invalid Base Sepolia transaction hash." }, { status: 400 });
      }
      const irisRes = await fetch(
        `${CIRCLE_IRIS_SANDBOX_URL}/v2/messages/${CCTP_DOMAIN_BASE}?transactionHash=${encodeURIComponent(txHash)}`,
        { cache: "no-store" }
      );
      const rawText = await irisRes.text();
      let parsed: unknown = null;
      try {
        parsed = JSON.parse(rawText);
      } catch {
        parsed = { raw: rawText };
      }

      return NextResponse.json({
        httpStatus: irisRes.status,
        txHash,
        explorerUrl: `https://sepolia.basescan.org/tx/${txHash}`,
        irisResponse: parsed,
      });
    }

    if (body.action === "prepare") {
      if (!body.policy || !body.state || !body.amountUsdc || !body.solanaRecipient) {
        return NextResponse.json(
          { error: "Missing policy, state, amountUsdc, or solanaRecipient." },
          { status: 400 }
        );
      }

      const proposal: AgentProposal = {
        proposal_id: `cctp-live-${Date.now()}`,
        timestamp_ms: Date.now(),
        source_chain: "base",
        dest_chain: "solana",
        action_type: "CROSS_CHAIN_TRANSFER",
        amount_usdc: body.amountUsdc,
        recipient: body.solanaRecipient,
        mcp_server_id: "clearcap_vault",
        mcp_tool_name: "clearcap__bridge_base_to_solana",
        mcp_tool_schema_hash:
          body.policy.pinned_mcp_tools["clearcap__bridge_base_to_solana"] ?? null,
        escalation_proof_type: "NONE",
      };

      const [{ result, elapsedMs }, telemetry] = await Promise.all([
        evaluateProposalsServer([proposal], body.policy, body.state),
        fetchLiveTestnetTelemetry(body.walletAddress),
      ]);

      const decision = result.decisions[0];
      if (decision.verdict !== "ALLOW") {
        return NextResponse.json({
          allowed: false,
          decision,
          elapsedMs,
          telemetry,
        });
      }

      const txBundle = buildBaseSepoliaCctpV2Transactions({
        amountUsdc: body.amountUsdc,
        solanaRecipient: body.solanaRecipient,
        fastFeeBps: telemetry.circleIrisV2.fastTransferFeeBps,
      });

      return NextResponse.json({
        allowed: true,
        decision,
        elapsedMs,
        telemetry,
        txBundle,
      });
    }

    return NextResponse.json({ error: "Unsupported cross-chain action." }, { status: 400 });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Cross-chain route error";
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
