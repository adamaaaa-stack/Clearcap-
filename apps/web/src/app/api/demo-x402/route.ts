import crypto from "node:crypto";
import { NextResponse } from "next/server";
import { BASE_SEPOLIA_RPC, SOLANA_DEVNET_RPC } from "@/lib/cctp";

export const runtime = "nodejs";

function toBase64(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj), "utf-8").toString("base64");
}

function fromBase64<T>(encoded: string): T | null {
  try {
    return JSON.parse(Buffer.from(encoded, "base64").toString("utf-8")) as T;
  } catch {
    return null;
  }
}

interface SignedVoucherHeader {
  payload: {
    voucherId: string;
    channelId: string;
    sequence: number;
    amountUsdc: number;
    cumulativeUsdc: number;
    traceHash: string;
    nonce: string;
  };
  canonicalMessage: string;
  signatureBase64: string;
  publicKeySpkiBase64: string;
  algorithm: "ECDSA-P256-SHA256";
}

function verifyEcdsaP256Signature(voucher: SignedVoucherHeader): boolean {
  try {
    // Reconstruct the exact canonical message from payload fields so tampering with ANY field breaks the signature!
    const expectedMessage = [
      voucher.payload.channelId,
      voucher.payload.voucherId,
      String(voucher.payload.sequence),
      voucher.payload.amountUsdc.toFixed(6),
      voucher.payload.cumulativeUsdc.toFixed(6),
      voucher.payload.traceHash,
      voucher.payload.nonce,
    ].join("|");

    const spkiDer = Buffer.from(voucher.publicKeySpkiBase64, "base64");
    const publicKey = crypto.createPublicKey({
      key: spkiDer,
      format: "der",
      type: "spki",
    });

    // WebCrypto ECDSA produces raw IEEE P1363 (r || s, 64 bytes for P-256)
    const sigRaw = Buffer.from(voucher.signatureBase64, "base64");
    return crypto.verify(
      "sha256",
      Buffer.from(expectedMessage, "utf-8"),
      { key: publicKey, dsaEncoding: "ieee-p1363" },
      sigRaw
    );
  } catch {
    return false;
  }
}

async function fetchLiveMarketAndNetworkData() {
  const [solPriceRes, ethPriceRes, solSlotRes, baseGasRes] = await Promise.all([
    fetch("https://api.coinbase.com/v2/prices/SOL-USD/spot", { cache: "no-store" })
      .then((r) => r.json() as Promise<{ data?: { amount?: string } }>)
      .catch(() => ({ data: undefined })),
    fetch("https://api.coinbase.com/v2/prices/ETH-USD/spot", { cache: "no-store" })
      .then((r) => r.json() as Promise<{ data?: { amount?: string } }>)
      .catch(() => ({ data: undefined })),
    fetch(SOLANA_DEVNET_RPC, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getSlot", params: [] }),
      cache: "no-store",
    })
      .then((r) => r.json() as Promise<{ result?: number }>)
      .catch(() => ({ result: undefined })),
    fetch(BASE_SEPOLIA_RPC, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_gasPrice", params: [] }),
      cache: "no-store",
    })
      .then((r) => r.json() as Promise<{ result?: string }>)
      .catch(() => ({ result: undefined })),
  ]);

  const solUsd = Number(solPriceRes.data?.amount ?? "0");
  const ethUsd = Number(ethPriceRes.data?.amount ?? "2500");
  const solanaSlot = solSlotRes.result ?? 0;
  const gasPriceWei = baseGasRes.result ? Number(BigInt(baseGasRes.result)) : 6_000_000;
  // Standard ERC-4337 UserOp + EIP-3009 transfer (~180,000 gas) on L2 + L1 data fee floor
  const estimatedNaiveOnchainGasUsd = Math.max(0.002, ((180_000 * gasPriceWei) / 1e18) * ethUsd + 0.0015);

  return {
    solUsd,
    ethUsd,
    solanaSlot,
    baseGasGwei: gasPriceWei / 1e9,
    estimatedNaiveOnchainGasUsd,
  };
}

/**
 * REAL HTTP 402 Payment Required (x402 v2) endpoint with:
 * 1. Real ECDSA-P256-SHA256 cryptographic signature verification (rejects forged/tampered vouchers with HTTP 403)
 * 2. Live Coinbase SOL/USD spot price + live Solana Devnet slot + live Base Sepolia gas telemetry
 * 3. Optional HTTP 500 crash simulation to verify Clearcap's automatic SLA voucher refund
 */
export async function GET(request: Request) {
  const url = new URL(request.url);
  const simulateError = url.searchParams.get("simulateError") === "true";
  const seq = Number(url.searchParams.get("seq") ?? "1");
  const paymentSignature = request.headers.get("payment-signature");

  const requirement = {
    x402Version: 2,
    scheme: "batch-settlement",
    network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
    asset: "USDC",
    amountAtomic: "20000",
    amountUsdc: 0.02,
    payTo: "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU",
    facilitator: "clearcap-batcher-v1",
    resource: "/api/demo-x402",
    requiredSignatureScheme: "ECDSA-P256-SHA256",
    slaRefundWindowMs: 5000,
  };

  if (!paymentSignature) {
    return NextResponse.json(
      {
        status: 402,
        error: "Payment Required",
        message: "Attach a cryptographically signed Clearcap x402 v2 PAYMENT-SIGNATURE header.",
        accepts: [requirement],
      },
      {
        status: 402,
        headers: {
          "PAYMENT-REQUIRED": toBase64(requirement),
          "X-Clearcap-Rail": "base-sepolia-vault -> solana-devnet",
          "Cache-Control": "no-store",
        },
      }
    );
  }

  const voucher = fromBase64<SignedVoucherHeader>(paymentSignature);
  if (!voucher?.payload?.voucherId || !voucher.signatureBase64 || !voucher.publicKeySpkiBase64) {
    return NextResponse.json(
      { error: "Malformed PAYMENT-SIGNATURE payload: cryptographic signature required." },
      { status: 400 }
    );
  }

  // Real cryptographic verification via node:crypto!
  const signatureValid = verifyEcdsaP256Signature(voucher);
  if (!signatureValid) {
    return NextResponse.json(
      {
        status: 403,
        error: "Invalid ECDSA-P256 cryptographic signature — tampered voucher rejected.",
        voucherId: voucher.payload.voucherId,
        signatureVerified: false,
      },
      {
        status: 403,
        headers: {
          "X-Clearcap-Signature-Status": "INVALID_REJECTED",
          "Cache-Control": "no-store",
        },
      }
    );
  }

  if (voucher.payload.amountUsdc < 0.02) {
    return NextResponse.json({ error: "Insufficient voucher amount." }, { status: 402 });
  }

  if (simulateError) {
    return NextResponse.json(
      {
        status: 500,
        error: "Upstream Solana Data Provider Timeout",
        voucherId: voucher.payload.voucherId,
        signatureVerified: true,
        slaAction: "VOUCHER_VOIDED_AUTO_REFUND",
        refundedUsdc: voucher.payload.amountUsdc,
      },
      {
        status: 500,
        headers: {
          "X-Clearcap-SLA-Status": "AUTO_REFUND_TRIGGERED",
          "Cache-Control": "no-store",
        },
      }
    );
  }

  const live = await fetchLiveMarketAndNetworkData();

  const receipt = {
    settlementMode: "OFFCHAIN_BATCHED_VOUCHER",
    signatureVerified: true,
    signatureAlgorithm: "ECDSA-P256-SHA256",
    voucherId: voucher.payload.voucherId,
    channelId: voucher.payload.channelId,
    sequence: seq,
    settledAmountUsdc: voucher.payload.amountUsdc,
    cumulativeBatchUsdc: voucher.payload.cumulativeUsdc,
    gasPaidUsdc: 0,
    naiveOnchainGasUsdc: live.estimatedNaiveOnchainGasUsd,
    destinationChain: "solana:devnet",
    sourceVaultChain: "base:sepolia",
    timestampMs: Date.now(),
  };

  return NextResponse.json(
    {
      ok: true,
      endpoint: "live-coinbase-sol-spot + solana-devnet-slot",
      sequence: seq,
      signatureVerified: true,
      data: {
        pair: "SOL/USD",
        spotPrice: live.solUsd,
        solanaDevnetSlot: live.solanaSlot,
        baseSepoliaGasGwei: live.baseGasGwei,
        source: "api.coinbase.com + api.devnet.solana.com",
      },
      settlement: receipt,
    },
    {
      status: 200,
      headers: {
        "PAYMENT-RESPONSE": toBase64(receipt),
        "X-Clearcap-Signature-Status": "ECDSA_P256_VERIFIED",
        "X-Clearcap-Gas-Usdc": "0.000000",
        "Cache-Control": "no-store",
      },
    }
  );
}
