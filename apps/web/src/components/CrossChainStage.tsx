"use client";

import React, { useCallback, useEffect, useState } from "react";
import { BASE_SEPOLIA_CHAIN_HEX, BASE_SEPOLIA_TOKEN_MESSENGER_V2 } from "@/lib/cctp";
import { evaluateProposals, getDefaultBundle } from "@/lib/clearcap-wasm";
import type { AgentProposal, FirewallDecision } from "@/lib/types";
import { CheckIcon, ChevronIcon } from "./Icons";
import { Reveal } from "./Reveal";

type CrossChainTab = "tier1_cctp" | "tier2_x402";

interface TestnetTelemetry {
  baseSepolia: {
    chainId: number;
    domain: number;
    blockNumber: number;
    gasPriceGwei: number;
    tokenMessengerV2: string;
    tokenMessengerLive: boolean;
    usdcAddress: string;
  };
  solanaDevnet: {
    domain: number;
    slot: number;
    usdcMint: string;
  };
  circleIrisV2: {
    fastTransferFeeBps: number;
    standardTransferFeeBps: number;
    fastBurnAllowanceUsdc: number | null;
    allowanceUpdatedAt: string | null;
  };
  walletBalances: { address: string; usdcBalance: string; ethBalance: string } | null;
  fetchedAt: string;
}

interface PreparedCctpBundle {
  amountAtomic: string;
  maxFeeAtomic: string;
  maxFeeUsdc: number;
  mintRecipientBytes32: string;
  approveTx: { chainId: number; to: string; data: string };
  burnTx: { chainId: number; to: string; data: string };
}

interface X402CallLog {
  seq: number;
  challengeStatus: number;
  finalStatus: number;
  amountUsdc: number;
  gasUsdc: number;
  naiveGasUsdc: number;
  refunded: boolean;
  signatureRejected: boolean;
  signatureVerified: boolean;
  paymentRequiredHeader: string;
  paymentSignatureHeader: string;
  paymentResponseHeader: string | null;
  spotPrice?: number;
  solanaSlot?: number;
}

interface EthereumProvider {
  request: (args: { method: string; params?: unknown[] }) => Promise<unknown>;
}

const PINNED_SOLANA_VAULT = "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU";
const UNPINNED_SOLANA_WALLET = "9mK4vQp7Rz2wN8tXc5bH1jDf6yLa3uEs8pWn2VqM9rTz";

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function CrossChainStage() {
  const [tab, setTab] = useState<CrossChainTab>("tier1_cctp");
  const [telemetry, setTelemetry] = useState<TestnetTelemetry | null>(null);
  const [telemetryLoading, setTelemetryLoading] = useState(false);

  const [amount, setAmount] = useState<number>(5);
  const [hijackDest, setHijackDest] = useState(false);
  const [preparing, setPreparing] = useState(false);
  const [showCalldata, setShowCalldata] = useState(false);
  const [tier1Result, setTier1Result] = useState<{
    allowed: boolean;
    decision: FirewallDecision;
    elapsedMs: number;
    txBundle?: PreparedCctpBundle;
  } | null>(null);

  const [walletStatus, setWalletStatus] = useState<string | null>(null);
  const [walletError, setWalletError] = useState<string | null>(null);
  const [broadcasting, setBroadcasting] = useState(false);
  const [liveBurnTxHash, setLiveBurnTxHash] = useState<string | null>(null);
  const [irisAttestation, setIrisAttestation] = useState<{
    status: string;
    attestationPreview?: string;
  } | null>(null);

  const [sessionKeyFingerprint, setSessionKeyFingerprint] = useState<string | null>(null);
  const [sessionKeyPair, setSessionKeyPair] = useState<{
    privateKey: CryptoKey;
    publicKeySpkiBase64: string;
  } | null>(null);
  const [simulateApiCrash, setSimulateApiCrash] = useState(false);
  const [tamperSignature, setTamperSignature] = useState(false);
  const [x402Logs, setX402Logs] = useState<X402CallLog[]>([]);
  const [x402Running, setX402Running] = useState(false);
  const [showRawHeaders, setShowRawHeaders] = useState(false);

  const refreshTelemetry = useCallback(async (walletAddr?: string) => {
    setTelemetryLoading(true);
    try {
      const qs = walletAddr ? `?wallet=${encodeURIComponent(walletAddr)}` : "";
      const res = await fetch(`/api/cross-chain${qs}`, { cache: "no-store" });
      if (res.ok) setTelemetry((await res.json()) as TestnetTelemetry);
    } catch {
      // ignore transient RPC errors
    } finally {
      setTelemetryLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshTelemetry();
    let active = true;
    (async () => {
      try {
        if (typeof window === "undefined" || !window.crypto?.subtle) return;
        const kp = await window.crypto.subtle.generateKey(
          { name: "ECDSA", namedCurve: "P-256" },
          true,
          ["sign", "verify"]
        );
        const spki = new Uint8Array(await window.crypto.subtle.exportKey("spki", kp.publicKey));
        const digest = new Uint8Array(await window.crypto.subtle.digest("SHA-256", spki));
        const fp = Array.from(digest.slice(0, 8), (b) => b.toString(16).padStart(2, "0")).join("");
        if (!active) return;
        setSessionKeyPair({
          privateKey: kp.privateKey,
          publicKeySpkiBase64: bytesToBase64(spki),
        });
        setSessionKeyFingerprint(fp);
      } catch {
        // WebCrypto unavailable
      }
    })();
    return () => {
      active = false;
    };
  }, [refreshTelemetry]);

  const handlePrepareCctp = async () => {
    setPreparing(true);
    setTier1Result(null);
    setWalletError(null);
    setWalletStatus(null);
    setLiveBurnTxHash(null);
    setIrisAttestation(null);

    try {
      const bundle = await getDefaultBundle();
      bundle.policy.max_rolling_24h_usdc = 2500;

      const res = await fetch("/api/cross-chain", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "prepare",
          amountUsdc: amount,
          solanaRecipient: hijackDest ? UNPINNED_SOLANA_WALLET : PINNED_SOLANA_VAULT,
          policy: bundle.policy,
          state: bundle.state,
        }),
      });

      const data = (await res.json()) as {
        allowed: boolean;
        decision: FirewallDecision;
        elapsedMs: number;
        telemetry?: TestnetTelemetry;
        txBundle?: PreparedCctpBundle;
        error?: string;
      };

      if (!res.ok) {
        setWalletError(data.error || "Failed to prepare CCTP V2 transaction.");
        return;
      }

      if (data.telemetry) setTelemetry(data.telemetry);
      setTier1Result({
        allowed: data.allowed,
        decision: data.decision,
        elapsedMs: data.elapsedMs,
        txBundle: data.txBundle,
      });
    } catch (err) {
      setWalletError(err instanceof Error ? err.message : "Network error preparing CCTP V2 tx.");
    } finally {
      setPreparing(false);
    }
  };

  const pollCircleIrisAttestation = async (txHash: string) => {
    setWalletStatus("Polling Circle Iris V2 Sandbox Attestation API...");
    for (let attempt = 1; attempt <= 12; attempt++) {
      const res = await fetch("/api/cross-chain", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "poll_attestation", txHash }),
      });
      const data = (await res.json()) as {
        irisResponse?: { messages?: Array<{ status?: string; attestation?: string }> };
      };
      const msg = data.irisResponse?.messages?.[0];
      if (msg?.status === "complete" && msg.attestation && msg.attestation !== "PENDING") {
        setIrisAttestation({
          status: "COMPLETE",
          attestationPreview: `${msg.attestation.slice(0, 44)}...`,
        });
        setWalletStatus("Circle Iris V2 cryptographic attestation received.");
        return;
      }
      setIrisAttestation({
        status: msg?.status ? msg.status.toUpperCase() : `POLLING (${attempt}/12)`,
      });
      await new Promise((r) => setTimeout(r, 3000));
    }
  };

  const handleBroadcastOnBaseSepolia = async () => {
    if (!tier1Result?.txBundle) return;
    setWalletError(null);
    setWalletStatus(null);

    const eth = (window as unknown as { ethereum?: EthereumProvider }).ethereum;
    if (!eth) {
      setWalletError(
        "No browser EVM wallet detected (MetaMask / Rabby / Coinbase Wallet). Get free Base Sepolia USDC at faucet.circle.com to broadcast live."
      );
      return;
    }

    setBroadcasting(true);
    try {
      setWalletStatus("Connecting wallet...");
      const accounts = (await eth.request({ method: "eth_requestAccounts" })) as string[];
      const from = accounts?.[0];
      if (!from) throw new Error("No wallet account selected.");

      try {
        await eth.request({
          method: "wallet_switchEthereumChain",
          params: [{ chainId: BASE_SEPOLIA_CHAIN_HEX }],
        });
      } catch {
        await eth.request({
          method: "wallet_addEthereumChain",
          params: [
            {
              chainId: BASE_SEPOLIA_CHAIN_HEX,
              chainName: "Base Sepolia",
              nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
              rpcUrls: ["https://sepolia.base.org"],
              blockExplorerUrls: ["https://sepolia.basescan.org"],
            },
          ],
        });
      }

      await refreshTelemetry(from);
      setWalletStatus(`Step 1/2: Confirm exact $${amount} USDC approval...`);
      await eth.request({
        method: "eth_sendTransaction",
        params: [
          {
            from,
            to: tier1Result.txBundle.approveTx.to,
            data: tier1Result.txBundle.approveTx.data,
          },
        ],
      });

      setWalletStatus("Step 2/2: Confirm CCTP V2 depositForBurn (Base → Solana)...");
      const burnTxHash = (await eth.request({
        method: "eth_sendTransaction",
        params: [
          {
            from,
            to: tier1Result.txBundle.burnTx.to,
            data: tier1Result.txBundle.burnTx.data,
          },
        ],
      })) as string;

      setLiveBurnTxHash(burnTxHash);
      await pollCircleIrisAttestation(burnTxHash);
    } catch (err) {
      setWalletError(err instanceof Error ? err.message : "Wallet broadcast cancelled or failed.");
    } finally {
      setBroadcasting(false);
    }
  };

  const runLiveX402Burst = async () => {
    if (!sessionKeyPair) return;
    setX402Running(true);
    setX402Logs([]);
    const logs: X402CallLog[] = [];

    try {
      const bundle = await getDefaultBundle();
      bundle.policy.max_calls_per_minute = 20;
      let state = bundle.state;
      let cumulative = 0;

      for (let seq = 1; seq <= 5; seq++) {
        const challengeRes = await fetch(`/api/demo-x402?seq=${seq}`, { cache: "no-store" });
        const paymentRequiredHeader = challengeRes.headers.get("payment-required") ?? "";

        const proposal: AgentProposal = {
          proposal_id: `x402-signed-${Date.now()}-${seq}`,
          timestamp_ms: Date.now(),
          source_chain: "base",
          dest_chain: "solana",
          action_type: "X402_API_PAYMENT",
          amount_usdc: 0.02,
          recipient: "https://api.clearcap.dev/demo-x402",
          mcp_server_id: "clearcap_vault",
          mcp_tool_name: "clearcap__pay_x402",
          escalation_proof_type: "NONE",
        };
        const { result } = await evaluateProposals([proposal], bundle.policy, state);
        state = result.final_state;
        const decision = result.decisions[0];

        cumulative = Math.round((cumulative + 0.02) * 100) / 100;
        const payload = {
          voucherId: `vch_${seq}_${Date.now()}`,
          channelId: "ch_base_sol_live",
          sequence: seq,
          amountUsdc: 0.02,
          cumulativeUsdc: cumulative,
          traceHash: decision.trace_hash,
          nonce: crypto.randomUUID(),
        };

        const canonicalMessage = [
          payload.channelId,
          payload.voucherId,
          String(payload.sequence),
          payload.amountUsdc.toFixed(6),
          payload.cumulativeUsdc.toFixed(6),
          payload.traceHash,
          payload.nonce,
        ].join("|");

        const sigBuf = await window.crypto.subtle.sign(
          { name: "ECDSA", hash: "SHA-256" },
          sessionKeyPair.privateKey,
          new TextEncoder().encode(canonicalMessage)
        );

        const sentPayload =
          tamperSignature && seq === 4 ? { ...payload, amountUsdc: 99.99 } : payload;

        const signedHeader = btoa(
          JSON.stringify({
            payload: sentPayload,
            canonicalMessage,
            signatureBase64: bytesToBase64(new Uint8Array(sigBuf)),
            publicKeySpkiBase64: sessionKeyPair.publicKeySpkiBase64,
            algorithm: "ECDSA-P256-SHA256",
          })
        );

        const triggerCrash = simulateApiCrash && seq === 3;
        const paidRes = await fetch(
          `/api/demo-x402?seq=${seq}${triggerCrash ? "&simulateError=true" : ""}`,
          {
            cache: "no-store",
            headers: { "PAYMENT-SIGNATURE": signedHeader },
          }
        );

        const paidJson = (await paidRes.json()) as {
          signatureVerified?: boolean;
          data?: { spotPrice?: number; solanaDevnetSlot?: number };
          settlement?: { naiveOnchainGasUsdc?: number };
        };

        const refunded = paidRes.status === 500;
        const signatureRejected = paidRes.status === 403;
        if (refunded || signatureRejected) {
          cumulative = Math.round((cumulative - 0.02) * 100) / 100;
        }

        logs.push({
          seq,
          challengeStatus: challengeRes.status,
          finalStatus: paidRes.status,
          amountUsdc: 0.02,
          gasUsdc: 0,
          naiveGasUsdc: paidJson.settlement?.naiveOnchainGasUsdc ?? 0.0025,
          refunded,
          signatureRejected,
          signatureVerified: Boolean(paidJson.signatureVerified),
          paymentRequiredHeader,
          paymentSignatureHeader: signedHeader,
          paymentResponseHeader: paidRes.headers.get("payment-response"),
          spotPrice: paidJson.data?.spotPrice,
          solanaSlot: paidJson.data?.solanaDevnetSlot,
        });
        setX402Logs([...logs]);
      }
    } finally {
      setX402Running(false);
    }
  };

  const settledCalls = x402Logs.filter((l) => !l.refunded && !l.signatureRejected).length;
  const refundedOrRejected = x402Logs.filter((l) => l.refunded || l.signatureRejected).length;
  const naiveGasSaved = x402Logs.reduce(
    (sum, l) => sum + (l.signatureRejected ? 0 : l.naiveGasUsdc),
    0
  );

  return (
    <section id="cross-chain" className="py-20 md:py-28 px-6 bg-[#F8F9FA]">
      <div className="max-w-[1136px] mx-auto">
        <Reveal>
          <div className="text-center max-w-[780px] mx-auto mb-10">
            <h2 className="font-display font-bold text-[#202124] text-[38px] sm:text-[48px] md:text-[60px] leading-[1.14] tracking-[-0.03em]">
              The{" "}
              <span className="inline-flex items-center px-5 py-1 rounded-[48px] bg-[#CEEAD6] text-[#188038]">
                fast
              </span>{" "}
              way
              <br />
              across Base and Solana
            </h2>

            {/* Live RPC Telemetry Line */}
            <div className="mt-6 inline-flex flex-wrap items-center justify-center gap-x-4 gap-y-2 px-5 py-2.5 rounded-full bg-white border border-[#DADCE0] text-[13px] font-display tabular-nums text-[#5F6368]">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-[#188038]" />
                Base Sepolia{" "}
                <strong className="text-[#202124]">
                  {telemetry ? `#${telemetry.baseSepolia.blockNumber.toLocaleString()}` : "..."}
                </strong>
              </span>
              <span className="text-[#DADCE0]">|</span>
              <span>
                Solana Devnet{" "}
                <strong className="text-[#202124]">
                  {telemetry ? telemetry.solanaDevnet.slot.toLocaleString() : "..."}
                </strong>
              </span>
              <span className="text-[#DADCE0]">|</span>
              <span>
                Circle Iris V2{" "}
                <strong className="text-[#202124]">
                  {telemetry ? `${telemetry.circleIrisV2.fastTransferFeeBps} bps` : "..."}
                </strong>
              </span>
              <button
                type="button"
                onClick={() => refreshTelemetry()}
                disabled={telemetryLoading}
                className="text-[#1967D2] font-sans font-medium hover:underline cursor-pointer"
              >
                {telemetryLoading ? "..." : "Refresh"}
              </button>
            </div>
          </div>
        </Reveal>

        {/* Tactile Chrome Pill Switcher */}
        <div className="flex justify-center mb-8">
          <div className="inline-flex p-1.5 rounded-full bg-white border border-[#DADCE0] chrome-shadow">
            <button
              type="button"
              onClick={() => setTab("tier1_cctp")}
              className={`px-6 py-2.5 rounded-full text-[14.5px] font-display font-medium smooth-ease cursor-pointer ${
                tab === "tier1_cctp"
                  ? "bg-[#1A73E8] text-white"
                  : "text-[#5F6368] hover:text-[#202124]"
              }`}
            >
              Base ↔ Solana CCTP V2
            </button>
            <button
              type="button"
              onClick={() => setTab("tier2_x402")}
              className={`px-6 py-2.5 rounded-full text-[14.5px] font-display font-medium smooth-ease cursor-pointer ${
                tab === "tier2_x402"
                  ? "bg-[#188038] text-white"
                  : "text-[#5F6368] hover:text-[#202124]"
              }`}
            >
              Signed HTTP 402 ($0.02)
            </button>
          </div>
        </div>

        <Reveal>
          <div className="rounded-[24px] bg-white chrome-card-border chrome-shadow overflow-hidden">
            {tab === "tier1_cctp" ? (
              <div>
                {/* 3 Color-Tinted Horizontal Flow Cards */}
                <div className="p-6 sm:p-8 grid grid-cols-1 md:grid-cols-3 gap-5">
                  <div className="rounded-[20px] p-6 bg-[#E8F0FE]">
                    <p className="text-[12px] font-display font-semibold uppercase tracking-[0.05em] text-[#1967D2]">
                      Source · Domain 6
                    </p>
                    <p className="mt-2 font-display font-bold text-[22px] text-[#202124]">
                      Base Sepolia
                    </p>
                    <a
                      href={`https://sepolia.basescan.org/address/${BASE_SEPOLIA_TOKEN_MESSENGER_V2}`}
                      target="_blank"
                      rel="noreferrer"
                      className="mt-2 inline-block text-[13px] font-display font-medium tabular-nums text-[#1967D2] hover:underline"
                    >
                      TokenMessengerV2 0x8FE6...2DAA ↗
                    </a>
                  </div>

                  <div className="rounded-[20px] p-6 bg-[#FEF7E0]">
                    <p className="text-[12px] font-display font-semibold uppercase tracking-[0.05em] text-[#D56E0C]">
                      Guard + Iris V2
                    </p>
                    <p className="mt-2 font-display font-bold text-[22px] text-[#202124]">
                      {telemetry
                        ? `${telemetry.circleIrisV2.fastTransferFeeBps} bps Fast Fee`
                        : "Live Quote"}
                    </p>
                    <p className="mt-2 text-[13px] font-display text-[#5F6368]">
                      {telemetry?.baseSepolia.tokenMessengerLive
                        ? "Bytecode verified live"
                        : "Verifying..."}
                    </p>
                  </div>

                  <div className="rounded-[20px] p-6 bg-[#CEEAD6]">
                    <p className="text-[12px] font-display font-semibold uppercase tracking-[0.05em] text-[#188038]">
                      Destination · Domain 5
                    </p>
                    <p className="mt-2 font-display font-bold text-[22px] text-[#202124]">
                      Solana Devnet
                    </p>
                    <p className="mt-2 text-[13px] font-display tabular-nums text-[#202124]/75">
                      {hijackDest ? "9mK4vQ...9rTz (unpinned)" : "7xKXtg...gAsU (pinned)"}
                    </p>
                  </div>
                </div>

                {/* Action Strip */}
                <div className="px-6 sm:px-8 py-5 bg-[#F8F9FA] border-t border-[#DADCE0] flex flex-wrap items-center justify-between gap-4">
                  <div className="flex flex-wrap items-center gap-3">
                    <div className="inline-flex gap-1.5">
                      {[1, 5, 25, 250].map((val) => (
                        <button
                          key={val}
                          type="button"
                          onClick={() => setAmount(val)}
                          className={`px-4 py-2 rounded-full text-[13.5px] font-display font-semibold smooth-ease cursor-pointer ${
                            amount === val
                              ? "bg-[#202124] text-white"
                              : "bg-white border border-[#DADCE0] text-[#202124] hover:bg-[#F1F3F4]"
                          }`}
                        >
                          ${val}
                        </button>
                      ))}
                    </div>

                    <label className="ml-2 inline-flex items-center gap-2 text-[13.5px] text-[#5F6368] cursor-pointer select-none">
                      <input
                        type="checkbox"
                        checked={hijackDest}
                        onChange={(e) => setHijackDest(e.target.checked)}
                        className="w-4 h-4 rounded accent-[#D93025]"
                      />
                      Redirect to unpinned Solana wallet
                    </label>
                  </div>

                  <button
                    type="button"
                    onClick={handlePrepareCctp}
                    disabled={preparing}
                    className="px-6 py-3 rounded-full bg-[#1A73E8] hover:bg-[#185ABC] text-white font-display font-medium text-[14.5px] smooth-ease cursor-pointer disabled:opacity-50"
                  >
                    {preparing ? "Querying Base & Circle..." : `Verify & build $${amount} CCTP tx`}
                  </button>
                </div>

                {tier1Result && (
                  <div className="p-6 sm:p-8 border-t border-[#DADCE0] animate-trace-in">
                    <div
                      className={`rounded-2xl p-5 border ${
                        tier1Result.allowed
                          ? "bg-[#E6F4EA] border-[#188038]/25"
                          : "bg-[#FCE8E6] border-[#D93025]/25"
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <p className="font-display font-bold text-[16px] text-[#202124] flex items-center gap-2">
                          {tier1Result.allowed && <CheckIcon className="w-4 h-4 text-[#188038]" />}
                          {tier1Result.allowed
                            ? `Rust policy passed (${tier1Result.elapsedMs.toFixed(2)}ms) — real Base Sepolia calldata ready`
                            : `Blocked by Rust (${tier1Result.elapsedMs.toFixed(2)}ms) — ${tier1Result.decision.violation?.solidity_revert}`}
                        </p>
                        <span className="text-[12px] font-mono-tabular text-[#5F6368]">
                          {tier1Result.decision.engine}
                        </span>
                      </div>

                      <p className="mt-2 text-[14.5px] text-[#202124]/85 leading-[1.5]">
                        {tier1Result.allowed && tier1Result.txBundle
                          ? `Live Circle Iris V2 fee ${telemetry?.circleIrisV2.fastTransferFeeBps ?? 1.3} bps (maxFee $${tier1Result.txBundle.maxFeeUsdc.toFixed(6)}). Real TokenMessengerV2.depositForBurn calldata encoded against block #${telemetry?.baseSepolia.blockNumber.toLocaleString()}.`
                          : tier1Result.decision.reason}
                      </p>

                      {tier1Result.allowed && tier1Result.txBundle && (
                        <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
                          <button
                            type="button"
                            onClick={() => setShowCalldata((v) => !v)}
                            className="inline-flex items-center gap-1.5 text-[13.5px] font-display font-semibold text-[#1967D2] hover:underline cursor-pointer"
                          >
                            <ChevronIcon open={showCalldata} className="w-3.5 h-3.5" />
                            Inspect real ABI calldata &amp; Solana bytes32
                          </button>

                          <button
                            type="button"
                            onClick={handleBroadcastOnBaseSepolia}
                            disabled={broadcasting}
                            className="px-5 py-2.5 rounded-full bg-[#202124] hover:bg-black text-white font-display font-medium text-[13.5px] smooth-ease cursor-pointer disabled:opacity-50"
                          >
                            {broadcasting
                              ? "Broadcasting..."
                              : "Broadcast real burn on Base Sepolia"}
                          </button>
                        </div>
                      )}

                      {showCalldata && tier1Result.txBundle && (
                        <div className="mt-4 rounded-xl bg-white border border-[#DADCE0] p-4 font-mono-tabular text-[11.5px] text-[#202124] space-y-1.5 overflow-x-auto">
                          <div>
                            <span className="text-[#80868B]">TOKEN_MESSENGER_V2 </span>
                            <span>{tier1Result.txBundle.burnTx.to}</span>
                          </div>
                          <div>
                            <span className="text-[#80868B]">MINT_RECIPIENT_BYTES32 </span>
                            <span className="break-all">
                              {tier1Result.txBundle.mintRecipientBytes32}
                            </span>
                          </div>
                          <div>
                            <span className="text-[#80868B]">AMOUNT_ATOMIC </span>
                            <span>
                              {tier1Result.txBundle.amountAtomic} (maxFee{" "}
                              {tier1Result.txBundle.maxFeeAtomic})
                            </span>
                          </div>
                          {telemetry?.circleIrisV2.fastBurnAllowanceUsdc != null && (
                            <div>
                              <span className="text-[#80868B]">CIRCLE_FAST_ALLOWANCE </span>
                              <span>
                                $
                                {Math.round(
                                  telemetry.circleIrisV2.fastBurnAllowanceUsdc
                                ).toLocaleString()}{" "}
                                USDC
                              </span>
                            </div>
                          )}
                          <div className="pt-1.5 border-t border-[#DADCE0]">
                            <p className="text-[#80868B] mb-0.5">DEPOSIT_FOR_BURN_CALLDATA</p>
                            <p className="break-all text-[11px]">
                              {tier1Result.txBundle.burnTx.data}
                            </p>
                          </div>
                        </div>
                      )}

                      {walletStatus && (
                        <p className="mt-3 text-[13.5px] font-medium text-[#188038]">
                          {walletStatus}
                        </p>
                      )}

                      {liveBurnTxHash && (
                        <div className="mt-3 rounded-xl bg-white border border-[#DADCE0] p-3.5 font-mono-tabular text-[12px] flex flex-wrap items-center justify-between gap-2">
                          <a
                            href={`https://sepolia.basescan.org/tx/${liveBurnTxHash}`}
                            target="_blank"
                            rel="noreferrer"
                            className="text-[#1967D2] hover:underline"
                          >
                            BaseScan tx {liveBurnTxHash.slice(0, 22)}... ↗
                          </a>
                          {irisAttestation && (
                            <span className="text-[#188038] font-medium">
                              Iris V2: {irisAttestation.status}
                            </span>
                          )}
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {walletError && (
                  <p className="px-8 py-4 border-t border-[#DADCE0] text-[13.5px] font-medium text-[#D93025]">
                    {walletError}
                  </p>
                )}
              </div>
            ) : (
              <div>
                <div className="p-6 sm:p-8 bg-[#F8F9FA] border-b border-[#DADCE0] flex flex-wrap items-center justify-between gap-4">
                  <div>
                    <p className="font-display font-bold text-[20px] text-[#202124]">
                      Real ECDSA-P256 Signed HTTP 402 Micro-Payments
                    </p>
                    <p className="mt-1 text-[13.5px] font-display tabular-nums text-[#5F6368]">
                      {sessionKeyFingerprint
                        ? `Session key ec-p256:${sessionKeyFingerprint} · Verified server-side via node:crypto`
                        : "Generating WebCrypto ECDSA-P256 key..."}
                    </p>
                  </div>

                  <button
                    type="button"
                    onClick={runLiveX402Burst}
                    disabled={x402Running || !sessionKeyPair}
                    className="px-6 py-3 rounded-full bg-[#188038] hover:bg-[#137333] text-white font-display font-medium text-[14.5px] smooth-ease cursor-pointer disabled:opacity-50"
                  >
                    {x402Running ? "Signing & calling..." : "Fire 5 signed HTTP 402 calls"}
                  </button>
                </div>

                <div className="px-6 sm:px-8 py-4 border-b border-[#DADCE0] flex flex-wrap gap-6 text-[13.5px] text-[#5F6368]">
                  <label className="inline-flex items-center gap-2 cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={simulateApiCrash}
                      onChange={(e) => setSimulateApiCrash(e.target.checked)}
                      className="w-4 h-4 rounded accent-[#D56E0C]"
                    />
                    Simulate HTTP 500 crash on call #3 (auto-refund)
                  </label>
                  <label className="inline-flex items-center gap-2 cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={tamperSignature}
                      onChange={(e) => setTamperSignature(e.target.checked)}
                      className="w-4 h-4 rounded accent-[#D93025]"
                    />
                    Tamper payload on call #4 (prove ECDSA rejects forgery)
                  </label>
                </div>

                <div className="p-6 sm:p-8 grid grid-cols-1 sm:grid-cols-3 gap-4 border-b border-[#DADCE0]">
                  <div className="rounded-2xl bg-[#E6F4EA] p-5">
                    <p className="text-[12px] font-display font-semibold uppercase tracking-[0.04em] text-[#188038]">
                      Batched Gas
                    </p>
                    <p className="mt-1 font-display font-bold text-[28px] tabular-nums text-[#188038]">
                      $0.0000
                    </p>
                  </div>
                  <div className="rounded-2xl bg-[#E8F0FE] p-5">
                    <p className="text-[12px] font-display font-semibold uppercase tracking-[0.04em] text-[#1967D2]">
                      Live L2 Gas Avoided
                    </p>
                    <p className="mt-1 font-display font-bold text-[28px] tabular-nums text-[#202124]">
                      ${naiveGasSaved.toFixed(4)}
                    </p>
                  </div>
                  <div className="rounded-2xl bg-[#FEF7E0] p-5">
                    <p className="text-[12px] font-display font-semibold uppercase tracking-[0.04em] text-[#D56E0C]">
                      Verified / Refunded or Blocked
                    </p>
                    <p className="mt-1 font-display font-bold text-[28px] tabular-nums text-[#202124]">
                      {settledCalls} / {refundedOrRejected}
                    </p>
                  </div>
                </div>

                {x402Logs.length === 0 ? (
                  <div className="p-10 text-center text-[14.5px] text-[#5F6368]">
                    Fire 5 real calls to inspect live HTTP 402 handshakes, Coinbase SOL/USD spot
                    prices, and live Solana Devnet slots.
                  </div>
                ) : (
                  <div className="p-6 sm:p-8 space-y-2.5">
                    {x402Logs.map((log) => (
                      <div
                        key={log.seq}
                        className="rounded-2xl px-4 py-3.5 border border-[#DADCE0] flex flex-wrap items-center justify-between gap-3 text-[13.5px] font-display tabular-nums animate-trace-in"
                      >
                        <div className="flex flex-wrap items-center gap-3">
                          <span className="text-[#80868B]">0{log.seq}</span>
                          <span className="px-2.5 py-0.5 rounded-full bg-[#F1F3F4] text-[#202124] font-medium">
                            {log.challengeStatus} → {log.finalStatus}
                          </span>
                          <span className="text-[#202124]">
                            {log.signatureRejected
                              ? "Tampered payload rejected — ECDSA-P256 verification failed"
                              : log.refunded
                                ? "API 500 error — $0.02 signed voucher auto-voided & refunded"
                                : `Live SOL/USD $${log.spotPrice?.toFixed(2)} · Slot ${log.solanaSlot?.toLocaleString()}`}
                          </span>
                        </div>
                        <span
                          className={`px-3 py-0.5 rounded-full font-display text-[12px] font-semibold ${
                            log.signatureRejected
                              ? "bg-[#FCE8E6] text-[#D93025]"
                              : log.refunded
                                ? "bg-[#FEF7E0] text-[#D56E0C]"
                                : "bg-[#CEEAD6] text-[#188038]"
                          }`}
                        >
                          {log.signatureRejected
                            ? "Forgery Blocked (403)"
                            : log.refunded
                              ? "SLA Refunded"
                              : "ECDSA Verified · $0 Gas"}
                        </span>
                      </div>
                    ))}

                    <button
                      type="button"
                      onClick={() => setShowRawHeaders((v) => !v)}
                      className="mt-3 inline-flex items-center gap-1.5 text-[13px] font-display font-semibold text-[#1967D2] hover:underline cursor-pointer"
                    >
                      <ChevronIcon open={showRawHeaders} className="w-3.5 h-3.5" />
                      Inspect signed PAYMENT-SIGNATURE &amp; PAYMENT-RESPONSE headers
                    </button>

                    {showRawHeaders && x402Logs[0] && (
                      <div className="mt-2 rounded-2xl bg-[#F8F9FA] border border-[#DADCE0] p-4 font-mono-tabular text-[11px] text-[#202124] space-y-2 overflow-x-auto">
                        <div>
                          <p className="text-[#80868B]">PAYMENT-SIGNATURE</p>
                          <p className="break-all">{x402Logs[0].paymentSignatureHeader}</p>
                        </div>
                        {x402Logs[0].paymentResponseHeader && (
                          <div className="pt-2 border-t border-[#DADCE0]">
                            <p className="text-[#80868B]">PAYMENT-RESPONSE</p>
                            <p className="break-all">{x402Logs[0].paymentResponseHeader}</p>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}
          </div>
        </Reveal>
      </div>
    </section>
  );
}
