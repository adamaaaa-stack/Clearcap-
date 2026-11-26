"use client";

import React, { useState } from "react";
import { CheckIcon, CopyIcon } from "./Icons";
import { Reveal } from "./Reveal";

const ACCORDION_ITEMS = [
  {
    id: "wrap",
    title: "Wrap any MCP agent in one command",
    body: "Clearcap installs as a single native Rust proxy in front of Claude Desktop, Cursor, or your custom agent — zero Node.js conflicts and sub-millisecond latency.",
    codeTitle: "Rust MCP Firewall CLI",
    code: `# Install native Rust MCP proxy (<1ms overhead)
brew install clearcap/tap/clearcap

# Wrap Claude / Cursor & pin every MCP tool SHA-256
clearcap wrap --client claude --max-tx 25 --max-24h 250

# Freeze vault immediately from CLI or hardware Passkey
clearcap kill`,
  },
  {
    id: "sdk",
    title: "Drop-in cross-chain HTTP 402 fetch",
    body: "Replace fetch() once. Your agent holds a single USDC vault on Base and pays Solana or Arbitrum x402 APIs invisibly at $0.00 per-call gas with automatic SLA refunds.",
    codeTitle: "TypeScript SDK (@clearcap/guard)",
    code: `import { createClearcapFetch } from "@clearcap/guard";

// Base vault pays Solana x402 endpoints invisibly
const agentFetch = createClearcapFetch({
  vault: "0x742d...f44e",
  maxPerTxUsdc: 25,
  slaAutoRefund: true,
});

const res = await agentFetch("https://api.example.com/solana-data");`,
  },
  {
    id: "vault",
    title: "Non-custodial Base ERC-7579 vault",
    body: "Funds never touch corporate servers. Your hardware WebAuthn Passkey is the only key that can withdraw funds, pin a Solana CCTP destination, or raise spending limits.",
    codeTitle: "clearcap.lock.json (Signed Tool Pin)",
    code: `{
  "vault_base": "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
  "pinned_solana_recipient": "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU",
  "max_per_tx_usdc": 25.0,
  "max_rolling_24h_usdc": 250.0,
  "escalation_auth": "WEBAUTHN_HARDWARE_PASSKEY_ONLY"
}`,
  },
];

export function DeveloperInstall() {
  const [activeIdx, setActiveIdx] = useState(0);
  const [copied, setCopied] = useState(false);

  const active = ACCORDION_ITEMS[activeIdx];

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(active.code);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard unavailable
    }
  };

  return (
    <section id="developers" className="py-20 md:py-28 px-6 bg-white">
      <div className="max-w-[1136px] mx-auto">
        <Reveal>
          <div className="text-center max-w-[780px] mx-auto mb-14 md:mb-16">
            <h2 className="font-display font-bold text-[#202124] text-[38px] sm:text-[48px] md:text-[60px] leading-[1.14] tracking-[-0.03em]">
              Make it{" "}
              <span className="inline-flex items-center px-5 py-1 rounded-[48px] bg-[#FCE8E6] text-[#D93025]">
                yours
              </span>{" "}
              in
              <br />
              three lines of code
            </h2>
          </div>
        </Reveal>

        {/* Chrome #yours Signature 12-Column Interactive Split (Left Code Showcase + Right Accordion) */}
        <Reveal>
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-12 items-center">
            <div className="lg:col-span-7">
              <div className="rounded-[24px] bg-[#202124] text-white overflow-hidden chrome-shadow">
                <div className="px-6 py-4 border-b border-white/10 flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    <div className="flex items-center gap-1.5" aria-hidden="true">
                      <span className="w-2.5 h-2.5 rounded-full bg-white/25" />
                      <span className="w-2.5 h-2.5 rounded-full bg-white/25" />
                      <span className="w-2.5 h-2.5 rounded-full bg-white/25" />
                    </div>
                    <span className="text-[13px] font-mono-tabular text-white/70">
                      {active.codeTitle}
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={handleCopy}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-white/10 hover:bg-white/15 text-[12.5px] font-display font-medium text-white smooth-ease cursor-pointer"
                  >
                    {copied ? (
                      <>
                        <CheckIcon className="w-3.5 h-3.5 text-[#81C995]" />
                        <span className="text-[#81C995]">Copied</span>
                      </>
                    ) : (
                      <>
                        <CopyIcon className="w-3.5 h-3.5" />
                        <span>Copy</span>
                      </>
                    )}
                  </button>
                </div>

                <pre
                  key={active.id}
                  className="p-6 sm:p-8 text-[13.5px] leading-[1.75] font-mono-tabular text-[#E8EAED] overflow-x-auto min-h-[260px] animate-trace-in"
                >
                  <code>{active.code}</code>
                </pre>
              </div>
            </div>

            <div className="lg:col-span-5 divide-y divide-[#DADCE0]">
              {ACCORDION_ITEMS.map((item, idx) => {
                const isActive = idx === activeIdx;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setActiveIdx(idx)}
                    className="w-full text-left py-6 pl-5 relative cursor-pointer group"
                  >
                    <span
                      className={`absolute left-0 top-6 bottom-6 w-[3px] rounded-full smooth-ease ${
                        isActive ? "bg-[#1A73E8]" : "bg-[#DADCE0] group-hover:bg-[#AECBFA]"
                      }`}
                    />
                    <h3
                      className={`font-display font-bold text-[21px] tracking-[-0.02em] smooth-ease ${
                        isActive ? "text-[#202124]" : "text-[#5F6368] group-hover:text-[#202124]"
                      }`}
                    >
                      {item.title}
                    </h3>
                    {isActive && (
                      <p className="mt-2.5 text-[15.5px] leading-[1.6] text-[#5F6368] animate-trace-in">
                        {item.body}
                      </p>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        </Reveal>
      </div>
    </section>
  );
}
