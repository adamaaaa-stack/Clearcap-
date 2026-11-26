"use client";

import React, { useState } from "react";
import { Reveal } from "./Reveal";

interface FlipCardData {
  id: string;
  eyebrow: string;
  title: string;
  backTitle: string;
  backBody: string;
  metric: string;
  bgClass: string;
  textClass: string;
  eyebrowClass: string;
  btnClass: string;
  tall?: boolean;
}

const FLIP_CARDS: FlipCardData[] = [
  {
    id: "mcp-pin",
    eyebrow: "MCP FIREWALL",
    title: "Stop silent tool rug pulls before they fire.",
    backTitle: "RFC 8785 Canonical SHA-256 Pinning",
    backBody:
      "Every approved MCP tool schema is canonicalized and hashed into a signed local lockfile. If an upstream server mutates a description or shadows a wallet tool, Rust quarantines it in under a millisecond.",
    metric: "0.3ms verification · #![forbid(unsafe_code)]",
    bgClass: "bg-[#1A73E8]",
    textClass: "text-white",
    eyebrowClass: "text-white/80",
    btnClass: "bg-white text-[#1A73E8]",
    tall: true,
  },
  {
    id: "caps",
    eyebrow: "ON-CHAIN VAULT",
    title: "Hard spending limits AI can never talk past.",
    backTitle: "Enforced in Rust & Solidity — Never Prompts",
    backBody:
      "Per-transaction ceilings, rolling 24-hour outflow caps, blue-chip swap allowlists, and sliding-window velocity circuit breakers live beneath the LLM. Even a completely brainwashed agent hits a hard wall.",
    metric: "Per-tx · 10m velocity · 24h rolling cap",
    bgClass: "bg-[#FDE293]",
    textClass: "text-[#202124]",
    eyebrowClass: "text-[#202124]/70",
    btnClass: "bg-[#202124] text-white",
  },
  {
    id: "cctp",
    eyebrow: "BASE ↔ SOLANA",
    title: "Deposit once on Base. Pay Solana with zero SOL gas.",
    backTitle: "Native Circle CCTP V2 + Pinned Recipients",
    backBody:
      "High-value transfers move native USDC via Circle CCTP V2 (Domain 6 → Domain 5) strictly to your owner-pinned Solana address. Sub-dollar API calls run over ECDSA-signed off-chain vouchers at $0.00 gas.",
    metric: "1.3 bps Circle Fast Fee · $0.00 micro-call gas",
    bgClass: "bg-[#E8F0FE]",
    textClass: "text-[#202124]",
    eyebrowClass: "text-[#1967D2]",
    btnClass: "bg-[#1A73E8] text-white",
  },
  {
    id: "passkey",
    eyebrow: "PASSKEY ESCALATION",
    title: "Zero email OTP hijacks. Hardware keys only.",
    backTitle: "WebAuthn / FIDO2 Owner Sovereignty",
    backBody:
      "Researchers showed AI agents can read owner emails to steal their own OTPs and raise limits. Clearcap rejects every text/email OTP and requires a hardware TouchID, FaceID, or YubiKey assertion.",
    metric: "Non-custodial · Instant Kill Switch",
    bgClass: "bg-[#174EA6]",
    textClass: "text-white",
    eyebrowClass: "text-white/80",
    btnClass: "bg-white text-[#174EA6]",
    tall: true,
  },
];

export function SafetyFlipGrid() {
  const [flipped, setFlipped] = useState<Record<string, boolean>>({});

  const toggle = (id: string) => {
    setFlipped((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  return (
    <section id="cards" className="py-20 md:py-28 px-6 bg-white">
      <div className="max-w-[1136px] mx-auto">
        <Reveal>
          <div className="text-center max-w-[780px] mx-auto mb-14 md:mb-16">
            <h2 className="font-display font-bold text-[#202124] text-[38px] sm:text-[48px] md:text-[60px] leading-[1.14] tracking-[-0.03em]">
              Stay{" "}
              <span className="inline-flex items-center gap-2 px-5 py-1 rounded-[48px] bg-[#E8F0FE] text-[#1967D2] align-baseline">
                safe
              </span>{" "}
              while
              <br />
              your agents move money
            </h2>
          </div>
        </Reveal>

        {/* Chrome-Signature Staggered 2-Column Color-Blocked Masonry Flip Grid */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-8 items-start">
          {FLIP_CARDS.map((card, i) => {
            const isFlipped = Boolean(flipped[card.id]);
            return (
              <Reveal key={card.id} delayMs={i * 75}>
                <div
                  onClick={() => toggle(card.id)}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      toggle(card.id);
                    }
                  }}
                  className={`group relative rounded-[24px] p-8 sm:p-10 cursor-pointer overflow-hidden transition-all duration-300 ease-out hover:-translate-y-1 chrome-shadow ${
                    card.bgClass
                  } ${card.textClass} ${
                    card.tall ? "min-h-[370px] sm:min-h-[410px]" : "min-h-[330px] sm:min-h-[360px]"
                  } flex flex-col justify-between`}
                >
                  {!isFlipped ? (
                    <div className="animate-trace-in flex flex-col justify-between h-full gap-8">
                      <div>
                        <p
                          className={`font-display text-[13px] font-semibold uppercase tracking-[0.06em] ${card.eyebrowClass}`}
                        >
                          {card.eyebrow}
                        </p>
                        <h3 className="mt-4 font-display font-bold text-[28px] sm:text-[34px] leading-[1.18] tracking-[-0.02em] max-w-[16ch]">
                          {card.title}
                        </h3>
                      </div>

                      <div className="flex items-end justify-between gap-4">
                        <p className="text-[13.5px] font-display font-medium tabular-nums opacity-85">
                          {card.metric}
                        </p>
                        <span
                          className={`w-11 h-11 rounded-full shrink-0 inline-flex items-center justify-center transition-transform duration-200 group-hover:scale-110 ${card.btnClass}`}
                          aria-label="Flip card for technical details"
                        >
                          <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.2" className="w-5 h-5">
                            <path d="M10 4.5v11M4.5 10h11" strokeLinecap="round" />
                          </svg>
                        </span>
                      </div>
                    </div>
                  ) : (
                    <div className="animate-trace-in flex flex-col justify-between h-full gap-8">
                      <div>
                        <p
                          className={`font-display text-[13px] font-semibold uppercase tracking-[0.06em] ${card.eyebrowClass}`}
                        >
                          UNDER THE HOOD
                        </p>
                        <h3 className="mt-3 font-display font-bold text-[24px] sm:text-[28px] leading-[1.22] tracking-[-0.02em]">
                          {card.backTitle}
                        </h3>
                        <p className="mt-4 text-[16px] leading-[1.6] opacity-90 max-w-[44ch]">
                          {card.backBody}
                        </p>
                      </div>

                      <div className="flex items-end justify-between gap-4">
                        <p className="text-[13px] font-display font-medium tabular-nums opacity-85">
                          {card.metric}
                        </p>
                        <span
                          className={`w-11 h-11 rounded-full shrink-0 inline-flex items-center justify-center transition-transform duration-200 group-hover:scale-110 ${card.btnClass}`}
                          aria-label="Close technical details"
                        >
                          <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.2" className="w-5 h-5">
                            <path d="M6 6l8 8M14 6l-8 8" strokeLinecap="round" />
                          </svg>
                        </span>
                      </div>
                    </div>
                  )}
                </div>
              </Reveal>
            );
          })}
        </div>
      </div>
    </section>
  );
}
