"use client";

import React, { useEffect, useState } from "react";
import { ClearcapMark } from "./NavBar";

interface MorphState {
  word: string;
  bg: string;
  ink: string;
  icon: "shield" | "bolt" | "lock";
}

const MORPH_STATES: MorphState[] = [
  { word: "safe", bg: "#E8F0FE", ink: "#1967D2", icon: "shield" },
  { word: "fast", bg: "#CEEAD6", ink: "#188038", icon: "bolt" },
  { word: "yours", bg: "#FCE8E6", ink: "#D93025", icon: "lock" },
];

function PillGlyph({ type, color }: { type: MorphState["icon"]; color: string }) {
  if (type === "shield") {
    return (
      <svg viewBox="0 0 28 28" fill="none" className="w-8 h-8 md:w-10 md:h-10 shrink-0" style={{ color }}>
        <path
          d="M14 3.5L23 7.5V14.2C23 19.8 19.1 24.3 14 26C8.9 24.3 5 19.8 5 14.2V7.5L14 3.5Z"
          stroke="currentColor"
          strokeWidth="2.4"
          strokeLinejoin="round"
        />
        <path
          d="M10.2 14.3L12.8 16.9L18 11.7"
          stroke="currentColor"
          strokeWidth="2.4"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    );
  }
  if (type === "bolt") {
    return (
      <svg viewBox="0 0 28 28" fill="none" className="w-8 h-8 md:w-10 md:h-10 shrink-0" style={{ color }}>
        <path
          d="M15.8 3.5L6.5 15.5H13.6L12.2 24.5L21.5 12.5H14.4L15.8 3.5Z"
          stroke="currentColor"
          strokeWidth="2.3"
          strokeLinejoin="round"
        />
      </svg>
    );
  }
  return (
    <svg viewBox="0 0 28 28" fill="none" className="w-8 h-8 md:w-10 md:h-10 shrink-0" style={{ color }}>
      <rect x="6" y="12.5" width="16" height="11.5" rx="3" stroke="currentColor" strokeWidth="2.4" />
      <path
        d="M9.5 12.5V9.5C9.5 7.0 11.5 5 14 5C16.5 5 18.5 7.0 18.5 9.5V12.5"
        stroke="currentColor"
        strokeWidth="2.4"
        strokeLinecap="round"
      />
    </svg>
  );
}

export function Hero() {
  const [index, setIndex] = useState(0);
  const [paused, setPaused] = useState(false);

  useEffect(() => {
    if (paused) return;
    const id = setInterval(() => {
      setIndex((i) => (i + 1) % MORPH_STATES.length);
    }, 2800);
    return () => clearInterval(id);
  }, [paused]);

  const current = MORPH_STATES[index];

  return (
    <section className="pt-28 pb-12 md:pt-36 md:pb-16 px-6 bg-white overflow-hidden">
      <div className="max-w-[1136px] mx-auto text-center flex flex-col items-center">
        {/* Centered Clearcap Dot Emblem (Morphs Halo in Sync with Pill) */}
        <div className="mb-6">
          <ClearcapMark size={52} ringColor={current.bg} />
        </div>

        {/* Monumental 72px Bold Headline + Animated Morphing Inline Pill */}
        <h1 className="font-display font-bold text-[#202124] text-[44px] sm:text-[58px] md:text-[72px] leading-[1.12] tracking-[-0.045em]">
          The AI vault
          <br />
          <span className="inline-flex flex-wrap items-center justify-center gap-x-3 gap-y-2 mt-1">
            <span>built to be</span>

            <span
              className="inline-flex items-center gap-2.5 px-6 md:px-8 py-1.5 md:py-2 rounded-[48px] transition-colors duration-500 ease-out"
              style={{ backgroundColor: current.bg, color: current.ink }}
            >
              <span key={`icon-${current.word}`} className="animate-pill-icon flex items-center">
                <PillGlyph type={current.icon} color={current.ink} />
              </span>
              <span
                key={`word-${current.word}`}
                className="inline-flex tracking-[-0.03em]"
                aria-live="polite"
              >
                {current.word.split("").map((ch, idx) => (
                  <span
                    key={`${current.word}-${idx}`}
                    className="animate-char-bounce"
                    style={{ animationDelay: `${idx * 35}ms` }}
                  >
                    {ch}
                  </span>
                ))}
              </span>
            </span>

            {/* Circular Pause/Play Button (Direct Chrome Signature Touch) */}
            <button
              type="button"
              onClick={() => setPaused((p) => !p)}
              aria-label={paused ? "Resume headline animation" : "Pause headline animation"}
              className="inline-flex items-center justify-center w-9 h-9 rounded-full bg-[#E8F0FE] hover:bg-[#D2E3FC] text-[#1967D2] smooth-ease cursor-pointer align-middle"
            >
              {paused ? (
                <svg viewBox="0 0 16 16" fill="currentColor" className="w-3.5 h-3.5 ml-0.5">
                  <path d="M4.5 3.2L12.5 8L4.5 12.8V3.2Z" />
                </svg>
              ) : (
                <svg viewBox="0 0 16 16" fill="currentColor" className="w-3.5 h-3.5">
                  <rect x="4.5" y="3.5" width="2.4" height="9" rx="0.8" />
                  <rect x="9.1" y="3.5" width="2.4" height="9" rx="0.8" />
                </svg>
              )}
            </button>
          </span>
        </h1>

        {/* Single Decisive Chrome-Blue Pill CTA */}
        <div className="mt-9 flex flex-wrap items-center justify-center gap-4">
          <a
            href="#firewall"
            className="inline-flex items-center gap-2.5 px-8 py-4.5 rounded-full bg-[#1A73E8] hover:bg-[#185ABC] active:bg-[#174EA6] text-white font-display font-medium text-[17.5px] chrome-shadow smooth-ease"
          >
            Try breaking the live AI
          </a>
        </div>

        {/* Crisp Quiet Sub-Meta (Chrome OS-Sniffer Rhythm) */}
        <p className="mt-4 text-[13px] text-[#5F6368]">
          Live 120B open-weight agent · Compiled Rust WASM firewall · Base Sepolia &amp; Solana Devnet
        </p>
        <a
          href="#cross-chain"
          className="mt-2.5 text-[14.5px] font-display font-medium text-[#1967D2] hover:underline"
        >
          Inspect live Base ↔ Solana rails
        </a>
      </div>
    </section>
  );
}
