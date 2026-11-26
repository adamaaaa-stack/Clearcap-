"use client";

import React, { useState } from "react";
import { CheckIcon } from "./Icons";
import { Reveal } from "./Reveal";

const ROLES = [
  "AI / MCP Developer",
  "Crypto / DeFi Builder",
  "Trading Bot Operator",
  "Solidity / Rust Engineer",
];

export function EarlyAccessSection() {
  const [contact, setContact] = useState("");
  const [role, setRole] = useState(ROLES[0]);
  const [building, setBuilding] = useState("");
  const [currentPain, setCurrentPain] = useState("");
  const [interestedInCofounding, setInterestedInCofounding] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const res = await fetch("/api/waitlist", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          contact,
          role,
          building,
          currentPain,
          interestedInCofounding,
        }),
      });
      const data = (await res.json()) as { ok?: boolean; message?: string; error?: string };
      if (!res.ok) {
        setError(data.error ?? "Submission failed. Please check your details.");
        return;
      }
      setSuccessMessage(
        data.message ?? "You're on the Base Sepolia ↔ Solana Devnet early access list."
      );
      setContact("");
      setBuilding("");
      setCurrentPain("");
      setInterestedInCofounding(false);
    } catch {
      setError("Network error while saving your request. Please try again.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <section id="early-access" className="py-20 md:py-28 px-6 bg-[#F8F9FA]">
      <div className="max-w-[920px] mx-auto">
        <Reveal>
          <div className="rounded-[24px] bg-[#1A73E8] text-white p-8 sm:p-12 md:p-14 chrome-shadow">
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-start">
              <div className="lg:col-span-5">
                <h2 className="font-display font-bold text-[36px] sm:text-[44px] leading-[1.1] tracking-[-0.03em]">
                  Build with Clearcap.
                </h2>
                <p className="mt-4 text-[16.5px] leading-[1.6] text-white/85">
                  We&apos;re onboarding our first builders onto Base Sepolia and Solana
                  Devnet. Tell us what broke when you gave an AI agent money.
                </p>
              </div>

              <div className="lg:col-span-7">
                <div className="rounded-[20px] bg-white text-[#202124] p-6 sm:p-7">
                  {successMessage ? (
                    <div className="py-6 text-center">
                      <div className="w-11 h-11 rounded-full bg-[#CEEAD6] text-[#188038] mx-auto flex items-center justify-center mb-3">
                        <CheckIcon className="w-5 h-5" />
                      </div>
                      <h3 className="font-display font-bold text-[22px] text-[#202124]">
                        You&apos;re on the list.
                      </h3>
                      <p className="mt-2 text-[15px] text-[#5F6368] leading-[1.55]">
                        {successMessage}
                      </p>
                      <button
                        type="button"
                        onClick={() => setSuccessMessage(null)}
                        className="mt-5 text-[14px] font-display font-semibold text-[#1967D2] hover:underline cursor-pointer"
                      >
                        Submit another response
                      </button>
                    </div>
                  ) : (
                    <form onSubmit={handleSubmit} className="space-y-4">
                      <div className="flex flex-wrap gap-1.5">
                        {ROLES.map((item) => (
                          <button
                            key={item}
                            type="button"
                            onClick={() => setRole(item)}
                            className={`px-3.5 py-1.5 rounded-full text-[12.5px] font-display font-medium smooth-ease cursor-pointer ${
                              role === item
                                ? "bg-[#E8F0FE] text-[#1967D2]"
                                : "bg-[#F1F3F4] text-[#5F6368] hover:text-[#202124]"
                            }`}
                          >
                            {item}
                          </button>
                        ))}
                      </div>

                      <input
                        id="waitlist-contact"
                        type="text"
                        required
                        value={contact}
                        onChange={(e) => setContact(e.target.value)}
                        placeholder="Email, X handle, or GitHub"
                        className="w-full px-4 py-3 rounded-xl bg-[#F8F9FA] border border-[#DADCE0] text-[14.5px] text-[#202124] placeholder:text-[#80868B] focus:outline-none focus:bg-white focus:border-[#1A73E8]"
                      />

                      <input
                        id="waitlist-building"
                        type="text"
                        required
                        value={building}
                        onChange={(e) => setBuilding(e.target.value)}
                        placeholder="What is your AI agent paying for or executing?"
                        className="w-full px-4 py-3 rounded-xl bg-[#F8F9FA] border border-[#DADCE0] text-[14.5px] text-[#202124] placeholder:text-[#80868B] focus:outline-none focus:bg-white focus:border-[#1A73E8]"
                      />

                      <input
                        id="waitlist-pain"
                        type="text"
                        value={currentPain}
                        onChange={(e) => setCurrentPain(e.target.value)}
                        placeholder="Biggest annoyance with existing tools (optional)"
                        className="w-full px-4 py-3 rounded-xl bg-[#F8F9FA] border border-[#DADCE0] text-[14.5px] text-[#202124] placeholder:text-[#80868B] focus:outline-none focus:bg-white focus:border-[#1A73E8]"
                      />

                      <label className="flex items-center gap-2.5 text-[13.5px] text-[#5F6368] cursor-pointer select-none pt-1">
                        <input
                          type="checkbox"
                          checked={interestedInCofounding}
                          onChange={(e) => setInterestedInCofounding(e.target.checked)}
                          className="w-4 h-4 rounded accent-[#1A73E8]"
                        />
                        I&apos;m a Solidity or Rust engineer open to collaborating.
                      </label>

                      {error && <p className="text-[13px] font-medium text-[#D93025]">{error}</p>}

                      <button
                        type="submit"
                        disabled={submitting}
                        className="w-full py-3.5 rounded-full bg-[#1A73E8] hover:bg-[#185ABC] text-white font-display font-medium text-[15.5px] smooth-ease cursor-pointer disabled:opacity-50"
                      >
                        {submitting ? "Submitting..." : "Request testnet access"}
                      </button>
                    </form>
                  )}
                </div>
              </div>
            </div>
          </div>
        </Reveal>
      </div>
    </section>
  );
}
