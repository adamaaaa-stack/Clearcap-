import React from "react";
import { NavBar, ClearcapMark } from "@/components/NavBar";
import { Hero } from "@/components/Hero";
import { FirewallStage } from "@/components/FirewallStage";
import { SafetyFlipGrid } from "@/components/SafetyFlipGrid";
import { CrossChainStage } from "@/components/CrossChainStage";
import { DeveloperInstall } from "@/components/DeveloperInstall";
import { EarlyAccessSection } from "@/components/EarlyAccessSection";

export default function HomePage() {
  return (
    <div className="min-h-screen bg-white text-[#202124]">
      <NavBar />
      <main>
        <Hero />
        <FirewallStage />
        <SafetyFlipGrid />
        <CrossChainStage />
        <DeveloperInstall />
        <EarlyAccessSection />
      </main>
      <footer className="bg-[#F8F9FA] border-t border-[#DADCE0] py-10 px-6">
        <div className="max-w-[1136px] mx-auto flex flex-wrap items-center justify-between gap-4 text-[13.5px] text-[#5F6368]">
          <div className="inline-flex items-center gap-2 font-display font-semibold text-[#202124]">
            <ClearcapMark size={9} />
            clearcap
          </div>
          <p>
            Rust WASM Firewall · Base Sepolia ↔ Solana Devnet · Testnet preview (zero real funds)
          </p>
        </div>
      </footer>
    </div>
  );
}
