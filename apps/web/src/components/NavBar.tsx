"use client";

import React, { useEffect, useRef, useState } from "react";

const JUMP_ITEMS = [
  { id: "firewall", label: "Safe" },
  { id: "cards", label: "Protected" },
  { id: "cross-chain", label: "Fast" },
  { id: "developers", label: "Yours" },
];

export function ClearcapMark({
  size = 12,
  ringColor,
}: {
  size?: number;
  ringColor?: string;
}) {
  if (ringColor) {
    const inner = Math.round(size * 0.44);
    return (
      <span
        aria-hidden="true"
        className="inline-flex items-center justify-center rounded-full transition-colors duration-500 ease-out"
        style={{ width: size, height: size, backgroundColor: ringColor }}
      >
        <span
          className="rounded-full bg-[#202124]"
          style={{ width: inner, height: inner }}
        />
      </span>
    );
  }
  return (
    <span
      aria-hidden="true"
      className="inline-block rounded-full bg-[#202124] shrink-0"
      style={{ width: size, height: size }}
    />
  );
}

export function NavBar() {
  const [headerHidden, setHeaderHidden] = useState(false);
  const [showJumpPill, setShowJumpPill] = useState(false);
  const [activeSection, setActiveSection] = useState("firewall");
  const lastYRef = useRef(0);

  useEffect(() => {
    const onScroll = () => {
      const y = window.scrollY;
      const goingDown = y > lastYRef.current && y > 120;
      setHeaderHidden(goingDown);
      setShowJumpPill(y > 420);
      lastYRef.current = y;

      const atBottom =
        window.innerHeight + y >= document.documentElement.scrollHeight - 100;
      const earlyAccessEl = document.getElementById("early-access");
      if (
        atBottom ||
        (earlyAccessEl && earlyAccessEl.getBoundingClientRect().top <= 280)
      ) {
        setActiveSection("early-access");
        return;
      }

      for (const item of [...JUMP_ITEMS].reverse()) {
        const el = document.getElementById(item.id);
        if (el && el.getBoundingClientRect().top <= 240) {
          setActiveSection(item.id);
          break;
        }
      }
    };

    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  return (
    <>
      {/* Chrome-style 64px top bar that slides away smoothly on scroll-down */}
      <header
        className={`fixed top-0 left-0 right-0 z-50 h-16 bg-white/95 backdrop-blur-md border-b border-[#DADCE0]/60 transition-transform duration-300 ease-out ${
          headerHidden ? "-translate-y-full" : "translate-y-0"
        }`}
      >
        <div className="max-w-[1280px] mx-auto h-full px-6 md:px-10 flex items-center justify-between">
          <div className="flex items-center gap-10">
            <a
              href="#"
              className="inline-flex items-center gap-2.5 text-[21px] font-display font-semibold tracking-[-0.03em] text-[#202124]"
            >
              <ClearcapMark size={11} />
              clearcap
            </a>

            <nav className="hidden md:flex items-center gap-1 text-[15px] font-display font-medium text-[#5F6368]">
              <a
                href="#firewall"
                className="px-3.5 py-2 rounded-full hover:bg-[#F1F3F4] hover:text-[#202124] smooth-ease"
              >
                Live Red-Team
              </a>
              <a
                href="#cards"
                className="px-3.5 py-2 rounded-full hover:bg-[#F1F3F4] hover:text-[#202124] smooth-ease"
              >
                Safety
              </a>
              <a
                href="#cross-chain"
                className="px-3.5 py-2 rounded-full hover:bg-[#F1F3F4] hover:text-[#202124] smooth-ease"
              >
                Cross-Chain
              </a>
              <a
                href="#developers"
                className="px-3.5 py-2 rounded-full hover:bg-[#F1F3F4] hover:text-[#202124] smooth-ease"
              >
                Developers
              </a>
            </nav>
          </div>

          <a
            href="#early-access"
            className="px-5 py-2.5 rounded-full bg-[#1A73E8] hover:bg-[#185ABC] text-white text-[14.5px] font-display font-medium smooth-ease"
          >
            Get early access
          </a>
        </div>
      </header>

      {/* Chrome-signature floating center Jump-Link Pill when scrolling down */}
      <div
        className={`fixed left-1/2 -translate-x-1/2 z-40 transition-all ease-out ${
          showJumpPill && headerHidden
            ? "top-4 opacity-100 scale-100 duration-300 pointer-events-auto"
            : "top-2 opacity-0 scale-95 duration-150 pointer-events-none"
        }`}
      >
        <div className="bg-white/95 backdrop-blur-md rounded-full p-1.5 chrome-pill-shadow border border-[#DADCE0]/70 flex items-center gap-1">
          {JUMP_ITEMS.map((item) => {
            const active = activeSection === item.id;
            return (
              <a
                key={item.id}
                href={`#${item.id}`}
                className={`px-4 py-2 rounded-full text-[13.5px] font-display font-medium smooth-ease ${
                  active
                    ? "bg-[#E8F0FE] text-[#1967D2]"
                    : "text-[#5F6368] hover:bg-[#F1F3F4] hover:text-[#202124]"
                }`}
              >
                {item.label}
              </a>
            );
          })}
          <a
            href="#early-access"
            className={`ml-1 px-4 py-2 rounded-full text-white text-[13.5px] font-display font-medium smooth-ease hidden sm:inline-block ${
              activeSection === "early-access"
                ? "bg-[#174EA6] ring-2 ring-[#1A73E8]/35"
                : "bg-[#1A73E8] hover:bg-[#185ABC]"
            }`}
          >
            Early access
          </a>
        </div>
      </div>
    </>
  );
}
