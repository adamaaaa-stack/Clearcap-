import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Clearcap — The AI vault built to be safe, fast, and yours.",
  description:
    "Deposit USDC once on Base. Lock unbreakable spending limits in Rust and Solidity while your AI agents execute across Base and Solana invisibly.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="scroll-smooth">
      <head>
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link
          rel="preconnect"
          href="https://fonts.gstatic.com"
          crossOrigin="anonymous"
        />
        <link
          rel="stylesheet"
          href="https://fonts.googleapis.com/css2?family=Google+Sans+Flex:opsz,wght@6..144,400..800&family=JetBrains+Mono:wght@400;500;600&family=Plus+Jakarta+Sans:wght@500;600;700;800&display=swap"
        />
      </head>
      <body className="antialiased selection:bg-[#E8F0FE] selection:text-[#1967D2]">
        {children}
      </body>
    </html>
  );
}
