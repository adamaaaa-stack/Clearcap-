# Clearcap

**The AI vault built to be safe, fast, and yours.**

Clearcap is a non-custodial multi-chain AI agent vault and Rust MCP firewall. Deposit USDC once on Base, lock unbreakable spending limits in Rust and Solidity, and let autonomous agents execute across Base and Solana via Circle CCTP V2 and signed `HTTP 402` — without ever handing an LLM raw private keys.

## What's Inside

- **`crates/clearcap-core`** — Pure Rust (`#![forbid(unsafe_code)]`) 10-rule deterministic firewall:
  - RFC 8785 canonical JSON + SHA-256 MCP tool-schema pinning (blocks silent MCP rug pulls)
  - Session taint tracking (`TAINTED_EXTERNAL` tightens high-risk outflows automatically after reading webpages/emails)
  - Sliding-window velocity & petty-cash drip circuit breakers (`60s` / `10m` / `24h`)
  - Hardware WebAuthn/FIDO2 passkey requirement for cap increases (rejects scraped email OTPs)
  - Asset & recipient allowlist + slippage floor enforcement + atomic batch mutex
- **`crates/clearcap-wasm`** — Zero-dependency WebAssembly bridge compiling `clearcap-core` to `apps/web/public/clearcap_core.wasm`.
- **`apps/web`** — Next.js 15 interactive showcase with **100% live execution (zero canned demos)**:
  - **Live AI Red-Team Console (`/api/agent`)**: Real multi-turn tool-calling `openai/gpt-oss-120b` agent intercepted on every financial tool call by compiled Rust WASM. Toggle Clearcap OFF to watch the exact same prompt drain the vault.
  - **Live Base Sepolia ↔ Solana Devnet CCTP V2 (`/api/cross-chain`)**: Queries live Base Sepolia RPC, Solana Devnet RPC, and Circle Iris V2 Sandbox API (`TokenMessengerV2` + Base58→`bytes32` Solana `mintRecipient`), encodes real `viem` ABI calldata, and supports live browser-wallet broadcast + Iris attestation polling.
  - **Live Signed `HTTP 402` Micro-Spend (`/api/demo-x402`)**: Real `HTTP 402 Payment Required` (`x402 v2`) endpoint verifying browser WebCrypto **ECDSA-P256-SHA256** vouchers against live Coinbase `SOL/USD` spot feeds, with live SLA `500` auto-refund and tampered-voucher `403` rejection tests.

## Local Development

```bash
# 1. Run Rust firewall security test suite (11/11 tests)
cargo test --workspace

# 2. Rebuild WebAssembly binary (precompiled copy already lives in apps/web/public/)
pnpm run build:wasm

# 3. Install frontend dependencies
pnpm install

# 4. Add your free Groq API key (for the live 120B open-weight Red-Team agent)
cp apps/web/.env.example apps/web/.env.local
# Edit apps/web/.env.local and set GROQ_API_KEY=...

# 5. Start the web app
pnpm run dev
```

Open `http://localhost:3000`.

## Deploying to Vercel

1. Import this repository in Vercel and set **Root Directory** to `apps/web`.
2. Add Environment Variable `GROQ_API_KEY` (and optionally `GROQ_MODEL=openai/gpt-oss-120b`).
3. Deploy — `apps/web/public/clearcap_core.wasm` is bundled in the repo, so Vercel builds directly with Node/Next.js without needing Rust installed.

> **Testnet Preview:** Current on-chain integrations target Base Sepolia and Solana Devnet. Never send mainnet funds to testnet addresses.
