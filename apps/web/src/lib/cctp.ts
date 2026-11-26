import { encodeFunctionData, parseAbi, parseUnits } from "viem";

export const BASE_SEPOLIA_CHAIN_ID = 84532;
export const BASE_SEPOLIA_CHAIN_HEX = "0x14a34";
export const BASE_SEPOLIA_RPC = "https://sepolia.base.org";
export const SOLANA_DEVNET_RPC = "https://api.devnet.solana.com";
export const CIRCLE_IRIS_SANDBOX_URL = "https://iris-api-sandbox.circle.com";

// Official Circle CCTP V2 & Testnet USDC Contract Addresses (verified live via eth_getCode & getAccountInfo)
export const BASE_SEPOLIA_USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e" as const;
export const BASE_SEPOLIA_TOKEN_MESSENGER_V2 =
  "0x8FE6B999Dc680CcFDD5Bf7EB0974218be2542DAA" as const;
export const SOLANA_DEVNET_USDC_MINT = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU";

export const CCTP_DOMAIN_BASE = 6;
export const CCTP_DOMAIN_SOLANA = 5;
export const CCTP_FAST_FINALITY_THRESHOLD = 1000;

export const ERC20_ABI = parseAbi([
  "function approve(address spender, uint256 amount) external returns (bool)",
  "function balanceOf(address account) external view returns (uint256)",
]);

export const TOKEN_MESSENGER_V2_ABI = parseAbi([
  "function depositForBurn(uint256 amount, uint32 destinationDomain, bytes32 mintRecipient, address burnToken, bytes32 destinationCaller, uint256 maxFee, uint32 minFinalityThreshold) external returns (uint64 nonce)",
]);

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/**
 * Decodes a Solana Base58 public key into a 32-byte `0x...` hex bytes32 string
 * for Circle CCTP V2's `mintRecipient` parameter.
 */
export function solanaBase58ToBytes32(address: string): `0x${string}` {
  const bytes: number[] = [0];
  for (const ch of address) {
    const val = BASE58_ALPHABET.indexOf(ch);
    if (val < 0) {
      throw new Error(`Invalid Base58 character '${ch}' in Solana address.`);
    }
    let carry = val;
    for (let i = 0; i < bytes.length; i++) {
      carry += bytes[i] * 58;
      bytes[i] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  for (const ch of address) {
    if (ch === "1") bytes.push(0);
    else break;
  }
  bytes.reverse();
  if (bytes.length > 32) {
    throw new Error(`Decoded Solana public key exceeds 32 bytes (${bytes.length}).`);
  }
  const padded = new Uint8Array(32);
  padded.set(bytes, 32 - bytes.length);
  const hex = Array.from(padded, (b) => b.toString(16).padStart(2, "0")).join("");
  return `0x${hex}`;
}

export function buildBaseSepoliaCctpV2Transactions(params: {
  amountUsdc: number;
  solanaRecipient: string;
  fastFeeBps: number;
}) {
  const amountAtomic = parseUnits(params.amountUsdc.toFixed(6), 6);
  // Circle CCTP V2 maxFee: add small headroom above live minimumFee bps (minimum 500 units = $0.0005)
  const calculatedFee = BigInt(
    Math.max(500, Math.ceil((params.amountUsdc * 1_000_000 * Math.max(params.fastFeeBps, 1.3)) / 10_000) + 100)
  );
  // Ensure maxFee < amountAtomic so depositForBurn always succeeds even for $1 transfers
  const maxFeeAtomic = calculatedFee >= amountAtomic ? amountAtomic / BigInt(10) : calculatedFee;
  const mintRecipientBytes32 = solanaBase58ToBytes32(params.solanaRecipient);
  const zeroBytes32 = ("0x" + "00".repeat(32)) as `0x${string}`;

  const approveData = encodeFunctionData({
    abi: ERC20_ABI,
    functionName: "approve",
    args: [BASE_SEPOLIA_TOKEN_MESSENGER_V2, amountAtomic],
  });

  const burnData = encodeFunctionData({
    abi: TOKEN_MESSENGER_V2_ABI,
    functionName: "depositForBurn",
    args: [
      amountAtomic,
      CCTP_DOMAIN_SOLANA,
      mintRecipientBytes32,
      BASE_SEPOLIA_USDC,
      zeroBytes32,
      maxFeeAtomic,
      CCTP_FAST_FINALITY_THRESHOLD,
    ],
  });

  return {
    amountAtomic: amountAtomic.toString(),
    maxFeeAtomic: maxFeeAtomic.toString(),
    maxFeeUsdc: Number(maxFeeAtomic) / 1_000_000,
    mintRecipientBytes32,
    approveTx: {
      chainId: BASE_SEPOLIA_CHAIN_ID,
      to: BASE_SEPOLIA_USDC,
      data: approveData,
    },
    burnTx: {
      chainId: BASE_SEPOLIA_CHAIN_ID,
      to: BASE_SEPOLIA_TOKEN_MESSENGER_V2,
      data: burnData,
    },
  };
}
