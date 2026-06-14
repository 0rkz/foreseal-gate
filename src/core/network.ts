/**
 * Network + USDC defaults. The spec's `network?: 'base' | string` accepts a
 * friendly alias OR a raw CAIP-2 id. Default is Base mainnet (eip155:8453) —
 * the real USDC x402 rail (the on-chain attestation domain stays anchored on
 * 421614 regardless; see attestation.ts).
 */

import type { Hex } from "viem";

export interface NetworkInfo {
  caip2: string;
  label: string;
  status: "mainnet" | "testnet";
  /** Canonical USDC (EIP-3009) contract for this chain. */
  usdcAddress?: Hex;
}

/** Canonical Centre USDC contracts per chain (the EIP-3009 token x402 settles). */
const NETWORKS: Record<string, NetworkInfo> = {
  "eip155:8453": {
    caip2: "eip155:8453",
    label: "Base",
    status: "mainnet",
    usdcAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  },
  "eip155:84532": {
    caip2: "eip155:84532",
    label: "Base Sepolia (testnet)",
    status: "testnet",
    usdcAddress: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
  },
  "eip155:42161": {
    caip2: "eip155:42161",
    label: "Arbitrum One",
    status: "mainnet",
    usdcAddress: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
  },
  "eip155:421614": {
    caip2: "eip155:421614",
    label: "Arbitrum Sepolia (testnet)",
    status: "testnet",
  },
};

const ALIASES: Record<string, string> = {
  base: "eip155:8453",
  "base-sepolia": "eip155:84532",
  "arbitrum": "eip155:42161",
  "arbitrum-sepolia": "eip155:421614",
};

/** Resolve a friendly alias or raw CAIP-2 id to a CAIP-2 id. */
export function resolveNetwork(network?: string): string {
  if (!network) return "eip155:8453";
  return ALIASES[network] ?? network;
}

/** Network info for a CAIP-2 id (never overclaims mainnet for unknown ids). */
export function networkInfo(caip2: string): NetworkInfo {
  return (
    NETWORKS[caip2] ?? {
      caip2,
      label: caip2,
      status: "testnet",
    }
  );
}

/** Default facilitator — CDP discoverable facilitator (real USDC rail). */
export const DEFAULT_FACILITATOR_URL = "https://x402.org/facilitator";

/** Centre USDC EIP-712 domain — what the facilitator needs to verify the
 *  EIP-3009 transferWithAuthorization signature. */
export const DEFAULT_USDC_DOMAIN_NAME = "USD Coin";
export const DEFAULT_USDC_DOMAIN_VERSION = "2";
