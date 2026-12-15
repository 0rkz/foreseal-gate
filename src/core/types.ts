/**
 * @foreseal/gate — public + internal types.
 *
 * The provider-facing `TrustMiddlewareConfig` is the spec's contract
 * (PHASE1_X402_TRUST_MIDDLEWARE_SPEC_2026-06-14.md §Config). Everything else is
 * the internal plumbing that generalizes the gateway (x402-gateway/src).
 */

import type { Hex, Address } from "viem";

/** A node:crypto private `KeyObject`, described structurally so this package's
 *  published types do not depend on @types/node. */
export interface PqPrivateKeyObject {
  readonly type: string;
  readonly asymmetricKeyType?: string;
}

/** An ML-DSA-65 private key for the hybrid PQ stamp: a PKCS#8 PEM string or a
 *  node:crypto `KeyObject`. */
export type PqPrivateKeyInput = string | PqPrivateKeyObject;

/** EIP-712 PayloadAttestation domain — the consensus-critical "BYTE Library" one.
 *  Mirrors x402-gateway/src/lib/attestation.ts:44-49 VERBATIM so the receipt is
 *  verifiable by Phase 0 `verify()`. */
export interface AttestationDomain {
  name: string;
  version: string;
  chainId: number;
  verifyingContract: Hex;
}

/** The receipt emitted as the `X-BYTE-Attestation` header — byte-identical to the
 *  gateway's `ByteAttestation` (attestation.ts:51-59) so any existing verifier
 *  (mcp-server verify.ts, sdk verify.ts, on-chain DataStreamLib) recovers it. */
export interface ByteAttestation {
  alg: "EIP712-PayloadAttestation";
  domain: AttestationDomain;
  /** The signer's address. delivery tier = PPB attester; provenance tier = provider. */
  publisher: string;
  payloadHash: string;
  payloadLength: number;
  deadline: number;
  signature: string;
}

/**
 * A signer abstraction so providers can bring their own key for the provenance
 * tier without depending on viem's account type directly. A `viem`
 * PrivateKeyAccount satisfies this structurally (it has `.address` and
 * `.signTypedData`), so `providerSigner: privateKeyToAccount(key)` just works.
 */
export interface Signer {
  address: Address;
  signTypedData(args: {
    domain: AttestationDomain;
    types: Record<string, readonly { name: string; type: string }[]>;
    primaryType: string;
    message: Record<string, unknown>;
  }): Promise<Hex>;
}

/** Per-call price. Either a flat per-call price, or per-KB with a floor (the
 *  gateway's per-byte model: price = max(floor, ceil(bytes/1024 * perKB))). */
export type PriceConfig =
  | { perCallUsdc: string }
  | { perKBUsdc: string; floorUsdc: string };

export type AttestationTier = "delivery" | "provenance" | "off";

/** Optional Bazaar / well-known discovery declaration for a wrapped endpoint. */
export interface DiscoveryConfig {
  list: boolean;
  name: string;
  description: string;
  category: string;
}

/**
 * THE provider-facing config — the spec's `TrustMiddlewareConfig` verbatim.
 * Everything except `upstream`, `price`, and `payTo` has a sane default.
 */
export interface TrustMiddlewareConfig {
  /** The provider's real endpoint (the upstream we proxy to on payment). */
  upstream: string;
  /** Pricing — flat per-call, or per-KB with a floor. */
  price: PriceConfig;
  /** The PROVIDER's USDC receiving address (x402 "exact" settles here). */
  payTo: Hex;
  /** CAIP-2 settlement network. Default eip155:8453 (Base mainnet). Accepts the
   *  alias 'base' as well. */
  network?: "base" | "base-sepolia" | string;
  /** x402 facilitator URL. Default = CDP discoverable facilitator. */
  facilitatorUrl?: string;
  /** Facilitator auth mode. "cdp" attaches Coinbase CDP request-auth (needs
   *  @coinbase/x402 + CDP_API_KEY_* env). "" (default) = none. */
  facilitatorAuth?: "" | "cdp";
  /** Receipt tier. Default 'delivery' (PPB attester key signs exact bytes).
   *  'provenance' = the provider's own key signs (requires providerSigner).
   *  'off' = no receipt. */
  attestation?: AttestationTier;
  /** Required iff attestation === 'provenance'. The provider's signing key. */
  providerSigner?: Signer;
  /** Optional discovery declaration (Bazaar extension + well-known manifest). */
  discovery?: DiscoveryConfig;
  /** Optional JSON Schema to validate upstream responses before serving. On
   *  validation failure the call fails closed (502) and is NOT billed-as-served
   *  in telemetry — never sign/serve a payload that doesn't match the contract. */
  schema?: object;

  // ── extension points (not in the spec's minimal interface, but needed for a
  //    real package; all optional with safe defaults) ─────────────────────────

  /** The PPB delivery-tier attester key (hex private key). Defaults to the
   *  X402_MIDDLEWARE_ATTESTATION_KEY env. Required for the 'delivery' tier. */
  attestationKey?: string;
  /** Optional ML-DSA-65 private key (PKCS#8 PEM string or node:crypto
   *  KeyObject) for the hybrid post-quantum stamp: when set, each receipt also
   *  carries an `X-BYTE-Attestation-PQ` signature over the same stamp. Needs
   *  Node >= 24.15.0 (node:crypto ML-DSA and its raw-public key export). In the
   *  'delivery' tier it defaults to
   *  the PEM file named by the X402_MIDDLEWARE_ATTESTATION_PQ_KEY_FILE env.
   *  A configured key that cannot be loaded throws at construction (fail
   *  closed). Unset = classical receipts only, unchanged. */
  pqAttestationKey?: PqPrivateKeyInput;
  /** USDC token contract on the settlement chain. Defaults per known network. */
  usdcAddress?: Hex;
  /** USDC EIP-712 domain name/version (Centre USDC = "USD Coin"/"2"). */
  usdcDomainName?: string;
  usdcDomainVersion?: string;
  /** Override the attestation domain (chainId / verifyingContract / version).
   *  The `name` is consensus-critical and is ALWAYS "BYTE Library" — never set
   *  it here; it is ignored if provided. */
  attestationDomain?: Partial<Omit<AttestationDomain, "name">>;
  /** Receipt TTL in seconds (deadline = now + ttl). Default 300. */
  attestationTtlS?: number;
  /** A sink that receives one row per call (latency/status/bytes). Default: an
   *  in-memory ring buffer readable via `getScore()`. */
  telemetrySink?: TelemetrySink;
  /** Per-call upstream timeout (ms). Default 15000. */
  upstreamTimeoutMs?: number;
  /** HTTP method the proxy forwards. Default inferred: GET unless a body is
   *  present, then POST. Set explicitly to pin it. */
  method?: "GET" | "POST";
}

// ── telemetry ────────────────────────────────────────────────────────────────

export interface TelemetryRow {
  /** ISO timestamp of the call. */
  ts: string;
  /** Upstream URL hit. */
  upstream: string;
  /** Final HTTP status served to the buyer. */
  status: number;
  /** Upstream round-trip latency in ms (proxy fetch only, not the 402 dance). */
  latencyMs: number;
  /** Bytes of the served body. */
  bytes: number;
  /** True iff the upstream returned 2xx and we served data. */
  ok: boolean;
  /** Whether a receipt was attached, and which tier. */
  attested: AttestationTier;
}

export interface TelemetrySink {
  record(row: TelemetryRow): void;
}

/** A basic, NON-calibrated uptime/latency read-back (the "telemetry pipe", not a
 *  quality SLA — calibrated SLA is gated on DQI per the spec §Quality SLA). */
export interface DeliveryScore {
  calls: number;
  okCalls: number;
  /** okCalls / calls, 0..1. Honest uptime over the observed window only. */
  uptime: number;
  p50LatencyMs: number;
  p95LatencyMs: number;
  totalBytes: number;
  /** Always present so consumers never mistake this for a calibrated guarantee. */
  note: string;
}
