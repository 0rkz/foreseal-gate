/**
 * @payperbyte/x402-middleware
 *
 * Drop-in x402 Trust Middleware — front any data endpoint with USDC pay-per-call,
 * an EIP-712 verify-before-act receipt (X-BYTE-Attestation), delivery telemetry,
 * and optional discovery. Generalizes the PayPerByte x402 gateway. No new
 * contracts (Phase 1).
 *
 *   import { trustMiddleware } from "@payperbyte/x402-middleware";
 *
 * The receipt this emits is verifiable by the existing PayPerByte verifiers
 * (mcp-server verify.ts, sdk verify.ts, the on-chain DataStreamLib) AND by the
 * `verifyReceipt` helper exported here — same EIP-712 "BYTE Library"
 * PayloadAttestation format, recovered signer = the attester.
 */

// The spec's public surface.
export { trustMiddleware } from "./express/index.js";
export type { TrustHandler } from "./express/index.js";

// Buyer-side verify + everything from the framework-agnostic core.
export * from "./core/index.js";
