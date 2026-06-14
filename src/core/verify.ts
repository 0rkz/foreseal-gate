/**
 * Buyer-side verify-before-act for an X-BYTE-Attestation receipt.
 *
 * This is the SAME two-leg check Phase 0 `verify()` does
 * (mcp-server/src/lib/verify.ts), specialized to the off-chain transport
 * receipt the middleware emits (no on-chain lookup needed — the receipt carries
 * its own domain + signer):
 *
 *   1. keccak256(responseBody) === receipt.payloadHash      (bytes are intact)
 *   2. recoverTypedDataAddress(...) === receipt.publisher    (a real signature)
 *
 * A buyer then asserts `recoveredSigner === <the attester they trust>`:
 *   - delivery tier   → the PPB middleware attester address (from the agent card
 *                       / discovery manifest `attester` field)
 *   - provenance tier → the provider's published key
 *
 * Shipped here so the middleware can self-verify in tests AND so a buyer can
 * `import { verifyReceipt } from "@payperbyte/x402-middleware"`. It is
 * intentionally interoperable with the existing verifiers — the recovered
 * signer is identical no matter which verifier checks it.
 */

import {
  keccak256,
  recoverTypedDataAddress,
  type Hex,
  type Address,
} from "viem";
import type { ByteAttestation } from "./types.js";
import { PAYLOAD_ATTESTATION_TYPES } from "./attestation.js";

export interface ReceiptVerdict {
  /** true iff bytes are intact AND the signature recovered to the publisher. */
  verified: boolean;
  /** keccak256 of the bytes the buyer actually received. */
  recomputedHash: Hex;
  /** Whether the recomputed hash equals the receipt's payloadHash. */
  hashMatch: boolean;
  /** The address recovered from the EIP-712 signature. Compare to the attester
   *  you trust before acting. */
  recoveredSigner?: Address;
  /** Whether the recovered signer matches the receipt's `publisher` field. */
  signerMatch: boolean;
  /** True if the receipt's deadline is in the past. */
  expired: boolean;
  reason: string;
}

function toBytes(received: Uint8Array | string): Uint8Array {
  return typeof received === "string"
    ? new TextEncoder().encode(received)
    : received;
}

/**
 * Verify a receipt against the exact bytes received. Pass the raw response body
 * (string or Uint8Array) and the parsed X-BYTE-Attestation header object.
 */
export async function verifyReceipt(
  receivedBody: Uint8Array | string,
  receipt: ByteAttestation,
): Promise<ReceiptVerdict> {
  const recomputedHash = keccak256(toBytes(receivedBody)).toLowerCase() as Hex;
  const hashMatch =
    recomputedHash === (receipt.payloadHash.toLowerCase() as Hex);

  const now = Math.floor(Date.now() / 1000);
  const expired = receipt.deadline > 0 && receipt.deadline < now;

  let recoveredSigner: Address | undefined;
  let signerMatch = false;
  try {
    recoveredSigner = await recoverTypedDataAddress({
      domain: receipt.domain as {
        name: string;
        version: string;
        chainId: number;
        verifyingContract: Hex;
      },
      types: PAYLOAD_ATTESTATION_TYPES,
      primaryType: "PayloadAttestation",
      message: {
        publisher: receipt.publisher as Hex,
        payloadHash: receipt.payloadHash as Hex,
        payloadLength: BigInt(receipt.payloadLength),
        deadline: BigInt(receipt.deadline),
      },
      signature: receipt.signature as Hex,
    });
    signerMatch =
      recoveredSigner.toLowerCase() === receipt.publisher.toLowerCase();
  } catch {
    signerMatch = false;
  }

  const verified = hashMatch && signerMatch && !expired;
  return {
    verified,
    recomputedHash,
    hashMatch,
    recoveredSigner,
    signerMatch,
    expired,
    reason: verified
      ? "bytes match the receipt hash and the signature recovered to the named signer — safe to act (now assert the signer is the attester you trust)"
      : !hashMatch
        ? "HASH MISMATCH — received bytes are NOT what was attested; do not act"
        : !signerMatch
          ? "signature did not recover to the receipt's publisher; do not act"
          : "receipt deadline has passed (expired); re-fetch before acting",
  };
}

/** Parse the X-BYTE-Attestation header value into a ByteAttestation. */
export function parseReceiptHeader(headerValue: string): ByteAttestation {
  return JSON.parse(headerValue) as ByteAttestation;
}
