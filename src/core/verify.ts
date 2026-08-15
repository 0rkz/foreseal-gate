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
 * `import { verifyReceipt } from "@foreseal/gate"`. It is
 * intentionally interoperable with the existing verifiers — the recovered
 * signer is identical no matter which verifier checks it.
 */

import {
  keccak256,
  recoverTypedDataAddress,
  type Hex,
  type Address,
} from "viem";
import type { AttestationDomain, ByteAttestation } from "./types.js";
import { PAYLOAD_ATTESTATION_TYPES, buildDomain } from "./attestation.js";

/**
 * Whether a receipt's stated domain diverges from the consensus one. A receipt
 * with NO domain is not flagged here — recovery (always under the consensus
 * domain) is the real guarantee; this check only adds a precise reason when a
 * PRESENT domain lies about chain/contract/version. The `name` is the
 * consensus-critical "BYTE Library" literal.
 */
function receiptDomainDiverges(
  domain: AttestationDomain | undefined,
  canonical: AttestationDomain,
): boolean {
  if (!domain) return false;
  return (
    domain.name !== canonical.name ||
    String(domain.version) !== String(canonical.version) ||
    Number(domain.chainId) !== Number(canonical.chainId) ||
    String(domain.verifyingContract).toLowerCase() !==
      String(canonical.verifyingContract).toLowerCase()
  );
}

function describeDomain(domain: AttestationDomain | undefined): string {
  if (!domain) return "no domain";
  return `name='${domain.name}', chainId=${domain.chainId}, verifyingContract=${domain.verifyingContract}`;
}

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
  /** When `expectedAttester` was passed to {@link verifyReceipt}: whether the
   *  recovered signer equals it. `undefined` if no expectedAttester was given. */
  attesterMatch?: boolean;
  /** True if the receipt's deadline is in the past. */
  expired: boolean;
  reason: string;
}

function toBytes(received: Uint8Array | string): Uint8Array {
  return typeof received === "string"
    ? new TextEncoder().encode(received)
    : received;
}

/** True iff `x` is something we can hash — a string or a Uint8Array. Guards
 *  the untyped-caller path: keccak256 THROWS on anything else (null, a
 *  number, a parsed JSON object, an array, a boolean, ...), and this module's
 *  contract is verified=false on bad input, never a thrown TypeError. */
function isHashableBody(x: unknown): x is Uint8Array | string {
  return typeof x === "string" || x instanceof Uint8Array;
}

/** Sentinel recomputedHash for when NO hash could be computed (a hostile
 *  receivedBody) — deliberately NOT a real 32-byte digest, so it can never be
 *  mistaken for a genuine payloadHash match. */
const NO_HASH = "0x" as Hex;

/**
 * Verify a receipt against the exact bytes received. Pass the raw response body
 * (string or Uint8Array) and the parsed X-BYTE-Attestation header object.
 */
export async function verifyReceipt(
  receivedBody: Uint8Array | string,
  receipt: ByteAttestation,
  expectedAttester?: Address,
): Promise<ReceiptVerdict> {
  // FAIL-CLOSED on a hostile/untyped receivedBody (null, a number, an
  // already-parsed object/array, undefined, a boolean, ...) — keccak256
  // throws on anything that isn't bytes/string, and an untyped JS caller
  // passing e.g. a parsed response body must get verified=false here, not a
  // TypeError that crashes its request path (same contract as the
  // malformed-receipt branch below).
  if (!isHashableBody(receivedBody)) {
    return {
      verified: false,
      recomputedHash: NO_HASH,
      hashMatch: false,
      signerMatch: false,
      expired: false,
      reason: `received body is not a string or Uint8Array (got ${typeof receivedBody}) — cannot recompute the payload hash; fail-closed`,
    };
  }

  const recomputedHash = keccak256(toBytes(receivedBody)).toLowerCase() as Hex;

  // Fail-closed on an empty / structurally-incomplete receipt — never throw on a
  // missing field. The receipt arrives over an untrusted transport; a buyer must
  // get verified=false, not a TypeError that crashes its request path.
  if (
    !receipt ||
    typeof receipt.payloadHash !== "string" ||
    typeof receipt.publisher !== "string" ||
    typeof receipt.signature !== "string" ||
    receipt.payloadLength == null ||
    receipt.deadline == null
  ) {
    return {
      verified: false,
      recomputedHash,
      hashMatch: false,
      signerMatch: false,
      expired: false,
      reason:
        "malformed or incomplete receipt (missing payloadHash/publisher/signature/payloadLength/deadline) — fail-closed",
    };
  }

  const hashMatch =
    recomputedHash === (receipt.payloadHash.toLowerCase() as Hex);

  // CONSENSUS-DOMAIN PIN. Recover under the locally-built "BYTE Library" domain,
  // NOT the wire `receipt.domain` — the wire domain is attacker-supplied, and
  // trusting it makes this buyer verifier strictly WEAKER than every deployed
  // verifier (mcp-server verify.ts, on-chain DataStreamLib) and falsifies the
  // interop claim. The consensus attestation domain is fixed at chainId 421614 /
  // the r2 DataStreamLib regardless of where payment settles; a Gate deployed
  // with an overridden attestation domain is non-interoperable by design and its
  // receipts will (correctly) not verify here. We additionally reject a receipt
  // whose PRESENT domain diverges, with a precise reason.
  const canonical = buildDomain();

  // FAIL-CLOSED on a hand-built (non-JSON) receipt whose `deadline` or
  // `domain` fields throw on read/coercion — a Symbol deadline, a
  // valueOf()-that-throws deadline, a domain with a throwing getter, etc.
  // The try is widened to cover those reads (not just recoverTypedDataAddress)
  // so ANY of them throws into this SAME catch — never an uncaught error out
  // of verifyReceipt. Not wire-reachable (JSON.parse can't produce a Symbol
  // or a getter), but the module's contract is "never throws," full stop.
  let expired = false;
  let domainMismatch = false;
  let recoveredSigner: Address | undefined;
  let signerMatch = false;
  try {
    const now = Math.floor(Date.now() / 1000);
    expired = receipt.deadline > 0 && receipt.deadline < now;
    domainMismatch = receiptDomainDiverges(receipt.domain, canonical);

    recoveredSigner = await recoverTypedDataAddress({
      domain: canonical as {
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
    // signerMatch=false alone forces verified=false below, regardless of
    // what expired/domainMismatch ended up defaulting to (false) if the
    // throw happened before they were (re)computed.
    signerMatch = false;
  }

  // FAIL-CLOSED: an omitted expectedAttester must NOT default to verified.
  // `attesterMatch` is undefined when no expectedAttester was given (no
  // comparison was made), and `verified` requires attesterMatch === true — so
  // omitting the attester yields verified:false, not a silent pass.
  const attesterMatch =
    expectedAttester == null
      ? undefined
      : recoveredSigner?.toLowerCase() === expectedAttester.toLowerCase();

  const verified =
    hashMatch && signerMatch && !expired && !domainMismatch && attesterMatch === true;
  return {
    verified,
    recomputedHash,
    hashMatch,
    recoveredSigner,
    signerMatch,
    attesterMatch,
    expired,
    reason: verified
      ? "bytes match the receipt hash and the signature recovered to the named signer under the consensus BYTE Library domain, and the signer is the expected attester; safe to act"
      : domainMismatch
        ? `receipt domain is not the consensus BYTE Library domain (got ${describeDomain(receipt.domain)}; expected chainId ${canonical.chainId} / ${canonical.verifyingContract}) — refusing to verify under a forked domain`
        : !hashMatch
          ? "HASH MISMATCH — received bytes are NOT what was attested; do not act"
          : !signerMatch
            ? "signature did not recover to the receipt's publisher under the consensus domain; do not act"
            : expired
              ? "receipt deadline has passed (expired); re-fetch before acting"
              : expectedAttester == null
                ? "bytes and signature are valid, but no expectedAttester was pinned — refusing to verify closed by default; pass the attester address you trust as the third argument to verifyReceipt() to get verified=true"
                : `the signature recovered to the receipt's publisher under the consensus domain, but that signer is not the expected attester (${expectedAttester}) — do not act`,
  };
}

/** Parse the X-BYTE-Attestation header value into a ByteAttestation, or `null`
 *  if it is absent / not valid JSON. NEVER throws — a buyer must fail closed on a
 *  malformed receipt header, not crash its request path. */
export function parseReceiptHeader(headerValue: string): ByteAttestation | null {
  try {
    return JSON.parse(headerValue) as ByteAttestation;
  } catch {
    return null;
  }
}

/**
 * Convenience wrapper over {@link parseReceiptHeader} + {@link verifyReceipt}:
 * verify the X-BYTE-Attestation header a buyer received in one call.
 *
 * FAIL-CLOSED, matching verifyReceipt's contract — NEVER throws on bad input.
 * A missing, empty, or unparseable header returns `verified:false` with a
 * clear reason rather than crashing the buyer's request path; a valid header
 * is delegated to {@link verifyReceipt} unchanged (so the same
 * hostile-receivedBody and omitted-expectedAttester fail-closed contracts
 * apply here too). `attestationHeader` also accepts `string[]` (the first
 * element is used) since Node's IncomingHttpHeaders can yield an array.
 */
export async function verifyEmbeddedAttestation(
  receivedBody: Uint8Array | string,
  attestationHeader: string | string[] | null | undefined,
  expectedAttester?: Address,
): Promise<ReceiptVerdict> {
  const headerValue = Array.isArray(attestationHeader)
    ? attestationHeader[0]
    : attestationHeader;
  const receipt = headerValue ? parseReceiptHeader(headerValue) : null;
  if (!receipt) {
    // This branch does not delegate to verifyReceipt, so it needs its own
    // hostile-receivedBody guard — a missing header AND a hostile body must
    // still fail closed rather than throw.
    return {
      verified: false,
      recomputedHash: isHashableBody(receivedBody)
        ? (keccak256(toBytes(receivedBody)).toLowerCase() as Hex)
        : NO_HASH,
      hashMatch: false,
      signerMatch: false,
      expired: false,
      reason: "no or unparseable X-BYTE-Attestation header — fail-closed",
    };
  }
  return verifyReceipt(receivedBody, receipt, expectedAttester);
}
