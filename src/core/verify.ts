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
import { verifyPqLeg, type PqVerdict } from "./pq.js";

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

/**
 * Which question this verdict answers:
 *
 *   - "act"      (default) — "is this safe to act on RIGHT NOW?" Fails closed
 *                if the receipt is expired. This is the ONLY mode a caller
 *                gets without asking for something else — a stale receipt can
 *                never silently read as safe to act.
 *   - "archival" (opt-in)  — "did this key sign these exact bytes, ever?" A
 *                timeless provenance question for evidence already collected.
 *                Deliberately does NOT check expiry. Must be requested
 *                explicitly (`{ mode: "archival" }` or {@link verifyProvenance});
 *                it is never the default and never inferred.
 */
export type VerifyMode = "act" | "archival";

export interface VerifyOptions {
  /** "act" (default) if omitted — freshness-gated, safe-to-act-now semantics,
   *  byte-identical to 0.2.0. "archival" opts into the timeless provenance
   *  question and sets aside ONLY the expiry check; every other fail-closed
   *  check (hash, signature, domain, pinned attester) still applies. */
  mode?: VerifyMode;
  /** Hybrid post-quantum check. Passing this (as an OWN property) REQUIRES a
   *  valid ML-DSA-65 signature from the pinned key: a missing, malformed,
   *  wrong-key or bad X-BYTE-Attestation-PQ header — or an unusable
   *  `publicKey` — gives verified:false. Omit it and the verdict is the
   *  classical one, exactly as before. */
  pq?: PqVerifyOptions;
}

export interface PqVerifyOptions {
  /** The publisher's ML-DSA-65 public key you trust (raw 1,952 bytes, or
   *  base64url as published in the discovery manifest `receipt.pq.publicKey`).
   *  Never take this from the response itself. */
  publicKey: Uint8Array | string;
  /** The X-BYTE-Attestation-PQ header value as received. */
  header: string | string[] | null | undefined;
}

export interface ReceiptVerdict {
  /** What `verified` means here, given `mode`:
   *   - mode "act"      → verified ⇒ safe to act on now.
   *   - mode "archival" → verified ⇒ provenance holds (key signed these
   *     bytes), timeless — NOT a safety-to-act or freshness claim. Check
   *     `expired` separately; it can be `true` even when `verified` is `true`
   *     in this mode. */
  verified: boolean;
  /** Which question was asked. Always populated (defaults to "act") so a
   *  logged verdict is self-describing and can't be misread later as the
   *  other question's answer. */
  mode: VerifyMode;
  /** A single explicit label for what `verified` asserts — read this before
   *  treating `verified:true` as "safe to act": only "safe-to-act-now" means
   *  that. "provenance-only-timeless" means the signature checked out but
   *  freshness was NOT evaluated. */
  assertion: "safe-to-act-now" | "provenance-only-timeless" | "not-verified";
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
  /** True if the receipt's deadline is in the past. In "act" mode this alone
   *  forces `verified:false`. In "archival" mode it is surfaced but does NOT
   *  gate `verified` — read it together with `assertion` to know what an
   *  archival `verified:true` actually promises. */
  expired: boolean;
  reason: string;
  /** The PQ leg — present only when `opts.pq` was passed. When present,
   *  `verified` requires `pq.verified`. */
  pq?: PqVerdict;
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

/** Captured at module load — BEFORE any application code has had a chance to
 *  run a naive deep-merge of untrusted input over `Object.prototype`. Reading
 *  `Object.prototype.hasOwnProperty` fresh at call time (as an earlier version
 *  of this guard did) is itself poisonable through the exact same gadget the
 *  guard below defends against: a `{"__proto__":{"hasOwnProperty":true}}`
 *  payload merged through a naive deep-merge replaces the inherited method
 *  with a non-callable value, so `Object.prototype.hasOwnProperty.call(...)`
 *  throws `TypeError: ... .call is not a function` instead of running the
 *  own-property check at all. Binding the real method here, before any
 *  merge of untrusted input can run, means the guard keeps working no matter
 *  what shape a later pollution takes. */
const HAS_OWN = Object.prototype.hasOwnProperty;

/** True iff `opts` carries its OWN `mode: "archival"` property. Guards
 *  against prototype pollution: `opts?.mode` reads through the prototype
 *  chain, so a polluted `Object.prototype.mode = "archival"` (e.g. via a
 *  `{"__proto__":{"mode":"archival"}}` payload merged through a naive
 *  deep-merge) would silently flip ANY caller that passes an options object
 *  — including a plain `{}` — into archival mode, letting an expired receipt
 *  read as verified. An own-property check closes that: only an explicit,
 *  own `{ mode: "archival" }` can opt in. Uses the module-scope `HAS_OWN`
 *  (never the live `Object.prototype.hasOwnProperty`) so poisoning
 *  `hasOwnProperty` itself can't defeat the check.
 *
 *  Wrapped in its own try/catch and defaulting to `false` (→ "act" mode) on
 *  any throw: a hostile `opts` — a throwing own `mode` getter, or a Proxy
 *  with throwing `has`/`get`/`getOwnPropertyDescriptor` traps — must fail
 *  closed to the safe default, not escape uncaught. "act" is safe here
 *  because it additionally requires `!expired`, so a poisoned/hostile opts
 *  can never buy an archival pass this way either. This function is called
 *  BEFORE the try block in verifyReceipt/verifyEmbeddedAttestation, so it
 *  needs this guard of its own — the module's contract is "never throws,"
 *  full stop, and that has to hold before the main try block starts too. */
function wantsArchivalMode(opts: VerifyOptions | undefined): boolean {
  try {
    return opts != null && HAS_OWN.call(opts, "mode") && opts.mode === "archival";
  } catch {
    return false;
  }
}

/** Sentinel recomputedHash for when NO hash could be computed (a hostile
 *  receivedBody) — deliberately NOT a real 32-byte digest, so it can never be
 *  mistaken for a genuine payloadHash match. */
const NO_HASH = "0x" as Hex;

/** The PQ request read from `opts`, guarded like `mode`: only an OWN `pq`
 *  property counts (a polluted Object.prototype.pq is ignored). A hostile
 *  `opts`/`pq` that throws on read is treated as "PQ requested, key unusable"
 *  — fail closed, never a silent downgrade to classical. */
type PqRequest =
  | { requested: false }
  | { requested: true; publicKey: unknown; header: unknown };

function readPqRequest(opts: VerifyOptions | undefined): PqRequest {
  let has = false;
  try {
    has = opts != null && HAS_OWN.call(opts, "pq");
  } catch {
    return { requested: true, publicKey: undefined, header: undefined };
  }
  if (!has) return { requested: false };
  try {
    const pq = (opts as VerifyOptions).pq as unknown;
    if (pq == null || typeof pq !== "object") {
      return { requested: true, publicKey: undefined, header: undefined };
    }
    const publicKey = HAS_OWN.call(pq, "publicKey")
      ? (pq as PqVerifyOptions).publicKey
      : undefined;
    const header = HAS_OWN.call(pq, "header") ? (pq as PqVerifyOptions).header : undefined;
    return { requested: true, publicKey, header };
  } catch {
    return { requested: true, publicKey: undefined, header: undefined };
  }
}

/**
 * Verify a receipt against the exact bytes received. Pass the raw response body
 * (string or Uint8Array) and the parsed X-BYTE-Attestation header object.
 *
 * Hybrid PQ: pass `opts.pq = { publicKey, header }` to ALSO require the
 * X-BYTE-Attestation-PQ signature from the pinned ML-DSA-65 key. Then
 * `verified` = classical verified AND PQ verified.
 */
export async function verifyReceipt(
  receivedBody: Uint8Array | string,
  receipt: ByteAttestation,
  expectedAttester?: Address,
  opts?: VerifyOptions,
): Promise<ReceiptVerdict> {
  const pqReq = readPqRequest(opts);
  const classical = await verifyClassical(receivedBody, receipt, expectedAttester, opts);
  if (!pqReq.requested) return classical;

  let fields: { publisher: string; payloadHash: string; payloadLength: number | bigint; deadline: number | bigint };
  try {
    fields = {
      publisher: receipt.publisher,
      payloadHash: receipt.payloadHash,
      payloadLength: receipt.payloadLength,
      deadline: receipt.deadline,
    };
  } catch {
    fields = { publisher: "", payloadHash: "", payloadLength: -1, deadline: -1 };
  }
  const pq = await verifyPqLeg(pqReq.publicKey, pqReq.header, buildDomain(), fields);
  const verified = classical.verified && pq.verified;
  return {
    ...classical,
    verified,
    assertion: verified ? classical.assertion : "not-verified",
    reason: !classical.verified
      ? classical.reason
      : verified
        ? `${classical.reason}; hybrid: ${pq.reason}`
        : `classical receipt is valid, but the PQ check failed: ${pq.reason}`,
    pq,
  };
}

/** The classical (EIP-712 secp256k1) verdict — unchanged from 0.3.0. */
async function verifyClassical(
  receivedBody: Uint8Array | string,
  receipt: ByteAttestation,
  expectedAttester?: Address,
  opts?: VerifyOptions,
): Promise<ReceiptVerdict> {
  // Explicit-only: "archival" must be asked for by name, as an OWN property
  // of opts (never inherited — see wantsArchivalMode). Any other/omitted
  // value (including a hostile non-string, or a polluted Object.prototype)
  // falls back to "act" — the freshness-gated default — never to "archival".
  const mode: VerifyMode = wantsArchivalMode(opts) ? "archival" : "act";

  // FAIL-CLOSED on a hostile/untyped receivedBody (null, a number, an
  // already-parsed object/array, undefined, a boolean, ...) — keccak256
  // throws on anything that isn't bytes/string, and an untyped JS caller
  // passing e.g. a parsed response body must get verified=false here, not a
  // TypeError that crashes its request path (same contract as the
  // malformed-receipt branch below).
  if (!isHashableBody(receivedBody)) {
    return {
      verified: false,
      mode,
      assertion: "not-verified",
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
      mode,
      assertion: "not-verified",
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
  //
  // FAIL-CLOSED on a HOSTILE expectedAttester (a number, object, array,
  // null-prototype object, Symbol, or anything whose toLowerCase/toString
  // throws) — `expectedAttester` is an untyped third argument at runtime and
  // `.toLowerCase()` throws on all of the above. That must never escape as an
  // uncaught TypeError, and it must NOT be conflated with the omitted case:
  // hostileAttester forces attesterMatch=false (a definite mismatch), never
  // `undefined` ("no attester was pinned") — collapsing the two would quietly
  // turn a caller error into the fail-open case 0.2.0 already closed.
  let attesterMatch: boolean | undefined;
  let hostileAttester = false;
  if (expectedAttester == null) {
    attesterMatch = undefined;
  } else {
    try {
      attesterMatch =
        recoveredSigner?.toLowerCase() === expectedAttester.toLowerCase();
    } catch {
      attesterMatch = false;
      hostileAttester = true;
    }
  }

  // The ONLY thing "archival" mode sets aside is the expiry check — hash,
  // signature, domain, and pinned-attester all still gate `verified` exactly
  // as in "act" mode. This is what constraint #3 in the spec means by "fully
  // fail-closed on everything else."
  const expiryGates = mode === "act" ? !expired : true;
  const verified =
    hashMatch && signerMatch && !domainMismatch && attesterMatch === true && expiryGates;

  const assertion: ReceiptVerdict["assertion"] = !verified
    ? "not-verified"
    : mode === "archival"
      ? "provenance-only-timeless"
      : "safe-to-act-now";

  return {
    verified,
    mode,
    assertion,
    recomputedHash,
    hashMatch,
    recoveredSigner,
    signerMatch,
    attesterMatch,
    expired,
    reason: verified
      ? mode === "archival"
        ? `PROVENANCE HOLDS (archival mode): bytes match the receipt hash and the signature recovered to the expected attester under the consensus BYTE Library domain. This does NOT assert freshness or safety-to-act — expiry was deliberately not checked (expired=${expired}). This receipt cannot prove WHEN the bytes were observed (no signed timestamp exists); do not read this verdict as "safe to act now" — re-verify in the default "act" mode before acting.`
        : "bytes match the receipt hash and the signature recovered to the named signer under the consensus BYTE Library domain, and the signer is the expected attester; safe to act"
      : domainMismatch
        ? `receipt domain is not the consensus BYTE Library domain (got ${describeDomain(receipt.domain)}; expected chainId ${canonical.chainId} / ${canonical.verifyingContract}) — refusing to verify under a forked domain`
        : !hashMatch
          ? "HASH MISMATCH — received bytes are NOT what was attested; do not act"
          : !signerMatch
            ? "signature did not recover to the receipt's publisher under the consensus domain; do not act"
            : mode === "act" && expired
              ? "receipt deadline has passed (expired); re-fetch before acting"
              : hostileAttester
                ? "expectedAttester is not a usable value (comparison threw — not a valid address) — fail-closed; do not act"
                : expectedAttester == null
                  ? "bytes and signature are valid, but no expectedAttester was pinned — refusing to verify closed by default; pass the attester address you trust as the third argument to verifyReceipt() to get verified=true"
                  : `the signature recovered to the receipt's publisher under the consensus domain, but that signer is not the expected attester (${expectedAttester}) — do not act`,
  };
}

/**
 * Convenience wrapper over {@link verifyReceipt} that explicitly asks the
 * ARCHIVAL question: "did this key sign these exact bytes, ever?" — never
 * "is this safe to act on now?" Equivalent to
 * `verifyReceipt(receivedBody, receipt, expectedAttester, { mode: "archival" })`,
 * named separately so a caller who wants the timeless provenance answer
 * doesn't have to spell out the options object, and so a code review sees an
 * unambiguous function name rather than an easy-to-miss option flag.
 *
 * Still fully fail-closed on hash, signature, domain, and pinned attester —
 * ONLY the expiry check is set aside. `expired:true` and
 * `assertion:"provenance-only-timeless"` are always surfaced on a pass so the
 * result can never be misread as "safe to act."
 */
export async function verifyProvenance(
  receivedBody: Uint8Array | string,
  receipt: ByteAttestation,
  expectedAttester?: Address,
): Promise<ReceiptVerdict> {
  return verifyReceipt(receivedBody, receipt, expectedAttester, { mode: "archival" });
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
  opts?: VerifyOptions,
): Promise<ReceiptVerdict> {
  const mode: VerifyMode = wantsArchivalMode(opts) ? "archival" : "act";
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
      mode,
      assertion: "not-verified",
      recomputedHash: isHashableBody(receivedBody)
        ? (keccak256(toBytes(receivedBody)).toLowerCase() as Hex)
        : NO_HASH,
      hashMatch: false,
      signerMatch: false,
      expired: false,
      reason: "no or unparseable X-BYTE-Attestation header — fail-closed",
      ...(readPqRequest(opts).requested
        ? {
            pq: {
              verified: false,
              code: "pq_stamp_invalid" as const,
              reason: "no classical receipt to bind the PQ signature to — fail-closed",
            },
          }
        : {}),
    };
  }
  return verifyReceipt(receivedBody, receipt, expectedAttester, opts);
}

/** Options for {@link verifyHybridReceipt}. */
export interface HybridVerifyOptions {
  /** The classical attester address you trust (as for verifyReceipt). */
  expectedAttester?: Address;
  /** The ML-DSA-65 public key you trust (raw bytes or base64url). REQUIRED:
   *  omitting it is verified:false, never a classical-only pass. */
  pqPublicKey: Uint8Array | string;
  mode?: VerifyMode;
}

/**
 * Hybrid verify-before-act in one call: the X-BYTE-Attestation receipt AND the
 * X-BYTE-Attestation-PQ signature from the pinned ML-DSA-65 key must both hold.
 * NEVER throws. Missing/unusable `pqPublicKey`, a missing or bad PQ header, or
 * any classical failure → verified:false.
 */
export async function verifyHybridReceipt(
  receivedBody: Uint8Array | string,
  attestationHeader: string | string[] | null | undefined,
  pqHeader: string | string[] | null | undefined,
  options: HybridVerifyOptions,
): Promise<ReceiptVerdict> {
  let expectedAttester: Address | undefined;
  let pqPublicKey: unknown;
  let archival = false;
  try {
    if (options != null && typeof options === "object") {
      expectedAttester = HAS_OWN.call(options, "expectedAttester")
        ? options.expectedAttester
        : undefined;
      pqPublicKey = HAS_OWN.call(options, "pqPublicKey") ? options.pqPublicKey : undefined;
      archival = HAS_OWN.call(options, "mode") && options.mode === "archival";
    }
  } catch {
    pqPublicKey = undefined;
    archival = false;
  }
  const opts: VerifyOptions = {
    pq: { publicKey: pqPublicKey as Uint8Array | string, header: pqHeader },
  };
  if (archival) opts.mode = "archival";
  return verifyEmbeddedAttestation(receivedBody, attestationHeader, expectedAttester, opts);
}
