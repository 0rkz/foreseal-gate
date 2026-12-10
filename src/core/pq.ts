/**
 * Hybrid post-quantum stamp: an ML-DSA-65 (FIPS 204) signature that rides NEXT
 * TO the classical EIP-712 receipt, over the same stamp.
 *
 * WHAT IS SIGNED. The PQ key signs
 *
 *     M = "BYTE-Attestation-PQ/v1" ‖ 0x00 ‖ D
 *
 * where D is the 32-byte EIP-712 digest of EXACTLY the PayloadAttestation the
 * secp256k1 key signs (same publisher, payloadHash, payloadLength, deadline,
 * under the fixed "BYTE Library" domain). Pure ML-DSA-65, empty context. The
 * prefix keeps the PQ signature from being replayed as anything else.
 *
 * WIRE. A separate header, so the classical `X-BYTE-Attestation` stays
 * byte-identical for every existing verifier:
 *
 *     X-BYTE-Attestation-PQ: {"v":1,"alg":"ML-DSA-65","kid":"…","sig":"<base64url>"}
 *
 * The 1,952-byte public key is NEVER sent per response: it is published out of
 * band (discovery manifest) and pinned by the verifier. `kid` lets a verifier
 * check the header was made by the key it pinned.
 *
 * FAIL-CLOSED. Nothing on the wire can mark a stamp "PQ-signed" in a way an
 * attacker cannot strip (the wire `alg` is unsigned), so the trigger is the
 * VERIFIER's own pin: a verifier that pins a PQ public key requires a valid PQ
 * signature, and anything else is verified=false.
 *
 * LIBRARIES. Signing uses node:crypto (OpenSSL): ML-DSA from Node 24.6.0, and
 * the raw-public key export the signer needs from 24.15.0. Verifying uses
 * @noble/post-quantum (an optional peer dependency,
 * loaded only when a PQ key is pinned), so verify-only buyers do not need
 * Node 24. @noble/post-quantum has no independent audit yet; that is one
 * reason this is a hybrid and never a replacement for the classical signature.
 */

import { hashTypedData, sha256, type Hex } from "viem";
import type { AttestationDomain } from "./types.js";
import { PAYLOAD_ATTESTATION_TYPES } from "./attestation.js";

/** The header that carries the PQ signature. */
export const PQ_HEADER = "X-BYTE-Attestation-PQ" as const;
/** The only PQ algorithm this version signs or accepts. */
export const PQ_ALG = "ML-DSA-65" as const;
/** Header format version. */
export const PQ_VERSION = 1 as const;
/** Domain-separation prefix for the signed message. */
export const PQ_MESSAGE_PREFIX = "BYTE-Attestation-PQ/v1" as const;
/** FIPS 204 Table 2 sizes for ML-DSA-65, in bytes. */
export const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;
export const ML_DSA_65_SIGNATURE_BYTES = 3309;
/** Length of the base64url key id. */
const KID_CHARS = 22;

/** The parsed `X-BYTE-Attestation-PQ` header. */
export interface PqAttestation {
  v: typeof PQ_VERSION;
  alg: typeof PQ_ALG;
  /** base64url(sha256(raw public key)), first 22 chars. */
  kid: string;
  /** base64url (no padding) of the 3,309-byte ML-DSA-65 signature. */
  sig: string;
}

/** The stamp fields both signatures cover. */
export interface StampFields {
  publisher: string;
  payloadHash: string;
  payloadLength: number | bigint;
  deadline: number | bigint;
}

// ── base64url (no padding), portable: no Buffer ───────────────────────────────

const B64URL_RE = /^[A-Za-z0-9_-]*$/;
const HAS_OWN = Object.prototype.hasOwnProperty;

export function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Strict decode: only the base64url alphabet, no padding. Returns null on any
 *  invalid input (never throws). */
export function fromBase64Url(s: unknown): Uint8Array | null {
  if (typeof s !== "string" || !B64URL_RE.test(s) || s.length % 4 === 1) return null;
  try {
    const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4);
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    // Reject non-canonical encodings (stray low bits in the last char).
    if (toBase64Url(out) !== s) return null;
    return out;
  } catch {
    return null;
  }
}

// ── message + key id ─────────────────────────────────────────────────────────

/** The EIP-712 digest of the PayloadAttestation — the exact 32 bytes the
 *  secp256k1 key signs. Throws on malformed fields (callers catch). */
export function stampDigest(domain: AttestationDomain, f: StampFields): Hex {
  return hashTypedData({
    domain: domain as {
      name: string;
      version: string;
      chainId: number;
      verifyingContract: Hex;
    },
    types: PAYLOAD_ATTESTATION_TYPES,
    primaryType: "PayloadAttestation",
    message: {
      publisher: f.publisher as Hex,
      payloadHash: f.payloadHash as Hex,
      payloadLength: BigInt(f.payloadLength),
      deadline: BigInt(f.deadline),
    },
  });
}

/** M = prefix ‖ 0x00 ‖ digest (32 bytes). */
export function pqMessage(digest: Hex): Uint8Array {
  const prefix = new TextEncoder().encode(PQ_MESSAGE_PREFIX);
  const hex = digest.startsWith("0x") ? digest.slice(2) : digest;
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) throw new Error("pqMessage: digest must be 32 bytes of hex");
  const d = new Uint8Array(32);
  for (let i = 0; i < 32; i++) d[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  const m = new Uint8Array(prefix.length + 1 + 32);
  m.set(prefix, 0);
  m[prefix.length] = 0;
  m.set(d, prefix.length + 1);
  return m;
}

/** kid = base64url(sha256(raw 1,952-byte public key)), first 22 chars. */
export function pqKid(publicKey: Uint8Array): string {
  return toBase64Url(sha256(publicKey, "bytes")).slice(0, KID_CHARS);
}

// ── header encode / parse ────────────────────────────────────────────────────

export function encodePqHeader(att: PqAttestation): string {
  return JSON.stringify({ v: att.v, alg: att.alg, kid: att.kid, sig: att.sig });
}

/** Parse an `X-BYTE-Attestation-PQ` value. Returns null on anything that is not
 *  exactly a v1 ML-DSA-65 header with a well-formed kid and signature. NEVER
 *  throws. `string[]` is accepted (first element) for Node's header arrays. */
export function parsePqHeader(value: unknown): PqAttestation | null {
  try {
    const raw = Array.isArray(value) ? value[0] : value;
    if (typeof raw !== "string" || raw.length === 0) return null;
    const o = JSON.parse(raw) as Record<string, unknown> | null;
    if (!o || typeof o !== "object" || Array.isArray(o)) return null;
    // Own properties only: a polluted Object.prototype must never fill a field.
    for (const k of ["v", "alg", "kid", "sig"]) if (!HAS_OWN.call(o, k)) return null;
    if (o.v !== PQ_VERSION || o.alg !== PQ_ALG) return null;
    if (typeof o.kid !== "string" || o.kid.length !== KID_CHARS || !B64URL_RE.test(o.kid)) return null;
    const sig = fromBase64Url(o.sig);
    if (!sig || sig.length !== ML_DSA_65_SIGNATURE_BYTES) return null;
    return { v: PQ_VERSION, alg: PQ_ALG, kid: o.kid, sig: o.sig as string };
  } catch {
    return null;
  }
}

// ── signing ───────────────────────────────────────────────────────────────────

/** A PQ signer: the raw public key, its kid, and a sign function over M. */
export interface PqSigner {
  kid: string;
  /** Raw 1,952-byte ML-DSA-65 public key — publish this out of band. */
  publicKey: Uint8Array;
  sign(message: Uint8Array): Uint8Array;
}

// pqSignerFromKey lives in ./pq-signer.ts (it needs node:crypto; this module
// must stay free of Node built-ins so the verify path bundles for browsers).

/** Sign a stamp: returns the PqAttestation for the header. */
export function signPqStamp(
  signer: PqSigner,
  domain: AttestationDomain,
  fields: StampFields,
): PqAttestation {
  const sig = signer.sign(pqMessage(stampDigest(domain, fields)));
  return { v: PQ_VERSION, alg: PQ_ALG, kid: signer.kid, sig: toBase64Url(sig) };
}

// ── verifying (@noble/post-quantum, optional peer) ────────────────────────────

type NobleVerify = (sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array) => boolean;
let nobleVerify: NobleVerify | null = null;
let forceLibMissing = false;

/** Load noble's ML-DSA-65 verify once. Returns null if the optional peer
 *  dependency is not installed. */
async function loadNobleVerify(): Promise<NobleVerify | null> {
  if (forceLibMissing) return null;
  if (nobleVerify) return nobleVerify;
  try {
    const mod = (await import("@noble/post-quantum/ml-dsa.js")) as {
      ml_dsa65: { verify: NobleVerify };
    };
    nobleVerify = (s, m, pk) => mod.ml_dsa65.verify(s, m, pk);
    return nobleVerify;
  } catch {
    return null;
  }
}

/** Decode a pinned public key: raw bytes or base64url. Null if not 1,952 bytes. */
export function decodePqPublicKey(pk: unknown): Uint8Array | null {
  const bytes = pk instanceof Uint8Array ? pk : fromBase64Url(pk);
  return bytes && bytes.length === ML_DSA_65_PUBLIC_KEY_BYTES ? bytes : null;
}

/** Result of the PQ leg of a hybrid verify. */
export interface PqVerdict {
  /** True iff the ML-DSA-65 signature verified under the PINNED key over this
   *  exact stamp. */
  verified: boolean;
  /** kid from the header, when it parsed. */
  kid?: string;
  /** Machine-readable outcome. */
  code:
    | "ok"
    | "pq_key_invalid"
    | "pq_missing"
    | "pq_malformed"
    | "pq_kid_mismatch"
    | "pq_stamp_invalid"
    | "pq_lib_missing"
    | "pq_bad_signature";
  reason: string;
}

/**
 * Verify the PQ leg: header present, well-formed, made by the pinned key, and
 * its signature valid over THIS stamp's digest under the consensus domain.
 * NEVER throws; every failure is verified=false with a code.
 *
 * This alone is NOT a stamp verdict: the caller must also require the classical
 * verdict (which checks keccak256(body) === payloadHash) — see verifyReceipt.
 */
export async function verifyPqLeg(
  pinnedPublicKey: unknown,
  pqHeader: unknown,
  canonicalDomain: AttestationDomain,
  fields: StampFields,
): Promise<PqVerdict> {
  try {
    return await verifyPqLegInner(pinnedPublicKey, pqHeader, canonicalDomain, fields);
  } catch {
    // A hostile input (e.g. a Proxy whose traps throw) must never escape.
    return {
      verified: false,
      code: "pq_malformed",
      reason: "the PQ inputs could not be read — fail-closed",
    };
  }
}

async function verifyPqLegInner(
  pinnedPublicKey: unknown,
  pqHeader: unknown,
  canonicalDomain: AttestationDomain,
  fields: StampFields,
): Promise<PqVerdict> {
  const pk = decodePqPublicKey(pinnedPublicKey);
  if (!pk) {
    return {
      verified: false,
      code: "pq_key_invalid",
      reason: `pinned PQ public key is not a ${ML_DSA_65_PUBLIC_KEY_BYTES}-byte ML-DSA-65 key (raw bytes or base64url) — fail-closed`,
    };
  }
  const present = Array.isArray(pqHeader) ? pqHeader[0] : pqHeader;
  if (present == null || present === "") {
    return {
      verified: false,
      code: "pq_missing",
      reason: `a PQ key is pinned but there is no ${PQ_HEADER} header — fail-closed (the PQ signature may have been stripped)`,
    };
  }
  const att = parsePqHeader(pqHeader);
  if (!att) {
    return {
      verified: false,
      code: "pq_malformed",
      reason: `${PQ_HEADER} is not a well-formed v${PQ_VERSION} ${PQ_ALG} header — fail-closed`,
    };
  }
  if (att.kid !== pqKid(pk)) {
    return {
      verified: false,
      kid: att.kid,
      code: "pq_kid_mismatch",
      reason: `${PQ_HEADER} kid ${att.kid} is not the pinned key's kid — fail-closed`,
    };
  }
  let msg: Uint8Array;
  try {
    msg = pqMessage(stampDigest(canonicalDomain, fields));
  } catch {
    return {
      verified: false,
      kid: att.kid,
      code: "pq_stamp_invalid",
      reason: "the stamp fields could not be encoded for the PQ check — fail-closed",
    };
  }
  const verify = await loadNobleVerify();
  if (!verify) {
    return {
      verified: false,
      kid: att.kid,
      code: "pq_lib_missing",
      reason:
        "a PQ key is pinned but @noble/post-quantum is not installed (optional peer dependency) — fail-closed",
    };
  }
  let ok = false;
  try {
    ok = verify(fromBase64Url(att.sig)!, msg, pk);
  } catch {
    ok = false;
  }
  return ok
    ? { verified: true, kid: att.kid, code: "ok", reason: "ML-DSA-65 signature valid under the pinned key" }
    : {
        verified: false,
        kid: att.kid,
        code: "pq_bad_signature",
        reason: "ML-DSA-65 signature did not verify under the pinned key over this stamp — do not act",
      };
}

/** Test hook: simulate the optional @noble/post-quantum peer being absent.
 *  It can only make verification FAIL (pq_lib_missing), never pass. Not
 *  exported from the package index. */
export function __forcePqLibMissingForTests(missing: boolean): void {
  forceLibMissing = missing;
}
