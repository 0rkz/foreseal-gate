/**
 * The verify-before-act receipt — an EIP-712 PayloadAttestation over the EXACT
 * bytes served. Generalized from x402-gateway/src/lib/attestation.ts
 * (signCanonicalBytes / sendAttestedRaw), parameterized by the signer so the
 * SAME producer serves both receipt tiers:
 *
 *   - delivery tier   → signer = the PPB middleware attester key
 *                       ("PayPerByte delivered exactly these bytes at time T")
 *   - provenance tier → signer = the provider's own key
 *                       ("Provider X vouches these bytes are theirs")
 *
 * INTEROP CONTRACT (do not drift): the domain, struct, and field encoding are
 * byte-identical to the deployed format so the emitted receipt is verifiable by
 * Phase 0 `verify()` (mcp-server/src/lib/verify.ts recoverAttestationSigner,
 * sdk/typescript/src/verify.ts) and the on-chain DataStreamLib verifier.
 *
 * The "BYTE Library" domain NAME is consensus-critical — it is a hard constant
 * here and is NEVER renamed or overridden (DEPLOY_REVIEW §3 / spec non-goals).
 */

import { keccak256, type Hex } from "viem";
import type { AttestationDomain, ByteAttestation, Signer } from "./types.js";
import { signPqStamp, type PqAttestation, type PqSigner } from "./pq.js";

// ── domain (BYTE Library PayloadAttestation) — VERBATIM from the gateway ──────
/** Consensus-critical — NEVER rename or override. */
export const DOMAIN_NAME = "BYTE Library" as const;
/** Canonical r2 defaults; the attestation domain stays anchored on chainId
 *  421614 / the r2 DataStreamLib verifyingContract regardless of where payment
 *  settles (settlement rail and attestation domain are decoupled — see the
 *  gateway's networkInfo note). */
export const DEFAULT_DOMAIN_VERSION = "1";
export const DEFAULT_CHAIN_ID = 421614;
export const DEFAULT_VERIFYING_CONTRACT =
  "0x44729bB148F46d8Db509E47b0453edc271e06e95" as Hex;
export const DEFAULT_TTL_S = 300;

/** The EIP-712 struct — identical across contract, gateway, MCP, SDK. */
export const PAYLOAD_ATTESTATION_TYPES = {
  PayloadAttestation: [
    { name: "publisher", type: "address" },
    { name: "payloadHash", type: "bytes32" },
    { name: "payloadLength", type: "uint256" },
    { name: "deadline", type: "uint256" },
  ],
} as const;

export interface AttestationProducerConfig {
  signer: Signer;
  domain?: Partial<Omit<AttestationDomain, "name">>;
  ttlS?: number;
  /** Optional ML-DSA-65 signer for the hybrid PQ stamp (see ./pq.ts). When set,
   *  every stamp ALSO carries an X-BYTE-Attestation-PQ signature over the same
   *  EIP-712 digest. When absent, stamps are byte-identical to before. */
  pqSigner?: PqSigner;
}

/** A configured PQ signer failed at request time. The engine maps it to a 503
 *  with no receipt (never a classical-only downgrade, never the internal error
 *  text on the wire). */
export class PqSignError extends Error {
  constructor(cause: unknown) {
    super(`[pq] ML-DSA-65 signing failed: ${cause instanceof Error ? cause.message : String(cause)}`);
    this.name = "PqSignError";
  }
}

/** A classical receipt plus, when a PQ signer is configured, its PQ stamp. */
export interface HybridStamp {
  receipt: ByteAttestation;
  pq: PqAttestation | null;
}

/**
 * Builds the full attestation domain. The `name` is forced to "BYTE Library"
 * even if a caller tries to override it — flipping it forks the consensus
 * domain and breaks every existing verifier.
 */
export function buildDomain(
  override?: Partial<Omit<AttestationDomain, "name">>,
): AttestationDomain {
  return {
    name: DOMAIN_NAME,
    version: override?.version ?? DEFAULT_DOMAIN_VERSION,
    chainId: override?.chainId ?? DEFAULT_CHAIN_ID,
    verifyingContract: override?.verifyingContract ?? DEFAULT_VERIFYING_CONTRACT,
  };
}

/**
 * Sign an EIP-712 PayloadAttestation over `bodyBytes` (the exact response body).
 * Returns the `ByteAttestation` to serialize into the X-BYTE-Attestation header.
 *
 * `publisher` is the signer's own address — that is what a buyer recovers and
 * compares against (the PPB attester for delivery, the provider for provenance).
 */
export class AttestationProducer {
  private readonly signer: Signer;
  private readonly domain: AttestationDomain;
  private readonly ttlS: number;
  private readonly pqSigner: PqSigner | null;

  constructor(cfg: AttestationProducerConfig) {
    this.signer = cfg.signer;
    this.domain = buildDomain(cfg.domain);
    this.ttlS = cfg.ttlS ?? DEFAULT_TTL_S;
    this.pqSigner = cfg.pqSigner ?? null;
  }

  /** The PQ signer's kid and raw public key (for out-of-band publication), or
   *  null when no PQ signer is configured. */
  pqPublicInfo(): { kid: string; publicKey: Uint8Array } | null {
    return this.pqSigner
      ? { kid: this.pqSigner.kid, publicKey: this.pqSigner.publicKey }
      : null;
  }

  /** The address a buyer should expect to recover from this producer's receipts. */
  attesterAddress(): string {
    return this.signer.address;
  }

  getDomain(): AttestationDomain {
    return this.domain;
  }

  async signCanonicalBytes(bodyBytes: Uint8Array): Promise<ByteAttestation> {
    const payloadHash = keccak256(bodyBytes);
    const payloadLength = bodyBytes.length;
    const deadline = Math.floor(Date.now() / 1000) + this.ttlS;
    const signature = await this.signer.signTypedData({
      domain: this.domain,
      types: PAYLOAD_ATTESTATION_TYPES as unknown as Record<
        string,
        readonly { name: string; type: string }[]
      >,
      primaryType: "PayloadAttestation",
      message: {
        publisher: this.signer.address,
        payloadHash,
        payloadLength: BigInt(payloadLength),
        deadline: BigInt(deadline),
      },
    });
    return {
      alg: "EIP712-PayloadAttestation",
      domain: this.domain,
      publisher: this.signer.address,
      payloadHash,
      payloadLength,
      deadline,
      signature,
    };
  }

  /**
   * Sign the classical receipt and, if configured, the PQ stamp over the SAME
   * fields (same deadline). The PQ signature is made after the classical one
   * from the receipt it returned, so both cover identical values.
   */
  async signStamp(bodyBytes: Uint8Array): Promise<HybridStamp> {
    const receipt = await this.signCanonicalBytes(bodyBytes);
    let pq: PqAttestation | null = null;
    if (this.pqSigner) {
      try {
        pq = signPqStamp(this.pqSigner, this.domain, receipt);
      } catch (err) {
        throw new PqSignError(err);
      }
    }
    return { receipt, pq };
  }

  /** Sign a pre-serialized string body WITHOUT re-serializing — so the buyer's
   *  keccak256(responseBody) matches payloadHash even for upstreams whose bytes
   *  carry their own embedded attestation or >2^53 integers (gateway
   *  sendAttestedRaw rationale). */
  async signBody(body: string): Promise<ByteAttestation> {
    return this.signCanonicalBytes(new TextEncoder().encode(body));
  }
}
