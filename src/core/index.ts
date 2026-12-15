/**
 * @foreseal/gate/core — the framework-agnostic core.
 *
 * Use this directly to build an adapter for a non-Express framework: instantiate
 * `TrustEngine`, gate it behind any x402 payment check, and call
 * `engine.fulfill()` once payment is verified. The Express adapter
 * (../express) is a thin wrapper over exactly this surface.
 */

export * from "./types.js";
export { TrustEngine } from "./engine.js";
export type { FulfillResult, NormalizedConfig } from "./engine.js";
export {
  AttestationProducer,
  buildDomain,
  DOMAIN_NAME,
  DEFAULT_CHAIN_ID,
  DEFAULT_VERIFYING_CONTRACT,
  DEFAULT_DOMAIN_VERSION,
  DEFAULT_TTL_S,
  PAYLOAD_ATTESTATION_TYPES,
} from "./attestation.js";
export { signerFromKey } from "./signer.js";
export {
  verifyReceipt,
  verifyProvenance,
  parseReceiptHeader,
  verifyEmbeddedAttestation,
  verifyHybridReceipt,
} from "./verify.js";
export type {
  ReceiptVerdict,
  VerifyMode,
  VerifyOptions,
  PqVerifyOptions,
  HybridVerifyOptions,
} from "./verify.js";
export {
  PQ_HEADER,
  PQ_ALG,
  PQ_VERSION,
  PQ_MESSAGE_PREFIX,
  ML_DSA_65_PUBLIC_KEY_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
  stampDigest,
  pqMessage,
  pqKid,
  encodePqHeader,
  parsePqHeader,
  signPqStamp,
  verifyPqLeg,
  decodePqPublicKey,
  toBase64Url,
  fromBase64Url,
} from "./pq.js";
export type { PqAttestation, PqSigner, PqVerdict, StampFields } from "./pq.js";
export type { HybridStamp } from "./attestation.js";
export { PqSignError } from "./attestation.js";
export { pqSignerFromKey } from "./pq-signer.js";
export {
  resolvePrice,
  meteredAtomic,
  usdcToAtomic,
} from "./pricing.js";
export type { ResolvedPrice } from "./pricing.js";
export {
  resolveNetwork,
  networkInfo,
  DEFAULT_FACILITATOR_URL,
  DEFAULT_USDC_DOMAIN_NAME,
  DEFAULT_USDC_DOMAIN_VERSION,
} from "./network.js";
export type { NetworkInfo } from "./network.js";
export {
  MemoryTelemetrySink,
  FanoutTelemetrySink,
  SCORE_NOTE,
} from "./telemetry.js";
export { validateAgainstSchema } from "./schema.js";
export type { SchemaResult } from "./schema.js";
export {
  buildDiscoveryExtension,
  buildManifestEntry,
} from "./discovery.js";
export type { ManifestEntry, ManifestOptions } from "./discovery.js";
