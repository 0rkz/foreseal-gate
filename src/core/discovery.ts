/**
 * Optional discovery — generalizes the gateway's getExtensions() + the
 * /.well-known/x402.json manifest builder.
 *
 * When `discovery.list` is true the middleware:
 *   - attaches a Bazaar discovery-extension to the paid route (so Coinbase's CDP
 *     crawler / Agentic Market validator detect the resource), and
 *   - exposes a manifest entry the adapter can serve at a well-known path so
 *     non-Coinbase indexers (x402scan, x402engine) can enumerate it.
 *
 * The wrapped endpoint surfaces under the PROVIDER's name (spec §opts into
 * discovery: "under the provider's name").
 */

import { declareDiscoveryExtension } from "@x402/extensions/bazaar";
import type { DiscoveryConfig } from "./types.js";
import { PQ_ALG, PQ_HEADER, toBase64Url } from "./pq.js";

/** Bazaar discovery-extension input for a route. Mirrors the gateway's
 *  getExtensions(): minimal output example + bodyType for POST. */
export function buildDiscoveryExtension(
  feedId: string,
  isPost: boolean,
): Record<string, unknown> {
  if (isPost) {
    return declareDiscoveryExtension({
      bodyType: "json",
      input: {},
      output: { example: { feed: feedId } },
    });
  }
  return declareDiscoveryExtension({
    output: { example: { feed: feedId } },
  });
}

export interface ManifestEntry {
  resource: string;
  method: "GET" | "POST";
  name: string;
  description: string;
  category: string;
  price: { model: string; challengeAtomic: string };
  accepts: unknown[];
  /** The receipt buyers get + the attester they should expect to recover. */
  receipt?: {
    header: "X-BYTE-Attestation";
    scheme: "EIP712-PayloadAttestation";
    tier: string;
    attester: string;
    /** Present only when a hybrid PQ key is configured. The public key is
     *  published HERE (out of band), never per response; buyers pin it. */
    pq?: {
      header: "X-BYTE-Attestation-PQ";
      alg: "ML-DSA-65";
      kid: string;
      /** base64url of the raw 1,952-byte ML-DSA-65 public key. */
      publicKey: string;
    };
  };
}

export interface ManifestOptions {
  resourceUrl: string;
  method: "GET" | "POST";
  discovery: DiscoveryConfig;
  priceModel: string;
  challengeAtomic: string;
  accepts: unknown[];
  tier: string;
  attester: string | null;
  /** The PQ stamp key (kid + raw public key), when configured. */
  pq?: { kid: string; publicKey: Uint8Array } | null;
}

/** A single-resource manifest entry, shaped like the gateway's
 *  buildX402Manifest resources[] entries. */
export function buildManifestEntry(opts: ManifestOptions): ManifestEntry {
  return {
    resource: opts.resourceUrl,
    method: opts.method,
    name: opts.discovery.name,
    description: opts.discovery.description,
    category: opts.discovery.category,
    price: { model: opts.priceModel, challengeAtomic: opts.challengeAtomic },
    accepts: opts.accepts,
    receipt:
      opts.tier !== "off" && opts.attester
        ? {
            header: "X-BYTE-Attestation",
            scheme: "EIP712-PayloadAttestation",
            tier: opts.tier,
            attester: opts.attester,
            ...(opts.pq
              ? {
                  pq: {
                    header: PQ_HEADER,
                    alg: PQ_ALG,
                    kid: opts.pq.kid,
                    publicKey: toBase64Url(opts.pq.publicKey),
                  },
                }
              : {}),
          }
        : undefined,
  };
}
