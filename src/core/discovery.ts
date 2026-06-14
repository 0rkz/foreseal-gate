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
          }
        : undefined,
  };
}
