/**
 * TrustEngine — the framework-agnostic core of the x402 Trust Middleware.
 *
 * It owns everything that is NOT Express-specific:
 *   - config normalization + the x402 `accepts` array (generalizes the gateway's
 *     buildAccepts: explicit AssetAmount, never the dollar-string registry path)
 *   - the receipt producer (delivery tier = PPB key; provenance tier = provider)
 *   - the upstream proxy fetch (the bytes the buyer pays for)
 *   - optional JSON Schema validation of the upstream response (fail-closed)
 *   - delivery telemetry recording + a basic uptime/latency score read-back
 *   - the discovery declaration (Bazaar extension input + a manifest entry)
 *
 * The framework adapter (src/express) supplies the x402 payment GATE around it
 * and calls `engine.fulfill()` once payment is verified.
 */

import type {
  AttestationTier,
  ByteAttestation,
  DeliveryScore,
  Signer,
  TelemetryRow,
  TelemetrySink,
  TrustMiddlewareConfig,
} from "./types.js";
import { AttestationProducer } from "./attestation.js";
import { signerFromKey } from "./signer.js";
import {
  resolvePrice,
  meteredAtomic,
  type ResolvedPrice,
} from "./pricing.js";
import {
  resolveNetwork,
  networkInfo,
  DEFAULT_FACILITATOR_URL,
  DEFAULT_USDC_DOMAIN_NAME,
  DEFAULT_USDC_DOMAIN_VERSION,
} from "./network.js";
import { MemoryTelemetrySink } from "./telemetry.js";
import { validateAgainstSchema } from "./schema.js";

export interface FulfillResult {
  /** The EXACT bytes to serve to the buyer — verbatim, never re-serialized and
   *  never round-tripped through a string (which would corrupt non-UTF-8
   *  payloads: protobuf/msgpack/gzip/images). keccak256(bodyBytes) === the
   *  receipt's payloadHash, so the buyer's recompute matches byte-for-byte. */
  bodyBytes: Uint8Array;
  /** Final HTTP status (200 on success; upstream status / 502 on failure). */
  status: number;
  /** The receipt to set as X-BYTE-Attestation (null if attestation === 'off'
   *  or on a non-200). */
  receipt: ByteAttestation | null;
  /** Upstream content-type to echo. */
  contentType: string;
}

export interface NormalizedConfig {
  upstream: string;
  caip2: string;
  payTo: `0x${string}`;
  facilitatorUrl: string;
  facilitatorAuth: "" | "cdp";
  usdcAddress: `0x${string}`;
  usdcDomainName: string;
  usdcDomainVersion: string;
  price: ResolvedPrice;
  tier: AttestationTier;
  method: "GET" | "POST";
  upstreamTimeoutMs: number;
  schema?: object;
  discovery?: TrustMiddlewareConfig["discovery"];
}

export class TrustEngine {
  readonly cfg: NormalizedConfig;
  private readonly producer: AttestationProducer | null;
  private readonly sink: TelemetrySink;
  private readonly memorySink: MemoryTelemetrySink | null;

  constructor(raw: TrustMiddlewareConfig) {
    const caip2 = resolveNetwork(raw.network);
    const net = networkInfo(caip2);
    const usdcAddress = (raw.usdcAddress ?? net.usdcAddress) as `0x${string}`;
    if (!usdcAddress) {
      throw new Error(
        `[x402-middleware] no USDC address for network ${caip2} — pass usdcAddress explicitly`,
      );
    }

    const tier: AttestationTier = raw.attestation ?? "delivery";
    this.cfg = {
      upstream: raw.upstream,
      caip2,
      payTo: raw.payTo,
      facilitatorUrl: raw.facilitatorUrl ?? DEFAULT_FACILITATOR_URL,
      facilitatorAuth: raw.facilitatorAuth ?? "",
      usdcAddress,
      usdcDomainName: raw.usdcDomainName ?? DEFAULT_USDC_DOMAIN_NAME,
      usdcDomainVersion: raw.usdcDomainVersion ?? DEFAULT_USDC_DOMAIN_VERSION,
      price: resolvePrice(raw.price),
      tier,
      method: raw.method ?? "GET",
      upstreamTimeoutMs: raw.upstreamTimeoutMs ?? 15_000,
      schema: raw.schema,
      discovery: raw.discovery,
    };

    this.producer = buildProducer(raw, tier);

    if (raw.telemetrySink) {
      this.sink = raw.telemetrySink;
      this.memorySink = null;
    } else {
      const mem = new MemoryTelemetrySink();
      this.sink = mem;
      this.memorySink = mem;
    }
  }

  /** The address a buyer recovers from this middleware's receipts (null if the
   *  receipt is off). delivery → PPB attester; provenance → the provider. */
  attesterAddress(): string | null {
    return this.producer ? this.producer.attesterAddress() : null;
  }

  /**
   * The x402 `accepts` array for the 402 challenge — generalizes the gateway's
   * buildAccepts. Uses the explicit AssetAmount object (NOT the "$0.001"
   * dollar-string), which bypasses the SDK default-asset registry and works on
   * any EVM chain regardless of upstream registry coverage. `extra.name/version`
   * give the facilitator the USDC EIP-712 domain fields it needs to verify the
   * EIP-3009 signature.
   */
  buildAccepts(): unknown[] {
    return [
      {
        scheme: "exact",
        network: this.cfg.caip2,
        payTo: this.cfg.payTo,
        price: {
          asset: this.cfg.usdcAddress,
          amount: this.cfg.price.challengeAtomic,
          extra: {
            name: this.cfg.usdcDomainName,
            version: this.cfg.usdcDomainVersion,
          },
        },
      },
    ];
  }

  /**
   * Proxy the upstream, validate (if a schema is set), attest the EXACT bytes,
   * record telemetry, and return the result. Called by the framework adapter
   * AFTER x402 payment has been verified. Never re-serializes the upstream body
   * (gateway sendAttestedRaw rationale) so keccak256(body) === payloadHash.
   *
   * On upstream/schema failure returns a non-200 with NO receipt — a paid buyer
   * gets an honest error, never a signed-but-wrong payload.
   */
  async fulfill(opts: {
    /** Override the upstream path/query (the buyer's request path). */
    pathAndQuery?: string;
    /** Request body to forward (for POST upstreams). */
    body?: string;
    /** Headers to forward (content-type, etc.). */
    headers?: Record<string, string>;
  }): Promise<FulfillResult> {
    const url = opts.pathAndQuery
      ? joinUrl(this.cfg.upstream, opts.pathAndQuery)
      : this.cfg.upstream;

    const started = Date.now();
    let status = 502;
    let contentType = "application/json";

    try {
      const controller = new AbortController();
      const timer = setTimeout(
        () => controller.abort(),
        this.cfg.upstreamTimeoutMs,
      );
      const upstream = await fetch(url, {
        method: this.cfg.method,
        headers: opts.headers,
        body: this.cfg.method === "POST" ? (opts.body ?? "") : undefined,
        signal: controller.signal,
      });
      clearTimeout(timer);

      // Read the EXACT bytes — never `.text()`, which UTF-8-decodes and would
      // corrupt protobuf/msgpack/gzip/image payloads before we sign+serve them.
      const bodyBytes = new Uint8Array(await upstream.arrayBuffer());
      contentType = upstream.headers.get("content-type") ?? "application/json";

      if (!upstream.ok) {
        status = upstream.status;
        return this.finish(started, status, bodyBytes, contentType, false, null);
      }

      // Schema gate — fail closed, never sign/serve a non-conforming payload.
      // Decode to a string ONLY for the JSON-schema check; the bytes we sign and
      // serve stay the raw upstream bytes.
      if (this.cfg.schema) {
        const text = new TextDecoder().decode(bodyBytes);
        const v = validateAgainstSchema(text, this.cfg.schema);
        if (!v.valid) {
          status = 502;
          const errBody = encodeJson({
            error: "upstream_schema_violation",
            detail: v.errors,
          });
          return this.finish(started, status, errBody, "application/json", false, null);
        }
      }

      status = 200;
      const receipt = this.producer
        ? await this.producer.signCanonicalBytes(bodyBytes)
        : null;
      return this.finish(started, status, bodyBytes, contentType, true, receipt);
    } catch (err) {
      status = 502;
      const detail = err instanceof Error ? err.message : String(err);
      const errBody = encodeJson({ error: "upstream_unreachable", detail });
      return this.finish(started, status, errBody, "application/json", false, null);
    }
  }

  private finish(
    started: number,
    status: number,
    bodyBytes: Uint8Array,
    contentType: string,
    ok: boolean,
    receipt: ByteAttestation | null,
  ): FulfillResult {
    const row: TelemetryRow = {
      ts: new Date().toISOString(),
      upstream: this.cfg.upstream,
      status,
      latencyMs: Date.now() - started,
      bytes: bodyBytes.length,
      ok,
      attested: receipt ? this.cfg.tier : "off",
    };
    this.sink.record(row);
    return { bodyBytes, status, receipt, contentType };
  }

  /** Off-rail metered price for a delivered payload (per-byte model). For the
   *  platform-fee/reconciliation path; NOT the 402 challenge amount. */
  meteredAtomic(bytes: number): string {
    return meteredAtomic(this.cfg.price, bytes);
  }

  /** Basic uptime/latency read-back. Only available with the default in-memory
   *  sink; returns null if a custom sink was supplied (read your own store). */
  getScore(): DeliveryScore | null {
    return this.memorySink ? this.memorySink.score() : null;
  }
}

function buildProducer(
  raw: TrustMiddlewareConfig,
  tier: AttestationTier,
): AttestationProducer | null {
  if (tier === "off") return null;

  let signer: Signer;
  if (tier === "provenance") {
    if (!raw.providerSigner) {
      throw new Error(
        "[x402-middleware] attestation='provenance' requires providerSigner (the provider's own signing key)",
      );
    }
    signer = raw.providerSigner;
  } else {
    // delivery tier: PPB attester key
    const key = raw.attestationKey ?? process.env.X402_MIDDLEWARE_ATTESTATION_KEY;
    if (!key) {
      throw new Error(
        "[x402-middleware] attestation='delivery' requires attestationKey or the " +
          "X402_MIDDLEWARE_ATTESTATION_KEY env (the PayPerByte attester key)",
      );
    }
    signer = signerFromKey(key);
  }

  return new AttestationProducer({
    signer,
    domain: raw.attestationDomain,
    ttlS: raw.attestationTtlS,
  });
}

function joinUrl(base: string, pathAndQuery: string): string {
  const b = base.replace(/\/$/, "");
  const p = pathAndQuery.startsWith("/") ? pathAndQuery : `/${pathAndQuery}`;
  return `${b}${p}`;
}

/** Serialize an error/JSON object to UTF-8 bytes for the (binary-uniform) body path. */
function encodeJson(value: unknown): Uint8Array {
  return new TextEncoder().encode(JSON.stringify(value));
}
