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
import { AttestationProducer, PqSignError } from "./attestation.js";
import { signerFromKey } from "./signer.js";
import type { PqAttestation, PqSigner } from "./pq.js";
import { pqSignerFromKey } from "./pq-signer.js";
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
  /** The hybrid PQ stamp to set as X-BYTE-Attestation-PQ, over the same stamp
   *  as `receipt`. Null when no PQ key is configured, or whenever `receipt` is
   *  null. */
  pqReceipt: PqAttestation | null;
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
  /** Pinned upstream origin (scheme://host:port). The fulfill-time same-origin
   *  check refuses to fetch — or attest — anything off this origin. */
  private readonly upstreamOrigin: string;
  /** Pinned upstream path prefix (no trailing slash; "" = bare host). The
   *  fulfill-time check refuses any buyer path that escapes this prefix (e.g.
   *  `/../admin`), so the receipt can only ever cover the configured endpoint
   *  subtree — never an adjacent path on the same trusted host. */
  private readonly upstreamBasePath: string;

  constructor(raw: TrustMiddlewareConfig) {
    const caip2 = resolveNetwork(raw.network);
    const net = networkInfo(caip2);
    const usdcAddress = (raw.usdcAddress ?? net.usdcAddress) as `0x${string}`;
    if (!usdcAddress) {
      throw new Error(
        `[x402-middleware] no USDC address for network ${caip2} — pass usdcAddress explicitly`,
      );
    }

    // SSRF guard (1/3): require an http(s) upstream and pin its origin + path
    // prefix. Rejects file:/data:/ftp:/etc. and malformed URLs at construction
    // time, before any request can turn a misconfigured upstream into a
    // non-HTTP fetch.
    const upstreamUrl = assertHttpUpstream(raw.upstream);
    this.upstreamOrigin = upstreamUrl.origin;
    this.upstreamBasePath = upstreamUrl.pathname.replace(/\/+$/, ""); // "" = bare host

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

  /** The PQ stamp key to publish out of band (kid + raw public key), or null
   *  when receipts are off or no PQ key is configured. */
  pqPublicInfo(): { kid: string; publicKey: Uint8Array } | null {
    return this.producer ? this.producer.pqPublicInfo() : null;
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

    // SSRF guard (2/3): the resolved target MUST stay on the pinned upstream
    // origin AND under its configured path prefix. The buyer controls
    // pathAndQuery; this proves they cannot steer the server-side fetch to a
    // different host/port, NOR traverse (`/../admin`) to an adjacent path on the
    // same trusted host — so we never fetch or attest anything outside the
    // configured endpoint subtree. `new URL()` normalizes `..` BEFORE the check,
    // so traversal is resolved away then compared against the pin.
    let target: URL;
    try {
      target = new URL(url);
    } catch {
      return this.finish(
        started, 502,
        encodeJson({ error: "invalid_upstream_url", detail: url }),
        "application/json", false, null,
      );
    }
    if (target.origin !== this.upstreamOrigin) {
      return this.finish(
        started, 502,
        encodeJson({
          error: "upstream_origin_mismatch",
          detail: `refusing to fetch ${target.origin}; pinned to ${this.upstreamOrigin}`,
        }),
        "application/json", false, null,
      );
    }
    // Path-prefix pin. "" base = bare host → whole host is the configured surface
    // (allow all). Otherwise the target path must be the base or a sub-path of it.
    if (
      this.upstreamBasePath !== "" &&
      target.pathname !== this.upstreamBasePath &&
      !target.pathname.startsWith(this.upstreamBasePath + "/")
    ) {
      return this.finish(
        started, 502,
        encodeJson({
          error: "upstream_path_escape",
          detail: `refusing to fetch ${target.pathname}; pinned under ${this.upstreamBasePath}`,
        }),
        "application/json", false, null,
      );
    }

    try {
      const controller = new AbortController();
      const timer = setTimeout(
        () => controller.abort(),
        this.cfg.upstreamTimeoutMs,
      );
      const upstream = await fetch(target, {
        method: this.cfg.method,
        headers: opts.headers,
        body: this.cfg.method === "POST" ? (opts.body ?? "") : undefined,
        signal: controller.signal,
        // SSRF guard (3/3): never auto-follow redirects. A compromised or
        // input-reflecting upstream could 30x the server-side fetch into the
        // cloud-metadata endpoint or an internal host — and following it would
        // also attest bytes from an unpinned origin. Treat redirects as failure.
        redirect: "manual",
      });
      clearTimeout(timer);

      // A redirect is blocked: we never follow it and never serve/sign its body.
      // NOTE on runtimes: Node/undici with redirect:"manual" returns the RAW 3xx
      // (type:"basic", real status e.g. 302) — so the status check below is the
      // load-bearing SSRF guard here; the opaqueredirect check is browser/
      // service-worker parity only. Do NOT remove the status check. We block only
      // the Location-bearing redirect codes (301/302/303/307/308): a 304 Not
      // Modified / 300 / 305 / 306 is not a redirect pivot and falls through to
      // the non-200 path below (real status, no receipt).
      if (
        upstream.type === "opaqueredirect" ||
        REDIRECT_STATUSES.has(upstream.status)
      ) {
        return this.finish(
          started, 502,
          encodeJson({
            error: "upstream_redirect_blocked",
            detail: `upstream attempted a ${upstream.status || "redirect"}; refusing to follow (SSRF guard)`,
          }),
          "application/json", false, null,
        );
      }

      // Read the EXACT bytes — never `.text()`, which UTF-8-decodes and would
      // corrupt protobuf/msgpack/gzip/image payloads before we sign+serve them.
      const bodyBytes = new Uint8Array(await upstream.arrayBuffer());
      contentType = upstream.headers.get("content-type") ?? "application/json";

      // A receipt attests "the upstream returned EXACTLY this, with a 200".
      // Require an exact 200 — never a 2xx-non-200 (204/201/206) rewritten to a
      // signed 200. Any non-200 returns its REAL status with NO receipt, so a
      // signed 200 always means a genuine upstream 200.
      if (upstream.status !== 200) {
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
      const stamp = this.producer
        ? await this.producer.signStamp(bodyBytes)
        : null;
      return this.finish(
        started,
        status,
        bodyBytes,
        contentType,
        true,
        stamp ? stamp.receipt : null,
        stamp ? stamp.pq : null,
      );
    } catch (err) {
      if (err instanceof PqSignError) {
        // Configured PQ stamp could not be made: refuse (no receipt, no body),
        // the same posture as the gateway. The internal error stays server-side:
        // logged here (message only, no key material), never on the wire.
        console.error(
          `[foreseal-gate] FAIL CLOSED: ${err.message} — refusing to serve a paid ` +
            "response without its X-BYTE-Attestation-PQ stamp",
        );
        status = 503;
        const errBody = encodeJson({
          error: "attestation_pq_unavailable",
          detail: "the configured post-quantum signing key could not sign; no receipt was issued",
        });
        return this.finish(started, status, errBody, "application/json", false, null);
      }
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
    pqReceipt: PqAttestation | null = null,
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
    return {
      bodyBytes,
      status,
      receipt,
      // A PQ stamp never rides without its classical receipt.
      pqReceipt: receipt ? pqReceipt : null,
      contentType,
    };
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
  if (tier === "off") {
    if (raw.pqAttestationKey != null) {
      throw new Error(
        "[x402-middleware] pqAttestationKey is set but attestation is 'off': a PQ stamp only rides next to a classical receipt",
      );
    }
    return null;
  }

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
    pqSigner: buildPqSigner(raw, tier),
  });
}

/**
 * The optional hybrid-PQ signer. Explicit `pqAttestationKey` wins; in the
 * delivery tier only, the X402_MIDDLEWARE_ATTESTATION_PQ_KEY_FILE env names a
 * PKCS#8 PEM file. (The provenance tier never falls back to the env: that key
 * is the PPB attester's, not the provider's.) A configured key that cannot be
 * read or loaded THROWS here — fail closed at construction, never a silent
 * classical-only downgrade.
 */
function buildPqSigner(
  raw: TrustMiddlewareConfig,
  tier: AttestationTier,
): PqSigner | undefined {
  if (raw.pqAttestationKey != null) return pqSignerFromKey(raw.pqAttestationKey);
  if (tier !== "delivery") return undefined;
  const file = process.env.X402_MIDDLEWARE_ATTESTATION_PQ_KEY_FILE;
  if (!file) return undefined;
  let pem: string;
  try {
    // Reached at call time, never a static import: keeps this package free of
    // static Node built-in imports so its verify path bundles for browsers.
    const fs =
      typeof process.getBuiltinModule === "function"
        ? (process.getBuiltinModule("node:fs") as typeof import("node:fs") | undefined)
        : undefined;
    if (!fs) throw new Error("node:fs is not available in this runtime");
    pem = fs.readFileSync(file, "utf8");
  } catch (err) {
    throw new Error(
      `[x402-middleware] X402_MIDDLEWARE_ATTESTATION_PQ_KEY_FILE is set but unreadable (${err instanceof Error ? err.message : String(err)})`,
    );
  }
  return pqSignerFromKey(pem);
}

function joinUrl(base: string, pathAndQuery: string): string {
  const b = base.replace(/\/$/, "");
  const p = pathAndQuery.startsWith("/") ? pathAndQuery : `/${pathAndQuery}`;
  return `${b}${p}`;
}

/** Location-bearing HTTP redirect statuses under redirect:"manual". 304/300/305/
 *  306 are intentionally excluded — they are not redirect pivots. */
const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308]);

/** SSRF guard: require an http(s) upstream URL. Rejects file:/data:/ftp:/etc.
 *  and malformed URLs at construction time so a misconfigured upstream can never
 *  become a non-HTTP fetch at request time. Returns the parsed URL so the caller
 *  can pin its origin. */
function assertHttpUpstream(raw: string): URL {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new Error(
      `[x402-middleware] invalid upstream URL: ${JSON.stringify(raw)}`,
    );
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new Error(
      `[x402-middleware] upstream must be http(s), got ${u.protocol} — ${raw}`,
    );
  }
  return u;
}

/** Serialize an error/JSON object to UTF-8 bytes for the (binary-uniform) body path. */
function encodeJson(value: unknown): Uint8Array {
  return new TextEncoder().encode(JSON.stringify(value));
}
