/**
 * @foreseal/gate/express — the drop-in Express middleware.
 *
 *   import { trustMiddleware } from "@foreseal/gate/express";
 *   app.use(express.json());
 *   app.use(trustMiddleware({
 *     upstream: "https://my-api.internal/quote",
 *     price: { perCallUsdc: "0.01" },
 *     payTo: "0xProviderUSDCAddress",
 *   }));
 *
 * It generalizes x402-gateway/src/index.ts:
 *   - buildAccepts + paymentMiddleware wiring (via the TrustEngine + the same
 *     @x402/express primitives the gateway uses)
 *   - the fail-closed-503 retry pattern VERBATIM — paid routes 503 until the
 *     facilitator is reachable; paid data is NEVER served free
 *   - on verified payment, proxies upstream and returns the bytes + the
 *     X-BYTE-Attestation receipt over the EXACT bytes
 *
 * The returned handler gates the route it is mounted on. Mount it with
 * `app.use(path, trustMiddleware(cfg))` to wrap a single upstream, or pass a
 * `routeMatch` to scope it.
 */

import type { Request, Response, NextFunction, RequestHandler } from "express";
import { paymentMiddleware, x402ResourceServer } from "@x402/express";
import { HTTPFacilitatorClient, type FacilitatorConfig } from "@x402/core/server";
import { x402Version } from "@x402/core";
import { ExactEvmScheme } from "@x402/evm/exact/server";
import { TrustEngine } from "../core/engine.js";
import { buildDiscoveryExtension, buildManifestEntry } from "../core/discovery.js";
import { PQ_HEADER, encodePqHeader } from "../core/pq.js";
import type {
  TrustMiddlewareConfig,
  DeliveryScore,
} from "../core/types.js";
import type { ManifestEntry } from "../core/discovery.js";

export interface TrustHandler extends RequestHandler {
  /** The engine backing this handler (telemetry score, attester, etc.). */
  engine: TrustEngine;
  /** Basic uptime/latency read-back (null if a custom telemetrySink was set). */
  getScore(): DeliveryScore | null;
  /** The address a buyer recovers from receipts (delivery=PPB, provenance=provider). */
  attesterAddress(): string | null;
  /** A single-resource x402 manifest entry, if discovery.list was set. */
  manifestEntry(resourceUrl: string): ManifestEntry | null;
  /** Stop the facilitator-retry loop (for graceful shutdown / tests). The route
   *  stays fail-closed (503) if it was never activated. */
  stop(): void;
}

const RETRY_DELAY_MS = 15_000;

/** The accepts-shape the engine emits (a subset of x402 PaymentRequirements). */
interface RouteAccept {
  scheme: string;
  network: string;
}

/**
 * Assert the facilitator's advertised supported-kinds cover EVERY paid route's
 * accepts. This closes the silent fail-OPEN hazard: the x402 SDK's
 * paymentMiddleware was built with `syncFacilitatorOnStart=false`, so it never
 * runs `validateRouteConfiguration()` itself. When a route's
 * `(x402Version, scheme, network)` has no matching supported kind, the SDK's
 * per-request `buildPaymentRequirements()` THROWS, the express adapter routes
 * that throw to `next(error)`, and OUR `next` callback is the fulfillment path —
 * so the throw would serve the paid upstream FREE (verified at runtime).
 *
 * By validating here, a mismatch turns into a thrown error caught by the
 * fail-closed retry loop: paid routes stay 503, and we NEVER report "active".
 *
 * `getSupportedKind` requires the EXACT (version, network, scheme) the SDK uses
 * to build requirements at request time — `x402Version` (=2) is the SDK's own
 * constant; `scheme`/`network` come from the route's accepts.
 */
function assertSupportedKinds(
  server: { getSupportedKind: (v: number, network: string, scheme: string) => unknown },
  accepts: RouteAccept[],
): void {
  const missing: string[] = [];
  for (const accept of accepts) {
    const kind = server.getSupportedKind(
      x402Version,
      accept.network,
      accept.scheme,
    );
    if (!kind) {
      missing.push(
        `expected (x402Version=${x402Version}, scheme='${accept.scheme}', network='${accept.network}') — not advertised by facilitator /supported`,
      );
    }
  }
  if (missing.length > 0) {
    throw new Error(
      `facilitator supported-kinds mismatch — paid route has no matching settlement kind: ${missing.join("; ")}`,
    );
  }
}

/** The minimal Response surface {@link onPaymentGateNext} touches — so the
 *  fail-closed guard is unit-testable against PRODUCTION code, not a copy. The
 *  Express `Response` satisfies this structurally. */
export interface GateResponse {
  headersSent: boolean;
  status(code: number): { json(body: unknown): unknown };
}

/**
 * The payment-gate `next()` callback decision, factored out so the fail-closed
 * behaviour is regression-testable directly.
 *
 * FAIL CLOSED on next(error): the x402 adapter routes a request-time throw (e.g.
 * a per-request requirement-build failure) to `next(error)`; our `next` IS the
 * fulfillment path, so an unchecked error arg would serve the paid upstream
 * FREE. Treat ANY truthy error as "payment not verified" → 503, and run the
 * fulfillment path ONLY when there is no error. (Same leak class
 * assertSupportedKinds closes at startup; this closes it per-request.)
 */
export function onPaymentGateNext(
  err: unknown,
  res: GateResponse,
  onVerified: () => void,
): void {
  if (err) {
    if (!res.headersSent) {
      res.status(503).json({
        error: "payment_unavailable",
        detail:
          "payment could not be verified for this request — failing closed.",
      });
    }
    return;
  }
  onVerified();
}

export function trustMiddleware(cfg: TrustMiddlewareConfig): TrustHandler {
  const engine = new TrustEngine(cfg);
  const isPost = engine.cfg.method === "POST";

  // The x402 RoutesConfig: one route, the route this handler gates. We match on
  // the buyer's method but ANY path under the mount point ("*") so the proxy can
  // forward sub-paths to the upstream.
  const routeKey = `${engine.cfg.method} *`;
  const routes: Record<string, unknown> = {
    [routeKey]: {
      accepts: engine.buildAccepts(),
      description: cfg.discovery?.description ?? "x402 Trust Middleware resource",
      ...(cfg.discovery?.list
        ? { extensions: buildDiscoveryExtension(cfg.discovery.name, isPost) }
        : {}),
    },
  };

  // ── fail-closed-503 retry state machine (VERBATIM from the gateway) ─────────
  // setup ran-once-at-startup would serve paid data FREE if it lost the boot
  // race against the facilitator. Instead: retry forever, and gate paid routes
  // 503 until ready. Paid data is never given away.
  let activePaymentMiddleware:
    | ((req: Request, res: Response, next: NextFunction) => void)
    | null = null;
  let stopped = false;
  let retryTimer: ReturnType<typeof setTimeout> | null = null;

  async function setupPaymentMiddleware(): Promise<boolean> {
    try {
      const facilitatorConfig: FacilitatorConfig = {
        url: engine.cfg.facilitatorUrl,
      };
      if (engine.cfg.facilitatorAuth === "cdp") {
        // Lazy import so tsc/build stay green when @coinbase/x402 is absent (the
        // gate is off by default). Before flipping: `npm i @coinbase/x402`.
        const pkg = "@coinbase/x402";
        const cdp: { facilitator?: { createAuthHeaders?: unknown }; createAuthHeaders?: unknown } =
          await import(pkg);
        const createAuthHeaders =
          cdp?.facilitator?.createAuthHeaders ?? cdp?.createAuthHeaders;
        if (typeof createAuthHeaders !== "function") {
          throw new Error(
            "facilitatorAuth='cdp' but @coinbase/x402 exposed no createAuthHeaders — " +
              "run `npm i @coinbase/x402` and verify the export.",
          );
        }
        (facilitatorConfig as { createAuthHeaders?: unknown }).createAuthHeaders =
          createAuthHeaders;
      }
      const facilitator = new HTTPFacilitatorClient(facilitatorConfig);
      const server = new x402ResourceServer(facilitator).register(
        engine.cfg.caip2 as `${string}:${string}`,
        new ExactEvmScheme(),
      );
      // Fetch supported kinds from the facilitator. Throws if unreachable —
      // caught below, reported false, retried.
      await server.initialize();

      // FAIL CLOSED on a SUCCESSFUL handshake whose supported-kinds don't match
      // the route's accepts. Without this, the SDK route-gating silently no-ops
      // and the paid upstream is served FREE (see assertSupportedKinds). Throws
      // → caught below → route stays 503, never reports "active".
      assertSupportedKinds(
        server as unknown as {
          getSupportedKind: (v: number, network: string, scheme: string) => unknown;
        },
        engine.buildAccepts() as RouteAccept[],
      );

      activePaymentMiddleware = paymentMiddleware(
        routes as Parameters<typeof paymentMiddleware>[0],
        server,
        undefined,
        undefined,
        false,
      ) as unknown as (
        req: Request,
        res: Response,
        next: NextFunction,
      ) => void;
      return true;
    } catch (e) {
      console.warn(
        `[x402-middleware] payment middleware not ready: ${e instanceof Error ? e.message : e}`,
      );
      return false;
    }
  }

  async function setupWithRetry(): Promise<void> {
    let attempt = 0;
    while (!activePaymentMiddleware && !stopped) {
      attempt += 1;
      if (await setupPaymentMiddleware()) {
        console.log(`[x402-middleware] payment middleware active (attempt ${attempt})`);
        return;
      }
      if (stopped) return;
      console.warn(
        `[x402-middleware] paid route FAILS CLOSED (503) until the facilitator is ` +
          `reachable — retrying in ${RETRY_DELAY_MS / 1000}s (attempt ${attempt})`,
      );
      // unref() so a never-reachable facilitator never keeps the process alive
      // (the route stays fail-closed; this just lets the host exit cleanly).
      await new Promise<void>((resolve) => {
        retryTimer = setTimeout(resolve, RETRY_DELAY_MS);
        if (typeof retryTimer.unref === "function") retryTimer.unref();
      });
    }
  }
  // Non-blocking — facilitator trouble must not block process startup.
  void setupWithRetry();

  // ── the request handler ─────────────────────────────────────────────────────
  // 1. payment gate: delegate to x402 when ready; 503 fail-closed when not.
  // 2. on verified payment, proxy upstream + attach the receipt.
  const baseHandler = (async (req: Request, res: Response, next: NextFunction) => {
    // HEAD payment-bypass guard. Express maps HEAD→GET at the router, so a HEAD
    // on a paid route would otherwise skip the payment gate (HEAD never equals
    // the gated method, so the line below would next() it) yet still let an
    // auto/downstream GET emit the X-BYTE-Attestation receipt + content-length
    // for FREE. 405 HEAD on the gated route — a signed receipt is NEVER produced
    // without payment. (OPTIONS / other verbs still fall through to the host app.)
    if (req.method === "HEAD") {
      if (!res.headersSent) {
        res.setHeader("Allow", engine.cfg.method);
        res.status(405).json({
          error: "method_not_allowed",
          detail:
            "HEAD is not supported on this paid route — it would leak a signed " +
            `receipt without payment. Use a paid ${engine.cfg.method}.`,
        });
      }
      return;
    }

    // Only this handler's method is paid; other methods fall through.
    if (req.method !== engine.cfg.method) return next();

    if (!activePaymentMiddleware) {
      // FAIL CLOSED — never serve paid data while the facilitator is unreachable.
      res.status(503).json({
        error: "payment_unavailable",
        detail:
          "x402 payment facilitator is not reachable yet — this paid resource is " +
          "temporarily unavailable. Retry shortly.",
      });
      return;
    }

    // Run the x402 payment gate. If payment is missing/invalid it writes the 402
    // challenge (or settlement error) and does NOT call next(). If valid, next()
    // fires (with NO error arg) and we fulfill.
    activePaymentMiddleware(req, res, (err?: unknown) =>
      onPaymentGateNext(err, res, () => {
        void fulfillAndRespond(engine, req, res).catch((e) => {
          if (!res.headersSent) {
            res.status(502).json({
              error: "fulfillment_failed",
              detail: e instanceof Error ? e.message : String(e),
            });
          }
        });
      }),
    );
  }) as RequestHandler;

  const handler = baseHandler as unknown as TrustHandler;
  handler.engine = engine;
  handler.getScore = () => engine.getScore();
  handler.attesterAddress = () => engine.attesterAddress();
  handler.stop = () => {
    stopped = true;
    if (retryTimer) clearTimeout(retryTimer);
  };
  handler.manifestEntry = (resourceUrl: string) => {
    if (!cfg.discovery?.list) return null;
    return buildManifestEntry({
      resourceUrl,
      method: engine.cfg.method,
      discovery: cfg.discovery,
      priceModel: engine.cfg.price.model,
      challengeAtomic: engine.cfg.price.challengeAtomic,
      accepts: engine.buildAccepts(),
      tier: engine.cfg.tier,
      attester: engine.attesterAddress(),
      pq: engine.pqPublicInfo(),
    });
  };

  return handler;
}

/** Proxy the upstream and write the bytes + X-BYTE-Attestation receipt. */
async function fulfillAndRespond(
  engine: TrustEngine,
  req: Request,
  res: Response,
): Promise<void> {
  // Forward the buyer's path+query so sub-paths reach the upstream. baseUrl is
  // stripped by Express when mounted at a path; req.url is the remainder.
  const pathAndQuery = req.url === "/" ? "" : req.url;

  const headers: Record<string, string> = {};
  if (engine.cfg.method === "POST") {
    headers["content-type"] = "application/json";
  }
  const body =
    engine.cfg.method === "POST" && req.body !== undefined
      ? JSON.stringify(req.body)
      : undefined;

  const result = await engine.fulfill({ pathAndQuery, body, headers });

  res.status(result.status).type(result.contentType);
  // 200-ONLY receipt gate: the X-BYTE-Attestation header rides ONLY on a 200.
  // engine.fulfill already nulls the receipt on every non-200 path; this is the
  // explicit, regression-proof restatement of that invariant at the wire — a
  // signed receipt must NEVER be attached to an error / non-200 body, even if a
  // future engine change were to return one.
  if (result.status === 200 && result.receipt) {
    res.setHeader("X-BYTE-Attestation", JSON.stringify(result.receipt));
    // Hybrid PQ stamp: only ever next to its classical receipt, on a 200.
    if (result.pqReceipt) {
      res.setHeader(PQ_HEADER, encodePqHeader(result.pqReceipt));
    }
  }
  // Serve the EXACT bytes the engine read+signed (Buffer, not a re-encoded
  // string) so the buyer's keccak256(body) matches the receipt for ANY content
  // type, not just UTF-8 JSON.
  res.send(Buffer.from(result.bodyBytes));
}

export type { TrustMiddlewareConfig } from "../core/types.js";
