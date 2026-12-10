/**
 * End-to-end middleware behavior against a fake upstream + fake facilitator.
 *
 * Covers the spec's acceptance criteria that are exercisable without real
 * on-chain settlement:
 *   - unpaid GET → 402 with an x402 challenge (the accepts we built)
 *   - facilitator unreachable → paid route FAILS CLOSED (503), never serves free
 *   - paid GET → proxies upstream + returns bytes + X-BYTE-Attestation receipt,
 *     and the receipt verifies (recovered signer = PPB attester)
 *   - telemetry rows recorded; uptime/latency score reads back
 *   - schema violation → fail closed (502), no receipt
 *   - discovery.list → a manifest entry is produced under the provider's name
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import express from "express";
import type { AddressInfo } from "node:net";
import { generateKeyPairSync } from "node:crypto";
import { keccak256 } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { trustMiddleware } from "../src/express/index.js";
import { verifyReceipt, parseReceiptHeader, TrustEngine } from "../src/core/index.js";

const PPB_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
const PAY_TO = "0x07B8C1D531958A3193eA527aea52A9f26bcfE91B" as const;
const NETWORK = "eip155:84532"; // base-sepolia: a known net so USDC resolves

// ── a fake upstream that returns a fixed JSON body ───────────────────────────
function startUpstream(payload: unknown): Promise<{ url: string; close: () => void }> {
  return new Promise((resolve) => {
    const srv = http.createServer((_req, res) => {
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(payload));
    });
    srv.listen(0, () => {
      const port = (srv.address() as AddressInfo).port;
      resolve({ url: `http://127.0.0.1:${port}`, close: () => srv.close() });
    });
  });
}

// ── a fake x402 facilitator: /supported + /verify(valid) + /settle ───────────
// `kinds` defaults to the MATCHED kind (x402Version 2, exact, our network). Pass
// a mismatched/empty kinds array to exercise the fail-OPEN hazard (the gate must
// then FAIL CLOSED with 503, never serve the paid upstream).
const MATCHED_KINDS = [{ x402Version: 2, scheme: "exact", network: NETWORK }];
function startFacilitator(
  kinds: unknown[] = MATCHED_KINDS,
): Promise<{ url: string; close: () => void }> {
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      res.setHeader("content-type", "application/json");
      if (req.url?.endsWith("/supported")) {
        res.end(
          JSON.stringify({
            kinds,
            extensions: [],
            signers: {},
          }),
        );
        return;
      }
      if (req.url?.endsWith("/verify")) {
        res.end(JSON.stringify({ isValid: true, payer: "0xPayer" }));
        return;
      }
      if (req.url?.endsWith("/settle")) {
        res.end(
          JSON.stringify({
            success: true,
            transaction: "0xdeadbeef",
            network: NETWORK,
            payer: "0xPayer",
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.end("{}");
    });
    srv.listen(0, () => {
      const port = (srv.address() as AddressInfo).port;
      resolve({ url: `http://127.0.0.1:${port}`, close: () => srv.close() });
    });
  });
}

// ── a fake upstream that returns RAW binary bytes (non-UTF-8) ────────────────
function startBinaryUpstream(
  bytes: Uint8Array,
): Promise<{ url: string; close: () => void }> {
  return new Promise((resolve) => {
    const srv = http.createServer((_req, res) => {
      res.setHeader("content-type", "application/octet-stream");
      res.end(Buffer.from(bytes));
    });
    srv.listen(0, () => {
      const port = (srv.address() as AddressInfo).port;
      resolve({ url: `http://127.0.0.1:${port}`, close: () => srv.close() });
    });
  });
}

// ── a fake upstream that 302-redirects (the SSRF redirect pivot) ─────────────
function startRedirectUpstream(
  location: string,
): Promise<{ url: string; close: () => void }> {
  return new Promise((resolve) => {
    const srv = http.createServer((_req, res) => {
      res.statusCode = 302;
      res.setHeader("location", location);
      res.end();
    });
    srv.listen(0, () => {
      const port = (srv.address() as AddressInfo).port;
      resolve({ url: `http://127.0.0.1:${port}`, close: () => srv.close() });
    });
  });
}

function startApp(handler: express.RequestHandler): Promise<{ url: string; close: () => void }> {
  return new Promise((resolve) => {
    const app = express();
    app.use(express.json());
    app.use("/wrapped", handler);
    const srv = app.listen(0, () => {
      const port = (srv.address() as AddressInfo).port;
      resolve({ url: `http://127.0.0.1:${port}`, close: () => srv.close() });
    });
  });
}

async function waitFor(
  pred: () => boolean | Promise<boolean>,
  ms = 6000,
): Promise<boolean> {
  const start = Date.now();
  while (Date.now() - start < ms) {
    if (await pred()) return true;
    await new Promise((r) => setTimeout(r, 25));
  }
  return await pred();
}

/** Decode the x402 v2 PAYMENT-REQUIRED challenge header (base64 JSON). */
function decodeChallenge(headerValue: string): { accepts: any[] } {
  return JSON.parse(Buffer.from(headerValue, "base64").toString("utf8"));
}

/**
 * Forge a complete x402 v2 PAYMENT-SIGNATURE for our fake facilitator. The
 * `accepted` is echoed straight from the 402 challenge's accepts[0], so the
 * server's findMatchingRequirements deep-equal matches; our fake /verify then
 * approves it.
 */
function forgePaymentHeader(accepted: any): string {
  const payload = {
    x402Version: 2,
    scheme: accepted.scheme,
    network: accepted.network,
    accepted,
    payload: {},
  };
  return Buffer.from(JSON.stringify(payload), "utf8").toString("base64");
}

/** GET a paid route with a forged payment derived from its own 402 challenge. */
async function paidGet(
  url: string,
  init?: RequestInit,
): Promise<Response> {
  const challenge = await fetch(url, init);
  const hdr = challenge.headers.get("payment-required");
  if (!hdr) return challenge; // not a 402 (e.g. 503) — let caller assert
  const { accepts } = decodeChallenge(hdr);
  return fetch(url, {
    ...init,
    headers: {
      ...(init?.headers ?? {}),
      "PAYMENT-SIGNATURE": forgePaymentHeader(accepts[0]),
    },
  });
}

test("unpaid GET returns 402 with an x402 challenge", async () => {
  const up = await startUpstream({ ok: true });
  const fac = await startFacilitator();
  const handler = trustMiddleware({
    upstream: up.url,
    price: { perCallUsdc: "0.01" },
    payTo: PAY_TO,
    network: NETWORK,
    facilitatorUrl: fac.url,
    attestationKey: PPB_KEY,
  });
  const app = await startApp(handler);

  try {
    // Poll: once the payment middleware is active, unpaid GET → 402.
    let status = 0;
    const got402 = await waitFor(async () => {
      const r = await fetch(`${app.url}/wrapped/`);
      status = r.status;
      return status === 402;
    });
    assert.ok(got402, `expected 402 once active, last status ${status}`);

    // x402 v2 carries the challenge in the PAYMENT-REQUIRED header (base64 JSON).
    const challenge = await fetch(`${app.url}/wrapped/`);
    const hdr = challenge.headers.get("payment-required");
    assert.ok(hdr, "402 carries a PAYMENT-REQUIRED header");
    const { accepts } = decodeChallenge(hdr!);
    assert.ok(Array.isArray(accepts) && accepts.length >= 1, "challenge has accepts");
    assert.equal(accepts[0].scheme, "exact");
    assert.equal(accepts[0].network, NETWORK);
    assert.equal(accepts[0].payTo, PAY_TO);
  } finally {
    handler.stop();
    up.close();
    fac.close();
    app.close();
  }
});

test("facilitator unreachable → paid route FAILS CLOSED (503)", async () => {
  const up = await startUpstream({ ok: true });
  const handler = trustMiddleware({
    upstream: up.url,
    price: { perCallUsdc: "0.01" },
    payTo: PAY_TO,
    network: NETWORK,
    // a dead facilitator port — never comes up
    facilitatorUrl: "http://127.0.0.1:1",
    attestationKey: PPB_KEY,
  });
  const app = await startApp(handler);

  try {
    const r = await fetch(`${app.url}/wrapped/`);
    assert.equal(r.status, 503, "must fail closed when facilitator is down");
    const body = await r.json();
    assert.equal(body.error, "payment_unavailable");

    // and it must NEVER have proxied the upstream / served data
    assert.notEqual(r.status, 200);
  } finally {
    handler.stop();
    up.close();
    app.close();
  }
});

// ── the fail-OPEN regression: a SUCCESSFUL handshake whose advertised
//    supported-kinds do NOT match the route's accepts. The x402 SDK's
//    route-gating silently no-ops in this state (its per-request
//    buildPaymentRequirements throws → the adapter calls next(error) → our
//    `next` is the fulfillment path → the paid upstream is served FREE). The
//    matched-version tests above pass against a MATCHED fake facilitator, so
//    they never catch this. Each case below MUST fail closed (503), never
//    200-with-data. ───────────────────────────────────────────────────────────
const MISMATCH_CASES: Array<{ label: string; kinds: unknown[] }> = [
  {
    label: "mismatched x402Version (facilitator advertises 1, route needs 2)",
    kinds: [{ x402Version: 1, scheme: "exact", network: NETWORK }],
  },
  {
    label: "mismatched network",
    kinds: [{ x402Version: 2, scheme: "exact", network: "eip155:8453" }],
  },
  {
    label: "missing scheme (advertises 'upto', not 'exact')",
    kinds: [{ x402Version: 2, scheme: "upto", network: NETWORK }],
  },
  { label: "empty supported kinds", kinds: [] },
];

for (const { label, kinds } of MISMATCH_CASES) {
  test(`supported-kinds ${label} → FAILS CLOSED (503), never 200-with-data`, async () => {
    const SECRET = { secret: "PAID-DATA-MUST-NOT-LEAK", price: 64000 };
    const up = await startUpstream(SECRET);
    const fac = await startFacilitator(kinds);
    const handler = trustMiddleware({
      upstream: up.url,
      price: { perCallUsdc: "0.01" },
      payTo: PAY_TO,
      network: NETWORK,
      facilitatorUrl: fac.url,
      attestationKey: PPB_KEY,
    });
    const app = await startApp(handler);

    try {
      // Give the (succeeding) handshake + validation time to run. Because the
      // supported-kinds don't match, the middleware must NEVER activate — the
      // route stays fail-closed. Poll a while to prove it never flips to serving.
      let leaked = false;
      let last = 0;
      await waitFor(async () => {
        const r = await fetch(`${app.url}/wrapped/`);
        last = r.status;
        const body = await r.text();
        const att = r.headers.get("x-byte-attestation");
        if (r.status === 200 && (att || body.includes("PAID-DATA-MUST-NOT-LEAK"))) {
          leaked = true;
          return true; // stop early, we've already failed
        }
        return false; // keep polling the full window
      }, 2000);

      assert.equal(leaked, false, `paid upstream LEAKED FREE on a ${label} handshake`);

      // And the steady-state must be a fail-closed 503 (not a 200, not a 402 —
      // there is no settlement kind, so a 402 challenge would be a lie).
      const r = await fetch(`${app.url}/wrapped/`);
      const body = await r.text();
      assert.equal(r.status, 503, `expected fail-closed 503, got ${r.status} (last poll ${last})`);
      assert.equal(r.headers.get("x-byte-attestation"), null, "no receipt on a fail-closed route");
      assert.ok(!body.includes("PAID-DATA-MUST-NOT-LEAK"), "fail-closed body must not carry upstream data");
      const json = JSON.parse(body);
      assert.equal(json.error, "payment_unavailable");
    } finally {
      handler.stop();
      up.close();
      fac.close();
      app.close();
    }
  });
}

test("matched supported-kinds → unpaid GET is 402 (NOT 503), gate is active", async () => {
  // The positive control for the mismatch suite: a MATCHED facilitator must
  // activate and challenge with 402 — proving the new guard doesn't over-block.
  const up = await startUpstream({ ok: true });
  const fac = await startFacilitator(); // defaults to MATCHED_KINDS
  const handler = trustMiddleware({
    upstream: up.url,
    price: { perCallUsdc: "0.01" },
    payTo: PAY_TO,
    network: NETWORK,
    facilitatorUrl: fac.url,
    attestationKey: PPB_KEY,
  });
  const app = await startApp(handler);

  try {
    let status = 0;
    const got402 = await waitFor(async () => {
      status = (await fetch(`${app.url}/wrapped/`)).status;
      return status === 402;
    });
    assert.ok(got402, `matched kinds must activate → 402, last status ${status}`);
  } finally {
    handler.stop();
    up.close();
    fac.close();
    app.close();
  }
});

test("paid GET proxies upstream + returns a verifiable X-BYTE-Attestation", async () => {
  const payload = { asset: "BTC", price: 64000, n: 42 };
  const up = await startUpstream(payload);
  const fac = await startFacilitator();
  const handler = trustMiddleware({
    upstream: up.url,
    price: { perCallUsdc: "0.01" },
    payTo: PAY_TO,
    network: NETWORK,
    facilitatorUrl: fac.url,
    attestationKey: PPB_KEY,
  });
  const app = await startApp(handler);

  try {
    // wait for payment middleware active
    await waitFor(async () => (await fetch(`${app.url}/wrapped/`)).status === 402);

    // a paid request: forge a valid v2 payment from the route's own 402 challenge.
    const r = await paidGet(`${app.url}/wrapped/`);
    assert.equal(r.status, 200, "paid GET must return the upstream bytes");

    const text = await r.text();
    const receiptHeader = r.headers.get("x-byte-attestation");
    assert.ok(receiptHeader, "paid 200 must carry X-BYTE-Attestation");

    const receipt = parseReceiptHeader(receiptHeader!);
    // recovered signer === the PPB attester (delivery tier); FAIL-CLOSED means
    // verified=true requires this expected attester to be pinned.
    const expected = privateKeyToAccount(PPB_KEY).address;
    const verdict = await verifyReceipt(text, receipt, expected);
    assert.equal(verdict.verified, true, verdict.reason);
    assert.equal(verdict.recoveredSigner?.toLowerCase(), expected.toLowerCase());
    assert.equal(handler.attesterAddress()?.toLowerCase(), expected.toLowerCase());

    // telemetry recorded + score reads back
    const score = handler.getScore();
    assert.ok(score && score.calls >= 1);
    assert.equal(score!.okCalls >= 1, true);
    assert.equal(score!.uptime > 0, true);
    assert.match(score!.note, /NOT a quality SLA/);
  } finally {
    // Unconditional teardown — a failed assertion above must not leak the
    // listening servers (they keep the event loop alive and hang the suite).
    handler.stop();
    up.close();
    fac.close();
    app.close();
  }
});

test("paid GET over a BINARY (non-UTF-8) upstream → receipt verifies byte-for-byte", async () => {
  // Bytes that are NOT valid UTF-8: a leading PNG magic + 0xff/0xfe/0x80/0xc0,
  // which `.text()` would mangle into U+FFFD and corrupt before signing. The
  // arrayBuffer() path must preserve them exactly so keccak256(body) matches.
  const raw = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x00, 0xff, 0xfe, 0x01, 0x80, 0xc0, 0x0d, 0x0a]);
  const up = await startBinaryUpstream(raw);
  const fac = await startFacilitator();
  const handler = trustMiddleware({
    upstream: up.url,
    price: { perCallUsdc: "0.01" },
    payTo: PAY_TO,
    network: NETWORK,
    facilitatorUrl: fac.url,
    attestationKey: PPB_KEY,
  });
  const app = await startApp(handler);
  try {
    await waitFor(async () => (await fetch(`${app.url}/wrapped/`)).status === 402);

    const r = await paidGet(`${app.url}/wrapped/`);
    assert.equal(r.status, 200, "paid GET must return the upstream bytes");

    // The exact bytes must survive the proxy verbatim.
    const received = new Uint8Array(await r.arrayBuffer());
    assert.deepEqual(
      Array.from(received),
      Array.from(raw),
      "binary bytes must survive the proxy byte-for-byte",
    );

    const receiptHeader = r.headers.get("x-byte-attestation");
    assert.ok(receiptHeader, "paid 200 must carry X-BYTE-Attestation");
    const receipt = parseReceiptHeader(receiptHeader!);

    // The receipt hash is over the RAW bytes — not a re-encoded string.
    assert.equal(
      receipt.payloadHash.toLowerCase(),
      keccak256(raw).toLowerCase(),
      "receipt payloadHash must be keccak256 of the raw bytes",
    );

    // And the buyer-side verifier passes over the bytes actually received.
    // FAIL-CLOSED: verified=true requires the expected attester to be pinned.
    const expected = privateKeyToAccount(PPB_KEY).address;
    const verdict = await verifyReceipt(received, receipt, expected);
    assert.equal(verdict.verified, true, verdict.reason);
  } finally {
    // Unconditional teardown — a failed assertion above must not leak the
    // listening servers (they keep the event loop alive and hang the suite).
    handler.stop();
    up.close();
    fac.close();
    app.close();
  }
});

test("schema violation → fail closed (502), no receipt", async () => {
  // upstream returns a number where the schema requires a string
  const up = await startUpstream({ verdict: 123 });
  const fac = await startFacilitator();
  const handler = trustMiddleware({
    upstream: up.url,
    price: { perCallUsdc: "0.01" },
    payTo: PAY_TO,
    network: NETWORK,
    facilitatorUrl: fac.url,
    attestationKey: PPB_KEY,
    schema: {
      type: "object",
      required: ["verdict"],
      properties: { verdict: { type: "string" } },
    },
  });
  const app = await startApp(handler);
  try {
    await waitFor(async () => (await fetch(`${app.url}/wrapped/`)).status === 402);

    const r = await paidGet(`${app.url}/wrapped/`);

    assert.equal(r.status, 502, "schema mismatch must fail closed");
    assert.equal(r.headers.get("x-byte-attestation"), null, "no receipt on a non-conforming payload");
    const body = await r.json();
    assert.equal(body.error, "upstream_schema_violation");
  } finally {
    handler.stop();
    up.close();
    fac.close();
    app.close();
  }
});

test("SSRF: upstream redirect is BLOCKED (502), never followed, no receipt", async () => {
  // The upstream tries to 302 the server-side fetch to the cloud-metadata
  // endpoint — the classic SSRF pivot. The gate must refuse to follow it, fail
  // closed (502 upstream_redirect_blocked), and attach NO receipt (the 200-only
  // gate holds on the non-200).
  const up = await startRedirectUpstream("http://169.254.169.254/latest/meta-data/");
  const fac = await startFacilitator();
  const handler = trustMiddleware({
    upstream: up.url,
    price: { perCallUsdc: "0.01" },
    payTo: PAY_TO,
    network: NETWORK,
    facilitatorUrl: fac.url,
    attestationKey: PPB_KEY,
  });
  const app = await startApp(handler);
  try {
    await waitFor(async () => (await fetch(`${app.url}/wrapped/`)).status === 402);

    const r = await paidGet(`${app.url}/wrapped/`);
    assert.equal(r.status, 502, "an upstream redirect must fail closed");
    assert.equal(
      r.headers.get("x-byte-attestation"),
      null,
      "no receipt on a blocked redirect (200-only gate)",
    );
    const body = await r.json();
    assert.equal(body.error, "upstream_redirect_blocked");
  } finally {
    handler.stop();
    up.close();
    fac.close();
    app.close();
  }
});

// ── engine-level guards (no payment gate needed — exercise fulfill() directly) ──
function startStatusUpstream(
  statusCode: number,
  body: string,
): Promise<{ url: string; close: () => void }> {
  return new Promise((resolve) => {
    const srv = http.createServer((_req, res) => {
      res.statusCode = statusCode;
      res.setHeader("content-type", "application/json");
      res.end(body);
    });
    srv.listen(0, () => {
      const port = (srv.address() as AddressInfo).port;
      resolve({ url: `http://127.0.0.1:${port}`, close: () => srv.close() });
    });
  });
}

test("engine: only an exact upstream 200 yields a receipt (201/204 pass through, no receipt)", async () => {
  for (const code of [200, 201, 204]) {
    const up = await startStatusUpstream(code, code === 204 ? "" : JSON.stringify({ ok: code }));
    try {
      const engine = new TrustEngine({
        upstream: up.url,
        price: { perCallUsdc: "0.01" },
        payTo: PAY_TO,
        network: NETWORK,
        attestationKey: PPB_KEY,
      });
      const r = await engine.fulfill({});
      assert.equal(r.status, code, `status must be the REAL upstream status ${code}`);
      if (code === 200) {
        assert.ok(r.receipt, "an exact 200 carries a receipt");
      } else {
        assert.equal(r.receipt, null, `${code} (2xx-non-200) must carry NO signed receipt`);
      }
    } finally {
      up.close();
    }
  }
});

test("engine: 304 is NOT a redirect (passes through, no receipt); 302 IS blocked", async () => {
  const up304 = await startStatusUpstream(304, "");
  try {
    const e1 = new TrustEngine({
      upstream: up304.url, price: { perCallUsdc: "0.01" }, payTo: PAY_TO, network: NETWORK, attestationKey: PPB_KEY,
    });
    const r304 = await e1.fulfill({});
    assert.equal(r304.status, 304, "304 must pass through with its real status, not be blocked as a redirect");
    assert.equal(r304.receipt, null, "304 carries no receipt");
  } finally {
    up304.close();
  }

  const up302 = await startRedirectUpstream("http://169.254.169.254/");
  try {
    const e2 = new TrustEngine({
      upstream: up302.url, price: { perCallUsdc: "0.01" }, payTo: PAY_TO, network: NETWORK, attestationKey: PPB_KEY,
    });
    const r302 = await e2.fulfill({});
    assert.equal(r302.status, 502, "302 must be blocked");
    assert.equal(r302.receipt, null, "a blocked redirect carries no receipt");
    assert.equal(JSON.parse(Buffer.from(r302.bodyBytes).toString("utf8")).error, "upstream_redirect_blocked");
  } finally {
    up302.close();
  }
});

test("engine: buyer path cannot escape the configured upstream path prefix (SSRF path pin)", async () => {
  const up = await startUpstream({ secret: "INTERNAL-ADJACENT-PATH" });
  try {
    const engine = new TrustEngine({
      upstream: `${up.url}/quote`, // pinned to the /quote subtree
      price: { perCallUsdc: "0.01" },
      payTo: PAY_TO,
      network: NETWORK,
      attestationKey: PPB_KEY,
    });

    // traversal ABOVE the pinned prefix → fail closed, no receipt, never fetched.
    const escaped = await engine.fulfill({ pathAndQuery: "/../admin/keys" });
    assert.equal(escaped.status, 502, "path traversal must fail closed");
    assert.equal(escaped.receipt, null, "no receipt on a path escape");
    assert.equal(JSON.parse(Buffer.from(escaped.bodyBytes).toString("utf8")).error, "upstream_path_escape");

    // a sub-path UNDER the prefix is still allowed (sub-path forwarding works).
    const ok = await engine.fulfill({ pathAndQuery: "/sub" });
    assert.equal(ok.status, 200, "a sub-path under the pinned prefix is allowed");
    assert.ok(ok.receipt, "an allowed sub-path carries a receipt");
  } finally {
    up.close();
  }
});

test("HEAD on a paid route → 405, NEVER a free signed receipt", async () => {
  // Express maps HEAD→GET; without the guard a HEAD would skip the payment gate
  // yet still emit the X-BYTE-Attestation receipt + content-length for free.
  const up = await startUpstream({ secret: "MUST-NOT-LEAK" });
  const fac = await startFacilitator();
  const handler = trustMiddleware({
    upstream: up.url,
    price: { perCallUsdc: "0.01" },
    payTo: PAY_TO,
    network: NETWORK,
    facilitatorUrl: fac.url,
    attestationKey: PPB_KEY,
  });
  const app = await startApp(handler);

  try {
    const r = await fetch(`${app.url}/wrapped/`, { method: "HEAD" });
    assert.equal(r.status, 405, "HEAD on a paid route must be 405 (not a free 200)");
    assert.equal(r.headers.get("x-byte-attestation"), null, "405 HEAD must NOT carry a signed receipt");
    assert.equal(r.headers.get("allow"), "GET", "405 advertises the real paid method");
  } finally {
    handler.stop();
    up.close();
    fac.close();
    app.close();
  }
});

test("discovery.list → a manifest entry under the provider's name", async () => {
  const up = await startUpstream({ ok: true });
  const handler = trustMiddleware({
    upstream: up.url,
    price: { perCallUsdc: "0.02" },
    payTo: PAY_TO,
    network: NETWORK,
    facilitatorUrl: "http://127.0.0.1:1",
    attestationKey: PPB_KEY,
    discovery: {
      list: true,
      name: "Acme Quotes",
      description: "Real-time Acme price quotes",
      category: "financial",
    },
  });
  try {
    const entry = handler.manifestEntry("https://acme.example/quotes");
    assert.ok(entry);
    assert.equal(entry!.name, "Acme Quotes");
    assert.equal(entry!.category, "financial");
    assert.equal(entry!.method, "GET");
    assert.ok(entry!.accepts.length >= 1);
    assert.equal(entry!.receipt?.header, "X-BYTE-Attestation");
    assert.equal(entry!.receipt?.tier, "delivery");
    assert.ok(entry!.receipt?.attester);
  } finally {
    handler.stop();
    up.close();
  }
});

// ── hybrid post-quantum stamp (ML-DSA-65) over the wire ──────────────────────

// Signing needs node:crypto ML-DSA and its raw-public key export (Node >= 24.15);
// skipped visibly below that. Keygen alone passes on 24.6-24.14, so probe the
// export too.
const ML_DSA_SKIP: string | false = (() => {
  try {
    generateKeyPairSync("ml-dsa-65").publicKey.export({ format: "raw-public" });
    return false;
  } catch {
    return `ML-DSA signing needs Node >= 24.15.0 (this is ${process.version})`;
  }
})();

test("paid GET with a PQ key → X-BYTE-Attestation AND X-BYTE-Attestation-PQ; hybrid verify passes on the wire bytes", { skip: ML_DSA_SKIP }, async () => {
  const { verifyHybridReceipt, fromBase64Url } = await import("../src/core/index.js");
  const pqPem = generateKeyPairSync("ml-dsa-65").privateKey.export({ format: "pem", type: "pkcs8" }) as string;
  const up = await startUpstream({ asset: "ETH", price: 3100 });
  const upBad = await startUpstream({ verdict: 123 });
  const fac = await startFacilitator();
  const handler = trustMiddleware({
    upstream: up.url,
    price: { perCallUsdc: "0.01" },
    payTo: PAY_TO,
    network: NETWORK,
    facilitatorUrl: fac.url,
    attestationKey: PPB_KEY,
    pqAttestationKey: pqPem,
    discovery: { list: true, name: "PQ Quotes", description: "d", category: "financial" },
  });
  const badHandler = trustMiddleware({
    upstream: upBad.url,
    price: { perCallUsdc: "0.01" },
    payTo: PAY_TO,
    network: NETWORK,
    facilitatorUrl: fac.url,
    attestationKey: PPB_KEY,
    pqAttestationKey: pqPem,
    schema: { type: "object", required: ["verdict"], properties: { verdict: { type: "string" } } },
  });
  const app = await startApp(handler);
  const badApp = await startApp(badHandler);
  try {
    await waitFor(async () => (await fetch(`${app.url}/wrapped/`)).status === 402);
    await waitFor(async () => (await fetch(`${badApp.url}/wrapped/`)).status === 402);

    // unpaid 402: neither stamp
    const unpaid = await fetch(`${app.url}/wrapped/`);
    assert.equal(unpaid.status, 402);
    assert.equal(unpaid.headers.get("x-byte-attestation-pq"), null, "no PQ stamp on a 402");

    const r = await paidGet(`${app.url}/wrapped/`);
    assert.equal(r.status, 200);
    const text = await r.text();
    const classical = r.headers.get("x-byte-attestation");
    const pq = r.headers.get("x-byte-attestation-pq");
    assert.ok(classical && pq, "paid 200 must carry both stamps");

    // The buyer pins the key from the OUT-OF-BAND manifest, never the response.
    const entry = handler.manifestEntry("https://acme.example/pq");
    assert.equal(entry?.receipt?.pq?.header, "X-BYTE-Attestation-PQ");
    assert.equal(entry?.receipt?.pq?.alg, "ML-DSA-65");
    assert.equal(fromBase64Url(entry!.receipt!.pq!.publicKey)!.length, 1952);
    const expected = privateKeyToAccount(PPB_KEY).address;
    const v = await verifyHybridReceipt(text, classical, pq, {
      expectedAttester: expected,
      pqPublicKey: entry!.receipt!.pq!.publicKey,
    });
    assert.equal(v.verified, true, v.reason);
    assert.equal(v.pq?.kid, entry!.receipt!.pq!.kid);

    // non-200 (schema violation): neither stamp
    const bad = await paidGet(`${badApp.url}/wrapped/`);
    assert.equal(bad.status, 502);
    assert.equal(bad.headers.get("x-byte-attestation"), null);
    assert.equal(bad.headers.get("x-byte-attestation-pq"), null, "no PQ stamp on a non-200");
  } finally {
    handler.stop();
    badHandler.stop();
    up.close();
    upBad.close();
    fac.close();
    app.close();
    badApp.close();
  }
});

test("paid GET WITHOUT a PQ key → no X-BYTE-Attestation-PQ header; manifest has no pq block", async () => {
  const up = await startUpstream({ ok: true });
  const fac = await startFacilitator();
  const handler = trustMiddleware({
    upstream: up.url,
    price: { perCallUsdc: "0.01" },
    payTo: PAY_TO,
    network: NETWORK,
    facilitatorUrl: fac.url,
    attestationKey: PPB_KEY,
    discovery: { list: true, name: "Classical", description: "d", category: "financial" },
  });
  const app = await startApp(handler);
  try {
    await waitFor(async () => (await fetch(`${app.url}/wrapped/`)).status === 402);
    const r = await paidGet(`${app.url}/wrapped/`);
    assert.equal(r.status, 200);
    await r.text();
    assert.ok(r.headers.get("x-byte-attestation"));
    assert.equal(r.headers.get("x-byte-attestation-pq"), null);
    assert.equal(handler.manifestEntry("https://acme.example/c")?.receipt?.pq, undefined);
  } finally {
    handler.stop();
    up.close();
    fac.close();
    app.close();
  }
});
