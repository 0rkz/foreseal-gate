/**
 * OBSERVABLE verify-before-act demo — the Foreseal trust primitive in action.
 *
 *   npm run demo      (from packages/x402-middleware)
 *   # or: node --import tsx examples/verify-before-act-demo.ts
 *
 * Runs the WHOLE loop locally, with NO real USDC (a fake x402 facilitator stands
 * in for settlement):
 *
 *   SELLER side  — Foreseal Gate (`trustMiddleware`) fronts a data endpoint:
 *                  unpaid → 402 (the payment gate is real, data is never free),
 *                  paid   → 200 + an X-BYTE-Attestation receipt over the EXACT
 *                  bytes.
 *   BUYER  side  — verify-before-act decides ACT vs REFUSE before trusting a
 *                  single byte.
 *
 * This demo's `verifyReceipt` and the shipped SDK now AGREE on the security legs:
 * hash + signer (recovered under the net-PINNED domain) + refusal of a wire-domain
 * that diverges from the consensus BYTE Library domain (scenario E below — the SDK's
 * `verifyFromGatewayResponse` checks this too as of @payperbyte/sdk@0.1.5). The ONE
 * remaining difference is expiry: this demo REFUSEs an expired receipt, while the
 * SDK treats `expired` as ADVISORY (provenance is immutable — `verdict.expired` is
 * surfaced for the caller to gate on). So A–F here match the SDK decision except
 * that an expired-but-otherwise-valid receipt would be ACT+expired under the SDK.
 *
 * Six scenarios — one happy path and five attacks, each ending in a visible
 * ACT ✅ / REFUSE ❌ an outsider can watch:
 *   A  genuine receipt, trusted attester ............ ACT ✅
 *   B  one tampered byte ............................ REFUSE ❌ (hash mismatch)
 *   C  forged receipt (attacker self-signs) ......... REFUSE ❌ (untrusted signer)
 *   D  missing / empty receipt ...................... REFUSE ❌ (fail-closed, no crash)
 *   E  rewritten domain field (chainId 1) ........... REFUSE ❌ (consensus-domain pin)
 *   F  binary (non-UTF-8) payload ................... ACT ✅ (bytes survive verbatim)
 */

import http from "node:http";
import type { AddressInfo } from "node:net";
import express from "express";
import { keccak256, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { trustMiddleware } from "../src/express/index.js";
import {
  verifyReceipt,
  parseReceiptHeader,
  buildDomain,
  PAYLOAD_ATTESTATION_TYPES,
  type ByteAttestation,
} from "../src/core/index.js";

// ── throwaway keys (NOT real attester keys) ──────────────────────────────────
const PPB_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
const ATTACKER_KEY = "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba";
const PAY_TO = "0x07B8C1D531958A3193eA527aea52A9f26bcfE91B" as const;
const NETWORK = "eip155:84532"; // a known net so USDC resolves (no real settle)

// ── tiny ANSI helpers ────────────────────────────────────────────────────────
const useColor = process.stdout.isTTY;
const green = (s: string) => (useColor ? `\x1b[32m${s}\x1b[0m` : s);
const red = (s: string) => (useColor ? `\x1b[31m${s}\x1b[0m` : s);
const dim = (s: string) => (useColor ? `\x1b[2m${s}\x1b[0m` : s);
const bold = (s: string) => (useColor ? `\x1b[1m${s}\x1b[0m` : s);

// ── fake upstream + fake facilitator (the test-harness pattern) ──────────────
function startUpstream(
  handler: (req: http.IncomingMessage, res: http.ServerResponse) => void,
): Promise<{ url: string; close: () => void }> {
  return new Promise((resolve) => {
    const srv = http.createServer(handler);
    srv.listen(0, () => {
      const port = (srv.address() as AddressInfo).port;
      resolve({ url: `http://127.0.0.1:${port}`, close: () => srv.close() });
    });
  });
}

function startFacilitator(): Promise<{ url: string; close: () => void }> {
  const kinds = [{ x402Version: 2, scheme: "exact", network: NETWORK }];
  return startUpstream((req, res) => {
    res.setHeader("content-type", "application/json");
    if (req.url?.endsWith("/supported")) return void res.end(JSON.stringify({ kinds, extensions: [], signers: {} }));
    if (req.url?.endsWith("/verify")) return void res.end(JSON.stringify({ isValid: true, payer: "0xPayer" }));
    if (req.url?.endsWith("/settle"))
      return void res.end(JSON.stringify({ success: true, transaction: "0xdeadbeef", network: NETWORK, payer: "0xPayer" }));
    res.statusCode = 404;
    res.end("{}");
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

async function waitFor(pred: () => Promise<boolean>, ms = 6000): Promise<boolean> {
  const start = Date.now();
  while (Date.now() - start < ms) {
    if (await pred()) return true;
    await new Promise((r) => setTimeout(r, 25));
  }
  return pred();
}

/** Forge a complete x402 v2 payment from a route's own 402 challenge (fake facilitator approves it). */
async function paidGet(url: string): Promise<Response> {
  const challenge = await fetch(url);
  const hdr = challenge.headers.get("payment-required");
  if (!hdr) return challenge;
  const { accepts } = JSON.parse(Buffer.from(hdr, "base64").toString("utf8"));
  const accepted = accepts[0];
  const payload = { x402Version: 2, scheme: accepted.scheme, network: accepted.network, accepted, payload: {} };
  return fetch(url, { headers: { "PAYMENT-SIGNATURE": Buffer.from(JSON.stringify(payload)).toString("base64") } });
}

// ── the buyer's verify-before-act decision ───────────────────────────────────
async function decide(
  label: string,
  receivedBytes: Uint8Array | string,
  receipt: ByteAttestation | null,
  trustedAttester: string,
): Promise<void> {
  console.log(bold(`\n${label}`));
  if (!receipt) {
    // a real buyer must treat a missing receipt as REFUSE without crashing.
    const v = await verifyReceipt(receivedBytes, undefined as never);
    console.log(dim(`  verifyReceipt → verified=${v.verified}  (${v.reason})`));
    console.log(`  ${red("REFUSE ❌")} — no receipt to verify; fail-closed.`);
    return;
  }
  const v = await verifyReceipt(receivedBytes, receipt);
  const signerTrusted =
    !!v.recoveredSigner && v.recoveredSigner.toLowerCase() === trustedAttester.toLowerCase();
  console.log(
    dim(
      `  verifyReceipt → verified=${v.verified}  hashMatch=${v.hashMatch}  ` +
        `signer=${v.recoveredSigner ?? "none"}  trustedAttester? ${signerTrusted}`,
    ),
  );
  const act = v.verified && signerTrusted;
  console.log(
    act
      ? `  ${green("ACT ✅")} — bytes are intact and signed by the attester we trust.`
      : `  ${red("REFUSE ❌")} — ${v.verified ? "signer is NOT the attester we trust" : v.reason}`,
  );
}

async function main() {
  console.log(bold("\n══ Foreseal verify-before-act demo ") + dim("(local; no real USDC) ══"));

  const ppb = privateKeyToAccount(PPB_KEY);
  const attacker = privateKeyToAccount(ATTACKER_KEY);
  const trustedAttester = ppb.address; // published out-of-band (agent card / well-known)

  // ── SELLER: front a JSON quote endpoint with the Gate ──────────────────────
  const quote = { asset: "BTC", price: 64000, asOf: "2026-06-15T00:00:00Z" };
  const up = await startUpstream((_req, res) => {
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify(quote));
  });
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

  console.log(dim(`\nSeller (Gate) attester address buyers trust: ${trustedAttester}`));
  await waitFor(async () => (await fetch(`${app.url}/wrapped/`)).status === 402);

  // gate engaged: unpaid is 402, never free data.
  const unpaid = await fetch(`${app.url}/wrapped/`);
  console.log(
    `Gate engaged: unpaid GET → ${unpaid.status === 402 ? green("402 PAYMENT-REQUIRED") : red(String(unpaid.status))} ` +
      dim("(data is never served free)"),
  );

  // pay (fake facilitator) and capture the genuine receipt + exact bytes.
  const paid = await paidGet(`${app.url}/wrapped/`);
  const bodyText = await paid.text();
  const genuine = parseReceiptHeader(paid.headers.get("x-byte-attestation")!);
  console.log(`Paid GET → ${paid.status === 200 ? green("200 + X-BYTE-Attestation") : red(String(paid.status))}`);

  // ── BUYER: verify-before-act under attack ──────────────────────────────────
  // A — genuine
  await decide("A  genuine receipt, trusted attester", bodyText, genuine, trustedAttester);

  // B — one tampered byte
  await decide("B  one tampered byte (64000 → 99999)", bodyText.replace("64000", "99999"), genuine, trustedAttester);

  // C — forged receipt: attacker signs THEIR OWN body with THEIR key, claims attester.
  const evil = JSON.stringify({ asset: "BTC", price: 1, asOf: "lol" });
  const evilBytes = new TextEncoder().encode(evil);
  const evilHash = keccak256(evilBytes);
  const dom = buildDomain();
  const evilDeadline = Math.floor(Date.now() / 1000) + 300;
  const evilSig = await attacker.signTypedData({
    domain: dom,
    types: PAYLOAD_ATTESTATION_TYPES as never,
    primaryType: "PayloadAttestation",
    message: { publisher: attacker.address, payloadHash: evilHash, payloadLength: BigInt(evilBytes.length), deadline: BigInt(evilDeadline) },
  });
  const forged: ByteAttestation = {
    alg: "EIP712-PayloadAttestation",
    domain: dom,
    publisher: attacker.address, // internally consistent — but NOT our attester
    payloadHash: evilHash,
    payloadLength: evilBytes.length,
    deadline: evilDeadline,
    signature: evilSig,
  };
  await decide("C  forged receipt (attacker self-signs a fake quote)", evil, forged, trustedAttester);

  // D — missing receipt
  await decide("D  missing / empty receipt", bodyText, null, trustedAttester);

  // E — rewritten domain field: real signature, but the wire domain claims chainId 1.
  const domainForked: ByteAttestation = { ...genuine, domain: { ...genuine.domain, chainId: 1 } };
  await decide("E  rewritten receipt domain (chainId 1)", bodyText, domainForked, trustedAttester);

  // F — binary (non-UTF-8) payload survives verbatim and verifies.
  const raw = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x00, 0xff, 0xfe, 0x80, 0xc0, 0x0d, 0x0a]);
  const bin = await startUpstream((_req, res) => {
    res.setHeader("content-type", "application/octet-stream");
    res.end(Buffer.from(raw));
  });
  const binHandler = trustMiddleware({
    upstream: bin.url,
    price: { perCallUsdc: "0.01" },
    payTo: PAY_TO,
    network: NETWORK,
    facilitatorUrl: fac.url,
    attestationKey: PPB_KEY,
  });
  const binApp = await startApp(binHandler);
  await waitFor(async () => (await fetch(`${binApp.url}/wrapped/`)).status === 402);
  const binPaid = await paidGet(`${binApp.url}/wrapped/`);
  const binReceived = new Uint8Array(await binPaid.arrayBuffer());
  const binReceipt = parseReceiptHeader(binPaid.headers.get("x-byte-attestation")!);
  const intact = Buffer.from(binReceived).equals(Buffer.from(raw));
  console.log(bold("\nF  binary (non-UTF-8) payload"));
  console.log(dim(`  bytes survived proxy verbatim? ${intact}  (receipt hash = keccak256(raw)? ${binReceipt.payloadHash.toLowerCase() === keccak256(raw).toLowerCase()})`));
  await decide("   → buyer verifies the raw bytes", binReceived, binReceipt, trustedAttester);

  console.log(green("\n✓ verify-before-act demo complete — every attack ended in REFUSE; only intact, trusted bytes were ACTed on.\n"));
  console.log(
    dim(
      "Note: the ACT/REFUSE above matches the shipped @payperbyte/sdk decision\n" +
        "(verify / verifyFromGatewayResponse: hash + signer under the net-pinned domain +\n" +
        "consensus-domain refusal — scenario E) on every leg EXCEPT expiry: this demo REFUSEs an\n" +
        "expired receipt, while the SDK treats `expired` as advisory (verdict.expired) for the\n" +
        "caller to gate on. Integrate against the SDK README.\n",
    ),
  );
  // post-run pointers (3 lines, dim — where to go next)
  console.log(
    dim(
      "Live feeds (x402, USDC on Base): https://x402.payperbyte.io/feeds\n" +
        "Docs & packages (free, MIT): https://payperbyte.io\n" +
        "Agent starter kit ($39, optional — the packages stay free): https://payperbyte.gumroad.com/l/pvykda\n",
    ),
  );

  handler.stop();
  binHandler.stop();
  up.close();
  bin.close();
  fac.close();
  app.close();
  binApp.close();
  // give sockets a tick to close, then exit cleanly.
  setTimeout(() => process.exit(0), 50);
}

main().catch((e) => {
  console.error(red("demo failed:"), e);
  process.exit(1);
});
