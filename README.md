# @foreseal/gate

**Drop-in Foreseal Gate.** Put it in front of any data endpoint and instantly get:

1. **USDC pay-per-call over x402** — unpaid request → HTTP 402 challenge; on payment, proxy upstream and return the bytes.
2. **A verify-before-act receipt** — an EIP-712 `PayloadAttestation` over the *exact bytes served*, emitted as the `X-BYTE-Attestation` header. A buyer recomputes the hash and recovers the signer **before acting**.
3. **Delivery telemetry** — latency / status / bytes / uptime per call.
4. **Optional discovery** — a Bazaar discovery-extension + manifest entry so the wrapped endpoint surfaces in the x402 ecosystem under *your* name.

It generalizes the production PayPerByte x402 gateway. **No new contracts.** The receipt it emits is verifiable by the existing PayPerByte verifiers (the MCP server's `verify`, the SDK's `verify`, and the on-chain `DataStreamLib`) — same `BYTE Library` EIP-712 PayloadAttestation format.

> **Phase 1 scope.** This is the telemetry pipe + a basic uptime/latency score. A *calibrated* quality SLA is gated on DQI and is **not** advertised here. There is no escrow, no staking/slashing, no on-chain fee splitter — those are out of scope by design.

---

## Install

```bash
npm i @foreseal/gate express
```

## Quick start (Express)

```ts
import express from "express";
import { trustMiddleware } from "@foreseal/gate";

const app = express();
app.use(express.json()); // required for POST upstreams

app.use(
  "/quote",
  trustMiddleware({
    upstream: "https://my-api.internal/quote", // your real endpoint
    price: { perCallUsdc: "0.01" },            // or { perKBUsdc, floorUsdc }
    payTo: "0xYourUSDCAddress",                // your USDC address
    // Explicit on purpose: the public discoverable facilitator below only
    // settles Base SEPOLIA (testnet USDC) — pairing it with the library's
    // mainnet default network would fail closed with a 503. This pair works
    // out of the box, no keys, no mainnet funds.
    network: "base-sepolia",
    facilitatorUrl: "https://x402.org/facilitator",
    // attestation defaults to 'delivery' — needs X402_MIDDLEWARE_ATTESTATION_KEY
  }),
);

app.listen(3000);
```

Set the delivery attester key in the environment:

```bash
export X402_MIDDLEWARE_ATTESTATION_KEY=0x<32-byte-hex>
```

That's it. `GET /quote` now returns **402** until paid, proxies your upstream on payment, and stamps every paid 200 with `X-BYTE-Attestation` — copy-paste this and it settles end-to-end on Base Sepolia with no facilitator keys and no mainnet funds.

### Going to mainnet

The quickstart above intentionally pins Base Sepolia so it works with zero setup. To take a paid route live on **Base mainnet** with real USDC:

1. Set `network: "base"` (or drop `network` entirely — `eip155:8453` / Base mainnet is the library's default).
2. Point `facilitatorUrl` at a **mainnet-capable** facilitator — the public `https://x402.org/facilitator` above only settles Base Sepolia and will fail closed (503) on mainnet. Options: Coinbase's CDP facilitator (`facilitatorAuth: "cdp"`, needs `npm i @coinbase/x402` + `CDP_API_KEY_*` env — see `TrustMiddlewareConfig.facilitatorAuth`), or your own self-hosted x402 facilitator.
3. `payTo` must be an address that can receive real USDC on Base, and the buyer's wallet needs real Base USDC to pay with.

## Config (`TrustMiddlewareConfig`)

```ts
interface TrustMiddlewareConfig {
  upstream: string;                       // your real endpoint
  price: { perCallUsdc: string }
       | { perKBUsdc: string; floorUsdc: string };
  payTo: Hex;                             // YOUR USDC address (Base mainnet)
  network?: "base" | string;             // default eip155:8453
  facilitatorUrl?: string;               // default discoverable facilitator
  attestation?: "delivery" | "provenance" | "off"; // default "delivery"
  providerSigner?: Signer;               // required iff attestation === "provenance"
  discovery?: { list: boolean; name: string; description: string; category: string };
  schema?: object;                       // optional JSON Schema; fail-closed on drift
  // ...plus attestationKey, usdcAddress, telemetrySink, method, etc. (see types)
}
```

## The two receipt tiers — and why the distinction matters

| Tier | Who signs | What it proves |
|---|---|---|
| **delivery-integrity** (default) | the middleware's own attestation key (`attestationKey` / `X402_MIDDLEWARE_ATTESTATION_KEY`) — set by whoever deploys this middleware | *"The holder of this key signed exactly these bytes — tamper-evident, valid until a signer-chosen deadline."* The recovered signer is whoever configured the key, not automatically PayPerByte. |
| **provenance** (opt-in) | **your** key (`providerSigner`) | *"This provider vouches these bytes are theirs."* The recovered signer is you. |

The delivery-integrity tier cannot speak to the **provenance** of data it did not produce — so it is sold as exactly what it is: a signed receipt over *what was served*, tamper-evident. Note what it does **not** carry: there is no signed observation time. The only temporal field is a `deadline` the signer chooses freely, so a receipt supports *"valid until D"* — never *"observed at T"*. Establishing when bytes existed requires an external existence-in-time anchor, which this library does not provide. Bring your own key for the stronger provenance claim. **Never market delivery-integrity as provenance, and never as proof of when.**

Both tiers are signed by whoever deploys the middleware — by default that's the same operator running the endpoint, so out of the box neither tier is an independent third-party attestation. The distinction is which key you point the middleware at: `attestation: 'delivery'` (default) signs with the middleware's configured key; `attestation: 'provenance'` signs with your own production key (`providerSigner`), so the recovered signer is unambiguously the data's producer. **What neither tier proves:** that the data is correct, or when the bytes were served — the receipt's only temporal field is `deadline` (a signer-chosen expiry, default 300s from signing time; see `DEFAULT_TTL_S`), not a record of when the payload was observed or delivered. **Never market delivery-integrity as provenance, as independent third-party attestation, or as a correctness guarantee.**

```ts
import { privateKeyToAccount } from "viem/accounts";

trustMiddleware({
  upstream,
  price: { perCallUsdc: "0.05" },
  payTo,
  attestation: "provenance",
  providerSigner: privateKeyToAccount("0x<your-key>"), // satisfies Signer structurally
});
```

## How a buyer verifies a receipt

The buyer reads the `X-BYTE-Attestation` header, recomputes `keccak256(body)`, and recovers the EIP-712 signer — then asserts the signer is the attester they trust:

```ts
import { verifyReceipt, parseReceiptHeader } from "@foreseal/gate";

const res = await fetch(url, { /* with x402 payment */ });
// Raw bytes — verify works for ANY content type (binary, msgpack, non-UTF-8).
// `res.text()` would re-encode as UTF-8 and false-refuse non-UTF-8 payloads.
const body = new Uint8Array(await res.arrayBuffer());
const receipt = parseReceiptHeader(res.headers.get("x-byte-attestation") ?? "");
if (!receipt) throw new Error("missing or malformed receipt — do not act");

// Pass the attester you trust (from the discovery manifest): verifyReceipt folds
// recoveredSigner === EXPECTED_ATTESTER into the verdict, so `verified` ⇒ safe to act.
const verdict = await verifyReceipt(body, receipt, EXPECTED_ATTESTER);
if (!verdict.verified) throw new Error(`do not act: ${verdict.reason}`);
// safe to act on `body`
```

This is the **same** two-leg check the deployed PayPerByte verifiers perform (`keccak256(body) === payloadHash` **and** `recoverTypedDataAddress(...) === publisher`), against the consensus-critical `BYTE Library` EIP-712 domain — so any existing PayPerByte verifier checks this receipt identically.

### Two different questions: "safe to act now?" vs. "did this key sign this, ever?"

`verifyReceipt` answers **one question by default**: *is this receipt safe to act on right now?* That requires the receipt to be unexpired — five minutes after issuance (the default TTL), the answer becomes `verified:false`, correctly, because acting on stale data is not what "verified" means for a live call.

Months later, an **auditor** asking about a receipt already collected as evidence has a different, timeless question: *did this key sign these exact bytes?* That question doesn't care about the deadline — provenance doesn't expire even though freshness does. 0.2.0 had no way to ask it; folding `!expired` into `verified` made every archived receipt permanently unverifiable.

**0.3.0 adds an explicit, opt-in `archival` mode** that asks exactly that second question — and nothing else changes:

```ts
import { verifyReceipt, verifyProvenance } from "@foreseal/gate";

// Default — unchanged from 0.2.0. Fails closed the moment the deadline passes.
const live = await verifyReceipt(body, receipt, EXPECTED_ATTESTER);
// live.verified === false once receipt.deadline < now(), regardless of anything else.

// Opt-in — the timeless provenance question, for evidence already collected.
const archived = await verifyReceipt(body, receipt, EXPECTED_ATTESTER, { mode: "archival" });
// same as: const archived = await verifyProvenance(body, receipt, EXPECTED_ATTESTER);
```

Archival mode sets aside **only** the expiry check. Hash match, signature recovery under the consensus domain, domain-divergence rejection, and the pinned-attester check (`attesterMatch === true`) are all still fail-closed exactly as in the default mode — a tampered payload, a wrong signer, a forked domain, or an omitted attester still returns `verified:false` in archival mode too.

There is no way to reach the archival answer by accident: it requires literally passing `{ mode: "archival" }` (any other value, a typo, or an omitted `opts` falls back to the default), or calling the separately-named `verifyProvenance(...)`. And the result never hides that it took the shortcut — every verdict carries:

- `mode: "act" | "archival"` — which question was asked.
- `assertion: "safe-to-act-now" | "provenance-only-timeless" | "not-verified"` — what `verified` actually means here. Only `"safe-to-act-now"` means it's safe to act.
- `expired: boolean` — surfaced independently, so an archival pass on a receipt past its deadline still shows `expired: true` right next to `verified: true`. It is never silently dropped or folded away.
- `reason` — on an archival pass, the text says provenance holds and explicitly states it is **not** a freshness or safety-to-act claim.

**What archival mode still cannot prove:** *when* the bytes were observed. The receipt's only temporal field is `deadline` — a signer-chosen expiry set at signing time — not a signed record of when the payload existed. There is no signed timestamp in this format. If you need to prove a receipt existed *before* some external date (an existence-in-time claim, not just an authenticity claim), you need an independent anchor outside this package — e.g. publishing the receipt hash to a public timestamping service or an append-only log — this package only ever answers "who signed these bytes," never "and at what point in time did they do it."

## Hybrid post-quantum stamp (opt-in)

The classical receipt is an EIP-712 secp256k1 signature. You can add a second signature, ML-DSA-65 (FIPS 204), over the same stamp. A buyer who pins the PQ key then no longer depends on secp256k1 alone. The classical `X-BYTE-Attestation` header does not change, and existing verifiers keep working.

- **Producer:** set `pqAttestationKey` (an ML-DSA-65 PKCS#8 PEM string or a `KeyObject`). In the delivery tier you can instead set `X402_MIDDLEWARE_ATTESTATION_PQ_KEY_FILE` to a PEM file path. Signing uses `node:crypto` and **needs Node 24.15.0 or later**. A configured key that cannot be loaded throws at construction.
- **Wire:** each 200 also carries `X-BYTE-Attestation-PQ: {"v":1,"alg":"ML-DSA-65","kid":"…","sig":"<base64url>"}`, about 4.5 KB. The signed message is `"BYTE-Attestation-PQ/v1" ‖ 0x00 ‖ <the 32-byte EIP-712 digest the secp256k1 key signs>`.
- **Public key:** it is published out of band in the manifest entry (`receipt.pq.publicKey`, base64url, 1,952 bytes) and never sent per response.
- **Browser buyers:** if your host sets its own `Access-Control-Expose-Headers`, add `X-BYTE-Attestation-PQ` to it. Otherwise a browser buyer that pins the key never sees the header and always gets `pq_missing`.
- **Buyer:** pin that key and call `verifyHybridReceipt(body, attestationHeader, pqHeader, { expectedAttester, pqPublicKey })`, or pass `{ pq: { publicKey, header } }` to `verifyReceipt` / `verifyEmbeddedAttestation`. With a PQ key pinned, the result is `verified:false` if the PQ header is missing, malformed, from another key or invalid. Without a pin, the verdict is the classical one, exactly as before.
- **Verifying uses `@noble/post-quantum`**, an optional peer dependency (`npm i @noble/post-quantum@0.8.0`) that runs on Node 20.19 or later. If you pin a key without installing it, the result is `verified:false` (`pq_lib_missing`).
- `@noble/post-quantum` has no independent audit yet. That is one reason this is a hybrid next to the classical signature and never replaces it. Like the classical receipt, it covers authenticity and tamper-evidence of the bytes, never their correctness.

## Fail-closed by design

- **Facilitator unreachable → 503.** Paid routes fail closed and are **never** served free while the x402 facilitator is down. The middleware retries the facilitator handshake in the background; until it's ready, every paid request gets a 503.
- **Upstream error or schema violation → 502, no receipt.** A paid buyer gets an honest error, never a *signed* payload that violates the advertised `schema`.

## Telemetry & score

```ts
const handler = trustMiddleware({ /* ... */ });
app.use("/quote", handler);

// basic uptime/latency read-back (default in-memory sink)
const score = handler.getScore();
// { calls, okCalls, uptime, p50LatencyMs, p95LatencyMs, totalBytes, note }
```

Point `telemetrySink` at your own store (Postgres, the PPB indexer) to feed PQS/DQI. The score's `note` always states it is **uncalibrated** delivery telemetry, not a quality SLA.

## Discovery

```ts
const handler = trustMiddleware({
  upstream, price: { perCallUsdc: "0.01" }, payTo,
  discovery: { list: true, name: "Acme Quotes", description: "Real-time quotes", category: "financial" },
});

// serve a well-known manifest entry for x402 indexers
app.get("/.well-known/x402.json", (_req, res) => {
  res.json({ x402Version: 1, resources: [handler.manifestEntry("https://acme.example/quote")] });
});
```

## Changelog

**0.4.0**
- **New, non-breaking: opt-in hybrid post-quantum stamp.** It adds `X-BYTE-Attestation-PQ` (ML-DSA-65) next to the unchanged classical receipt, plus `verifyHybridReceipt` and a `pq` option on `verifyReceipt` / `verifyEmbeddedAttestation`, and publishes the key in the manifest's `receipt.pq`. See [Hybrid post-quantum stamp](#hybrid-post-quantum-stamp-opt-in). Without a PQ key or pin, behaviour is byte-identical to 0.3.0.
- **A request-time PQ signing failure is logged.** If a configured PQ key fails to sign a paid response, the response is refused with a 503 whose body holds only `error: "attestation_pq_unavailable"` and a fixed `detail`, never the signing error's text. The server writes one `console.error` line with the signing error's message; key material is never logged.
- **Package metadata:** 0.4.0 declares `engines.node` `>=20.19.0` and lists `@noble/post-quantum` 0.8.0 as an optional peer dependency. Neither was in 0.3.0.

**0.3.0**
- **New, non-breaking: opt-in `archival` mode** on `verifyReceipt` and `verifyEmbeddedAttestation` (`{ mode: "archival" }`), plus a separately-named `verifyProvenance(...)` convenience export. Answers the timeless provenance question ("did this key sign these exact bytes, ever?") instead of the default freshness-gated question ("is this safe to act on now?") — see [Two different questions](#two-different-questions-safe-to-act-now-vs-did-this-key-sign-this-ever) above. Default behavior (no `opts`, or any `mode` other than the literal `"archival"`) is byte-identical to 0.2.0 — every 0.2.0 test still passes unchanged. `ReceiptVerdict` gained `mode` and `assertion` fields so a verdict is self-describing and can't be misread later as the other question's answer.

**0.2.0**
- **Breaking: `verifyReceipt` is fail-closed by default.** Omitting `expectedAttester` now returns `verified:false` (previously it verified with a softened reason). Pin the attester you trust as the third argument to get `verified:true`.
- **New:** `verifyEmbeddedAttestation(receivedBody, attestationHeader, expectedAttester?)` — parses the `X-BYTE-Attestation` header and verifies it in one call; fails closed (never throws) on a missing/unparseable header.
- **Quickstart fix:** the README/example now settle on Base Sepolia against the public discoverable facilitator out of the box (no 503, no keys). See "Going to mainnet" for the real-USDC swap.

## Framework-agnostic core

Non-Express hosts can use the core directly: instantiate `TrustEngine`, gate it behind any x402 payment check, and call `engine.fulfill()` once payment is verified.

**Settle only after `fulfill()` returns.** Settle the x402 payment only when `engine.fulfill()` has returned a `status` below 400. Never settle on a 502 or a 503 (for example `attestation_pq_unavailable`): the buyer got no data. The Express adapter already works this way.

```ts
import { TrustEngine } from "@foreseal/gate/core";
```

---

**Want the pre-wired, deploy-ready kit?** Server + example upstream + offline verify demo + deploy guide — the integration afternoon, done. The packages here stay free MIT; the kit is the assembly + walkthrough. $39 → https://payperbyte.gumroad.com/l/nszyv

## License

MIT © BYTEDev Inc.
