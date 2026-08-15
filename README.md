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
| **delivery-integrity** (default) | the PayPerByte middleware attester key | *"PayPerByte delivered exactly these bytes at time T, tamper-evident in transit."* The recovered signer is the PPB attester. |
| **provenance** (opt-in) | **your** key (`providerSigner`) | *"This provider vouches these bytes are theirs."* The recovered signer is you. |

We can't attest to the **provenance** of data we didn't produce — so delivery-integrity is sold as exactly what it is (a signed, timestamped receipt of *what was served*, tamper-evident). Bring your own key for the stronger provenance claim. **Never market delivery-integrity as provenance.**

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

**0.2.0**
- **Breaking: `verifyReceipt` is fail-closed by default.** Omitting `expectedAttester` now returns `verified:false` (previously it verified with a softened reason). Pin the attester you trust as the third argument to get `verified:true`.
- **New:** `verifyEmbeddedAttestation(receivedBody, attestationHeader, expectedAttester?)` — parses the `X-BYTE-Attestation` header and verifies it in one call; fails closed (never throws) on a missing/unparseable header.
- **Quickstart fix:** the README/example now settle on Base Sepolia against the public discoverable facilitator out of the box (no 503, no keys). See "Going to mainnet" for the real-USDC swap.

## Framework-agnostic core

Non-Express hosts can use the core directly: instantiate `TrustEngine`, gate it behind any x402 payment check, and call `engine.fulfill()` once payment is verified.

```ts
import { TrustEngine } from "@foreseal/gate/core";
```

---

**Want the pre-wired, deploy-ready kit?** Server + example upstream + offline verify demo + deploy guide — the integration afternoon, done. The packages here stay free MIT; the kit is the assembly + walkthrough. $39 → https://payperbyte.gumroad.com/l/nszyv

## License

MIT © BYTEDev Inc.
