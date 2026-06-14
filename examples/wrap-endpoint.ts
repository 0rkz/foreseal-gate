/**
 * Example: a data provider wraps a public endpoint with the Trust Middleware.
 *
 *   X402_MIDDLEWARE_ATTESTATION_KEY=0x<32-byte> npx tsx examples/wrap-endpoint.ts
 *
 * Then:
 *   curl -i localhost:4010/btc-price          # → 402 (PAYMENT-REQUIRED header)
 *   # pay via an x402 client, then the paid 200 carries X-BYTE-Attestation.
 *
 * The buyer verifies that receipt with verifyReceipt() before acting (see README).
 */

import express from "express";
import { trustMiddleware } from "../src/index.js";

const app = express();
app.use(express.json());

// Wrap a throwaway third-party endpoint. The provider gets x402 USDC billing +
// a delivery-integrity receipt + telemetry, with zero changes to the upstream.
const handler = trustMiddleware({
  upstream: "https://api.coinbase.com/v2/prices/BTC-USD/spot",
  price: { perCallUsdc: "0.001" },
  payTo: "0x07B8C1D531958A3193eA527aea52A9f26bcfE91B", // the PROVIDER's USDC addr
  network: "base", // Base mainnet (eip155:8453)
  discovery: {
    list: true,
    name: "BTC Spot Price",
    description: "Real-time BTC-USD spot price",
    category: "financial",
  },
  // attestation defaults to 'delivery'; needs X402_MIDDLEWARE_ATTESTATION_KEY.
});

app.use("/btc-price", handler);

// Expose a well-known manifest so x402 indexers discover the wrapped endpoint.
app.get("/.well-known/x402.json", (_req, res) => {
  res.json({
    x402Version: 1,
    name: "Acme Data",
    resources: [handler.manifestEntry("https://acme.example/btc-price")].filter(Boolean),
  });
});

// A health/score endpoint for the provider's own dashboards.
app.get("/_score", (_req, res) => res.json(handler.getScore() ?? { note: "custom sink" }));

const port = Number(process.env.PORT || 4010);
app.listen(port, () => {
  console.log(`[example] wrapped endpoint on :${port}`);
  console.log(`[example] attester (recovered by buyers): ${handler.attesterAddress()}`);
  console.log(`[example] GET /btc-price → 402 until paid; paid 200 carries X-BYTE-Attestation`);
});
