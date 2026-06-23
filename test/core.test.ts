/**
 * Pure-function unit tests: pricing, network resolution, schema subset.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  usdcToAtomic,
  resolvePrice,
  meteredAtomic,
  resolveNetwork,
  networkInfo,
  validateAgainstSchema,
  TrustEngine,
} from "../src/core/index.js";
import type { TrustMiddlewareConfig } from "../src/core/index.js";

// A minimal valid config with attestation OFF (so construction needs no key) —
// `upstream` is supplied per-case to exercise the SSRF scheme guard.
const BASE_CFG: Omit<TrustMiddlewareConfig, "upstream"> = {
  price: { perCallUsdc: "0.01" },
  payTo: "0x07B8C1D531958A3193eA527aea52A9f26bcfE91B",
  network: "base-sepolia",
  attestation: "off",
};

test("usdcToAtomic converts 6-decimal USDC strings", () => {
  assert.equal(usdcToAtomic("0.05"), "50000");
  assert.equal(usdcToAtomic("1"), "1000000");
  assert.equal(usdcToAtomic("0.000001"), "1");
  assert.equal(usdcToAtomic("12.5"), "12500000");
});

test("resolvePrice: per-call advertises the flat amount", () => {
  const p = resolvePrice({ perCallUsdc: "0.01" });
  assert.equal(p.model, "per-call");
  assert.equal(p.challengeAtomic, "10000");
});

test("resolvePrice: per-KB advertises the floor as the challenge", () => {
  const p = resolvePrice({ perKBUsdc: "0.005", floorUsdc: "0.001" });
  assert.equal(p.model, "per-kb");
  assert.equal(p.challengeAtomic, "1000"); // the floor
  assert.equal(p.perKBAtomic, "5000");
  assert.equal(p.floorAtomic, "1000");
});

test("meteredAtomic: per-byte metering above the floor", () => {
  const p = resolvePrice({ perKBUsdc: "0.005", floorUsdc: "0.001" });
  // 4 KB → ceil(4096/1024)=4 → 4 * 5000 = 20000 (> floor 1000)
  assert.equal(meteredAtomic(p, 4096), "20000");
  // tiny payload floors
  assert.equal(meteredAtomic(p, 10), "5000"); // 1 KB * 5000 = 5000 > 1000 floor
});

test("resolveNetwork: aliases and raw CAIP-2", () => {
  assert.equal(resolveNetwork("base"), "eip155:8453");
  assert.equal(resolveNetwork("base-sepolia"), "eip155:84532");
  assert.equal(resolveNetwork(undefined), "eip155:8453");
  assert.equal(resolveNetwork("eip155:42161"), "eip155:42161");
});

test("networkInfo: Base mainnet has canonical USDC; unknown never claims mainnet", () => {
  const base = networkInfo("eip155:8453");
  assert.equal(base.status, "mainnet");
  assert.ok(base.usdcAddress);
  const unknown = networkInfo("eip155:99999");
  assert.equal(unknown.status, "testnet");
});

test("schema subset: valid passes, drift fails", () => {
  const schema = {
    type: "object",
    required: ["verdict", "score"],
    properties: {
      verdict: { type: "string", enum: ["ALLOW", "WARN", "BLOCK"] },
      score: { type: "number" },
      signals: { type: "array", items: { type: "string" } },
    },
  };
  assert.equal(
    validateAgainstSchema(
      JSON.stringify({ verdict: "ALLOW", score: 0.9, signals: ["a", "b"] }),
      schema,
    ).valid,
    true,
  );
  // missing required
  assert.equal(validateAgainstSchema(JSON.stringify({ verdict: "ALLOW" }), schema).valid, false);
  // wrong enum
  assert.equal(
    validateAgainstSchema(JSON.stringify({ verdict: "MAYBE", score: 1 }), schema).valid,
    false,
  );
  // wrong nested item type
  assert.equal(
    validateAgainstSchema(
      JSON.stringify({ verdict: "ALLOW", score: 1, signals: [1, 2] }),
      schema,
    ).valid,
    false,
  );
  // not JSON
  assert.equal(validateAgainstSchema("not json", schema).valid, false);
});

// ── SSRF guard (1/3): upstream scheme validation at construction ──────────────
test("TrustEngine: rejects a non-http(s) upstream (SSRF scheme guard)", () => {
  for (const bad of [
    "file:///etc/passwd",
    "ftp://internal-host/secret",
    "data:text/plain,leak",
    "gopher://169.254.169.254/",
  ]) {
    assert.throws(
      () => new TrustEngine({ ...BASE_CFG, upstream: bad }),
      /upstream must be http\(s\)/,
      `must reject non-http upstream: ${bad}`,
    );
  }
});

test("TrustEngine: rejects a malformed upstream URL", () => {
  assert.throws(
    () => new TrustEngine({ ...BASE_CFG, upstream: "not a url" }),
    /invalid upstream URL/,
  );
});

test("TrustEngine: accepts http and https upstreams", () => {
  assert.doesNotThrow(
    () => new TrustEngine({ ...BASE_CFG, upstream: "http://127.0.0.1:8080/quote" }),
  );
  assert.doesNotThrow(
    () => new TrustEngine({ ...BASE_CFG, upstream: "https://api.example.com/quote" }),
  );
});
