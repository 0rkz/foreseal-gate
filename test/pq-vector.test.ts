/**
 * Hybrid post-quantum stamp — VERIFY-ONLY suite. Needs no ML-DSA signing, so it
 * runs on the engines floor (Node >= 20.19) as well as on Node 24.
 *
 * test/fixtures/pq-hybrid-vector.json is the shared cross-implementation vector
 * (byte-identical copies in the SDK and the x402-gateway tests). It holds public
 * data only: the ML-DSA keys were generated in-process and discarded, and the
 * classical key is the well-known dev key.
 *
 * Also guards the bundling property: no module under src/ statically imports a
 * Node built-in, so the verify path bundles for browsers and edge runtimes.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import type { Hex } from "viem";
import { verifyHybridReceipt, verifyReceipt, parsePqHeader, parseReceiptHeader } from "../src/core/index.js";
import { __forcePqLibMissingForTests } from "../src/core/pq.js";

const HERE = fileURLToPath(new URL(".", import.meta.url));
const V = JSON.parse(readFileSync(join(HERE, "fixtures", "pq-hybrid-vector.json"), "utf8")) as {
  body: string;
  attestationHeader: string;
  pqHeader: string;
  attester: Hex;
  pqPublicKey: string;
  pqKid: string;
  otherPqPublicKey: string;
};

after(() => __forcePqLibMissingForTests(false));

test("vector: hybrid verify passes on this Node (noble verifies the node:crypto signature)", async () => {
  const v = await verifyHybridReceipt(V.body, V.attestationHeader, V.pqHeader, {
    expectedAttester: V.attester,
    pqPublicKey: V.pqPublicKey,
  });
  assert.equal(v.verified, true, v.reason);
  assert.equal(v.pq?.code, "ok");
  assert.equal(v.pq?.kid, V.pqKid);
});

test("vector: stripped PQ header, other pinned key, or missing lib → verified=false", async () => {
  const opts = { expectedAttester: V.attester, pqPublicKey: V.pqPublicKey };
  const stripped = await verifyHybridReceipt(V.body, V.attestationHeader, undefined, opts);
  assert.equal(stripped.verified, false);
  assert.equal(stripped.pq?.code, "pq_missing");
  const other = await verifyHybridReceipt(V.body, V.attestationHeader, V.pqHeader, {
    ...opts,
    pqPublicKey: V.otherPqPublicKey,
  });
  assert.equal(other.verified, false);
  assert.equal(other.pq?.code, "pq_kid_mismatch");
  __forcePqLibMissingForTests(true);
  const noLib = await verifyHybridReceipt(V.body, V.attestationHeader, V.pqHeader, opts);
  __forcePqLibMissingForTests(false);
  assert.equal(noLib.verified, false);
  assert.equal(noLib.pq?.code, "pq_lib_missing");
});

test("vector: no pin → the classical verdict, no pq field", async () => {
  const receipt = parseReceiptHeader(V.attestationHeader);
  assert.ok(receipt);
  const v = await verifyReceipt(V.body, receipt, V.attester);
  assert.equal(v.verified, true, v.reason);
  assert.equal("pq" in v, false);
});

test("vector: a polluted Object.prototype.kid/.sig cannot complete a PQ header", async () => {
  const real = JSON.parse(V.pqHeader) as { kid: string; sig: string };
  const proto = Object.prototype as Record<string, unknown>;
  proto.kid = real.kid;
  proto.sig = real.sig;
  try {
    assert.equal(parsePqHeader('{"v":1,"alg":"ML-DSA-65"}'), null);
    const v = await verifyHybridReceipt(V.body, V.attestationHeader, '{"v":1,"alg":"ML-DSA-65"}', {
      expectedAttester: V.attester,
      pqPublicKey: V.pqPublicKey,
    });
    assert.equal(v.verified, false);
    assert.equal(v.pq?.code, "pq_malformed");
  } finally {
    delete proto.kid;
    delete proto.sig;
  }
});

// Whole-file scan (multi-line imports included). Type-only imports are erased
// at compile time and are allowed; `typeof import("node:…")` is a type, too.
const BUILTIN = "(?:node:[a-z_/]+|fs|crypto|path|os|url|http|https|net|stream|buffer|child_process|worker_threads|util|zlib|events)";
const NODE_IMPORT_PATTERNS: RegExp[] = [
  // import { a,\n b } from "node:fs";  export { x } from "node:crypto";
  new RegExp(`^\\s*(?:import|export)\\s+(?!type\\b)[^;]*?\\bfrom\\s*["']${BUILTIN}["']`, "gm"),
  // bare side-effect import: import "node:fs";
  new RegExp(`^\\s*import\\s*["']${BUILTIN}["']`, "gm"),
  // dynamic import (not a `typeof import(...)` type)
  new RegExp(`(?<!typeof\\s)\\bimport\\(\\s*["']${BUILTIN}["']`, "g"),
  new RegExp(`\\brequire\\(\\s*["']${BUILTIN}["']`, "g"),
];
function nodeImports(src: string): string[] {
  const hits: string[] = [];
  for (const re of NODE_IMPORT_PATTERNS) for (const m of src.matchAll(re)) hits.push(m[0].replace(/\s+/g, " ").trim());
  return hits;
}

test("bundling guard: the scanner itself catches every static/dynamic form and allows type-only", () => {
  const caught = [
    'import { readFileSync } from "node:fs";',
    'import {\n  readFileSync,\n  statSync,\n} from "node:fs";',
    'import "node:fs";',
    "import * as c from 'crypto';",
    'export { sign } from "node:crypto";',
    'const m = await import("node:crypto");',
    'const fs = require("fs");',
  ];
  for (const s of caught) assert.equal(nodeImports(s).length, 1, `must catch: ${s}`);
  const allowed = [
    'import type { KeyObject } from "node:crypto";',
    'type C = typeof import("node:crypto");',
    'import { hashTypedData } from "viem";',
    ' * node:crypto is reached through process.getBuiltinModule',
  ];
  for (const s of allowed) assert.deepEqual(nodeImports(s), [], `must allow: ${s}`);
});

test("bundling: no module under src/ statically imports a Node built-in", () => {
  const SRC = join(HERE, "..", "src");
  const files: string[] = [];
  const walk = (d: string): void => {
    for (const n of readdirSync(d)) {
      const p = join(d, n);
      if (statSync(p).isDirectory()) walk(p);
      else if (p.endsWith(".ts")) files.push(p);
    }
  };
  walk(SRC);
  assert.ok(files.length > 5, "found the source files");
  const offenders: string[] = [];
  for (const f of files) for (const hit of nodeImports(readFileSync(f, "utf8"))) offenders.push(`${f}: ${hit}`);
  assert.deepEqual(offenders, []);
});
