/**
 * Hybrid post-quantum stamp (ML-DSA-65 next to EIP-712).
 *
 * Signing is node:crypto (needs Node >= 24.15); verifying is @noble/post-quantum,
 * so every positive case here is also a cross-implementation check
 * (node:crypto-signed, noble-verified).
 *
 * Test keys only: ML-DSA keys are generated in-process per run; the secp256k1
 * keys are the well-known dev keys the other suites use. Nothing is written to
 * disk except a temp PEM for the env-file case (removed after).
 */

import { test as nodeTest, after } from "node:test";
import http from "node:http";
import type { AddressInfo } from "node:net";
import assert from "node:assert/strict";
import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { recoverAddress, type Hex } from "viem";
import {
  AttestationProducer,
  signerFromKey,
  verifyReceipt,
  verifyEmbeddedAttestation,
  verifyHybridReceipt,
  buildDomain,
  pqSignerFromKey,
  signPqStamp,
  stampDigest,
  pqMessage,
  pqKid,
  encodePqHeader,
  parsePqHeader,
  toBase64Url,
  fromBase64Url,
  PQ_HEADER,
  ML_DSA_65_SIGNATURE_BYTES,
  TrustEngine,
  type ByteAttestation,
  type PqAttestation,
  type PqSigner,
} from "../src/core/index.js";
import { __forcePqLibMissingForTests } from "../src/core/pq.js";
import { nodeFloorHint } from "../src/core/pq-signer.js";

const KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
const OTHER_KEY =
  "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a";

function mlDsaKey(): KeyObject {
  return generateKeyPairSync("ml-dsa-65").privateKey;
}

// This file is the SIGNING suite: it needs node:crypto ML-DSA and its
// raw-public key export (Node >= 24.15). On an older Node every test here is
// skipped VISIBLY; the verify-only path (the engines floor, Node >= 20.19) is
// covered by test/pq-vector.test.ts. Keygen alone passes on 24.6-24.14, so the
// probe also exports raw-public, as the signer does.
const ML_DSA_SIGNING = (() => {
  try {
    generateKeyPairSync("ml-dsa-65").publicKey.export({ format: "raw-public" });
    return true;
  } catch {
    return false;
  }
})();
const SKIP: string | false = ML_DSA_SIGNING
  ? false
  : `ML-DSA signing needs Node >= 24.15.0 (this is ${process.version})`;
const test = (name: string, fn: () => unknown): void => {
  nodeTest(name, { skip: SKIP }, fn as () => void);
};

const PQ_PRIV = ML_DSA_SIGNING ? mlDsaKey() : (null as unknown as KeyObject);
const PQ: PqSigner = ML_DSA_SIGNING ? pqSignerFromKey(PQ_PRIV) : (null as unknown as PqSigner);
const PQ_OTHER: PqSigner = ML_DSA_SIGNING ? pqSignerFromKey(mlDsaKey()) : (null as unknown as PqSigner);
const PQ_PEM = ML_DSA_SIGNING ? (PQ_PRIV.export({ format: "pem", type: "pkcs8" }) as string) : "";

const producer = new AttestationProducer({ signer: signerFromKey(KEY), pqSigner: ML_DSA_SIGNING ? PQ : undefined });
const ATTESTER = producer.attesterAddress() as Hex;

async function stamp(body: string): Promise<{ receipt: ByteAttestation; pq: PqAttestation; pqHeader: string; header: string }> {
  const s = await producer.signStamp(new TextEncoder().encode(body));
  assert.ok(s.pq, "producer with a PQ signer must emit a PQ stamp");
  return { receipt: s.receipt, pq: s.pq, pqHeader: encodePqHeader(s.pq), header: JSON.stringify(s.receipt) };
}

function flipSig(pq: PqAttestation): string {
  const sig = fromBase64Url(pq.sig)!;
  sig[100] ^= 0x01;
  return encodePqHeader({ ...pq, sig: toBase64Url(sig) });
}

after(() => __forcePqLibMissingForTests(false));

// ── positive + cross-implementation ──────────────────────────────────────────

test("hybrid: node:crypto-signed stamp verifies (classical AND PQ) with noble", async () => {
  const body = JSON.stringify({ ok: true, n: 1 });
  const { receipt, pqHeader } = await stamp(body);
  const v = await verifyReceipt(body, receipt, ATTESTER, { pq: { publicKey: PQ.publicKey, header: pqHeader } });
  assert.equal(v.verified, true, v.reason);
  assert.equal(v.assertion, "safe-to-act-now");
  assert.equal(v.pq?.verified, true);
  assert.equal(v.pq?.code, "ok");
  assert.equal(v.pq?.kid, PQ.kid);
});

test("hybrid: a base64url-encoded pinned public key works the same as raw bytes", async () => {
  const body = "plain text body";
  const { receipt, pqHeader } = await stamp(body);
  const v = await verifyReceipt(body, receipt, ATTESTER, {
    pq: { publicKey: toBase64Url(PQ.publicKey), header: pqHeader },
  });
  assert.equal(v.verified, true, v.reason);
});

test("the PQ message binds the EXACT EIP-712 digest the secp256k1 key signed", async () => {
  const body = JSON.stringify({ digest: "binding" });
  const { receipt } = await stamp(body);
  const digest = stampDigest(buildDomain(), receipt);
  // The classical signature recovers from this very digest → same stamp.
  const rec = await recoverAddress({ hash: digest, signature: receipt.signature as Hex });
  assert.equal(rec.toLowerCase(), ATTESTER.toLowerCase());
  const m = pqMessage(digest);
  assert.equal(new TextDecoder().decode(m.subarray(0, 22)), "BYTE-Attestation-PQ/v1");
  assert.equal(m[22], 0);
  assert.equal(m.length, 22 + 1 + 32);
});

test("PQ stamp uses the same deadline as the classical receipt", async () => {
  const body = "deadline";
  const { receipt, pq } = await stamp(body);
  // Re-signing the same fields with a different deadline must NOT verify.
  const moved = signPqStamp(PQ, buildDomain(), { ...receipt, deadline: receipt.deadline + 1 });
  const ok = await verifyReceipt(body, receipt, ATTESTER, { pq: { publicKey: PQ.publicKey, header: encodePqHeader(pq) } });
  const bad = await verifyReceipt(body, receipt, ATTESTER, { pq: { publicKey: PQ.publicKey, header: encodePqHeader(moved) } });
  assert.equal(ok.verified, true, ok.reason);
  assert.equal(bad.verified, false);
  assert.equal(bad.pq?.code, "pq_bad_signature");
});

// ── fail-closed cases (PQ key pinned) ────────────────────────────────────────

test("pinned + PQ header MISSING → verified=false (stripped PQ signature)", async () => {
  const body = "strip";
  const { receipt } = await stamp(body);
  for (const header of [undefined, null, "", []] as const) {
    const v = await verifyReceipt(body, receipt, ATTESTER, {
      pq: { publicKey: PQ.publicKey, header: header as unknown as string },
    });
    assert.equal(v.verified, false);
    assert.equal(v.assertion, "not-verified");
    assert.equal(v.pq?.code, "pq_missing", `header=${JSON.stringify(header)}`);
    // The classical leg alone was fine — the PQ requirement is what failed.
    assert.equal(v.signerMatch, true);
    assert.equal(v.hashMatch, true);
  }
});

test("pinned + bit-flipped PQ signature → verified=false", async () => {
  const body = "flip";
  const { receipt, pq } = await stamp(body);
  const v = await verifyReceipt(body, receipt, ATTESTER, { pq: { publicKey: PQ.publicKey, header: flipSig(pq) } });
  assert.equal(v.verified, false);
  assert.equal(v.pq?.code, "pq_bad_signature");
});

test("pinned key ≠ signing key → kid mismatch → verified=false", async () => {
  const body = "wrong key";
  const { receipt, pqHeader } = await stamp(body);
  const v = await verifyReceipt(body, receipt, ATTESTER, { pq: { publicKey: PQ_OTHER.publicKey, header: pqHeader } });
  assert.equal(v.verified, false);
  assert.equal(v.pq?.code, "pq_kid_mismatch");
});

test("forged kid (claims the pinned key) but signed by another key → bad signature", async () => {
  const body = "forged kid";
  const { receipt } = await stamp(body);
  const other = signPqStamp(PQ_OTHER, buildDomain(), receipt);
  const forged = encodePqHeader({ ...other, kid: PQ.kid });
  const v = await verifyReceipt(body, receipt, ATTESTER, { pq: { publicKey: PQ.publicKey, header: forged } });
  assert.equal(v.verified, false);
  assert.equal(v.pq?.code, "pq_bad_signature");
});

test("body tampered → verified=false even though both signatures are intact", async () => {
  const body = JSON.stringify({ price: 100 });
  const { receipt, pqHeader } = await stamp(body);
  const v = await verifyReceipt(JSON.stringify({ price: 101 }), receipt, ATTESTER, {
    pq: { publicKey: PQ.publicKey, header: pqHeader },
  });
  assert.equal(v.verified, false);
  assert.equal(v.hashMatch, false);
});

test("classical signature bad but PQ signature good → verified=false", async () => {
  const body = "classical broken";
  const { receipt, pqHeader } = await stamp(body);
  // Swap in a classical signature from ANOTHER key over the same fields: PQ
  // still covers the (unchanged) fields, classical no longer recovers.
  const otherProducer = new AttestationProducer({ signer: signerFromKey(OTHER_KEY) });
  const otherReceipt = await otherProducer.signBody(body);
  const broken: ByteAttestation = { ...receipt, signature: otherReceipt.signature };
  const v = await verifyReceipt(body, broken, ATTESTER, { pq: { publicKey: PQ.publicKey, header: pqHeader } });
  assert.equal(v.verified, false);
  assert.equal(v.signerMatch, false);
  assert.equal(v.pq?.verified, true, "the PQ leg itself is still valid here");
});

test("PQ library missing (optional peer absent) → verified=false, pq_lib_missing", async () => {
  const body = "no lib";
  const { receipt, pqHeader } = await stamp(body);
  __forcePqLibMissingForTests(true);
  try {
    const v = await verifyReceipt(body, receipt, ATTESTER, { pq: { publicKey: PQ.publicKey, header: pqHeader } });
    assert.equal(v.verified, false);
    assert.equal(v.pq?.code, "pq_lib_missing");
  } finally {
    __forcePqLibMissingForTests(false);
  }
});

test("pq option present but no usable publicKey → verified=false (never a silent downgrade)", async () => {
  const body = "no key";
  const { receipt, pqHeader } = await stamp(body);
  const cases: unknown[] = [
    { header: pqHeader },
    { publicKey: undefined, header: pqHeader },
    { publicKey: "", header: pqHeader },
    { publicKey: new Uint8Array(10), header: pqHeader },
    { publicKey: "!!not-base64url!!", header: pqHeader },
    null,
    42,
  ];
  for (const pq of cases) {
    const v = await verifyReceipt(body, receipt, ATTESTER, { pq } as never);
    assert.equal(v.verified, false, `pq=${String(pq)}`);
    assert.equal(v.pq?.code, "pq_key_invalid");
  }
});

test("hostile opts.pq (throwing getter / revoked Proxy) → verified=false, never throws", async () => {
  const body = "hostile";
  const { receipt } = await stamp(body);
  const throwing = Object.defineProperty({}, "pq", {
    enumerable: true,
    get() {
      throw new Error("boom");
    },
  });
  const { proxy, revoke } = Proxy.revocable({}, {});
  revoke();
  for (const opts of [throwing, { pq: proxy }, { pq: { publicKey: proxy, header: proxy } }]) {
    const v = await verifyReceipt(body, receipt, ATTESTER, opts as never);
    assert.equal(v.verified, false);
    assert.ok(v.pq, "PQ was requested → verdict must carry the PQ leg");
  }
});

test("malformed PQ headers are rejected by the parser", async () => {
  const body = "parse";
  const { pq } = await stamp(body);
  const good = encodePqHeader(pq);
  assert.ok(parsePqHeader(good));
  assert.ok(parsePqHeader([good]));
  const bad = [
    "not json",
    "null",
    "[]",
    JSON.stringify({ ...pq, v: 2 }),
    JSON.stringify({ ...pq, alg: "ML-DSA-44" }),
    JSON.stringify({ ...pq, kid: pq.kid.slice(1) }),
    JSON.stringify({ ...pq, kid: pq.kid.slice(0, 21) + "+" }),
    JSON.stringify({ ...pq, sig: pq.sig.slice(4) }),
    JSON.stringify({ ...pq, sig: pq.sig + "==" }),
    JSON.stringify({ ...pq, sig: pq.sig.replace(/-/g, "+") + "A" }),
  ];
  for (const b of bad) assert.equal(parsePqHeader(b), null, b.slice(0, 60));
  const v = await verifyReceipt(body, (await stamp(body)).receipt, ATTESTER, {
    pq: { publicKey: PQ.publicKey, header: "not json" },
  });
  assert.equal(v.pq?.code, "pq_malformed");
});

// ── no pin: classical behaviour unchanged ────────────────────────────────────

test("no PQ pin → the verdict is exactly the classical one (no pq field)", async () => {
  const body = "classical only";
  const { receipt } = await stamp(body);
  const plain = await verifyReceipt(body, receipt, ATTESTER);
  const withEmpty = await verifyReceipt(body, receipt, ATTESTER, {});
  assert.equal(plain.verified, true, plain.reason);
  assert.equal("pq" in plain, false);
  assert.deepEqual(withEmpty, plain);
});

test("old stamps (classical producer, no PQ) still verify classically", async () => {
  const classicalOnly = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = "legacy";
  const s = await classicalOnly.signStamp(new TextEncoder().encode(body));
  assert.equal(s.pq, null);
  const v = await verifyEmbeddedAttestation(body, JSON.stringify(s.receipt), ATTESTER);
  assert.equal(v.verified, true, v.reason);
  assert.equal("pq" in v, false);
  // …but a verifier that pins a PQ key rejects them (fail closed).
  const pinned = await verifyEmbeddedAttestation(body, JSON.stringify(s.receipt), ATTESTER, {
    pq: { publicKey: PQ.publicKey, header: undefined },
  });
  assert.equal(pinned.verified, false);
  assert.equal(pinned.pq?.code, "pq_missing");
});

test("a polluted Object.prototype.pq does not change a classical verdict", async () => {
  const body = "pollution";
  const { receipt } = await stamp(body);
  const proto = Object.prototype as Record<string, unknown>;
  proto.pq = { publicKey: PQ_OTHER.publicKey, header: "x" };
  try {
    const v = await verifyReceipt(body, receipt, ATTESTER, {});
    assert.equal(v.verified, true, v.reason);
    assert.equal("pq" in v && Object.prototype.hasOwnProperty.call(v, "pq"), false);
  } finally {
    delete proto.pq;
  }
});

// ── convenience wrapper + modes ──────────────────────────────────────────────

test("verifyHybridReceipt: both legs hold → verified; missing pqPublicKey → fail closed", async () => {
  const body = "wrapper";
  const { header, pqHeader } = await stamp(body);
  const ok = await verifyHybridReceipt(body, header, pqHeader, { expectedAttester: ATTESTER, pqPublicKey: PQ.publicKey });
  assert.equal(ok.verified, true, ok.reason);
  const noKey = await verifyHybridReceipt(body, header, pqHeader, { expectedAttester: ATTESTER } as never);
  assert.equal(noKey.verified, false);
  assert.equal(noKey.pq?.code, "pq_key_invalid");
  const noClassical = await verifyHybridReceipt(body, undefined, pqHeader, {
    expectedAttester: ATTESTER,
    pqPublicKey: PQ.publicKey,
  });
  assert.equal(noClassical.verified, false);
  assert.equal(noClassical.pq?.code, "pq_stamp_invalid");
});

test("expired stamp: act mode fails even with a valid PQ leg; archival mode passes", async () => {
  const shortLived = new AttestationProducer({ signer: signerFromKey(KEY), pqSigner: PQ, ttlS: -10 });
  const body = "expired";
  const s = await shortLived.signStamp(new TextEncoder().encode(body));
  const pqh = encodePqHeader(s.pq!);
  const act = await verifyReceipt(body, s.receipt, ATTESTER, { pq: { publicKey: PQ.publicKey, header: pqh } });
  assert.equal(act.verified, false);
  assert.equal(act.expired, true);
  assert.equal(act.pq?.verified, true);
  const arch = await verifyHybridReceipt(body, JSON.stringify(s.receipt), pqh, {
    expectedAttester: ATTESTER,
    pqPublicKey: PQ.publicKey,
    mode: "archival",
  });
  assert.equal(arch.verified, true, arch.reason);
  assert.equal(arch.assertion, "provenance-only-timeless");
});

// ── signer construction (fail closed) ────────────────────────────────────────

test("pqSignerFromKey: PEM round-trip gives the same kid; wrong key types throw", () => {
  assert.equal(pqSignerFromKey(PQ_PEM).kid, PQ.kid);
  assert.equal(PQ.kid, pqKid(PQ.publicKey));
  assert.equal(PQ.publicKey.length, 1952);
  const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
  assert.throws(() => pqSignerFromKey(ec.privateKey), /ml-dsa-65/);
  assert.throws(() => pqSignerFromKey(ec.publicKey), /ml-dsa-65/);
  assert.throws(() => pqSignerFromKey("not a pem"), /could not load/);
  const mlDsa44 = generateKeyPairSync("ml-dsa-44").privateKey;
  assert.throws(() => pqSignerFromKey(mlDsa44), /ml-dsa-65/);
});

// Pure, so it runs on every Node (no skip).
nodeTest("nodeFloorHint: the Node-version hint only below 24.15.0 (numeric compare)", () => {
  for (const v of ["20.19.0", "22.23.4", "24.6.0", "24.9.0", "24.14.9"]) {
    assert.ok(nodeFloorHint(v).endsWith(`needs Node >= 24.15.0; this is Node ${v}.`), v);
  }
  for (const v of ["24.15.0", "24.16.0", "25.0.0", "26.1.3"]) {
    assert.equal(nodeFloorHint(v), "", v);
  }
});

// Needs no ML-DSA, so it also runs below the floor: the hint shows there and
// only there.
nodeTest("pqSignerFromKey: a bad PEM is blamed on the Node version only below the floor", () => {
  let msg = "";
  try {
    pqSignerFromKey("not a pem");
  } catch (err) {
    msg = (err as Error).message;
  }
  assert.match(msg, /could not load the ML-DSA-65 private key/);
  if (nodeFloorHint() === "") assert.doesNotMatch(msg, /needs Node/);
  else assert.match(msg, /needs Node >= 24\.15\.0/);
});

test("pqSignerFromKey: an ML-DSA PUBLIC-key PEM on this Node is not blamed on the Node version", () => {
  const pub = generateKeyPairSync("ml-dsa-65").publicKey.export({ format: "pem", type: "spki" }) as string;
  let msg = "";
  try {
    pqSignerFromKey(pub);
  } catch (err) {
    msg = (err as Error).message;
  }
  assert.match(msg, /could not load the ML-DSA-65 private key/);
  assert.doesNotMatch(msg, /needs Node/);
});

test("engine: PQ key via config emits a pqReceipt; a bad configured key throws at construction", async () => {
  const base = {
    upstream: "http://127.0.0.1:9/feed",
    price: { perCallUsdc: "0.001" },
    payTo: "0x000000000000000000000000000000000000dEaD" as Hex,
    attestationKey: KEY,
  };
  const withPq = new TrustEngine({ ...base, pqAttestationKey: PQ_PEM });
  assert.equal(withPq.pqPublicInfo()?.kid, PQ.kid);
  const without = new TrustEngine(base);
  assert.equal(without.pqPublicInfo(), null);
  assert.throws(() => new TrustEngine({ ...base, pqAttestationKey: "garbage" }), /could not load/);
});

test("engine: X402_MIDDLEWARE_ATTESTATION_PQ_KEY_FILE (delivery tier only); unreadable file throws", () => {
  const dir = mkdtempSync(join(tmpdir(), "gate-pq-"));
  const file = join(dir, "pq.pem");
  writeFileSync(file, PQ_PEM, { mode: 0o600 });
  const prev = process.env.X402_MIDDLEWARE_ATTESTATION_PQ_KEY_FILE;
  const base = {
    upstream: "http://127.0.0.1:9/feed",
    price: { perCallUsdc: "0.001" },
    payTo: "0x000000000000000000000000000000000000dEaD" as Hex,
    attestationKey: KEY,
  };
  try {
    process.env.X402_MIDDLEWARE_ATTESTATION_PQ_KEY_FILE = file;
    assert.equal(new TrustEngine(base).pqPublicInfo()?.kid, PQ.kid);
    // provenance tier never falls back to the PPB env key
    const prov = new TrustEngine({ ...base, attestation: "provenance", providerSigner: signerFromKey(OTHER_KEY) });
    assert.equal(prov.pqPublicInfo(), null);
    process.env.X402_MIDDLEWARE_ATTESTATION_PQ_KEY_FILE = join(dir, "missing.pem");
    assert.throws(() => new TrustEngine(base), /unreadable/);
  } finally {
    if (prev === undefined) delete process.env.X402_MIDDLEWARE_ATTESTATION_PQ_KEY_FILE;
    else process.env.X402_MIDDLEWARE_ATTESTATION_PQ_KEY_FILE = prev;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("engine: pqAttestationKey with attestation 'off' throws (never silently ignored)", () => {
  assert.throws(
    () =>
      new TrustEngine({
        upstream: "http://127.0.0.1:9/feed",
        price: { perCallUsdc: "0.001" },
        payTo: "0x000000000000000000000000000000000000dEaD" as Hex,
        attestation: "off",
        pqAttestationKey: PQ_PEM,
      }),
    /attestation is 'off'/,
  );
});

test("engine: a PQ sign failure at request time → 503 attestation_pq_unavailable, no receipt, no internal text", async () => {
  const srv = http.createServer((_req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end('{"ok":true}');
  });
  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const port = (srv.address() as AddressInfo).port;
  try {
    const engine = new TrustEngine({
      upstream: `http://127.0.0.1:${port}/feed`,
      price: { perCallUsdc: "0.001" },
      payTo: "0x000000000000000000000000000000000000dEaD" as Hex,
      attestationKey: KEY,
      pqAttestationKey: PQ_PEM,
    });
    const ok = await engine.fulfill({});
    assert.equal(ok.status, 200);
    assert.ok(ok.receipt && ok.pqReceipt, "a working PQ key stamps both");
    // Break the configured signer at request time (e.g. a provider fault).
    const signer = (engine as unknown as { producer: { pqSigner: PqSigner } }).producer.pqSigner;
    signer.sign = () => {
      throw new Error("INTERNAL-DETAIL-xyz");
    };
    const logged: string[] = [];
    const origError = console.error;
    console.error = (...a: unknown[]) => { logged.push(a.map(String).join(" ")); };
    let r: Awaited<ReturnType<typeof engine.fulfill>>;
    try {
      r = await engine.fulfill({});
    } finally {
      console.error = origError;
    }
    assert.equal(logged.length, 1, "one server-side log line per refusal");
    assert.match(logged[0]!, /FAIL CLOSED: \[pq\] ML-DSA-65 signing failed: INTERNAL-DETAIL-xyz/);
    assert.equal(r.status, 503);
    assert.equal(r.receipt, null);
    assert.equal(r.pqReceipt, null);
    const text = new TextDecoder().decode(r.bodyBytes);
    assert.equal(JSON.parse(text).error, "attestation_pq_unavailable");
    assert.ok(!text.includes("INTERNAL-DETAIL-xyz"), "internal error text never reaches the wire");
    assert.ok(!text.includes('"ok"'), "the upstream body is never served without its stamps");
  } finally {
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

// ── header size (recorded in the build handover) ─────────────────────────────

test("header size: PQ header ≈ 4.5 KB; classical + PQ stays under 8 KB", async () => {
  const body = JSON.stringify({ payloadLength: "x".repeat(5000) });
  const { header, pqHeader, pq } = await stamp(body);
  const classicalBytes = Buffer.byteLength(header);
  const pqBytes = Buffer.byteLength(pqHeader);
  const pqLine = Buffer.byteLength(`${PQ_HEADER}: ${pqHeader}\r\n`);
  console.log(
    `[header-size] X-BYTE-Attestation=${classicalBytes} B, X-BYTE-Attestation-PQ=${pqBytes} B (line incl. name+CRLF ${pqLine} B), sig=${fromBase64Url(pq.sig)!.length} B`,
  );
  assert.equal(fromBase64Url(pq.sig)!.length, ML_DSA_65_SIGNATURE_BYTES);
  assert.ok(pqBytes < 4600, `PQ header ${pqBytes} B`);
  assert.ok(classicalBytes + pqBytes < 8192, `total ${classicalBytes + pqBytes} B`);
});
