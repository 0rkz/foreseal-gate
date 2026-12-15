/**
 * Buyer-verifier (verifyReceipt) regressions for the consensus-domain pin and
 * the fail-closed-on-malformed-receipt hardening.
 *
 *  - positive control: a producer receipt verifies under the consensus domain
 *  - a receipt signed under a FORKED domain (chainId 1) → verified=false
 *  - a present-but-divergent verifyingContract → verified=false (precise reason)
 *  - an empty / malformed receipt → verified=false, NEVER throws
 */

import { test, after } from "node:test";
import assert from "node:assert/strict";
import { keccak256, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  AttestationProducer,
  signerFromKey,
  verifyReceipt,
  verifyProvenance,
  parseReceiptHeader,
  verifyEmbeddedAttestation,
  buildDomain,
  PAYLOAD_ATTESTATION_TYPES,
  type VerifyOptions,
} from "../src/core/index.js";

const KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
const OTHER_KEY =
  "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a";

test("positive control: a producer receipt verifies under the consensus domain", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ ok: true, n: 1 });
  const receipt = await producer.signBody(body);
  const attester = producer.attesterAddress() as `0x${string}`;

  // FAIL-CLOSED: verified=true requires the expected attester to be pinned.
  const v = await verifyReceipt(body, receipt, attester);
  assert.equal(v.verified, true, v.reason);
  assert.equal(v.hashMatch, true);
  assert.equal(v.signerMatch, true);
});

test("domain pin: a receipt signed under chainId 1 → verified=false", async () => {
  const account = privateKeyToAccount(KEY);
  const body = JSON.stringify({ asset: "BTC", price: 64000 });
  const bytes = new TextEncoder().encode(body);
  const payloadHash = keccak256(bytes);
  const payloadLength = bytes.length;
  const deadline = Math.floor(Date.now() / 1000) + 300;

  // Sign the SAME struct but under a FORKED domain (chainId 1 / mainnet). A
  // verifier that trusted the wire domain would happily recover the signer and
  // pass — the pin must reject it.
  const forkedDomain = {
    name: "BYTE Library",
    version: "1",
    chainId: 1,
    verifyingContract: "0x44729bB148F46d8Db509E47b0453edc271e06e95" as Hex,
  };
  const signature = await account.signTypedData({
    domain: forkedDomain,
    types: PAYLOAD_ATTESTATION_TYPES as never,
    primaryType: "PayloadAttestation",
    message: {
      publisher: account.address,
      payloadHash,
      payloadLength: BigInt(payloadLength),
      deadline: BigInt(deadline),
    },
  });
  const receipt = {
    alg: "EIP712-PayloadAttestation" as const,
    domain: forkedDomain,
    publisher: account.address,
    payloadHash,
    payloadLength,
    deadline,
    signature,
  };

  const v = await verifyReceipt(body, receipt);
  assert.equal(
    v.verified,
    false,
    "a chainId-1 receipt must NOT verify under the consensus BYTE Library domain",
  );
  assert.match(v.reason, /consensus|domain|forked/i);
});

test("present-but-divergent verifyingContract → verified=false", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ x: 1 });
  const receipt = await producer.signBody(body);
  // Recovery still uses the canonical domain (so signer/hash would otherwise
  // pass) — the explicit divergence check rejects the lying wire domain.
  const tampered = {
    ...receipt,
    domain: {
      ...receipt.domain,
      verifyingContract: ("0x" + "de".repeat(20)) as Hex,
    },
  };
  const v = await verifyReceipt(body, tampered);
  assert.equal(v.verified, false);
  assert.match(v.reason, /consensus|domain|forked/i);
});

test("malformed receipt (empty object) → verified=false, no throw", async () => {
  // Must not deref undefined fields and crash the buyer's request path.
  const v = await verifyReceipt("{}", {} as never);
  assert.equal(v.verified, false);
  assert.match(v.reason, /malformed|incomplete|fail-closed/i);
});

test("hostile receivedBody (not string/Uint8Array) → verified=false, NEVER throws", async () => {
  // An untyped JS caller can pass anything at runtime — an already-parsed
  // response body, null, a bare number, an array, undefined, a boolean.
  // keccak256 THROWS on all of these; the guard in verifyReceipt must catch
  // it before that call, not let it escape as an uncaught TypeError.
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ ok: true, n: 1 });
  const receipt = await producer.signBody(body);
  const attester = producer.attesterAddress() as `0x${string}`;

  const hostileBodies: unknown[] = [null, 42, { ok: true }, [1, 2, 3], undefined, true, 9007199254740993n];
  for (const hostile of hostileBodies) {
    const v = await verifyReceipt(hostile as never, receipt, attester);
    assert.equal(
      v.verified,
      false,
      `expected verified=false for receivedBody=${String(hostile)}`,
    );
    assert.equal(v.hashMatch, false);
    assert.match(v.reason, /not a string or Uint8Array/i);
  }
});

// ── hostile RECEIPT FIELDS (not the wire-JSON-parseable shape) — a hand-built
// object can carry a Symbol/throwing-valueOf/throwing-getter where the parsed
// X-BYTE-Attestation header never could. Not wire-reachable, but the module's
// "never throws" contract is absolute — reaching the assert below at all
// (the `await` doesn't reject) is the proof these don't throw. ────────────────

test("hostile receipt.deadline (Symbol) → verified=false, NEVER throws", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ ok: true, n: 1 });
  const receipt = await producer.signBody(body);
  const attester = producer.attesterAddress() as `0x${string}`;

  // `receipt.deadline > 0` throws TypeError: Cannot convert a Symbol value to
  // a number — this is the exact vector the widened try/catch now covers.
  const hostile = { ...receipt, deadline: Symbol("evil") };
  const v = await verifyReceipt(body, hostile as never, attester);
  assert.equal(v.verified, false);
});

test("hostile receipt.deadline (throwing valueOf) → verified=false, NEVER throws", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ ok: true, n: 1 });
  const receipt = await producer.signBody(body);
  const attester = producer.attesterAddress() as `0x${string}`;

  const hostile = {
    ...receipt,
    deadline: {
      valueOf() {
        throw new Error("evil valueOf");
      },
    },
  };
  const v = await verifyReceipt(body, hostile as never, attester);
  assert.equal(v.verified, false);
});

test("hostile receipt.domain (throwing getter) → verified=false, NEVER throws", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ ok: true, n: 1 });
  const receipt = await producer.signBody(body);
  const attester = producer.attesterAddress() as `0x${string}`;

  // receiptDomainDiverges reads domain.name first — a throwing getter there
  // is the exact vector the widened try/catch now covers.
  const hostile = {
    ...receipt,
    domain: {
      get name() {
        throw new Error("evil getter");
      },
      version: "1",
      chainId: 421614,
      verifyingContract: "0x44729bB148F46d8Db509E47b0453edc271e06e95",
    },
  };
  const v = await verifyReceipt(body, hostile as never, attester);
  assert.equal(v.verified, false);
});

test("positive control (Uint8Array body): a producer receipt verifies over raw bytes too", async () => {
  // Do-not-over-guard check: a REAL Uint8Array body must still verify.
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const bodyStr = JSON.stringify({ ok: true, n: 2 });
  const receipt = await producer.signBody(bodyStr);
  const attester = producer.attesterAddress() as `0x${string}`;
  const bodyBytes = new TextEncoder().encode(bodyStr);

  const v = await verifyReceipt(bodyBytes, receipt, attester);
  assert.equal(v.verified, true, v.reason);
  assert.equal(v.hashMatch, true);
});

test("expired receipt → verified=false, expired=true (bytes + signer otherwise valid)", async () => {
  // ttlS negative → deadline in the past, but signed under the canonical domain.
  const producer = new AttestationProducer({ signer: signerFromKey(KEY), ttlS: -10 });
  const body = JSON.stringify({ ok: true, n: 7 });
  const receipt = await producer.signBody(body);

  const v = await verifyReceipt(body, receipt);
  assert.equal(v.hashMatch, true, "bytes are intact");
  assert.equal(v.signerMatch, true, "signature is genuine");
  assert.equal(v.expired, true, "deadline is in the past");
  assert.equal(v.verified, false, "an expired receipt must NOT verify");
  assert.match(v.reason, /expired|deadline/i);
});

test("spoofed publisher (right hash + canonical domain, wrong publisher) → verified=false", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ price: 100 });
  const receipt = await producer.signBody(body);
  // Keep the body (hash matches) and the canonical domain, but claim a DIFFERENT
  // publisher than the key that signed. The signature can no longer recover to
  // the claimed publisher → signerMatch=false → verified=false.
  const otherAddr = privateKeyToAccount(OTHER_KEY).address;
  const spoofed = { ...receipt, publisher: otherAddr };

  const v = await verifyReceipt(body, spoofed);
  assert.equal(v.hashMatch, true, "bytes are intact");
  assert.equal(v.signerMatch, false, "signature does not recover to the spoofed publisher");
  assert.equal(v.verified, false, "a spoofed-publisher receipt must NOT verify");
});

test("expectedAttester matches → verified, attesterMatch=true, reason says 'safe to act'", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ ok: 1 });
  const receipt = await producer.signBody(body);
  const attester = producer.attesterAddress() as `0x${string}`;

  const v = await verifyReceipt(body, receipt, attester);
  assert.equal(v.verified, true, v.reason);
  assert.equal(v.attesterMatch, true);
  assert.match(v.reason, /safe to act/i);
});

test("expectedAttester mismatch → verified=false even though the signer matches the publisher", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ ok: 1 });
  const receipt = await producer.signBody(body);
  const wrong = privateKeyToAccount(OTHER_KEY).address;

  const v = await verifyReceipt(body, receipt, wrong);
  assert.equal(v.hashMatch, true);
  assert.equal(v.signerMatch, true, "signer still matches the receipt's publisher");
  assert.equal(v.attesterMatch, false);
  assert.equal(v.verified, false, "a receipt not from the expected attester must NOT verify");
  assert.match(v.reason, /expected attester/i);
});

test("expectedAttester absent → verified=false (fail-closed default, no permissive pass)", async () => {
  // FAIL-CLOSED CONTRACT: omitting expectedAttester must NOT default to
  // verified. Bytes and signature are otherwise valid (hashMatch/signerMatch
  // true), but with no pinned trust root there is nothing to assert
  // "safe to act" against, so `verified` stays false.
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ ok: 1 });
  const receipt = await producer.signBody(body);

  const v = await verifyReceipt(body, receipt);
  assert.equal(v.hashMatch, true, "bytes are intact");
  assert.equal(v.signerMatch, true, "signature is genuine");
  assert.equal(v.attesterMatch, undefined, "no attester comparison was made");
  assert.equal(v.verified, false, "omitting expectedAttester must fail closed, not default-verify");
  assert.match(v.reason, /no expectedAttester/i);
});

// A realistic prototype-pollution gadget: JSON.parse gives an object with an
// OWN property literally named "__proto__" (JSON.parse does not special-case
// it — the object's real prototype is untouched). A naive recursive
// deep-merge that then does `target[key] = ...` for key="__proto__" DOES
// trigger the inherited Object.prototype.__proto__ setter, and recursing into
// it lets a nested key land on the GLOBAL Object.prototype. This is the same
// class of bug as the classic lodash-merge / minimist prototype-pollution
// CVEs — reproduced here (not just asserted) so the fix is proven against the
// actual gadget, not a hand-set property. Shared by every prototype-pollution
// test below so each one poisons a REAL merge output, not a stand-in.
function naiveDeepMerge(
  target: Record<string, unknown>,
  source: Record<string, unknown>,
): Record<string, unknown> {
  for (const key in source) {
    const val = source[key];
    if (val !== null && typeof val === "object" && !Array.isArray(val)) {
      // `target[key]` for key="__proto__" reads through the inherited
      // accessor and returns target's actual prototype (Object.prototype for
      // a plain {}) — recursing into THAT is what lets the nested key land
      // on the global prototype below.
      naiveDeepMerge(target[key] as Record<string, unknown>, val as Record<string, unknown>);
    } else {
      target[key] = val;
    }
  }
  return target;
}

test("parseReceiptHeader returns null on bad JSON (never throws)", () => {
  assert.equal(parseReceiptHeader("not json{"), null);
  assert.equal(parseReceiptHeader(""), null);
  const ok = parseReceiptHeader('{"publisher":"0xabc"}');
  assert.equal((ok as { publisher?: string } | null)?.publisher, "0xabc");
});

// Sign `body` under `domain` and return a wire receipt whose `domain` field is
// set to `wireDomain` (defaults to the signing domain). Domains are derived from
// buildDomain() so no consensus-domain-name literal is introduced in this file.
async function forgeReceipt(
  account: ReturnType<typeof privateKeyToAccount>,
  body: string,
  domain: { name: string; version: string; chainId: number; verifyingContract: `0x${string}` },
  wireDomain = domain,
) {
  const bytes = new TextEncoder().encode(body);
  const payloadHash = keccak256(bytes);
  const payloadLength = bytes.length;
  const deadline = Math.floor(Date.now() / 1000) + 300;
  const signature = await account.signTypedData({
    domain,
    types: PAYLOAD_ATTESTATION_TYPES as never,
    primaryType: "PayloadAttestation",
    message: {
      publisher: account.address,
      payloadHash,
      payloadLength: BigInt(payloadLength),
      deadline: BigInt(deadline),
    },
  });
  return {
    alg: "EIP712-PayloadAttestation" as const,
    domain: wireDomain,
    publisher: account.address,
    payloadHash,
    payloadLength,
    deadline,
    signature,
  };
}

test("consensus pin: recovery is pinned to canonical — a forked-domain sig whose WIRE domain echoes the forked signing domain still fails via signerMatch", async () => {
  // This is the mutation-lock for the pin. The wire domain equals the (forked,
  // chainId-1) signing domain, so a verifier that recovered under receipt.domain
  // would get signerMatch=true. The pin recovers under canonical → signerMatch
  // MUST be false. Mutating verify.ts recovery to `domain: receipt.domain` flips
  // signerMatch to true and turns this RED.
  const account = privateKeyToAccount(KEY);
  const body = JSON.stringify({ asset: "ETH", price: 3200 });
  const forked = { ...buildDomain(), chainId: 1 }; // name stays canonical; chain forked
  const receipt = await forgeReceipt(account, body, forked); // wire domain = forked

  const v = await verifyReceipt(body, receipt);
  assert.equal(
    v.signerMatch,
    false,
    "recovery is pinned to canonical, NOT the wire domain — a wire-trusting recovery would set this true",
  );
  assert.equal(v.verified, false, "a forked-domain receipt must NOT verify");
});

test("consensus pin: forked-domain sig with a CANONICAL wire domain (divergence check silent) still fails via signerMatch — the pin, not divergence, is the gate", async () => {
  // Load-bearing case: the wire domain LIES that it is canonical, so
  // receiptDomainDiverges does NOT fire (domainMismatch=false). Only the recovery
  // pin rejects this — the forked-domain signature can't recover to the publisher
  // under canonical → signerMatch=false → verified=false.
  const account = privateKeyToAccount(KEY);
  const body = JSON.stringify({ asset: "ETH", price: 3200 });
  const forked = { ...buildDomain(), chainId: 1 };
  const receipt = await forgeReceipt(account, body, forked, buildDomain()); // wire = canonical

  const v = await verifyReceipt(body, receipt);
  assert.equal(v.signerMatch, false, "recovery under canonical rejects the forked-domain signature");
  assert.equal(v.verified, false, "the recovery pin, not the divergence check, is the gate here");
  assert.doesNotMatch(
    v.reason,
    /forked domain/i,
    "the divergence check did NOT fire (wire domain is canonical); signerMatch is the cause",
  );
});

// ── verifyEmbeddedAttestation: parseReceiptHeader + verifyReceipt in one call ──

test("verifyEmbeddedAttestation: valid header + correct expectedAttester → verified:true", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ ok: true, n: 1 });
  const receipt = await producer.signBody(body);
  const header = JSON.stringify(receipt);
  const attester = producer.attesterAddress() as `0x${string}`;

  const v = await verifyEmbeddedAttestation(body, header, attester);
  assert.equal(v.verified, true, v.reason);
  assert.equal(v.attesterMatch, true);
});

test("verifyEmbeddedAttestation: missing/empty header → verified:false, fail-closed reason", async () => {
  const body = JSON.stringify({ ok: true, n: 1 });

  const missing = await verifyEmbeddedAttestation(body, null);
  assert.equal(missing.verified, false);
  assert.match(missing.reason, /no or unparseable X-BYTE-Attestation header/i);

  const absent = await verifyEmbeddedAttestation(body, undefined);
  assert.equal(absent.verified, false);
  assert.match(absent.reason, /no or unparseable X-BYTE-Attestation header/i);

  const empty = await verifyEmbeddedAttestation(body, "");
  assert.equal(empty.verified, false);
  assert.match(empty.reason, /no or unparseable X-BYTE-Attestation header/i);

  const unparseable = await verifyEmbeddedAttestation(body, "not json{");
  assert.equal(unparseable.verified, false);
  assert.match(unparseable.reason, /no or unparseable X-BYTE-Attestation header/i);
});

test("verifyEmbeddedAttestation: tampered body → verified:false", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ price: 64000 });
  const receipt = await producer.signBody(body);
  const header = JSON.stringify(receipt);
  const attester = producer.attesterAddress() as `0x${string}`;

  const tampered = body.replace("64000", "99999");
  const v = await verifyEmbeddedAttestation(tampered, header, attester);
  assert.equal(v.verified, false);
  assert.equal(v.hashMatch, false);
});

test("verifyEmbeddedAttestation: valid header but omitted expectedAttester → verified:false (fail-closed)", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ ok: true, n: 1 });
  const receipt = await producer.signBody(body);
  const header = JSON.stringify(receipt);

  const v = await verifyEmbeddedAttestation(body, header);
  assert.equal(v.hashMatch, true, "bytes are intact");
  assert.equal(v.signerMatch, true, "signature is genuine");
  assert.equal(v.verified, false, "omitting expectedAttester must fail closed, not default-verify");
});

test("verifyEmbeddedAttestation: hostile receivedBody → verified=false, NEVER throws (valid header + no header, both paths)", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ ok: true, n: 1 });
  const receipt = await producer.signBody(body);
  const header = JSON.stringify(receipt);
  const attester = producer.attesterAddress() as `0x${string}`;

  const hostileBodies: unknown[] = [null, 42, { ok: true }, [1, 2, 3], undefined, true];
  for (const hostile of hostileBodies) {
    // path 1: header parses fine → delegates to verifyReceipt, which guards.
    const withHeader = await verifyEmbeddedAttestation(hostile as never, header, attester);
    assert.equal(withHeader.verified, false, `valid-header path: receivedBody=${String(hostile)}`);
    assert.match(withHeader.reason, /not a string or Uint8Array/i);

    // path 2: header missing → the function's own early-return branch, which
    // has its own independent hostile-body guard (it does not delegate).
    const noHeader = await verifyEmbeddedAttestation(hostile as never, null);
    assert.equal(noHeader.verified, false, `missing-header path: receivedBody=${String(hostile)}`);
    assert.match(noHeader.reason, /no or unparseable X-BYTE-Attestation header/i);
  }
});

// ── archival mode (opt-in, timeless provenance question) ─────────────────────
//
// Default behavior (no opts, or opts without mode:"archival") must stay
// BYTE-IDENTICAL to 0.2.0 — every test above this section proves that by
// passing unchanged. These tests prove the NEW opt-in path: it is impossible
// to get an archival pass by accident, and it is fail-closed on everything
// EXCEPT expiry.

test("archival mode: an expired-but-otherwise-valid receipt → verified:true, expired:true, provenance-only assertion", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY), ttlS: -10 });
  const body = JSON.stringify({ ok: true, n: 7 });
  const receipt = await producer.signBody(body);
  const attester = producer.attesterAddress() as `0x${string}`;

  // default ("act") mode must still reject it — unchanged 0.2.0 behavior.
  const actVerdict = await verifyReceipt(body, receipt, attester);
  assert.equal(actVerdict.mode, "act");
  assert.equal(actVerdict.verified, false, "default mode must reject an expired receipt");
  assert.equal(actVerdict.expired, true);
  assert.equal(actVerdict.assertion, "not-verified");

  // archival mode, via the options arg.
  const archivalVerdict = await verifyReceipt(body, receipt, attester, { mode: "archival" });
  assert.equal(archivalVerdict.mode, "archival");
  assert.equal(archivalVerdict.verified, true, archivalVerdict.reason);
  assert.equal(archivalVerdict.expired, true, "expiry is surfaced, not hidden, on an archival pass");
  assert.equal(archivalVerdict.assertion, "provenance-only-timeless");
  // the archival reason must explicitly disclaim freshness/safety-to-act — not
  // just omit the act-mode success string, but actively say it does NOT hold.
  assert.match(archivalVerdict.reason, /does not assert freshness or safety-to-act/i);
  assert.doesNotMatch(
    archivalVerdict.reason,
    /and the signer is the expected attester; safe to act$/i,
    "the archival reason must not be the unmodified act-mode success string",
  );

  // archival mode, via the verifyProvenance convenience export — same result.
  const provenanceVerdict = await verifyProvenance(body, receipt, attester);
  assert.equal(provenanceVerdict.verified, true, provenanceVerdict.reason);
  assert.equal(provenanceVerdict.mode, "archival");
  assert.equal(provenanceVerdict.expired, true);
  assert.equal(provenanceVerdict.assertion, "provenance-only-timeless");
});

test("archival mode: tampered bytes → verified:false in BOTH modes", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ price: 100 });
  const receipt = await producer.signBody(body);
  const attester = producer.attesterAddress() as `0x${string}`;
  const tampered = body.replace("100", "999");

  const act = await verifyReceipt(tampered, receipt, attester);
  const archival = await verifyReceipt(tampered, receipt, attester, { mode: "archival" });
  assert.equal(act.verified, false);
  assert.equal(archival.verified, false, "archival mode is not a bypass for hash mismatch");
  assert.equal(archival.hashMatch, false);
  assert.equal(archival.assertion, "not-verified");
});

test("archival mode: wrong (unexpected) attester → verified:false in BOTH modes", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ ok: 1 });
  const receipt = await producer.signBody(body);
  const wrong = privateKeyToAccount(OTHER_KEY).address;

  const act = await verifyReceipt(body, receipt, wrong);
  const archival = await verifyReceipt(body, receipt, wrong, { mode: "archival" });
  assert.equal(act.verified, false);
  assert.equal(archival.verified, false, "archival mode still requires attesterMatch === true");
  assert.equal(archival.attesterMatch, false);
  assert.equal(archival.assertion, "not-verified");
});

test("archival mode: omitted attester → verified:false in BOTH modes (no accidental pass)", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ ok: 1 });
  const receipt = await producer.signBody(body);

  const act = await verifyReceipt(body, receipt);
  const archival = await verifyReceipt(body, receipt, undefined, { mode: "archival" });
  assert.equal(act.verified, false);
  assert.equal(
    archival.verified,
    false,
    "archival mode must NOT verify without a pinned attester — attesterMatch===true is still required",
  );
  assert.equal(archival.attesterMatch, undefined);
  assert.equal(archival.assertion, "not-verified");
});

test("archival mode: forked domain → verified:false in BOTH modes", async () => {
  const account = privateKeyToAccount(KEY);
  const body = JSON.stringify({ asset: "ETH", price: 3200 });
  const forked = { ...buildDomain(), chainId: 1 };
  const receipt = await forgeReceipt(account, body, forked);

  const act = await verifyReceipt(body, receipt);
  const archival = await verifyReceipt(body, receipt, undefined, { mode: "archival" });
  assert.equal(act.verified, false);
  assert.equal(archival.verified, false, "a forked-domain receipt must NOT verify in archival mode either");
  assert.equal(archival.assertion, "not-verified");
});

test("archival mode: a fresh, valid receipt → verified:true in BOTH modes", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ ok: true, fresh: true });
  const receipt = await producer.signBody(body);
  const attester = producer.attesterAddress() as `0x${string}`;

  const act = await verifyReceipt(body, receipt, attester);
  const archival = await verifyReceipt(body, receipt, attester, { mode: "archival" });
  assert.equal(act.verified, true, act.reason);
  assert.equal(act.assertion, "safe-to-act-now");
  assert.equal(archival.verified, true, archival.reason);
  assert.equal(archival.expired, false);
  assert.equal(archival.assertion, "provenance-only-timeless");
});

test("archival mode: an unrecognized/garbage mode value falls back to 'act', never to 'archival'", async () => {
  // Explicit-only contract: nothing but the literal string "archival" may
  // trigger the archival path — a typo, a truthy garbage value, or any other
  // string must default to the safe "act" behavior, never silently open the
  // archival door.
  const producer = new AttestationProducer({ signer: signerFromKey(KEY), ttlS: -10 });
  const body = JSON.stringify({ ok: true });
  const receipt = await producer.signBody(body);
  const attester = producer.attesterAddress() as `0x${string}`;

  const garbageValues = ["Archival", "ARCHIVAL", "archive", "", "act "] as unknown[];
  for (const garbage of garbageValues) {
    const v = await verifyReceipt(body, receipt, attester, {
      mode: garbage as never,
    });
    assert.equal(v.mode, "act", `mode=${JSON.stringify(garbage)} must fall back to "act"`);
    assert.equal(v.verified, false, `an expired receipt with mode=${JSON.stringify(garbage)} must NOT verify`);
  }
});

test("archival mode: hostile-input matrix (receivedBody) never throws in archival mode", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ ok: true, n: 1 });
  const receipt = await producer.signBody(body);
  const attester = producer.attesterAddress() as `0x${string}`;

  const hostileBodies: unknown[] = [null, 42, { ok: true }, [1, 2, 3], undefined, true, 9007199254740993n];
  for (const hostile of hostileBodies) {
    const v = await verifyReceipt(hostile as never, receipt, attester, { mode: "archival" });
    assert.equal(v.verified, false, `expected verified=false for receivedBody=${String(hostile)}`);
    assert.equal(v.mode, "archival");
    assert.equal(v.assertion, "not-verified");
    assert.match(v.reason, /not a string or Uint8Array/i);
  }
});

test("archival mode: hostile receipt fields (Symbol deadline, throwing getter domain) never throw in archival mode", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ ok: true, n: 1 });
  const receipt = await producer.signBody(body);
  const attester = producer.attesterAddress() as `0x${string}`;

  const hostileDeadline = { ...receipt, deadline: Symbol("evil") };
  const v1 = await verifyReceipt(body, hostileDeadline as never, attester, { mode: "archival" });
  assert.equal(v1.verified, false);

  const hostileDomain = {
    ...receipt,
    domain: {
      get name() {
        throw new Error("evil getter");
      },
      version: "1",
      chainId: 421614,
      verifyingContract: "0x44729bB148F46d8Db509E47b0453edc271e06e95",
    },
  };
  const v2 = await verifyReceipt(body, hostileDomain as never, attester, { mode: "archival" });
  assert.equal(v2.verified, false);
});

test("archival mode: malformed receipt (empty object) → verified:false, no throw", async () => {
  const v = await verifyReceipt("{}", {} as never, undefined, { mode: "archival" });
  assert.equal(v.verified, false);
  assert.equal(v.mode, "archival");
  assert.match(v.reason, /malformed|incomplete|fail-closed/i);
});

// ── archival mode via verifyEmbeddedAttestation (raw header path) ────────────

test("verifyEmbeddedAttestation archival mode: expired header → verified:true, expired:true", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY), ttlS: -10 });
  const body = JSON.stringify({ ok: true, n: 9 });
  const receipt = await producer.signBody(body);
  const header = JSON.stringify(receipt);
  const attester = producer.attesterAddress() as `0x${string}`;

  const actVerdict = await verifyEmbeddedAttestation(body, header, attester);
  assert.equal(actVerdict.verified, false, "default mode rejects an expired header");

  const archivalVerdict = await verifyEmbeddedAttestation(body, header, attester, { mode: "archival" });
  assert.equal(archivalVerdict.verified, true, archivalVerdict.reason);
  assert.equal(archivalVerdict.expired, true);
  assert.equal(archivalVerdict.mode, "archival");
  assert.equal(archivalVerdict.assertion, "provenance-only-timeless");
});

test("verifyEmbeddedAttestation archival mode: tampered body → verified:false", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ price: 64000 });
  const receipt = await producer.signBody(body);
  const header = JSON.stringify(receipt);
  const attester = producer.attesterAddress() as `0x${string}`;
  const tampered = body.replace("64000", "99999");

  const v = await verifyEmbeddedAttestation(tampered, header, attester, { mode: "archival" });
  assert.equal(v.verified, false);
  assert.equal(v.hashMatch, false);
});

test("verifyEmbeddedAttestation archival mode: missing header → verified:false, mode surfaced, never throws", async () => {
  const body = JSON.stringify({ ok: true });
  const v = await verifyEmbeddedAttestation(body, null, undefined, { mode: "archival" });
  assert.equal(v.verified, false);
  assert.equal(v.mode, "archival");
  assert.equal(v.assertion, "not-verified");
  assert.match(v.reason, /no or unparseable X-BYTE-Attestation header/i);
});

test("verifyEmbeddedAttestation archival mode: attestationHeader as string[] → uses the first element, archival semantics apply", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY), ttlS: -10 });
  const body = JSON.stringify({ ok: true, n: 5 });
  const receipt = await producer.signBody(body);
  const header = JSON.stringify(receipt);
  const attester = producer.attesterAddress() as `0x${string}`;

  const v = await verifyEmbeddedAttestation(body, [header], attester, { mode: "archival" });
  assert.equal(v.verified, true, v.reason);
  assert.equal(v.expired, true);
  assert.equal(v.assertion, "provenance-only-timeless");
});

test("verifyEmbeddedAttestation: attestationHeader as string[] (Node IncomingHttpHeaders shape) → uses the first element", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ ok: true, n: 1 });
  const receipt = await producer.signBody(body);
  const header = JSON.stringify(receipt);
  const attester = producer.attesterAddress() as `0x${string}`;

  const v = await verifyEmbeddedAttestation(body, [header], attester);
  assert.equal(v.verified, true, v.reason);

  // an empty array behaves like a missing header — fail closed, no throw.
  const empty = await verifyEmbeddedAttestation(body, []);
  assert.equal(empty.verified, false);
  assert.match(empty.reason, /no or unparseable X-BYTE-Attestation header/i);
});

// ── prototype-pollution pinning: opts.mode must be an OWN property ───────────
//
// A polluted `Object.prototype.mode = "archival"` must never flip a caller
// that passes a plain `{}` (or omits opts entirely) into archival mode.
// `opts?.mode` reads through the prototype chain and cannot tell "own
// property" from "inherited garbage" — wantsArchivalMode() fixes that with an
// explicit hasOwnProperty check. Every test here restores Object.prototype in
// a `finally` so the pollution can never leak into another test.

test("prototype pollution: Object.prototype.mode='archival' must NOT flip a plain {} opts into archival mode", async () => {
  try {
    (Object.prototype as Record<string, unknown>).mode = "archival";

    const producer = new AttestationProducer({ signer: signerFromKey(KEY), ttlS: -10 });
    const body = JSON.stringify({ ok: true, n: 100 });
    const receipt = await producer.signBody(body);
    const attester = producer.attesterAddress() as `0x${string}`;

    const v = await verifyReceipt(body, receipt, attester, {});
    assert.equal(
      v.mode,
      "act",
      "a plain {} opts object must resolve to 'act' despite the polluted prototype",
    );
    assert.equal(
      v.verified,
      false,
      "an expired receipt must still fail closed — pollution must not flip it to archival",
    );
  } finally {
    delete (Object.prototype as Record<string, unknown>).mode;
  }
});

test("prototype pollution: a wire-shaped {\"__proto__\":{\"mode\":\"archival\"}} payload merged through a naive deep-merge must NOT flip archival mode", async () => {
  try {
    const gadget = JSON.parse('{"__proto__":{"mode":"archival"}}');
    naiveDeepMerge({}, gadget);
    assert.equal(
      (Object.prototype as Record<string, unknown>).mode,
      "archival",
      "sanity: the gadget must actually have polluted Object.prototype for this test to mean anything",
    );

    const producer = new AttestationProducer({ signer: signerFromKey(KEY), ttlS: -10 });
    const body = JSON.stringify({ ok: true, n: 101 });
    const receipt = await producer.signBody(body);
    const attester = producer.attesterAddress() as `0x${string}`;

    const v = await verifyReceipt(body, receipt, attester, {});
    assert.equal(v.mode, "act");
    assert.equal(
      v.verified,
      false,
      "the polluted prototype must not flip an expired receipt to archival-verified",
    );
  } finally {
    delete (Object.prototype as Record<string, unknown>).mode;
  }
});

test("prototype pollution guard also applies to verifyEmbeddedAttestation's mode read", async () => {
  try {
    (Object.prototype as Record<string, unknown>).mode = "archival";

    const producer = new AttestationProducer({ signer: signerFromKey(KEY), ttlS: -10 });
    const body = JSON.stringify({ ok: true, n: 102 });
    const receipt = await producer.signBody(body);
    const header = JSON.stringify(receipt);
    const attester = producer.attesterAddress() as `0x${string}`;

    const v = await verifyEmbeddedAttestation(body, header, attester, {});
    assert.equal(v.mode, "act");
    assert.equal(v.verified, false);
  } finally {
    delete (Object.prototype as Record<string, unknown>).mode;
  }
});

test("prototype pollution guard does not break the legitimate explicit { mode: 'archival' } opt-in", async () => {
  // Do-not-over-guard check: an honest, own-property { mode: "archival" }
  // must still work exactly as before, with no ambient pollution present.
  const producer = new AttestationProducer({ signer: signerFromKey(KEY), ttlS: -10 });
  const body = JSON.stringify({ ok: true, n: 103 });
  const receipt = await producer.signBody(body);
  const attester = producer.attesterAddress() as `0x${string}`;

  const v = await verifyReceipt(body, receipt, attester, { mode: "archival" });
  assert.equal(v.mode, "archival");
  assert.equal(v.verified, true, v.reason);
  assert.equal(v.assertion, "provenance-only-timeless");
});

// ── wantsArchivalMode hardening: poisoned hasOwnProperty + hostile opts ──────
//
// Two crash sites found in review of the guard above:
//
//  FIX 1 (the guard itself is poisonable): `Object.prototype.hasOwnProperty`
//  is itself a pollutable inherited value. The SAME naive-deep-merge gadget
//  used above, given a `{"__proto__":{"hasOwnProperty":...}}` payload,
//  replaces it with a non-callable value — then the un-captured
//  `Object.prototype.hasOwnProperty.call(...)` throws
//  `TypeError: ... .call is not a function`. Fixed by capturing the real
//  method at module load (`HAS_OWN`), before any merge of untrusted input
//  can run.
//
//  FIX 2 (the guard runs outside every try/catch): wantsArchivalMode is
//  called BEFORE verifyReceipt's own try block, so a throwing own `mode`
//  getter, or a Proxy with throwing traps, would escape uncaught. Fixed by
//  wrapping the guard body in its own try/catch, defaulting to `false`
//  ("act" mode) on any throw.
//
// Every test restores global state in a `finally` so a poisoned
// Object.prototype can never leak into another test.

// `Object.prototype.hasOwnProperty` is a REAL native own property, unlike the
// synthetic `mode` used in the pollution tests above — assigning over it
// replaces the SAME property slot in place (it isn't shadowed), so
// `delete Object.prototype.hasOwnProperty` after poisoning it does NOT
// restore the native method; it erases the property from Object.prototype
// entirely, for the rest of the process (Object.prototype's own [[Prototype]]
// is null — there is nothing to fall back to). Every test below captures the
// real method BEFORE poisoning and reassigns it (not `delete`) in `finally`.
const NATIVE_HAS_OWN = Object.prototype.hasOwnProperty;

test("FIX 1: Object.prototype.hasOwnProperty poisoned via the naive-deep-merge gadget → expired receipt with {} opts returns verified:false, NEVER throws (verifyReceipt AND verifyEmbeddedAttestation)", async () => {
  try {
    const gadget = JSON.parse('{"__proto__":{"hasOwnProperty":true}}');
    naiveDeepMerge({}, gadget);
    assert.equal(
      (Object.prototype as Record<string, unknown>).hasOwnProperty,
      true,
      "sanity: the gadget must actually have replaced Object.prototype.hasOwnProperty for this test to mean anything",
    );

    const producer = new AttestationProducer({ signer: signerFromKey(KEY), ttlS: -10 });
    const body = JSON.stringify({ ok: true, n: 300 });
    const receipt = await producer.signBody(body);
    const attester = producer.attesterAddress() as `0x${string}`;
    const header = JSON.stringify(receipt);

    // Pre-fix, the un-captured `Object.prototype.hasOwnProperty.call(opts, "mode")`
    // in wantsArchivalMode would throw here — `.call` is not a function on a
    // poisoned `true` — and that throw escaped uncaught (wantsArchivalMode ran
    // before verifyReceipt's own try block). The captured module-scope HAS_OWN
    // is immune: it was bound before this poisoning ran.
    const v1 = await verifyReceipt(body, receipt, attester, {});
    assert.equal(v1.mode, "act");
    assert.equal(v1.verified, false, "an expired receipt must still fail closed, not throw");

    const v2 = await verifyEmbeddedAttestation(body, header, attester, {});
    assert.equal(v2.mode, "act");
    assert.equal(v2.verified, false);
  } finally {
    (Object.prototype as Record<string, unknown>).hasOwnProperty = NATIVE_HAS_OWN;
  }
});

test("FIX 1: all 6 JSON-expressible poison values for hasOwnProperty → no throw, no archival pass", async () => {
  // JSON cannot express a callable, so none of these can ever be tricked
  // into RETURNING true (a fail-open) — but each is a distinct shape a
  // pollution payload could carry, and each must fail closed without
  // throwing.
  const poisonValues: unknown[] = [true, "yes", 1, {}, [], null];

  for (const poison of poisonValues) {
    try {
      (Object.prototype as Record<string, unknown>).hasOwnProperty = poison;

      const producer = new AttestationProducer({ signer: signerFromKey(KEY), ttlS: -10 });
      const body = JSON.stringify({ ok: true, poison: String(poison) });
      const receipt = await producer.signBody(body);
      const attester = producer.attesterAddress() as `0x${string}`;

      const v = await verifyReceipt(body, receipt, attester, {});
      assert.equal(v.mode, "act", `hasOwnProperty poisoned to ${JSON.stringify(poison)} must still resolve to 'act'`);
      assert.equal(v.verified, false, `hasOwnProperty poisoned to ${JSON.stringify(poison)} must not grant an archival pass`);
    } finally {
      (Object.prototype as Record<string, unknown>).hasOwnProperty = NATIVE_HAS_OWN;
    }
  }
});

test("FIX 2: opts with a throwing own 'mode' getter → no throw, verified:false, act mode", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY), ttlS: -10 });
  const body = JSON.stringify({ ok: true, n: 301 });
  const receipt = await producer.signBody(body);
  const attester = producer.attesterAddress() as `0x${string}`;
  const header = JSON.stringify(receipt);

  const evilOpts = {
    get mode(): "archival" {
      throw new Error("evil mode getter");
    },
  };

  const v1 = await verifyReceipt(body, receipt, attester, evilOpts as never);
  assert.equal(v1.mode, "act");
  assert.equal(v1.verified, false, "a throwing mode getter must fail closed to act mode, never throw");

  const v2 = await verifyEmbeddedAttestation(body, header, attester, evilOpts as never);
  assert.equal(v2.mode, "act");
  assert.equal(v2.verified, false);
});

test("FIX 2: opts as a Proxy with throwing has/get/getOwnPropertyDescriptor traps → no throw, verified:false, act mode", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY), ttlS: -10 });
  const body = JSON.stringify({ ok: true, n: 302 });
  const receipt = await producer.signBody(body);
  const attester = producer.attesterAddress() as `0x${string}`;

  const hostileProxy = new Proxy({} as VerifyOptions, {
    has() {
      throw new Error("evil has trap");
    },
    get() {
      throw new Error("evil get trap");
    },
    getOwnPropertyDescriptor() {
      throw new Error("evil getOwnPropertyDescriptor trap");
    },
  });

  const v = await verifyReceipt(body, receipt, attester, hostileProxy);
  assert.equal(v.mode, "act");
  assert.equal(v.verified, false, "a hostile Proxy opts must fail closed to act mode, never throw");
});

test("FIX regression: explicit { mode: 'archival' } still opts in correctly, and the default path (no opts) is unchanged, after the HAS_OWN capture + try/catch hardening", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY), ttlS: -10 });
  const body = JSON.stringify({ ok: true, n: 303 });
  const receipt = await producer.signBody(body);
  const attester = producer.attesterAddress() as `0x${string}`;

  const archival = await verifyReceipt(body, receipt, attester, { mode: "archival" });
  assert.equal(archival.mode, "archival");
  assert.equal(archival.verified, true, archival.reason);
  assert.equal(archival.assertion, "provenance-only-timeless");

  const noOpts = await verifyReceipt(body, receipt, attester);
  assert.equal(noOpts.mode, "act");
  assert.equal(noOpts.verified, false, "default (no opts) must still reject an expired receipt");

  const emptyOpts = await verifyReceipt(body, receipt, attester, {});
  assert.equal(emptyOpts.mode, "act");
  assert.equal(emptyOpts.verified, false, "default ({} opts, no mode) must still reject an expired receipt");
});

// ── FIX 1 pin: a CALLABLE lying hasOwnProperty is not subsumed by FIX 2 ──────
//
// Mutation testing showed that reverting FIX 1 alone (i.e. going back to the
// live `Object.prototype.hasOwnProperty.call(...)` lookup, keeping FIX 2's
// try/catch) leaves the suite above green: every poison value used above
// (`true, "yes", 1, {}, [], null`) is JSON-expressible, and JSON cannot
// express a callable — so the un-captured lookup either isn't callable
// itself (`.call` on `true` throws) or IS callable but can't be made to
// RETURN true convincingly enough to matter, and either way FIX 2's
// try/catch absorbs the throw and the tests can't tell the difference.
//
// A CALLABLE poison (something a naive-deep-merge gadget alone can't
// produce, but a live `Object.prototype.hasOwnProperty` reassignment can)
// breaks that: `Object.prototype.hasOwnProperty.call(opts, "mode")` just
// CALLS the poisoned function and returns whatever it says — true, lying —
// with nothing thrown. Combined with a polluted `Object.prototype.mode =
// "archival"`, an un-captured wantsArchivalMode reads `opts.mode` through
// the (now-poisoned-truthy) own-property check, then through the polluted
// prototype for the value itself, and grants archival mode to a plain `{}`
// opts on an EXPIRED receipt — an archival fail-open, no throw anywhere, so
// FIX 2 cannot catch what never threw. FIX 1 (the module-scope `HAS_OWN`
// captured before any test can run) is the ONLY thing that prevents this.
//
// Every test below restores BOTH globals in `finally`: `hasOwnProperty` by
// REASSIGNING the native reference captured above as `NATIVE_HAS_OWN`
// (never `delete` — see the comment above that capture: `delete` would
// erase the property from Object.prototype permanently, for the rest of the
// process), and `mode` by `delete` (it is synthetic; it was never a real
// property of Object.prototype, so `delete` is the correct restore for it).

test("FIX 1 PIN: callable lying hasOwnProperty (() => true) + polluted Object.prototype.mode='archival' + expired receipt + {} opts → verified:false, act mode, NEVER an archival fail-open (verifyReceipt AND verifyEmbeddedAttestation)", async () => {
  try {
    (Object.prototype as Record<string, unknown>).hasOwnProperty = () => true;
    (Object.prototype as Record<string, unknown>).mode = "archival";

    // Sanity: both poisons must actually be live, or this test proves nothing.
    assert.notEqual(
      (Object.prototype as Record<string, unknown>).hasOwnProperty,
      NATIVE_HAS_OWN,
      "sanity: hasOwnProperty must actually be poisoned",
    );
    assert.equal(
      (Object.prototype as Record<string, unknown>).mode,
      "archival",
      "sanity: mode must actually be polluted",
    );

    const producer = new AttestationProducer({ signer: signerFromKey(KEY), ttlS: -10 });
    const body = JSON.stringify({ ok: true, n: 400 });
    const receipt = await producer.signBody(body);
    const attester = producer.attesterAddress() as `0x${string}`;
    const header = JSON.stringify(receipt);

    const v1 = await verifyReceipt(body, receipt, attester, {});
    assert.equal(
      v1.mode,
      "act",
      "a callable lying hasOwnProperty + polluted mode must still resolve to act, not archival",
    );
    assert.equal(
      v1.verified,
      false,
      "an expired receipt must NOT verify — this poison combination must not buy an archival fail-open",
    );

    const v2 = await verifyEmbeddedAttestation(body, header, attester, {});
    assert.equal(v2.mode, "act");
    assert.equal(v2.verified, false);
  } finally {
    (Object.prototype as Record<string, unknown>).hasOwnProperty = NATIVE_HAS_OWN;
    delete (Object.prototype as Record<string, unknown>).mode;
  }
});

test("FIX 1 PIN variants: an object wrapper with a lying .call, and a plain function declaration, as the poisoned hasOwnProperty + polluted mode → still act/verified:false (the pin is not brittle to one exact callable shape)", async () => {
  const poisonVariants: Array<[string, unknown]> = [
    ["object wrapper whose .call lies", { call: () => true }],
    ["function declaration returning true unconditionally", function () {
      return true;
    }],
  ];

  for (const [label, poison] of poisonVariants) {
    try {
      (Object.prototype as Record<string, unknown>).hasOwnProperty = poison;
      (Object.prototype as Record<string, unknown>).mode = "archival";

      const producer = new AttestationProducer({ signer: signerFromKey(KEY), ttlS: -10 });
      const body = JSON.stringify({ ok: true, variant: label });
      const receipt = await producer.signBody(body);
      const attester = producer.attesterAddress() as `0x${string}`;

      const v = await verifyReceipt(body, receipt, attester, {});
      assert.equal(v.mode, "act", `[${label}] must resolve to act mode, not archival`);
      assert.equal(v.verified, false, `[${label}] must not get an archival fail-open on an expired receipt`);
    } finally {
      (Object.prototype as Record<string, unknown>).hasOwnProperty = NATIVE_HAS_OWN;
      delete (Object.prototype as Record<string, unknown>).mode;
    }
  }
});

test("FIX 1 PIN control: the same callable lying hasOwnProperty WITHOUT a polluted mode → still act/verified:false (proves the assertion above isn't accidentally passing for the wrong reason)", async () => {
  try {
    (Object.prototype as Record<string, unknown>).hasOwnProperty = () => true;
    // Deliberately NOT polluting `mode` here — isolates the hasOwnProperty
    // poison as the only variable, so a false pass here would mean the load-
    // bearing test above is vacuous.

    const producer = new AttestationProducer({ signer: signerFromKey(KEY), ttlS: -10 });
    const body = JSON.stringify({ ok: true, n: 401 });
    const receipt = await producer.signBody(body);
    const attester = producer.attesterAddress() as `0x${string}`;

    const v = await verifyReceipt(body, receipt, attester, {});
    assert.equal(v.mode, "act");
    assert.equal(v.verified, false);
  } finally {
    (Object.prototype as Record<string, unknown>).hasOwnProperty = NATIVE_HAS_OWN;
  }
});

test("FIX 1 PIN regression: with the callable hasOwnProperty poison + polluted mode both still active, an explicit { mode: 'archival' } on a valid UNEXPIRED receipt still opts in correctly — the guard must not become permanently deaf", async () => {
  try {
    (Object.prototype as Record<string, unknown>).hasOwnProperty = () => true;
    (Object.prototype as Record<string, unknown>).mode = "archival";

    const producer = new AttestationProducer({ signer: signerFromKey(KEY) }); // fresh, not expired
    const body = JSON.stringify({ ok: true, n: 402 });
    const receipt = await producer.signBody(body);
    const attester = producer.attesterAddress() as `0x${string}`;

    const v = await verifyReceipt(body, receipt, attester, { mode: "archival" });
    assert.equal(
      v.mode,
      "archival",
      "an explicit, own { mode: 'archival' } must still opt in even with the poison active",
    );
    assert.equal(v.verified, true, v.reason);
    assert.equal(v.assertion, "provenance-only-timeless");
  } finally {
    (Object.prototype as Record<string, unknown>).hasOwnProperty = NATIVE_HAS_OWN;
    delete (Object.prototype as Record<string, unknown>).mode;
  }
});

// ── hostile expectedAttester: the unfuzzed third argument ────────────────────
//
// expectedAttester is an untyped runtime value. `.toLowerCase()` on anything
// but a string throws — that must fail closed, never escape as an uncaught
// TypeError, and never be conflated with "expectedAttester omitted" (a
// hostile value is a definite mismatch, not "no attester was pinned").

test("hostile expectedAttester (number, object, array, Symbol, throwing-toLowerCase, empty string) → verified=false, NEVER throws, in BOTH modes", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ ok: true, n: 200 });
  const receipt = await producer.signBody(body);

  const throwingToLowerCase = {
    toLowerCase() {
      throw new Error("evil toLowerCase");
    },
  };

  const hostileAttesters: unknown[] = [
    42,
    { addr: "0xabc" },
    ["0xabc"],
    Symbol("evil"),
    throwingToLowerCase,
    "",
  ];

  for (const hostile of hostileAttesters) {
    const act = await verifyReceipt(body, receipt, hostile as never);
    assert.equal(
      act.verified,
      false,
      `act mode: expected verified=false for expectedAttester=${String(hostile)}`,
    );

    const archival = await verifyReceipt(body, receipt, hostile as never, {
      mode: "archival",
    });
    assert.equal(
      archival.verified,
      false,
      `archival mode: expected verified=false for expectedAttester=${String(hostile)}`,
    );
  }
});

test("hostile expectedAttester is reported distinctly — never conflated with 'no expectedAttester was pinned'", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ ok: true, n: 201 });
  const receipt = await producer.signBody(body);

  const v = await verifyReceipt(body, receipt, 42 as never);
  assert.equal(v.verified, false);
  assert.equal(
    v.attesterMatch,
    false,
    "a hostile attester must be a definite mismatch (false), not 'undefined' (no attester pinned)",
  );
  assert.doesNotMatch(
    v.reason,
    /no expectedAttester was pinned/i,
    "a hostile attester must not be reported as the omitted-attester case",
  );
  assert.match(v.reason, /not a usable value|fail-closed/i);
});

// ── sentinel: nothing in this file leaks global state past its own test ─────
//
// Runs once, after every test in this file has finished (not just the
// hasOwnProperty/mode pollution tests above — every test in the file,
// order-independent). Every pollution test in this file restores its own
// mess in `finally`, but a single missed restore would otherwise only show
// up as a flaky failure in some LATER, unrelated test — silent and hard to
// trace. This makes that failure mode loud and points straight at the leak.
after(() => {
  assert.equal(
    Object.prototype.hasOwnProperty,
    NATIVE_HAS_OWN,
    "Object.prototype.hasOwnProperty must be the native reference after every test in this file has run — some test failed to restore it in finally",
  );
  assert.equal(
    NATIVE_HAS_OWN.call(Object.prototype, "mode"),
    false,
    "Object.prototype.mode must not be left behind by any pollution test in this file — some test failed to delete it in finally",
  );
});
