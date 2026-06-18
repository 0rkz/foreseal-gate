/**
 * Buyer-verifier (verifyReceipt) regressions for the consensus-domain pin and
 * the fail-closed-on-malformed-receipt hardening.
 *
 *  - positive control: a producer receipt verifies under the consensus domain
 *  - a receipt signed under a FORKED domain (chainId 1) → verified=false
 *  - a present-but-divergent verifyingContract → verified=false (precise reason)
 *  - an empty / malformed receipt → verified=false, NEVER throws
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { keccak256, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  AttestationProducer,
  signerFromKey,
  verifyReceipt,
  parseReceiptHeader,
  PAYLOAD_ATTESTATION_TYPES,
} from "../src/core/index.js";

const KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
const OTHER_KEY =
  "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a";

test("positive control: a producer receipt verifies under the consensus domain", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ ok: true, n: 1 });
  const receipt = await producer.signBody(body);

  const v = await verifyReceipt(body, receipt);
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

test("expectedAttester absent → still verified, but reason is NOT 'safe to act'", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(KEY) });
  const body = JSON.stringify({ ok: 1 });
  const receipt = await producer.signBody(body);

  const v = await verifyReceipt(body, receipt);
  assert.equal(v.verified, true, v.reason);
  assert.equal(v.attesterMatch, undefined, "no attester comparison was made");
  assert.doesNotMatch(
    v.reason,
    /safe to act/i,
    "must soften the verdict when no attester is pinned",
  );
});

test("parseReceiptHeader returns null on bad JSON (never throws)", () => {
  assert.equal(parseReceiptHeader("not json{"), null);
  assert.equal(parseReceiptHeader(""), null);
  const ok = parseReceiptHeader('{"publisher":"0xabc"}');
  assert.equal((ok as { publisher?: string } | null)?.publisher, "0xabc");
});
