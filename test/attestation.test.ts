/**
 * Proves the receipt is verifiable by the Phase 0 `verify()` format.
 *
 * The middleware's AttestationProducer must emit a receipt that recovers the
 * SAME way the deployed verifiers do (mcp-server verify.ts
 * recoverAttestationSigner, sdk verify.ts). We assert that twice:
 *   1. with the package's own verifyReceipt (the buyer helper we ship), and
 *   2. with a hand-rolled recoverTypedDataAddress using the SAME domain/struct
 *      the deployed code uses — i.e. byte-identical to verify.ts:97-135.
 *
 * Both must recover to the signer for BOTH tiers (delivery + provenance), and a
 * single flipped byte must break verification.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { keccak256, recoverTypedDataAddress, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  AttestationProducer,
  signerFromKey,
  verifyReceipt,
} from "../src/core/index.js";

// A throwaway test key (NOT a real attester key).
const PPB_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
const PROVIDER_KEY = "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba";

// EXACT copy of the deployed verifier's domain+struct (mcp-server verify.ts).
const DEPLOYED_TYPES = {
  PayloadAttestation: [
    { name: "publisher", type: "address" },
    { name: "payloadHash", type: "bytes32" },
    { name: "payloadLength", type: "uint256" },
    { name: "deadline", type: "uint256" },
  ],
} as const;

async function recoverLikeDeployedVerifier(body: string, receipt: {
  domain: { name: string; version: string; chainId: number; verifyingContract: Hex };
  publisher: string;
  payloadHash: string;
  payloadLength: number;
  deadline: number;
  signature: string;
}) {
  // leg 1: recompute hash over the exact bytes
  const recomputed = keccak256(new TextEncoder().encode(body)).toLowerCase();
  const hashMatch = recomputed === receipt.payloadHash.toLowerCase();
  // leg 2: recover the EIP-712 signer with the deployed domain+struct
  const signer = await recoverTypedDataAddress({
    domain: receipt.domain,
    types: DEPLOYED_TYPES,
    primaryType: "PayloadAttestation",
    message: {
      publisher: receipt.publisher as Hex,
      payloadHash: receipt.payloadHash as Hex,
      payloadLength: BigInt(receipt.payloadLength),
      deadline: BigInt(receipt.deadline),
    },
    signature: receipt.signature as Hex,
  });
  return { hashMatch, signer };
}

test("delivery tier: receipt verifies with package verifyReceipt", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(PPB_KEY) });
  const body = JSON.stringify({ asset: "BTC", price: 64000, n: 42 });
  const receipt = await producer.signBody(body);

  // FAIL-CLOSED: verified=true requires the expected attester to be pinned.
  const attester = producer.attesterAddress() as `0x${string}`;
  const verdict = await verifyReceipt(body, receipt, attester);
  assert.equal(verdict.verified, true, verdict.reason);
  assert.equal(verdict.hashMatch, true);
  assert.equal(verdict.signerMatch, true);
  assert.equal(
    verdict.recoveredSigner?.toLowerCase(),
    producer.attesterAddress().toLowerCase(),
  );
});

test("delivery tier: receipt recovers identically under the DEPLOYED verifier", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(PPB_KEY) });
  const body = JSON.stringify({ verdict: "ALLOW", score: 0.92 });
  const receipt = await producer.signBody(body);

  const { hashMatch, signer } = await recoverLikeDeployedVerifier(body, receipt);
  assert.equal(hashMatch, true, "deployed-verifier hash leg must match");
  assert.equal(
    signer.toLowerCase(),
    producer.attesterAddress().toLowerCase(),
    "deployed-verifier must recover the PPB attester",
  );
  // domain name is the consensus-critical constant
  assert.equal(receipt.domain.name, "BYTE Library");
  assert.equal(receipt.domain.chainId, 421614);
});

test("provenance tier: recovered signer is the PROVIDER, not PPB", async () => {
  const providerAccount = privateKeyToAccount(PROVIDER_KEY);
  const producer = new AttestationProducer({
    signer: {
      address: providerAccount.address,
      signTypedData: (a) => providerAccount.signTypedData(a as any),
    },
  });
  const body = JSON.stringify({ provider: "AcmeData", rows: [1, 2, 3] });
  const receipt = await producer.signBody(body);

  // FAIL-CLOSED: verified=true requires the expected attester to be pinned —
  // here, the provider's own key (provenance tier).
  const verdict = await verifyReceipt(body, receipt, providerAccount.address);
  assert.equal(verdict.verified, true, verdict.reason);
  assert.equal(
    verdict.recoveredSigner?.toLowerCase(),
    providerAccount.address.toLowerCase(),
    "provenance receipt must recover to the provider's key",
  );
  // and crucially NOT to the PPB key
  const ppb = privateKeyToAccount(PPB_KEY);
  assert.notEqual(
    verdict.recoveredSigner?.toLowerCase(),
    ppb.address.toLowerCase(),
  );
});

test("tamper detection: one flipped byte breaks verification", async () => {
  const producer = new AttestationProducer({ signer: signerFromKey(PPB_KEY) });
  const body = JSON.stringify({ price: 64000 });
  const receipt = await producer.signBody(body);

  const tampered = body.replace("64000", "99999");
  const verdict = await verifyReceipt(tampered, receipt);
  assert.equal(verdict.verified, false);
  assert.equal(verdict.hashMatch, false);
  assert.match(verdict.reason, /HASH MISMATCH/);
});

test("the BYTE Library domain name is NEVER overridable", async () => {
  const producer = new AttestationProducer({
    signer: signerFromKey(PPB_KEY),
    // attacker tries to override the consensus-critical name
    domain: { chainId: 999 } as any,
  });
  const receipt = await producer.signBody("{}");
  assert.equal(receipt.domain.name, "BYTE Library");
  assert.equal(receipt.domain.chainId, 999); // chainId IS overridable; name is not
});
