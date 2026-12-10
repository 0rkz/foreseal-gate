/**
 * Server-side half of the hybrid post-quantum stamp: build an ML-DSA-65 signer.
 *
 * node:crypto is reached through `process.getBuiltinModule` at call time, never
 * a static import. That keeps every module of this package free of static Node
 * built-in imports, so the verify path (verifyReceipt and friends) still
 * bundles for browsers and edge runtimes. Signing itself needs Node >= 24.15.0:
 * ML-DSA came to node:crypto in 24.6.0, and the raw-public key export used
 * below in 24.15.0.
 */

import type { KeyObject } from "node:crypto";
import {
  ML_DSA_65_PUBLIC_KEY_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
  pqKid,
  type PqSigner,
} from "./pq.js";
import type { PqPrivateKeyInput } from "./types.js";

type NodeCrypto = typeof import("node:crypto");

function nodeCrypto(): NodeCrypto {
  const mod =
    typeof process !== "undefined" && typeof process.getBuiltinModule === "function"
      ? (process.getBuiltinModule("node:crypto") as NodeCrypto | undefined)
      : undefined;
  if (!mod) {
    throw new Error("[pq] ML-DSA signing needs Node >= 24.15.0 (node:crypto is not available in this runtime)");
  }
  return mod;
}

/**
 * Build a PqSigner from an ML-DSA-65 private key: a PKCS#8 PEM string or a
 * node:crypto KeyObject. Throws (fail closed, at construction) if the key is not
 * an ML-DSA-65 private key or this runtime has no ML-DSA (needs Node >= 24.15.0).
 */
export function pqSignerFromKey(key: PqPrivateKeyInput): PqSigner {
  const c = nodeCrypto();
  let priv: KeyObject;
  if (typeof key === "string") {
    try {
      priv = c.createPrivateKey(key);
    } catch (err) {
      throw new Error(
        `[pq] could not load the ML-DSA-65 private key (${err instanceof Error ? err.message : String(err)}). ` +
          `ML-DSA signing needs Node >= 24.15.0; this is Node ${process.versions.node}.`,
      );
    }
  } else if (key instanceof c.KeyObject) {
    priv = key;
  } else {
    throw new Error("[pq] expected an ml-dsa-65 private key as a PKCS#8 PEM string or a node:crypto KeyObject");
  }
  if (priv.type !== "private" || priv.asymmetricKeyType !== "ml-dsa-65") {
    throw new Error(
      `[pq] expected an ml-dsa-65 private key, got ${priv.type}/${String(priv.asymmetricKeyType)}`,
    );
  }
  // raw-public export arrived in Node 24.15.0 (ML-DSA itself in 24.6.0): name
  // the floor here instead of surfacing a bare TypeError.
  let publicKey: Uint8Array;
  try {
    publicKey = new Uint8Array(c.createPublicKey(priv).export({ format: "raw-public" }));
  } catch (err) {
    throw new Error(
      `[pq] could not export the ML-DSA-65 public key (${err instanceof Error ? err.message : String(err)}). ` +
        `ML-DSA signing needs Node >= 24.15.0; this is Node ${process.versions.node}.`,
    );
  }
  if (publicKey.length !== ML_DSA_65_PUBLIC_KEY_BYTES) {
    throw new Error(`[pq] unexpected ML-DSA-65 public key length ${publicKey.length}`);
  }
  const kid = pqKid(publicKey);
  return {
    kid,
    publicKey,
    sign(message: Uint8Array): Uint8Array {
      const sig = new Uint8Array(c.sign(null, message, priv));
      if (sig.length !== ML_DSA_65_SIGNATURE_BYTES) {
        throw new Error(`[pq] unexpected ML-DSA-65 signature length ${sig.length}`);
      }
      return sig;
    },
  };
}
