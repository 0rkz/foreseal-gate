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

/** " ML-DSA signing needs Node >= 24.15.0; this is Node X." when `version` is
 *  below that floor, else "". A bad key on a new enough Node must not be
 *  blamed on the Node version. Numeric compare: "24.9.0" is below "24.15.0".
 *  Not part of the package API; exported for tests. */
export function nodeFloorHint(
  version: string = (typeof process !== "undefined" && process.versions?.node) || "",
): string {
  const [major = 0, minor = 0] = version.split(".").map((n) => Number.parseInt(n, 10) || 0);
  const below = major < 24 || (major === 24 && minor < 15);
  return below ? ` ML-DSA signing needs Node >= 24.15.0; this is Node ${version || "unknown"}.` : "";
}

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
        `[pq] could not load the ML-DSA-65 private key (${err instanceof Error ? err.message : String(err)}).` +
          nodeFloorHint(),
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
      `[pq] could not export the ML-DSA-65 public key (${err instanceof Error ? err.message : String(err)}).` +
        nodeFloorHint(),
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
