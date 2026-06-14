/**
 * Signer helpers. A viem PrivateKeyAccount already satisfies the `Signer`
 * structural interface (it has `.address` and `.signTypedData`), so providers
 * can pass `privateKeyToAccount(key)` directly for the provenance tier. This
 * helper just wraps a raw hex key for the common case.
 */

import { privateKeyToAccount } from "viem/accounts";
import type { Hex } from "viem";
import type { Signer } from "./types.js";

/** Build a Signer from a 32-byte hex private key (0x-prefixed or not). */
export function signerFromKey(key: string): Signer {
  const raw = key.trim();
  const hex = (raw.startsWith("0x") ? raw : `0x${raw}`) as Hex;
  const account = privateKeyToAccount(hex);
  return {
    address: account.address,
    signTypedData: (args) =>
      account.signTypedData(args as Parameters<typeof account.signTypedData>[0]),
  };
}
