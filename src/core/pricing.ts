/**
 * Price resolution. Generalizes the gateway's per-byte model
 * (config.ts: priceAtomic = max(floorAtomic, ceil(bytes/1024 * perKBAtomic)))
 * into the spec's two-form `PriceConfig`:
 *
 *   - { perCallUsdc }            → flat price, computable before the upstream call
 *   - { perKBUsdc, floorUsdc }   → per-KB; the 402 challenge advertises the FLOOR
 *                                  (the minimum the buyer will be charged)
 *
 * x402 "exact" settles a single fixed amount declared in the 402 challenge, so
 * the per-KB form charges the floor at the 402 step (you can't bill bytes you
 * haven't produced yet). Per-byte metering above the floor is a telemetry/
 * off-rail billing concern — exactly the platform-fee model the spec mandates
 * for Phase 1. We expose `perKBAtomic`/`floorAtomic` so a hosted deployment can
 * meter delivered bytes and reconcile off-rail.
 */

import type { PriceConfig } from "./types.js";

const USDC_DECIMALS = 6;

/** Convert a decimal USDC string ("0.05") to atomic base units ("50000"). */
export function usdcToAtomic(usdc: string): string {
  const [whole, frac = ""] = usdc.trim().split(".");
  const fracPadded = (frac + "0".repeat(USDC_DECIMALS)).slice(0, USDC_DECIMALS);
  const atomic = BigInt(whole || "0") * 10n ** BigInt(USDC_DECIMALS) + BigInt(fracPadded || "0");
  return atomic.toString();
}

export interface ResolvedPrice {
  /** The atomic amount advertised in the 402 challenge. For per-KB this is the
   *  floor (the minimum charge). */
  challengeAtomic: string;
  /** Set for the per-KB model: atomic price per KB, for off-rail metering. */
  perKBAtomic?: string;
  /** Set for the per-KB model: atomic floor. */
  floorAtomic?: string;
  /** "per-call" | "per-kb" — for telemetry / discovery surfacing. */
  model: "per-call" | "per-kb";
}

export function resolvePrice(price: PriceConfig): ResolvedPrice {
  if ("perCallUsdc" in price) {
    return {
      challengeAtomic: usdcToAtomic(price.perCallUsdc),
      model: "per-call",
    };
  }
  const floorAtomic = usdcToAtomic(price.floorUsdc);
  return {
    challengeAtomic: floorAtomic,
    perKBAtomic: usdcToAtomic(price.perKBUsdc),
    floorAtomic,
    model: "per-kb",
  };
}

/** The metered atomic cost for a delivered payload (per-byte model). Used for
 *  off-rail reconciliation, NOT the 402 challenge. */
export function meteredAtomic(resolved: ResolvedPrice, bytes: number): string {
  if (resolved.model === "per-call") return resolved.challengeAtomic;
  const perKB = BigInt(resolved.perKBAtomic ?? "0");
  const floor = BigInt(resolved.floorAtomic ?? "0");
  const kb = BigInt(Math.ceil(bytes / 1024));
  const metered = perKB * kb;
  return (metered > floor ? metered : floor).toString();
}
