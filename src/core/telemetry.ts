/**
 * Delivery telemetry — one row per call (latency / status / bytes / uptime).
 *
 * This is the SPEC'S "telemetry pipe" (§Quality SLA): it records honest
 * per-call delivery facts and reads back a basic uptime/latency score. It is
 * EXPLICITLY NOT a calibrated quality SLA — that is gated on DQI
 * (DQI_SPEC_2026-06-12.md) and must never be advertised as a guarantee. Every
 * score read-back carries that disclaimer in its `note`.
 *
 * Default sink: an in-memory ring buffer (last N rows) so the package works
 * stand-alone. Providers point `telemetrySink` at their own store (Postgres,
 * the PPB indexer, etc.) to feed PQS/DQI.
 */

import type { DeliveryScore, TelemetryRow, TelemetrySink } from "./types.js";

const SCORE_NOTE =
  "Uncalibrated delivery telemetry (uptime/latency over the observed window only). " +
  "NOT a quality SLA — a calibrated quality guarantee is gated on DQI.";

/** In-memory ring buffer sink — the default. Keeps the last `capacity` rows. */
export class MemoryTelemetrySink implements TelemetrySink {
  private rows: TelemetryRow[] = [];
  constructor(private readonly capacity = 10_000) {}

  record(row: TelemetryRow): void {
    this.rows.push(row);
    if (this.rows.length > this.capacity) this.rows.shift();
  }

  all(): readonly TelemetryRow[] {
    return this.rows;
  }

  /** Basic uptime/latency read-back over the buffered window. */
  score(): DeliveryScore {
    const calls = this.rows.length;
    const okCalls = this.rows.filter((r) => r.ok).length;
    const latencies = this.rows.map((r) => r.latencyMs).sort((a, b) => a - b);
    const totalBytes = this.rows.reduce((s, r) => s + r.bytes, 0);
    return {
      calls,
      okCalls,
      uptime: calls === 0 ? 0 : okCalls / calls,
      p50LatencyMs: percentile(latencies, 0.5),
      p95LatencyMs: percentile(latencies, 0.95),
      totalBytes,
      note: SCORE_NOTE,
    };
  }
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor(p * sorted.length));
  return sorted[idx];
}

/** A sink that fans out to several sinks (e.g. memory + your store). */
export class FanoutTelemetrySink implements TelemetrySink {
  constructor(private readonly sinks: TelemetrySink[]) {}
  record(row: TelemetryRow): void {
    for (const s of this.sinks) s.record(row);
  }
}

export { SCORE_NOTE };
