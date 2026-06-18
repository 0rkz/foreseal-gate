/**
 * Regression: the payment-gate next() callback fails CLOSED on next(error).
 *
 * Exercises the PRODUCTION guard `onPaymentGateNext` (src/express/index.ts) —
 * NOT a copy. The x402 adapter routes a request-time throw (e.g. a per-request
 * requirement-build failure) to next(error); our callback IS the fulfillment
 * path, so an unchecked error arg would serve the paid upstream FREE. The guard
 * must 503 on any truthy error and fulfill ONLY when there is no error.
 *
 * Mutation check: deleting the `if (err)` branch makes test #1 fail (fulfillment
 * would run and no 503 would be written), so the test has teeth.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { onPaymentGateNext } from "../src/express/index.js";

function fakeRes() {
  const calls: { status?: number; json?: unknown } = {};
  const res = {
    headersSent: false,
    status(code: number) {
      calls.status = code;
      return {
        json(body: unknown) {
          calls.json = body;
          return undefined;
        },
      };
    },
    calls,
  };
  return res;
}

test("next(error) → 503 fail-closed, fulfillment NOT run", () => {
  const res = fakeRes();
  let fulfilled = false;
  onPaymentGateNext(new Error("buildPaymentRequirements threw"), res, () => {
    fulfilled = true;
  });
  assert.equal(fulfilled, false, "must NOT fulfill the paid upstream on an error");
  assert.equal(res.calls.status, 503, "must 503 fail-closed");
  assert.equal((res.calls.json as { error?: string })?.error, "payment_unavailable");
});

test("no error → fulfillment runs, no status written", () => {
  const res = fakeRes();
  let fulfilled = false;
  onPaymentGateNext(undefined, res, () => {
    fulfilled = true;
  });
  assert.equal(fulfilled, true, "must fulfill when payment verified (no error)");
  assert.equal(res.calls.status, undefined, "must not write a status on the happy path");
});

test("truthy error but headers already sent → no double-send, still no fulfill", () => {
  const res = fakeRes();
  res.headersSent = true;
  let fulfilled = false;
  onPaymentGateNext(new Error("late"), res, () => {
    fulfilled = true;
  });
  assert.equal(fulfilled, false, "must not fulfill on an error even if headers were sent");
  assert.equal(res.calls.status, undefined, "must not attempt to write after headers sent");
});

test("next(null) → fulfillment runs (null is no-error; intended Node/Express semantics, do not 'fix')", () => {
  // Express signals success with next() / next(null); only a truthy arg is an
  // error. This locks that a null error fulfills — a regression to
  // `if (err !== undefined)` would wrongly fail closed on null and is rejected.
  const res = fakeRes();
  let fulfilled = false;
  onPaymentGateNext(null, res, () => {
    fulfilled = true;
  });
  assert.equal(fulfilled, true, "null means no error → must fulfill");
  assert.equal(res.calls.status, undefined, "must not write a status when there is no error");
});
