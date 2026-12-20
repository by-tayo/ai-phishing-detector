import assert from "node:assert/strict";
import { test } from "node:test";

import { createWindowLimiter } from "../src/throttle.js";

function clock(start = 1000) {
  let t = start;
  return { now: () => t, advance: (ms) => (t += ms) };
}

test("allows up to max calls in the window, then refuses", () => {
  const c = clock();
  const limiter = createWindowLimiter({ max: 3, windowMs: 1000, now: c.now });
  assert.deepEqual([1, 2, 3, 4, 5].map(() => limiter.allow("tab1")), [true, true, true, false, false]);
});

test("refused calls are not counted, so the limit reopens as soon as old calls leave the window", () => {
  const c = clock();
  const limiter = createWindowLimiter({ max: 2, windowMs: 1000, now: c.now });
  limiter.allow("a");
  c.advance(400);
  limiter.allow("a");
  for (let i = 0; i < 10; i++) assert.equal(limiter.allow("a"), false);
  c.advance(601); // the first call is now 1001 ms old
  assert.equal(limiter.allow("a"), true);
  assert.equal(limiter.allow("a"), false);
});

test("keys are independent", () => {
  const c = clock();
  const limiter = createWindowLimiter({ max: 1, windowMs: 1000, now: c.now });
  assert.equal(limiter.allow(1), true);
  assert.equal(limiter.allow(2), true);
  assert.equal(limiter.allow(1), false);
});

test("forget clears a key", () => {
  const c = clock();
  const limiter = createWindowLimiter({ max: 1, windowMs: 1000, now: c.now });
  limiter.allow(1);
  limiter.forget(1);
  assert.equal(limiter.size, 0);
  assert.equal(limiter.allow(1), true);
});

test("memory stays bounded: the oldest key is dropped past maxKeys", () => {
  const c = clock();
  const limiter = createWindowLimiter({ max: 1, windowMs: 60_000, now: c.now, maxKeys: 3 });
  for (let i = 0; i < 10; i++) limiter.allow(i);
  assert.ok(limiter.size <= 3);
});

test("a window of exactly windowMs has expired", () => {
  const c = clock();
  const limiter = createWindowLimiter({ max: 1, windowMs: 1000, now: c.now });
  limiter.allow("x");
  c.advance(1000);
  assert.equal(limiter.allow("x"), true);
});
