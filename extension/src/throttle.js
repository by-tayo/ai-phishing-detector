// A small sliding-window limiter, used by the background worker to bound how much work one tab can ask
// for. Pure (the clock is a parameter), so it is tested without a browser.

/**
 * @param max how many calls a key may make inside the window
 * @param windowMs the window length in milliseconds
 * @param now clock, replaceable in tests
 * @param maxKeys most keys remembered at once; the oldest idle keys are dropped first
 */
export function createWindowLimiter({ max, windowMs, now = Date.now, maxKeys = 500 }) {
  const calls = new Map(); // key -> timestamps inside the window, oldest first

  function prune(key, t) {
    const list = calls.get(key);
    if (!list) return [];
    while (list.length && t - list[0] >= windowMs) list.shift();
    if (!list.length) calls.delete(key);
    return list;
  }

  return {
    /** Returns true and records the call if the key is under its limit, false otherwise. */
    allow(key) {
      const t = now();
      const list = prune(key, t);
      if (list.length >= max) return false;
      if (!calls.has(key)) {
        if (calls.size >= maxKeys) calls.delete(calls.keys().next().value);
        calls.set(key, list);
      }
      list.push(t);
      return true;
    },
    forget(key) {
      calls.delete(key);
    },
    get size() {
      return calls.size;
    },
  };
}
