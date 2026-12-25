import assert from "node:assert/strict";
import { test } from "node:test";
import { gzipSync } from "node:zlib";

import { createPhishList, LISTED_REASON, listKey, MAX_AGE_MS, parseList, REFRESH_MS, RETRY_MS, withPhishList } from "../src/phishlist.js";

const CSV = `phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target
1,https://bad.example/login/,http://www.phishtank.com/phish_detail.php?phish_id=1,2026-12-25T00:00:00+00:00,yes,2026-12-25T00:00:00+00:00,yes,Other
2,"http://bad.example/a,b?q=""x""",http://www.phishtank.com/phish_detail.php?phish_id=2,2026-12-25T00:00:00+00:00,yes,2026-12-25T00:00:00+00:00,yes,Other
3,javascript:alert(1),x,x,yes,x,yes,Other
4,https://www.google.com/,x,x,yes,x,yes,Other
`;

function setup({ allowed = true, csv = CSV, ok = true } = {}) {
  const state = { allowed, ok, now: 1_000_000_000_000, requests: [], saved: {} };
  const list = createPhishList({
    store: {
      get: async (key) => ({ [key]: state.saved[key] }),
      set: async (value) => { Object.assign(state.saved, value); },
      remove: async (key) => { delete state.saved[key]; },
    },
    isAllowed: async () => state.allowed,
    fetch: async (...args) => {
      state.requests.push(args);
      return new Response(state.ok ? gzipSync(csv) : "", { status: state.ok ? 200 : 509 });
    },
    now: () => state.now,
  });
  return { list, state };
}

test("addresses are read from the CSV, quoted or not, and only web addresses count", () => {
  assert.deepEqual([...parseList(CSV)], ["bad.example/login", 'bad.example/a,b?q=%22x%22', "www.google.com"]);
});

test("the same page matches with another scheme, a trailing slash or a fragment, but not another page", () => {
  assert.equal(listKey("http://BAD.example/login#top"), listKey("https://bad.example/login/"));
  assert.notEqual(listKey("https://bad.example/login?x=1"), listKey("https://bad.example/login"));
  assert.equal(listKey("not a url"), "");
});

test("nothing is requested or matched until the person turns it on", async () => {
  const { list, state } = setup({ allowed: false });
  await list.load();
  assert.equal(await list.update(), false);
  assert.equal(state.requests.length, 0);
  assert.equal(list.has("https://bad.example/login"), false);
});

test("the only request is for the public list, without cookies or a visited address", async () => {
  const { list, state } = setup();
  await list.update();
  assert.equal(list.has("https://bad.example/login"), true);
  assert.equal(list.has("https://good.example/"), false);
  assert.equal(state.requests.length, 1);
  assert.equal(state.requests[0][0], "https://data.phishtank.com/data/online-valid.csv.gz");
  assert.equal(state.requests[0][1].credentials, "omit");
});

test("the list survives a worker restart and is deleted when turned off", async () => {
  const { list, state } = setup();
  await list.update();
  const again = createPhishList({ store: { get: async (k) => ({ [k]: state.saved[k] }) }, isAllowed: async () => true, fetch: null, now: () => state.now });
  await again.load();
  assert.equal(again.has("https://bad.example/login"), true);
  await list.clear();
  assert.deepEqual(state.saved, {});
  assert.equal(list.has("https://bad.example/login"), false);
});

test("it refreshes once a day, waits after a failure, and ignores a copy older than a week", async () => {
  const { list, state } = setup();
  await list.update();
  state.now += REFRESH_MS - 1;
  list.refreshIfOld();
  assert.equal(state.requests.length, 1);
  state.ok = false;
  state.now += 1;
  list.refreshIfOld();
  await list.update(); // joins the running download
  assert.equal(state.requests.length, 2);
  assert.equal(list.has("https://bad.example/login"), true, "a failed refresh keeps the old copy");
  state.now += RETRY_MS - 1;
  list.refreshIfOld();
  assert.equal(state.requests.length, 2);
  state.now += MAX_AGE_MS;
  assert.equal(list.has("https://bad.example/login"), false);
});

test("a listed page is reported even on a well-known site, but a known site's front page is not", async () => {
  const { list } = setup();
  await list.update();
  const scorer = withPhishList({ scoreUrl: () => ({ probability: 0, known: true, reasons: ["Well-known site"] }) }, list);
  const listed = scorer.scoreUrl("https://bad.example/login");
  assert.deepEqual([listed.known, listed.probability, listed.reasons], [false, 0.99, [LISTED_REASON]]);
  assert.equal(scorer.scoreUrl("https://www.google.com/").known, true);
  assert.equal(scorer.scoreUrl("https://other.example/").known, true);
});
