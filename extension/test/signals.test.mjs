import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { analyzeSnapshot } from "../src/pagesignals.js";
import { combine, levelFor, NO_SPECIFIC_REASON } from "../src/scoring.js";
import { createScorer } from "../src/scorer.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const model = read("../model/model.json");
const scorer = createScorer({ model, psl: read("../model/psl.json"), pslPrivate: read("../model/psl_private.json"), knownSites: read("../model/known_sites.json") });
const helpers = { registeredDomain: scorer.registeredDomain, siteKey: scorer.siteKey, brandDomains: model.brand_domains };

const page = (overrides) => ({ url: "https://example.org/", title: "", hasPasswordField: false, forms: [], iframes: [], metaRefresh: "", text: "", ...overrides });
const ids = (snapshot) => analyzeSnapshot(snapshot, helpers).map((s) => s.id);

test("an ordinary page raises nothing", () => {
  assert.deepEqual(ids(page({ title: "My blog", text: "hello world" })), []);
});

test("a normal same-site login form raises nothing", () => {
  const snapshot = page({ url: "https://example.org/login", hasPasswordField: true, forms: [{ action: "https://example.org/session", hasPassword: true }] });
  assert.deepEqual(ids(snapshot), []);
});

test("a subdomain login form on the same registered domain is fine", () => {
  const snapshot = page({ url: "https://www.example.org/login", hasPasswordField: true, forms: [{ action: "https://auth.example.org/s", hasPassword: true }] });
  assert.deepEqual(ids(snapshot), []);
});

test("password field on http is flagged", () => {
  assert.ok(ids(page({ url: "http://example.org/login", hasPasswordField: true })).includes("passwordOnHttp"));
});

test("password form posting to another site is flagged", () => {
  const snapshot = page({ hasPasswordField: true, forms: [{ action: "https://collector.evil.example/p", hasPassword: true }] });
  assert.ok(ids(snapshot).includes("crossDomainPasswordForm"));
});

test("a cross-site search form without a password is not flagged", () => {
  const snapshot = page({ forms: [{ action: "https://www.google.com/search", hasPassword: false }] });
  assert.deepEqual(ids(snapshot), []);
});

test("password form to a raw IP and over http from https are flagged", () => {
  const toIp = ids(page({ hasPasswordField: true, forms: [{ action: "http://203.0.113.7/p", hasPassword: true }] }));
  assert.ok(toIp.includes("passwordFormToIp"));
  assert.ok(toIp.includes("passwordFormOverHttp"));
});

test("brand in the title of a login page on an unrelated domain is flagged, on the real domain it is not", () => {
  const fake = page({ url: "https://secure-login.example.org/", title: "PayPal - Log in", hasPasswordField: true });
  const real = page({ url: "https://www.paypal.com/signin", title: "PayPal - Log in", hasPasswordField: true });
  assert.ok(ids(fake).includes("brandTitleMismatch"));
  assert.ok(!ids(real).includes("brandTitleMismatch"));
});

test("a brand in the title alone (news article, no password field) is not flagged", () => {
  assert.deepEqual(ids(page({ title: "PayPal announces new fees" })), []);
});

test("meta refresh to another site is flagged, relative refresh is not", () => {
  assert.ok(ids(page({ metaRefresh: "0; url=https://evil.example/landing" })).includes("metaRefreshOffsite"));
  assert.deepEqual(ids(page({ metaRefresh: "5; url=/next" })), []);
});

test("scare wording and hidden cross-site iframes are flagged", () => {
  assert.ok(ids(page({ text: "WARNING: Your computer is infected!" })).includes("scareText"));
  assert.ok(ids(page({ iframes: [{ src: "https://ads.evil.example/x", hidden: true }] })).includes("hiddenCrossDomainIframe"));
  assert.deepEqual(ids(page({ iframes: [{ src: "https://ads.evil.example/x", hidden: false }] })), []);
});

test("malformed snapshot fields never throw", () => {
  assert.doesNotThrow(() => analyzeSnapshot({ url: "not a url" }, helpers));
  assert.doesNotThrow(() => analyzeSnapshot(page({ forms: [{ action: "http://[::1", hasPassword: true }], metaRefresh: "url=http://[" }), helpers));
});

test("levels follow the thresholds", () => {
  assert.equal(levelFor(0), "safe");
  assert.equal(levelFor(34), "safe");
  assert.equal(levelFor(35), "suspicious");
  assert.equal(levelFor(69), "suspicious");
  assert.equal(levelFor(70), "dangerous");
});

test("combine: no evidence on a known site is a zero", () => {
  const result = combine({ probability: 0, known: true, reasons: ["Well-known site"] }, []);
  assert.equal(result.score, 0);
  assert.equal(result.level, "safe");
});

test("combine: signals only ever raise the score, and add up", () => {
  const url = { probability: 0.4, known: false, reasons: [] };
  const none = combine(url, []).score;
  const one = combine(url, [{ points: 30, reason: "a" }]).score;
  const two = combine(url, [{ points: 30, reason: "a" }, { points: 30, reason: "b" }]).score;
  assert.ok(none < one && one < two);
});

test("combine: page signals count for less on known sites", () => {
  const signals = [{ points: 30, reason: "odd form" }];
  const known = combine({ probability: 0, known: true, reasons: [] }, signals).score;
  const unknown = combine({ probability: 0, known: false, reasons: [] }, signals).score;
  assert.ok(known < unknown);
  assert.equal(known < 35, true);
});

test("combine: score is capped at 100 and reasons list page signals strongest first", () => {
  const result = combine({ probability: 0.99, known: false, reasons: ["url reason"] }, [
    { points: 10, reason: "weak" },
    { points: 90, reason: "strong" },
    { points: 90, reason: "strong2" },
  ]);
  assert.equal(result.score, 100);
  assert.deepEqual(result.reasons.slice(0, 2), ["url reason", "strong"]);
});

test("end to end: a fake PayPal login page scores dangerous, the real one safe", () => {
  const fakeUrl = "https://www.paypa1-secure-login.com/signin";
  const fake = combine(scorer.scoreUrl(fakeUrl), analyzeSnapshot(page({
    url: fakeUrl, title: "PayPal - Log in", hasPasswordField: true,
    forms: [{ action: "https://collector.evil.example/p", hasPassword: true }],
  }), helpers));
  assert.equal(fake.level, "dangerous");

  const realUrl = "https://www.paypal.com/signin";
  const real = combine(scorer.scoreUrl(realUrl), analyzeSnapshot(page({
    url: realUrl, title: "PayPal - Log in", hasPasswordField: true,
    forms: [{ action: "https://www.paypal.com/signin", hasPassword: true }],
  }), helpers));
  assert.equal(real.level, "safe");
});

import { sanitizeSnapshot } from "../src/pagesignals.js";

test("sanitizeSnapshot fixes types, bounds sizes and trusts the browser-supplied URL", () => {
  const hostile = {
    url: "https://spoofed.example/",
    title: "t".repeat(10_000),
    hasPasswordField: "yes",
    forms: Array.from({ length: 500 }, () => ({ action: 5, hasPassword: 1 })),
    iframes: "not a list",
    metaRefresh: { evil: true },
    text: "x".repeat(1_000_000),
  };
  const clean = sanitizeSnapshot(hostile, "https://real.example/page");

  assert.equal(clean.url, "https://real.example/page");
  assert.equal(clean.title.length, 200);
  assert.equal(clean.hasPasswordField, false);
  assert.equal(clean.forms.length, 20);
  assert.deepEqual(clean.forms[0], { action: "", hasPassword: false });
  assert.deepEqual(clean.iframes, []);
  assert.equal(clean.metaRefresh, "");
  assert.equal(clean.text.length, 5000);
});

test("sanitizeSnapshot tolerates null and non-objects", () => {
  for (const raw of [null, undefined, 7, "x", []]) assert.doesNotThrow(() => sanitizeSnapshot(raw, "https://a.example/"));
});

// Shared hosting (PS-01): sites that share a suffix like blogspot.com or github.io are different owners.
const SHARED_HOSTS = [
  ["blogspot.com", "https://evil-one.blogspot.com/login", "https://other.blogspot.com/collect"],
  ["github.io", "https://me.github.io/login", "https://attacker.github.io/steal"],
  ["vercel.app", "https://shop.vercel.app/", "https://phish.vercel.app/post"],
  ["netlify.app", "https://a.netlify.app/", "https://b.netlify.app/"],
  ["myshopify.com", "https://store-a.myshopify.com/", "https://store-b.myshopify.com/"],
];

for (const [suffix, pageUrl, otherUrl] of SHARED_HOSTS) {
  test(`shared hosting (${suffix}): a password form posting to a different site is flagged`, () => {
    const snapshot = page({ url: pageUrl, hasPasswordField: true, forms: [{ action: otherUrl, hasPassword: true }] });
    assert.ok(ids(snapshot).includes("crossDomainPasswordForm"));
  });

  test(`shared hosting (${suffix}): the same site's own form is fine`, () => {
    const snapshot = page({ url: pageUrl, hasPasswordField: true, forms: [{ action: pageUrl, hasPassword: true }] });
    assert.deepEqual(ids(snapshot), []);
  });

  test(`shared hosting (${suffix}): one site never counts as another for the allowlist`, () => {
    assert.notEqual(scorer.siteKey(pageUrl), scorer.siteKey(otherUrl));
  });
}

test("shared hosting: a redirect or hidden frame to another site on the same host is flagged", () => {
  const hidden = page({ url: "https://a.github.io/", iframes: [{ src: "https://b.github.io/x", hidden: true }] });
  assert.ok(ids(hidden).includes("hiddenCrossDomainIframe"));
  const refresh = page({ url: "https://a.github.io/", metaRefresh: "0; url=https://b.github.io/" });
  assert.ok(ids(refresh).includes("metaRefreshOffsite"));
});

test("ordinary sites still group by registered domain", () => {
  assert.equal(scorer.siteKey("https://www.example.org/a"), "example.org");
  assert.equal(scorer.siteKey("https://auth.example.co.uk/a"), "example.co.uk");
  assert.equal(scorer.siteKey("http://192.168.1.1/login"), "192.168.1.1");
});

test("combine: a high score with no reason says so instead of leaving the reason list empty", () => {
  const result = combine({ probability: 0.85, known: false, reasons: [] }, []);
  assert.equal(result.score, 85);
  assert.equal(result.level, "dangerous");
  assert.deepEqual(result.reasons, [NO_SPECIFIC_REASON]);
});

test("combine: the no-reason line is not added when a reason exists or the score is low", () => {
  assert.deepEqual(combine({ probability: 0.85, known: false, reasons: ["Uses a raw IP address instead of a domain name"] }, []).reasons,
    ["Uses a raw IP address instead of a domain name"]);
  assert.deepEqual(combine({ probability: 0.2, known: false, reasons: [] }, []).reasons, []);
  assert.deepEqual(combine({ probability: 0.2, known: false, reasons: [] }, [{ points: 50, reason: "Page reason" }]).reasons, ["Page reason"]);
});

test("ordinary words that contain a brand name are not brand mentions", () => {
  for (const title of ["First National Bank - Sign in", "Purchase portal login", "Pineapple Records login"]) {
    assert.deepEqual(ids(page({ title, hasPasswordField: true })), [], title);
  }
  assert.ok(ids(page({ title: "Chase - Sign in", hasPasswordField: true })).includes("brandTitleMismatch"));
});

test("link shorteners and public form or page builders are never treated as well-known sites", () => {
  for (const host of ["lnkd.in", "ow.ly", "rb.gy", "t.ly", "tiny.cc", "shorturl.at", "amzn.to", "telegra.ph", "jotform.com", "script.google.com"]) {
    assert.equal(scorer.knownDomain(`https://${host}/x`), false, host);
  }
});

test("a fake captcha that says to paste a command is dangerous on an unknown site", () => {
  for (const text of [
    "Verify you are human. 1. Press Windows + R 2. Press Ctrl + V 3. Press Enter",
    "I'm not a robot. Verification steps: hold the Windows key + R, then paste and hit Enter",
    "To fix this error press Command + Space, type Terminal and press Cmd + V",
  ]) {
    assert.ok(ids(page({ text })).includes("pasteCommand"), text);
  }
  const result = combine({ probability: 0.3, known: false, reasons: [] }, analyzeSnapshot(page({ text: "Verify you are human: press Win + R, then Ctrl + V" }), helpers));
  assert.equal(result.level, "dangerous");
});

test("ordinary pages about shortcuts, captchas or pasting are not flagged", () => {
  for (const text of [
    "Windows shortcuts: Windows + R opens Run, Ctrl + V pastes the clipboard",
    "Please complete the captcha to verify you are human",
    "Copy the code and paste it into your editor",
  ]) {
    assert.deepEqual(ids(page({ text })), [], text);
  }
});

test("a page asking for a wallet recovery phrase is flagged, an article about one is not", () => {
  assert.ok(ids(page({ asksForPhrase: true })).includes("recoveryPhrase"));
  assert.ok(ids(page({ textInputs: 12, text: "Enter your secret recovery phrase" })).includes("recoveryPhrase"));
  assert.deepEqual(ids(page({ textInputs: 1, text: "Never share your seed phrase with anyone" })), []);
  assert.deepEqual(ids(page({ textInputs: 20, text: "Tax form" })), []);
});

test("a card field is flagged on http only", () => {
  assert.ok(ids(page({ url: "http://example.org/pay", hasCardField: true })).includes("cardOnHttp"));
  assert.deepEqual(ids(page({ hasCardField: true })), []);
});

test("sanitizeSnapshot bounds the new fields", () => {
  const clean = sanitizeSnapshot({ hasCardField: "yes", asksForPhrase: 1, textInputs: 1e9 }, "https://a.example/");
  assert.deepEqual([clean.hasCardField, clean.asksForPhrase, clean.textInputs], [false, false, 100]);
  assert.equal(sanitizeSnapshot({ textInputs: "12" }, "https://a.example/").textInputs, 0);
});
