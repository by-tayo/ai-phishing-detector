import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { createScorer } from "../src/scorer.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));

const scorer = createScorer({
  model: read("../model/model.json"),
  psl: read("../model/psl.json"),
  pslPrivate: read("../model/psl_private.json"),
  knownSites: read("../model/known_sites.json"),
});
const fixture = read("./fixtures/parity.json");

const FEATURE_TOLERANCE = 1e-6;
const PROBABILITY_TOLERANCE = 1e-6;

test("fixture is large enough to mean something", () => {
  assert.ok(fixture.length > 1000, `only ${fixture.length} cases`);
});

test("normalize, registered domain and known-site check match Python", () => {
  const failures = [];
  for (const c of fixture) {
    const got = { normalized: scorer.normalize(c.url), registered: scorer.registeredDomain(c.url), known: scorer.knownDomain(c.url) };
    if (got.normalized !== c.normalized || got.registered !== c.registered_domain || got.known !== c.known) {
      failures.push({ url: c.url, want: [c.normalized, c.registered_domain, c.known], got });
    }
  }
  assert.deepEqual(failures.slice(0, 5), [], `${failures.length} mismatches`);
});

test("lexical features match Python", () => {
  const failures = [];
  for (const c of fixture) {
    const got = scorer.lexicalFeatures(c.url);
    const bad = got.findIndex((v, i) => Math.abs(v - c.features[i]) > FEATURE_TOLERANCE);
    if (bad !== -1) failures.push({ url: c.url, feature: bad, want: c.features[bad], got: got[bad] });
  }
  assert.deepEqual(failures.slice(0, 5), [], `${failures.length} mismatches`);
});

test("model probability matches Python", () => {
  const failures = [];
  for (const c of fixture) {
    const got = scorer.phishingProbability(c.url);
    if (Math.abs(got - c.probability) > PROBABILITY_TOLERANCE) failures.push({ url: c.url, want: c.probability, got });
  }
  assert.deepEqual(failures.slice(0, 5), [], `${failures.length} mismatches`);
});

test("verdict and reasons match Python", () => {
  const failures = [];
  for (const c of fixture) {
    const got = scorer.scoreUrl(c.url);
    if (Math.abs(got.probability - c.score) > PROBABILITY_TOLERANCE || JSON.stringify(got.reasons) !== JSON.stringify(c.reasons)) {
      failures.push({ url: c.url, want: [c.score, c.reasons], got: [got.probability, got.reasons] });
    }
  }
  assert.deepEqual(failures.slice(0, 5), [], `${failures.length} mismatches`);
});

test("site key matches Python's private-suffix-aware split", () => {
  const siteKeys = read("./fixtures/site_key.json");
  assert.ok(siteKeys.length > 500, `only ${siteKeys.length} cases`);
  const failures = siteKeys
    .map((c) => ({ url: c.url, want: c.site_key, got: scorer.siteKey(c.url) }))
    .filter((c) => c.got !== c.want);
  assert.deepEqual(failures.slice(0, 5), [], `${failures.length} mismatches`);
});

test("the model's registered domain is still the ICANN-only one, so features keep matching", () => {
  assert.equal(scorer.registeredDomain("https://evil.blogspot.com/"), "blogspot.com");
  assert.equal(scorer.siteKey("https://evil.blogspot.com/"), "evil.blogspot.com");
});

test("createScorer refuses to run without the private suffix list", () => {
  assert.throws(() => createScorer({ model: read("../model/model.json"), psl: read("../model/psl.json"), knownSites: read("../model/known_sites.json") }), TypeError);
});
