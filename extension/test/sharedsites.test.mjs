// Shared documents, forms and short links: "can't tell from the link" unless another check finds something.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { analyzeDownload } from "../src/downloadcheck.js";
import { analyzeEmail } from "../src/emailcheck.js";
import { LISTED_REASON, withPhishList } from "../src/phishlist.js";
import { createScorer } from "../src/scorer.js";
import { combine, UNCLEAR_REASON } from "../src/scoring.js";
import { isSharedSite, withSharedSites } from "../src/sharedsites.js";

const read = (name) => JSON.parse(readFileSync(new URL(`../model/${name}.json`, import.meta.url), "utf8"));
const model = read("model");
const plain = createScorer({ model, psl: read("psl"), pslPrivate: read("psl_private"), knownSites: read("known_sites") });
const scorer = withSharedSites(plain);

const ORDINARY = [
  "https://docs.google.com/document/d/1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlbs74OgvE2upms/edit",
  "https://docs.google.com/forms/d/e/1FAIpQLSf8n2kq0ZxYtB3vWc5dEjHhGgKkLlMmNnOoPpQqRrSsTtUuVv/viewform",
  "https://drive.google.com/file/d/1a2B3c4D5e6F7g8H9i0JkLmNoPqRsTuVw/view?usp=sharing",
  "https://contoso.sharepoint.com/sites/Finance/Shared%20Documents/Forms/AllItems.aspx",
  "https://bit.ly/3VZjiZ4",
  "https://www.dropbox.com/s/abc123def456/report.pdf?dl=0",
];

test("ordinary shared documents, forms and short links are unclear, not phishing and not safe", () => {
  for (const url of ORDINARY) {
    const result = combine(scorer.scoreUrl(url), []);
    assert.equal(result.level, "unclear", url);
    assert.deepEqual(result.reasons, [UNCLEAR_REASON]);
    assert.equal(result.known, false);
  }
});

test("look-alikes and hosts that serve whole websites are scored as before", () => {
  for (const url of [
    "https://docs.google.com.evil.example/document/d/1",
    "https://evil.example/docs.google.com/",
    "https://docs.google.com@evil.example/",
    "https://bit.ly:8443/abc",
    "https://notbit.ly/abc",
    "https://sharepoint.com.evil.example/",
    "https://sites.google.com/view/some-page",
    "https://some-page.github.io/login",
    "not a url",
  ]) {
    assert.equal(isSharedSite(url), false, url);
    assert.deepEqual(scorer.scoreUrl(url), plain.scoreUrl(url));
  }
});

test("a specific reason in the address keeps the model's score", () => {
  const url = "https://bit.ly/paypal-login-verify";
  assert.ok(plain.scoreUrl(url).reasons.length);
  assert.deepEqual(scorer.scoreUrl(url), plain.scoreUrl(url));
});

test("a page warning still raises the level", () => {
  const url = scorer.scoreUrl(ORDINARY[1]);
  const strong = combine(url, [{ points: 60, reason: "asks for a password" }]);
  assert.equal(strong.level, "suspicious");
  assert.deepEqual(strong.reasons, ["asks for a password"]);
  const weak = combine(url, [{ points: 10, reason: "small thing" }]);
  assert.equal(weak.level, "unclear");
  assert.deepEqual(weak.reasons, [UNCLEAR_REASON, "small thing"]);
});

test("a link on the PhishTank list is dangerous", () => {
  const listed = withPhishList(scorer, { has: (url) => url === ORDINARY[4] });
  const result = combine(listed.scoreUrl(ORDINARY[4]), []);
  assert.equal(result.level, "dangerous");
  assert.deepEqual(result.reasons, [LISTED_REASON]);
});

test("an email with only such a link is unclear, and other findings still count", () => {
  const check = (text) => analyzeEmail(text, { scorer, brandDomains: model.brand_domains });
  const calm = check(`From: Sam <sam@school.example>\nSubject: Notes\n\nHere are the notes: ${ORDINARY[0]}`);
  assert.equal(calm.level, "unclear");
  assert.equal(calm.links[0].unclear, true);
  const fake = check(`From: PayPal Support <help@random.example>\nSubject: Notice\nAuthentication-Results: mx; spf=fail; dmarc=fail\n\nDear customer, verify your account: ${ORDINARY[4]}`);
  assert.ok(["suspicious", "dangerous"].includes(fake.level), fake.level);
  const mixed = check(`Files: ${ORDINARY[0]} and http://paypa1-verify.com/login`);
  assert.equal(mixed.level, "dangerous");
});

test("a download from a shared site is judged by the file, not by the link", () => {
  const url = ORDINARY[5];
  const link = combine(scorer.scoreUrl(url), []);
  assert.equal(analyzeDownload({ filename: "report.pdf", url, mime: "application/pdf" }, link).level, "safe");
  assert.equal(analyzeDownload({ filename: "report.pdf.exe", url, mime: "" }, link).level, "dangerous");
});
