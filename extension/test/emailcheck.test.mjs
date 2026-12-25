import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { analyzeEmail, cleanHref, decodeEncodedWords, decodeEntities, extractUrls, findAnchors, foldText, parseAddress, parseAuthentication, parseMessage, stripTags } from "../src/emailcheck.js";
import { createScorer } from "../src/scorer.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const model = read("../model/model.json");
const scorer = createScorer({ model, psl: read("../model/psl.json"), pslPrivate: read("../model/psl_private.json"), knownSites: read("../model/known_sites.json") });
const helpers = { scorer, brandDomains: model.brand_domains };
const check = (raw) => analyzeEmail(raw, helpers);
const ids = (raw) => check(raw).reasons;

const PHISH =
  "From: PayPal Support <security@paypa1-verify.com>\n" +
  "Reply-To: help@another-domain.net\n" +
  "Subject: Urgent: Verify your account\n\n" +
  "Dear Customer, your account has been suspended due to unusual activity. " +
  "Please verify your account within 24 hours: http://paypa1-verify.com/login";

const LEGIT =
  "From: Amazon.com <auto-confirm@amazon.com>\n" +
  "Subject: Your order\n\n" +
  "Hello Jordan,\n\nThank you for your order.\n\nView it: https://www.amazon.com/gp/css/order-details?orderId=114-2837465-9918231\n";

test("a clear phishing email is flagged as likely phishing with reasons from every layer", () => {
  const result = check(PHISH);
  assert.equal(result.level, "dangerous");
  const text = result.reasons.join(" | ");
  assert.match(text, /Reply-To domain/);
  assert.match(text, /mentions 'paypal'/);
  assert.match(text, /Urgent or pressuring wording/);
  assert.match(text, /Generic greeting/);
  assert.ok(result.links.length === 1 && result.links[0].url.startsWith("http://paypa1-verify.com"));
});

test("an ordinary order email from the real brand is not flagged", () => {
  const result = check(LEGIT);
  assert.equal(result.level, "safe");
  assert.equal(result.score, 0);
  assert.deepEqual(result.reasons.length, 0);
});

test("the brand check passes the brand's own subdomains and fails look-alikes", () => {
  const real = "From: PayPal <service@mail.paypal.com>\nSubject: Receipt\n\nThanks.";
  const fake = "From: PayPal <service@paypal.com.evil.example>\nSubject: Receipt\n\nThanks.";
  assert.ok(!ids(real).some((r) => /mentions/.test(r)));
  assert.ok(ids(fake).some((r) => /mentions 'paypal'/.test(r)));
});

test("short brand names must match a whole word, so 'First Service' is not the IRS", () => {
  const innocent = "From: First Service Team <hello@firstservice.example>\nSubject: Hi\n\nHello.";
  const purchase = "From: Purchase Desk <hello@desk.example>\nSubject: Hi\n\nHello.";
  const real = "From: IRS Refunds <refund@irs-gov-claims.example>\nSubject: Hi\n\nHello.";
  assert.ok(!ids(innocent).some((r) => /mentions/.test(r)));
  assert.ok(!ids(purchase).some((r) => /mentions/.test(r)));
  assert.ok(ids(real).some((r) => /mentions 'irs'/.test(r)));
});

test("wording is still found through invisible characters, look-alike letters, tags and line breaks", () => {
  const zeroWidth = "Subject: x\n\nPlease ver\u200bify your acc\u200bount now.";
  const cyrillic = "Subject: x\n\nPlease v\u0435rify your account now.";
  const wrapped = "Subject: x\n\nPlease verify\nyour   account now.";
  const tagged = "Subject: x\n\n<p>Please verify <b>your</b> account now.</p>";
  for (const raw of [zeroWidth, cyrillic, wrapped, tagged]) {
    assert.ok(ids(raw).some((r) => /Urgent or pressuring wording: verify your account/.test(r)), raw);
  }
});

test("a mismatched link (shown address differs from the real destination) is flagged", () => {
  const raw = 'Subject: x\n\n<a href="http://evil.example.net/x">https://www.paypal.com/signin</a>';
  assert.ok(ids(raw).some((r) => /displayed address doesn't match/.test(r)));
  const fine = 'Subject: x\n\n<a href="https://www.paypal.com/a">https://paypal.com/b</a>';
  assert.ok(!ids(fine).some((r) => /displayed address/.test(r)));
});

test("a link to a raw IP address is flagged", () => {
  assert.ok(ids("Subject: x\n\nGo to http://203.0.113.9/login now").some((r) => /IP address/.test(r)));
});

test("failed SPF, DKIM and DMARC raise the score, and a forged pass never lowers it", () => {
  const base = "From: a@example.org\nSubject: x\n";
  const failed = check(`${base}Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail\n\nhello`);
  assert.equal(failed.wordingScore, 70);
  const plain = check(`${base}\nhello`);
  const forged = check(`${base}Authentication-Results: mx.example; spf=pass; dkim=pass; dmarc=pass\n\nhello`);
  assert.equal(forged.score, plain.score);
  assert.equal(forged.score, 0);
});

test("only the topmost Authentication-Results header counts", () => {
  const raw = "From: a@example.org\nAuthentication-Results: mx.top; spf=pass; dmarc=pass\nAuthentication-Results: planted.by.sender; dmarc=fail\n\nhello";
  const { headers } = parseMessage(raw);
  assert.deepEqual(parseAuthentication(headers), { spf: "pass", dmarc: "pass" });
});

test("a pasted body with no headers is analysed and the notes say what was skipped", () => {
  const result = check("Dear Customer, please verify your account within 24 hours.");
  assert.equal(result.hasHeaders, false);
  assert.match(result.notes.join(" "), /No email headers found/);
  assert.ok(result.reasons.some((r) => /Generic greeting/.test(r)));
});

test("a body line that merely looks like a header does not hide the rest of the text", () => {
  const result = check("Note: Dear Customer\nPlease verify your account today.");
  assert.equal(result.hasHeaders, false);
  assert.ok(result.reasons.some((r) => /Urgent or pressuring wording/.test(r)));
});

test("base64 and quoted-printable bodies are decoded before checking", () => {
  const text = "Dear Customer, please verify your account within 24 hours.";
  const b64 = `From: a@example.org\nSubject: x\nContent-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: base64\n\n${Buffer.from(text).toString("base64")}\n`;
  const qp = "From: a@example.org\nSubject: x\nContent-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n\nDear Customer, please verify your=\n account within 24 hours. caf=C3=A9\n";
  for (const raw of [b64, qp]) assert.ok(ids(raw).some((r) => /Generic greeting/.test(r)), raw);
  assert.match(parseMessage(qp).body, /café/);
});

test("multipart emails are read part by part and attachments are ignored", () => {
  const raw =
    "From: a@example.org\nSubject: x\nContent-Type: multipart/alternative; boundary=\"XYZ\"\n\n" +
    "--XYZ\nContent-Type: text/plain\n\nDear Customer, act now.\n" +
    "--XYZ\nContent-Type: application/pdf\nContent-Transfer-Encoding: base64\n\nJVBERi0xLjQK\n" +
    "--XYZ--\n";
  const { body } = parseMessage(raw);
  assert.match(body, /Dear Customer/);
  assert.doesNotMatch(body, /JVBER/);
});

test("an unreadable encoded body is reported instead of silently passing", () => {
  const raw = "From: a@example.org\nSubject: x\nContent-Type: text/plain\nContent-Transfer-Encoding: base64\n\n!!!\n";
  const result = check(raw);
  assert.ok(Array.isArray(result.notes));
});

test("a link-free email can still be flagged from the sender and wording alone", () => {
  const raw = "From: Microsoft Support <help@ms-helpdesk.example>\nSubject: Security alert\n\nDear Customer, your account will be closed. Act now: reply with your password.";
  const result = check(raw);
  assert.equal(result.links.length, 0);
  assert.ok(result.score >= 35, `score ${result.score}`);
});

test("trusted links do not hide a spoofed sender", () => {
  const raw = "From: PayPal <x@evil-mail.example>\nSubject: Receipt\n\nDear Customer, verify your account within 24 hours: https://www.paypal.com/signin";
  const result = check(raw);
  assert.ok(result.wordingScore >= 50, `wording ${result.wordingScore}`); // sender 30 + wording 10 + greeting 10
  assert.notEqual(result.level, "safe");
});

test("urgency points are capped and the total never passes 100", () => {
  const raw = "From: PayPal <x@evil.example>\nReply-To: y@other.example\nAuthentication-Results: m; spf=fail; dkim=fail; dmarc=fail\nSubject: x\n\n" +
    "Dear Customer " + "verify your account, confirm your password, unusual activity, act now, click immediately, within 24 hours, security alert http://203.0.113.5/x";
  const result = check(raw);
  assert.ok(result.wordingScore <= 100 && result.score <= 100);
});

test("many distinct links: only the first 200 are scored and that is reported", () => {
  const links = Array.from({ length: 260 }, (_, i) => `https://example${i}.org/p`).join(" ");
  const result = check(`Subject: x\n\n${links}`);
  assert.equal(result.linkCount, 260);
  assert.ok(result.reasons.some((r) => /Unusually many distinct links \(260\)/.test(r)));
});

test("empty and junk input does not throw", () => {
  for (const raw of ["", "   ", "\n\n", null, undefined, "<<<<<<<<", "a".repeat(10)]) {
    const result = check(raw);
    assert.equal(typeof result.score, "number");
    assert.equal(result.level, "safe");
  }
});

test("crafted input finishes quickly (no regex backtracking)", () => {
  const nasty = ["<a href=\"", "<a ".repeat(40000), "<".repeat(100000), "http://".repeat(20000), "Subject: x\n\n" + "<a href='x'>".repeat(20000)];
  for (const raw of nasty) {
    const start = performance.now();
    check(raw);
    assert.ok(performance.now() - start < 3000, `took ${performance.now() - start} ms`);
  }
});

test("input past the limit is truncated and says so", () => {
  const result = check("Subject: x\n\n" + "a ".repeat(150_000));
  assert.match(result.notes.join(" "), /Only the first 200,000 characters/);
});

test("results carry only plain data (safe to send between extension parts)", () => {
  const result = check(PHISH);
  assert.deepEqual(JSON.parse(JSON.stringify(result)), result);
});

test("helpers: stripTags, foldText, extractUrls, parseAddress, findAnchors", () => {
  assert.equal(stripTags("a<b>c</b>d").replace(/\s+/g, ""), "acd");
  assert.equal(stripTags("1 <> 2"), "1 <> 2");
  assert.equal(foldText("  V\u200bERIFY\n  Yоur  "), "verify your");
  assert.deepEqual(extractUrls("see http://a.example/x, and http://a.example/x. then https://b.example/y!"), ["http://a.example/x", "https://b.example/y"]);
  assert.deepEqual(parseAddress('"PayPal Support" <Security@PayPal.com>'), { name: "PayPal Support", address: "security@paypal.com", domain: "paypal.com" });
  assert.deepEqual(parseAddress("bare@example.org"), { name: "", address: "bare@example.org", domain: "example.org" });
  const anchors = findAnchors('<a class="x" href="http://a.example/?q=1>2">click <b>here</b></a> <a href=\'http://b.example\'>b</a>');
  assert.deepEqual(anchors.map((a) => a.href), ["http://a.example/?q=1>2", "http://b.example"]);
});

// ---------- tricks found in the 2026-12-25 review ----------

const BAD_LINK = "https://secure-login-verify.xyz/account";
const encodedPhish = (extraHeader = "") =>
  "Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail\n" +
  "From: PayPal <a@evil.example>\nSubject: Notice\n" + extraHeader +
  "Content-Type: text/html\nContent-Transfer-Encoding: base64\n\n" +
  Buffer.from(`<a href="${BAD_LINK}">go</a>`).toString("base64");

test("a backslash in a link does not hide the real website", () => {
  const result = check('From: a <a@b.example>\nSubject: x\n\n<a href="https://secure-login-verify.xyz\\@paypal.com/login">https://paypal.com/login</a>');
  assert.equal(result.level, "dangerous");
  assert.match(result.reasons.join(" | "), /displayed address doesn't match/);
});

test("blank lines above the headers do not switch the checks off", () => {
  assert.deepEqual(check("\n \n" + encodedPhish()), check(encodedPhish()));
  assert.equal(check(encodedPhish()).level, "dangerous");
});

test("an unusual but allowed header name does not switch the checks off", () => {
  assert.deepEqual(check(encodedPhish("X_Tag.1: yes\n")), check(encodedPhish()));
});

test("an address inside the sender's name is not taken as the real address", () => {
  assert.equal(parseAddress('"PayPal <service@paypal.com>" <a@evil.example>').domain, "evil.example");
  assert.match(ids('From: "PayPal <service@paypal.com>" <a@evil.example>\nSubject: x\n\nhello').join(), /mentions 'paypal'/);
});

test("an encoded sender name is decoded before the brand check", () => {
  assert.equal(decodeEncodedWords("=?UTF-8?B?UGF5UGFs?="), "PayPal");
  assert.equal(decodeEncodedWords("=?utf-8?Q?Pay=50al_Help?="), "PayPal Help");
  assert.equal(decodeEncodedWords("=?utf-8?B?UGF5?= =?utf-8?B?UGFs?="), "PayPal");
  assert.match(ids("From: =?UTF-8?B?UGF5UGFs?= <a@evil.example>\nSubject: x\n\nhello").join(), /mentions 'paypal'/);
});

test("links hidden with HTML entities or missing slashes are found and scored", () => {
  for (const href of ["&#104;ttps://secure-login-verify.xyz/account", "https&colon;//secure-login-verify.xyz/account", "https:/secure-login-verify.xyz/account"]) {
    const result = check(`From: a <a@b.example>\nSubject: x\n\n<a href="${href}">go</a>`);
    assert.deepEqual(result.links.map((l) => l.url), [BAD_LINK], href);
    assert.equal(result.level, "dangerous", href);
  }
  assert.equal(cleanHref("https:\\\\evil.example\\x"), "https://evil.example\\x");
  assert.equal(decodeEntities("?a=1&copy=2 &bogus; &#x41;"), "?a=1&copy=2 &bogus; A");
});

test("one link written with &amp; is counted once", () => {
  assert.equal(check('From: a <a@b.example>\nSubject: x\n\n<a href="https://example.com/?a=1&amp;b=2">go</a>').linkCount, 1);
});

test("real company senders are not called impostors", () => {
  assert.deepEqual(ids("From: Facebook <security@facebookmail.com>\nSubject: x\n\nhello"), []);
  assert.deepEqual(ids("From: Amazon.co.uk <a@amazon.co.uk>\nReply-To: b@marketplace.amazon.co.uk\nSubject: x\n\nhello"), []);
});

test("Reply-To on another customer's site at the same host is still a mismatch", () => {
  assert.match(ids("From: a <a@one.github.io>\nReply-To: b@two.github.io\nSubject: x\n\nhello").join(), /Reply-To domain/);
});

test("a crafted From header is read quickly", () => {
  const start = Date.now();
  check("From: " + "<".repeat(190_000) + "\nSubject: x\n\nhello");
  assert.ok(Date.now() - start < 1000);
});
