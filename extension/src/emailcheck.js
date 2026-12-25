// On-device email check. The person pastes an email (the full message with headers, from "Show
// original", or just the body) and everything below runs in the browser: no network, nothing stored.
//
// This module is pure. It ports the API's header and wording heuristics (ml/email_heuristics.py) and
// scores every link with the same on-device URL model the rest of the extension uses. There is no text
// classifier here, because the API's one is close to a coin flip on modern email.
//
// Differences from the Python version, on purpose:
//   * evidence is combined like the page checks (scoring.js: noisy-OR), not by the API's 50/30/20 split,
//     so a spoofed sender with urgent wording can still be flagged when the email has no links;
//   * wording is matched after removing HTML tags, invisible characters and common look-alike letters,
//     and with line breaks treated as spaces;
//   * short brand names ("irs", "chase") must match a whole word, so "First Service" is not "IRS";
//   * base64 and quoted-printable bodies and multipart emails are decoded before checking.

import { combine } from "./scoring.js";

export const MAX_INPUT_CHARS = 200_000;
export const MAX_LINKS_SCORED = 200;
const MAX_ANCHORS = 5000;
const MAX_DEPTH = 5;

const URL_PATTERN = /https?:\/\/[^\s"'<>)]+/gi;
const IP_HOST = /^https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/i;

export const URGENCY_PHRASES = [
  "verify your account", "confirm your password", "confirm your account", "account has been suspended",
  "account will be suspended", "account is suspended", "unusual activity", "unauthorized access",
  "click immediately", "act now", "urgent action required", "immediate action", "within 24 hours",
  "your account will be closed", "update your billing", "security alert", "suspicious login",
  "limited time", "avoid suspension", "verify your identity",
];

export const GENERIC_GREETINGS = ["dear customer", "dear user", "dear valued customer", "dear account holder", "dear member"];

// Points are on the same 0-100 scale as the page checks and match the API's weights (0.25 -> 25).
export const POINTS = {
  replyToMismatch: 25,
  brandInSenderName: 30,
  urgencyPerPhrase: 5,
  urgencyMax: 25,
  genericGreeting: 10,
  tooManyLinks: 15,
  mismatchedLink: 20,
  ipLink: 20,
  dmarcFail: 30,
  spfFail: 20,
  spfSoftfail: 10,
  dkimFail: 20,
};

const LOOKALIKES = { "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ѕ": "s", "ј": "j" };
const INVISIBLE = /[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]/g;

/** Lower-case, remove invisible characters, fold common look-alike letters, collapse white space. */
export function foldText(text) {
  const base = String(text || "").normalize("NFKC").replace(INVISIBLE, "").toLowerCase();
  let out = "";
  for (const ch of base) out += LOOKALIKES[ch] ?? ch;
  return out.replace(/\s+/g, " ").trim();
}

/** Replace every <...> with a space in one pass (no regex backtracking on crafted input). */
export function stripTags(html) {
  const text = String(html || "");
  const out = [];
  let i = 0;
  while (i < text.length) {
    const lt = text.indexOf("<", i);
    if (lt === -1) break;
    const gt = text.indexOf(">", lt + 1);
    if (gt === -1) break;
    if (gt === lt + 1) {
      out.push(text.slice(i, gt + 1));
      i = gt + 1;
      continue;
    }
    out.push(text.slice(i, lt), " ");
    i = gt + 1;
  }
  out.push(text.slice(i));
  return out.join("");
}

const NAMED_ENTITIES = { amp: "&", colon: ":", sol: "/", bsol: "\\", period: ".", commat: "@", quot: '"', apos: "'", lt: "<", gt: ">", tab: "\t", newline: "\n" };

/** Decode the HTML entities that can hide a link, such as "&#104;ttps&colon;//". Unknown ones are left alone. */
export function decodeEntities(text) {
  return String(text || "").replace(/&(?:#(\d{1,7})|#x([0-9a-f]{1,6})|([a-z]{2,8}));/gi, (whole, dec, hex, name) => {
    if (name) return NAMED_ENTITIES[name.toLowerCase()] ?? whole;
    const code = dec ? Number(dec) : parseInt(hex, 16);
    return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : whole;
  });
}

/** The address a browser would open for an href: entities decoded, and "https:/x" or "https:\\x" read as "https://x". */
export function cleanHref(href) {
  return decodeEntities(href).replace(/[\t\r\n]/g, "").trim().replace(/^(https?):[\\/]*/i, "$1://");
}

// ---------- reading the message ----------

// The email standard allows any visible character except ":" in a header name.
const HEADER_LINE = /^([!-9;-~]+):\s*(.*)$/;

function splitHeaderBody(text) {
  const lines = text.split("\n");
  const headerLines = [];
  let i = 0;
  while (i < lines.length && lines[i].trim() !== "") {
    const line = lines[i];
    if (/^[ \t]/.test(line) && headerLines.length) headerLines[headerLines.length - 1] += " " + line.trim();
    else if (HEADER_LINE.test(line)) headerLines.push(line);
    else return { headers: new Map(), body: text, found: false };
    i += 1;
  }
  const headers = new Map();
  for (const line of headerLines) {
    const match = HEADER_LINE.exec(line);
    const name = match[1].toLowerCase();
    headers.set(name, [...(headers.get(name) || []), match[2]]);
  }
  return { headers, body: lines.slice(i + 1).join("\n"), found: headerLines.length > 0 };
}

const first = (headers, name) => (headers.get(name) || [])[0] || "";

function toBytes(body, encoding) {
  if (encoding === "base64") {
    const bin = atob(body.replace(/[^A-Za-z0-9+/=]/g, ""));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  }
  if (encoding === "quoted-printable") {
    const text = body.replace(/=\n/g, "");
    const encoder = new TextEncoder();
    const bytes = [];
    for (let i = 0; i < text.length; i += 1) {
      const hex = text[i] === "=" ? text.slice(i + 1, i + 3) : "";
      if (/^[0-9a-f]{2}$/i.test(hex)) {
        bytes.push(parseInt(hex, 16));
        i += 2;
      } else {
        bytes.push(...encoder.encode(text[i]));
      }
    }
    return Uint8Array.from(bytes);
  }
  return null;
}

function decodeBody(body, encodingHeader, charsetName) {
  const encoding = (encodingHeader || "").trim().toLowerCase();
  let bytes;
  try {
    bytes = toBytes(body, encoding);
  } catch {
    return { text: "", undecoded: true };
  }
  if (!bytes) return { text: body, undecoded: false };
  for (const charset of [charsetName || "utf-8", "utf-8"]) {
    try {
      return { text: new TextDecoder(charset).decode(bytes), undecoded: false };
    } catch {
      // unknown charset name: try the next one
    }
  }
  return { text: "", undecoded: true };
}

function textOf(headers, body, depth, flags) {
  const contentType = first(headers, "content-type");
  const type = (contentType || "text/plain").toLowerCase();
  const boundary = /boundary\s*=\s*"?([^";\s]+)"?/i.exec(contentType)?.[1];

  if (type.startsWith("multipart/") && boundary && depth < MAX_DEPTH) {
    const pieces = body.split("--" + boundary).slice(1);
    const parts = [];
    for (const piece of pieces) {
      if (piece.startsWith("--")) break;
      const child = splitHeaderBody(piece.replace(/^[^\n]*\n/, ""));
      parts.push(textOf(child.headers, child.body, depth + 1, flags));
    }
    return parts.join("\n");
  }
  if (!type.startsWith("text/")) return "";
  const charset = /charset\s*=\s*"?([^";\s]+)"?/i.exec(contentType)?.[1];
  const decoded = decodeBody(body, first(headers, "content-transfer-encoding"), charset);
  if (decoded.undecoded) flags.undecoded = true;
  return decoded.text;
}

/** @returns {{headers: Map, body: string, hasHeaders: boolean, undecoded: boolean}} */
export function parseMessage(raw) {
  // Blank lines pasted above the headers would otherwise look like the end of the headers.
  const text = String(raw || "").slice(0, MAX_INPUT_CHARS).replace(/\r\n?/g, "\n").replace(/^\s+/, "");
  const split = splitHeaderBody(text);
  const known = ["from", "to", "subject", "date", "reply-to", "received", "authentication-results", "message-id", "content-type", "mime-version"];
  const hasHeaders = split.found && known.some((name) => split.headers.has(name));
  if (!hasHeaders) return { headers: new Map(), body: text, hasHeaders: false, undecoded: false };

  const flags = { undecoded: false };
  const body = textOf(split.headers, split.body, 0, flags).trim();
  return { headers: split.headers, body: body || (flags.undecoded ? "" : split.body), hasHeaders: true, undecoded: flags.undecoded };
}

// ---------- pieces of the checks ----------

/** Decode "=?UTF-8?B?UGF5UGFs?=" (how email headers carry non-English names) to the text a mail app shows. */
export function decodeEncodedWords(value) {
  return String(value || "")
    .replace(/(\?=)\s+(=\?)/g, "$1$2")
    .replace(/=\?([^?\s]+)\?([bq])\?([^?]*)\?=/gi, (whole, charset, kind, data) => {
      const isBase64 = kind.toLowerCase() === "b";
      const decoded = decodeBody(isBase64 ? data : data.replace(/_/g, " "), isBase64 ? "base64" : "quoted-printable", charset.split("*")[0]);
      return decoded.undecoded ? whole : decoded.text;
    });
}

export function parseAddress(value) {
  const text = String(value || "").trim();
  // The last <...> is the address: in '"PayPal <service@paypal.com>" <a@evil.example>' the first one is only part of the name.
  const close = text.lastIndexOf(">");
  const open = close === -1 ? -1 : text.lastIndexOf("<", close);
  const name = decodeEncodedWords((open === -1 ? "" : text.slice(0, open)).trim().replace(/^"|"$/g, "").trim());
  const address = (open === -1 ? text : text.slice(open + 1, close)).trim().toLowerCase();
  const domain = address.includes("@") ? address.split("@").at(-1).trim() : "";
  return { name, address, domain };
}

export function parseAuthentication(headers) {
  const results = {};
  const top = (headers.get("authentication-results") || [])[0];
  if (top) {
    for (const segment of top.split(";").slice(1)) {
      const match = /^\s*(spf|dkim|dmarc)\s*=\s*([a-z]+)/i.exec(segment.replace(/\([^)]*\)/g, " "));
      if (!match) continue;
      const method = match[1].toLowerCase();
      if (method === "dkim" && results.dkim === "pass") continue;
      results[method] = match[2].toLowerCase();
    }
  }
  if (!results.spf) {
    const received = first(headers, "received-spf").trim().split(/\s/)[0].toLowerCase();
    if (["pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"].includes(received)) results.spf = received;
  }
  return results;
}

/** Each distinct http(s) link, in order, with trailing punctuation removed. */
export function extractUrls(text) {
  const seen = new Set();
  for (const match of String(text || "").matchAll(URL_PATTERN)) {
    const url = match[0].replace(/[.,;:!?]+$/, "");
    if (url.length > 8) seen.add(url);
  }
  return [...seen];
}

/** [{href, inner}] for each <a href="..."> ... </a>, found in one pass over the text. */
export function findAnchors(html) {
  const text = String(html || "");
  const anchors = [];
  const open = /<a\s/gi;
  const close = /<\/a>/gi;
  let match;
  while (anchors.length < MAX_ANCHORS && (match = open.exec(text))) {
    let end = -1;
    let quote = "";
    const limit = Math.min(text.length, match.index + 2000);
    for (let i = match.index; i < limit; i += 1) {
      const ch = text[i];
      if (quote) {
        if (ch === quote) quote = "";
      } else if (ch === '"' || ch === "'") quote = ch;
      else if (ch === ">") {
        end = i;
        break;
      }
    }
    if (end === -1) continue;
    const href = /href\s*=\s*(?:"([^"]+)"|'([^']+)')/i.exec(text.slice(match.index, end))?.slice(1).find(Boolean);
    if (!href) {
      open.lastIndex = end + 1;
      continue;
    }
    close.lastIndex = end + 1;
    const closing = close.exec(text);
    if (!closing) break;
    anchors.push({ href, inner: text.slice(end + 1, closing.index) });
    open.lastIndex = closing.index + closing[0].length;
  }
  return anchors;
}

/** Is the brand in this lower-case text? Short brands must be a whole word, so "first" is not the IRS. */
export function brandMatches(brand, foldedName) {
  if (brand.length > 5) return foldedName.includes(brand);
  return new RegExp(`(^|[^a-z0-9])${brand.replace(/[^a-z0-9 ]/g, "")}([^a-z0-9]|$)`).test(foldedName);
}

const round = (n) => Math.round(n * 100);

/**
 * @param raw the pasted email (headers optional)
 * @param helpers {scorer, brandDomains}
 * @returns the combined result plus the links, the authentication results and plain-language notes
 */
export function analyzeEmail(raw, { scorer, brandDomains }) {
  const message = parseMessage(raw);
  const { headers, body } = message;
  const notes = [];
  const signals = [];
  const add = (id, points, reason) => signals.push({ id, points, reason });

  if (!message.hasHeaders) notes.push("No email headers found, so the sender and sign-in (SPF, DKIM, DMARC) checks were skipped. Paste the full original message to include them.");
  if (message.undecoded) notes.push("Part of the message is encoded in a way that could not be read, so it was not checked.");
  if (String(raw || "").length > MAX_INPUT_CHARS) notes.push(`Only the first ${MAX_INPUT_CHARS.toLocaleString("en-US")} characters were checked.`);

  const from = parseAddress(first(headers, "from"));
  const replyTo = parseAddress(first(headers, "reply-to"));

  const siteOf = (url) => {
    try {
      return scorer.siteKey(url);
    } catch {
      return "";
    }
  };

  // Compared by site, so marketplace.amazon.co.uk and amazon.co.uk count as the same sender.
  if (replyTo.domain && from.domain && siteOf(`http://${replyTo.domain}`) !== siteOf(`http://${from.domain}`)) {
    add("replyToMismatch", POINTS.replyToMismatch, `Reply-To domain (${replyTo.domain}) differs from From domain (${from.domain})`);
  }

  const foldedName = foldText(from.name);
  if (from.domain) {
    for (const [brand, officialDomains] of Object.entries(brandDomains)) {
      if (!brandMatches(brand, foldedName)) continue;
      if (!officialDomains.some((d) => from.domain === d || from.domain.endsWith("." + d))) {
        add("brandInSenderName", POINTS.brandInSenderName, `Sender name mentions '${brand}' but the address domain is '${from.domain}', not an official ${brand} domain`);
        break;
      }
    }
  }

  const visible = foldText(stripTags(body));
  const urgency = URGENCY_PHRASES.filter((phrase) => visible.includes(phrase));
  if (urgency.length) {
    add("urgency", Math.min(POINTS.urgencyPerPhrase * urgency.length, POINTS.urgencyMax), `Urgent or pressuring wording: ${urgency.slice(0, 5).join(", ")}`);
  }
  if (GENERIC_GREETINGS.some((greeting) => visible.includes(greeting))) {
    add("genericGreeting", POINTS.genericGreeting, "Generic greeting used instead of your name");
  }

  const anchors = findAnchors(body).map(({ href, inner }) => ({ href: cleanHref(href), inner: decodeEntities(stripTags(inner)) }));
  const urls = [...new Set([...extractUrls(decodeEntities(body)), ...anchors.flatMap(({ href }) => extractUrls(href))])];
  if (urls.length > MAX_LINKS_SCORED) {
    add("tooManyLinks", POINTS.tooManyLinks, `Unusually many distinct links (${urls.length}); only the first ${MAX_LINKS_SCORED} were scored`);
  }

  let mismatched = 0;
  for (const { href, inner } of anchors) {
    const shown = extractUrls(inner)[0];
    if (!shown) continue;
    const a = siteOf(shown);
    const b = siteOf(href);
    if (a && b && a !== b) mismatched += 1;
  }
  if (mismatched) add("mismatchedLink", POINTS.mismatchedLink, `${mismatched} link(s) where the displayed address doesn't match where the link goes`);

  if (urls.some((url) => IP_HOST.test(url))) {
    add("ipLink", POINTS.ipLink, "A link points directly to an IP address instead of a domain");
  }

  // Only failures raise the score: a forged "pass" must never lower it.
  const authentication = parseAuthentication(headers);
  if (authentication.dmarc === "fail") add("dmarcFail", POINTS.dmarcFail, "DMARC check failed: the sender's domain did not authorize this message");
  if (authentication.spf === "fail") add("spfFail", POINTS.spfFail, "SPF check failed: the sending server isn't authorized for the sender's domain");
  else if (authentication.spf === "softfail") add("spfSoftfail", POINTS.spfSoftfail, "SPF soft-failed: the sending server is probably not authorized for the sender's domain");
  if (authentication.dkim === "fail") add("dkimFail", POINTS.dkimFail, "DKIM signature failed verification: the message may have been altered or forged");

  const links = [];
  for (const url of urls.slice(0, MAX_LINKS_SCORED)) {
    try {
      const scored = scorer.scoreUrl(url);
      links.push({ url, probability: scored.probability, known: scored.known, unclear: Boolean(scored.unclear), reasons: scored.reasons });
    } catch {
      // a link the scorer cannot parse is skipped rather than failing the whole check
    }
  }
  links.sort((a, b) => b.probability - a.probability || b.unclear - a.unclear);
  const worst = links[0];
  const urlReasons = [];
  if (worst && worst.probability >= 0.5) urlReasons.push(`A link scores ${round(worst.probability)}/100 on the URL check: ${worst.url.slice(0, 80)}`);
  if (worst && !worst.known) urlReasons.push(...worst.reasons.slice(0, 3));

  // known: false on purpose. The page checks weigh wording down on trusted sites, but a trusted link
  // says nothing about whether the sender is real, so email wording and sender checks keep full weight.
  const combined = combine({ probability: worst ? worst.probability : 0, known: false, unclear: links.some((l) => l.unclear), reasons: urlReasons }, signals);
  const { urlScore, pageScore, known, ...rest } = combined;

  return {
    ...rest,
    linkScore: urlScore,
    wordingScore: pageScore,
    links: links.slice(0, 10).map((l) => ({ url: l.url, score: round(l.probability), known: l.known, unclear: l.unclear })),
    linkCount: urls.length,
    authentication,
    hasHeaders: message.hasHeaders,
    notes,
  };
}
