// Page-level signals. This module is pure: it takes a plain-data snapshot of a
// page (collected by content.js) and returns the signals it raises, so it can
// be tested without a browser.
//
// Each signal's points are "risk points" combined with the URL model's score
// in scoring.js. They are hand-set, not learned, so keep them few and explainable.

import { brandMatches } from "./emailcheck.js";
import { isIPAddress, parts } from "./urlparse.js";

const SCARE_PHRASES = [
  "your computer is infected",
  "your device is infected",
  "virus detected",
  "call microsoft support",
  "call apple support",
  "your account has been suspended",
  "your account will be closed",
  "unusual sign-in activity",
  "verify your identity immediately",
];

// "ClickFix": a fake captcha or error that tells the visitor to open a system window and paste a command the page
// has already copied. All three parts must be there, so an article that only mentions a shortcut is not flagged.
const OPENS_SYSTEM_WINDOW = /\b(?:win(?:dows)?(?:\s+(?:key|button|logo key))?|⊞)\s*(?:\+|and)\s*[rx]\b|\b(?:cmd|command|⌘)\s*\+\s*space\b/;
const PASTES = /\b(?:ctrl|control|cmd|command|⌘)\s*\+\s*v\b|\bpaste\b/;
const CLAIMS_A_CHECK = /not a robot|you are human|you're human|verification step|verify you|captcha|to fix (?:this|the) (?:error|issue|problem)/;

const RECOVERY_PHRASE = /\b(?:seed|recovery|secret|mnemonic|backup)[\s-]+(?:recovery[\s-]+)?phrase\b/;

const POINTS = {
  pasteCommand: 60,
  recoveryPhrase: 40,
  cardOnHttp: 35,
  passwordOnHttp: 35,
  crossDomainPasswordForm: 30,
  passwordFormToIp: 25,
  passwordFormOverHttp: 20,
  mailtoForm: 20,
  brandTitleMismatch: 25,
  metaRefreshOffsite: 15,
  scareText: 15,
  hiddenCrossDomainIframe: 10,
};

function hostOf(url) {
  try {
    return parts(url).hostname || "";
  } catch {
    return "";
  }
}

function protocolOf(url) {
  return /^([a-z][a-z0-9+.-]*):/i.exec(url || "")?.[1].toLowerCase() || "";
}

/**
 * @param snapshot {url, title, hasPasswordField, hasCardField, asksForPhrase, textInputs, forms:[{action, hasPassword}], iframes:[{src, hidden}], metaRefresh, text}
 * @param helpers {registeredDomain(url), siteKey(url), brandDomains: {brand: [domains]}}
 * @returns {{id: string, points: number, reason: string}[]}
 */
export function analyzeSnapshot(snapshot, { registeredDomain, siteKey, brandDomains }) {
  const signals = [];
  const add = (id, reason) => signals.push({ id, points: POINTS[id], reason });

  const pageDomain = registeredDomain(snapshot.url); // for brand checks: official brand domains are ICANN-level
  const pageSite = siteKey(snapshot.url); // for "same site?": one blog on shared hosting is not another
  const pageProtocol = protocolOf(snapshot.url);
  const forms = snapshot.forms || [];
  const passwordForms = forms.filter((f) => f.hasPassword);
  const hasPassword = Boolean(snapshot.hasPasswordField) || passwordForms.length > 0;

  if (hasPassword && pageProtocol === "http") {
    add("passwordOnHttp", "Asks for a password on a page that isn't encrypted (HTTP)");
  }

  if (snapshot.hasCardField && pageProtocol === "http") {
    add("cardOnHttp", "Asks for a payment card on a page that isn't encrypted (HTTP)");
  }

  const external = (action) => {
    const protocol = protocolOf(action);
    if (protocol !== "http" && protocol !== "https") return false;
    return siteKey(action) !== pageSite;
  };

  if (passwordForms.some((f) => external(f.action))) {
    add("crossDomainPasswordForm", "The password form sends your data to a different website than the one you're on");
  }
  if (passwordForms.some((f) => isIPAddress(hostOf(f.action)))) {
    add("passwordFormToIp", "The password form sends your data to a raw IP address");
  }
  if (pageProtocol === "https" && passwordForms.some((f) => protocolOf(f.action) === "http")) {
    add("passwordFormOverHttp", "The password form submits over unencrypted HTTP");
  }
  if (forms.some((f) => protocolOf(f.action) === "mailto")) {
    add("mailtoForm", "A form sends what you type to an email address");
  }

  if (hasPassword) {
    const title = (snapshot.title || "").toLowerCase();
    for (const [brand, officialDomains] of Object.entries(brandDomains)) {
      if (brandMatches(brand, title) && !officialDomains.includes(pageDomain)) {
        add("brandTitleMismatch", `The page title mentions ${brand} but the site isn't an official ${brand} domain`);
        break;
      }
    }
  }

  if (snapshot.metaRefresh) {
    const target = /url\s*=\s*['"]?([^'";\s]+)/i.exec(snapshot.metaRefresh)?.[1];
    if (target) {
      let absolute = target;
      try {
        absolute = new URL(target, snapshot.url).href;
      } catch {
        // keep the raw value; siteKey handles junk
      }
      if (external(absolute)) add("metaRefreshOffsite", "The page automatically redirects to another website");
    }
  }

  const text = (snapshot.text || "").toLowerCase();
  if (SCARE_PHRASES.some((phrase) => text.includes(phrase))) {
    add("scareText", "The page uses scare wording typical of fake security alerts");
  }

  if (OPENS_SYSTEM_WINDOW.test(text) && PASTES.test(text) && CLAIMS_A_CHECK.test(text)) {
    add("pasteCommand", "The page tells you to paste a command into a system window. A real check never asks for that");
  }
  // 12 boxes (one per word), or a box that is itself labelled as the phrase. A help article has neither.
  if (snapshot.asksForPhrase || (snapshot.textInputs >= 12 && RECOVERY_PHRASE.test(text))) {
    add("recoveryPhrase", "The page asks for a wallet recovery phrase. Anyone who has it can empty the wallet");
  }

  if ((snapshot.iframes || []).some((f) => f.hidden && external(f.src))) {
    add("hiddenCrossDomainIframe", "The page hides an embedded frame from another website");
  }

  return signals;
}

const clip = (value, max) => (typeof value === "string" ? value.slice(0, max) : "");
const list = (value, max) => (Array.isArray(value) ? value.slice(0, max) : []);

/** Defensive copy of a snapshot received from a content script: right types, bounded sizes. */
export function sanitizeSnapshot(raw, trustedUrl) {
  const snap = raw && typeof raw === "object" ? raw : {};
  return {
    url: clip(trustedUrl || snap.url, 2048),
    title: clip(snap.title, 200),
    hasPasswordField: snap.hasPasswordField === true,
    hasCardField: snap.hasCardField === true,
    asksForPhrase: snap.asksForPhrase === true,
    textInputs: Number.isInteger(snap.textInputs) ? Math.min(Math.max(snap.textInputs, 0), 100) : 0,
    forms: list(snap.forms, 20).map((f) => ({ action: clip(f?.action, 2048), hasPassword: f?.hasPassword === true })),
    iframes: list(snap.iframes, 30).map((f) => ({ src: clip(f?.src, 2048), hidden: f?.hidden === true })),
    metaRefresh: clip(snap.metaRefresh, 2048),
    text: clip(snap.text, 5000),
  };
}
