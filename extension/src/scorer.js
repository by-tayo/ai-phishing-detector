// JavaScript port of ml/preprocess.py plus the fitted URL model
// (char TF-IDF + 18 lexical features -> logistic regression). Parity with the
// Python model is checked by test/parity.test.mjs against fixtures that
// ml/export_js_model.py generates from the real pickle.

import { createExtractor } from "./psl.js";
import { isIPAddress, parts } from "./urlparse.js";

const codePoints = (text) => Array.from(text);
const length = (text) => codePoints(text).length;
const DIGIT = /[\p{Nd}²³¹⁰-⁹₀-₉]/u;
const EMBEDDED_URL = /(https?(:|%3a)(\/\/|%2f%2f))|(\bwww\.)|(%2f%2fwww)/i;

export function normalize(url) {
  let text = (url || "").trim().toLowerCase();
  text = text.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  text = text.replace(/^www[0-9]?\./, "");
  return text.replace(/\/+$/, "");
}

function entropy(text) {
  const chars = codePoints(text);
  if (!chars.length) return 0;
  const counts = new Map();
  for (const c of chars) counts.set(c, (counts.get(c) || 0) + 1);
  let total = 0;
  for (const count of counts.values()) {
    const p = count / chars.length;
    total -= p * Math.log2(p);
  }
  return total;
}

// char_wb analyzer from scikit-learn: n-grams are taken inside each
// whitespace-separated word, padded with one space on each side.
function charWbNgrams(text, minN, maxN) {
  const grams = [];
  for (const word of text.split(/\s+/).filter(Boolean)) {
    const w = codePoints(" " + word + " ");
    for (let n = minN; n <= maxN; n++) {
      let offset = 0;
      grams.push(w.slice(offset, offset + n).join(""));
      while (offset + n < w.length) {
        offset += 1;
        grams.push(w.slice(offset, offset + n).join(""));
      }
      if (offset === 0) break;
    }
  }
  return grams;
}

// psl: ICANN rules, the split the model was trained with. pslPrivate: the PSL's private section
// (github.io, blogspot.com, ...), used only by siteKey() to tell sites on shared hosting apart.
export function createScorer({ model, psl, pslPrivate, knownSites }) {
  if (!Array.isArray(pslPrivate)) throw new TypeError("createScorer needs pslPrivate (model/psl_private.json)");
  const extract = createExtractor(psl);
  const extractSite = createExtractor([...psl, ...pslPrivate]);
  const vocab = new Map(model.vocab.map((term, index) => [term, index]));
  const nTfidf = model.vocab.length;
  const brands = model.brands;
  const lureWords = model.lure_words;
  const riskyTlds = new Set(model.risky_tlds);
  const sharedHosting = new Set(model.shared_hosting);
  const sharedHosts = model.shared_hosts;
  const topDomains = new Set(knownSites.domains);
  const topHosts = new Set(knownSites.hosts);
  const lookalike = model.lookalike_map;
  const featureIndex = Object.fromEntries(model.feature_names.map((name, i) => [name, i]));

  function registeredDomain(url) {
    const host = parts(url).hostname || "";
    if (isIPAddress(host)) return host;
    const { domain, suffix } = extract(host);
    return [domain, suffix].filter(Boolean).join(".") || host;
  }

  /**
   * The owner of a page: like registeredDomain, but a site on shared hosting is its own owner,
   * so 'evil.blogspot.com' and 'other.blogspot.com' differ. Use this to ask "same site?" (allowlist,
   * cross-site form checks). Do not use it for model features, which expect the ICANN-only split.
   */
  function siteKey(url) {
    const host = parts(url).hostname || "";
    if (isIPAddress(host)) return host;
    const { domain, suffix } = extractSite(host);
    return [domain, suffix].filter(Boolean).join(".") || host;
  }

  function looksLikeBrand(domain) {
    const squashed = codePoints(domain).map((c) => lookalike[c] ?? c).join("");
    const tokens = squashed.split("-");
    const joined = squashed.replaceAll("-", "");
    for (const brand of brands) {
      if (domain === brand) continue;
      if (brand.length <= 5) {
        if (tokens.includes(brand)) return true;
      } else if (joined.includes(brand)) {
        return true;
      }
    }
    return false;
  }

  function lexicalFeatures(url) {
    const p = parts(url);
    const host = (p.hostname || "").toLowerCase();
    const ext = extract(host);
    const isIp = isIPAddress(host) ? 1 : 0;
    let sub = ext.subdomain.toLowerCase();
    if (sub.startsWith("www.") || sub === "www") sub = sub.slice(4);
    const domain = ext.domain.toLowerCase();
    const rest = `${sub} ${p.path} ${p.query || ""}`.toLowerCase();

    const restTokens = new Set(rest.split(/[^a-z0-9]+/));
    const brandElsewhere = brands.some((b) => b !== domain && (b.length <= 5 ? restTokens.has(b) : rest.includes(b)));
    const lure = lureWords.filter((w) => `${sub}${p.path}`.toLowerCase().includes(w)).length;

    let hasPort;
    try {
      hasPort = p.port() ? 1 : 0;
    } catch {
      hasPort = 1;
    }

    return [
      length(host),
      length(p.path),
      (p.query || "").split("&").filter(Boolean).length,
      sub.split(".").filter(Boolean).length,
      host.split(".").length - 1,
      host.split("-").length - 1,
      codePoints(host).filter((c) => DIGIT.test(c)).length,
      entropy(host),
      isIp,
      url.includes("@") ? 1 : 0,
      host.includes("xn--") ? 1 : 0,
      riskyTlds.has(ext.suffix.split(".").at(-1)) ? 1 : 0,
      brandElsewhere ? 1 : 0,
      looksLikeBrand(domain) ? 1 : 0,
      lure,
      hasPort,
      p.path.includes("//") ? 1 : 0,
      length(normalize(url)),
    ];
  }

  function phishingProbability(url) {
    const counts = new Map();
    for (const gram of charWbNgrams(normalize(url), model.ngram_range[0], model.ngram_range[1])) {
      const index = vocab.get(gram);
      if (index !== undefined) counts.set(index, (counts.get(index) || 0) + 1);
    }
    let z = model.intercept;
    let sumSquares = 0;
    const weighted = [];
    for (const [index, tf] of counts) {
      const value = (1 + Math.log(tf)) * model.idf[index];
      weighted.push([index, value]);
      sumSquares += value * value;
    }
    const norm = Math.sqrt(sumSquares);
    if (norm > 0) for (const [index, value] of weighted) z += model.coef[index] * (value / norm);

    const lexical = lexicalFeatures(url);
    for (let i = 0; i < lexical.length; i++) z += model.coef[nTfidf + i] * (lexical[i] / model.lexical_scale[i]);
    return 1 / (1 + Math.exp(-z));
  }

  function knownDomain(url) {
    const p = parts(url);
    let host = (p.hostname || "").toLowerCase();
    if (host.startsWith("www.")) host = host.slice(4);
    if (isIPAddress(host)) return false;
    if (sharedHosts.some((h) => host === h || host.endsWith("." + h))) return false;
    const reg = registeredDomain(url);
    if (!reg || sharedHosting.has(reg)) return false;
    if (EMBEDDED_URL.test(p.query || "") || EMBEDDED_URL.test(p.path || "/")) return false;
    if (host === reg) return topDomains.has(reg);
    return topHosts.has(host);
  }

  function explain(url) {
    const f = lexicalFeatures(url);
    const at = (name) => f[featureIndex[name]];
    const reasons = [];
    if (at("is_ip")) reasons.push("Uses a raw IP address instead of a domain name");
    if (at("lookalike_brand")) reasons.push("Domain imitates a well-known brand name but isn't that brand's site");
    if (at("brand_not_registered_domain")) reasons.push("Mentions a well-known brand outside the site's real domain");
    if (at("has_punycode")) reasons.push("Uses punycode (xn--), which can hide lookalike characters");
    if (at("has_at")) reasons.push("Contains '@', which can hide the real destination");
    if (at("risky_tld")) reasons.push("Uses a domain ending often seen in abuse");
    if (at("lure_words") >= 2) reasons.push("Contains several login/verify-style words");
    if (at("subdomain_count") >= 3) reasons.push("Has an unusually deep chain of subdomains");
    return reasons;
  }

  /** Known-site check first, then the model, like score_url in preprocess.py. */
  function scoreUrl(url) {
    if (knownDomain(url)) return { probability: 0, known: true, reasons: [model.known_domain_reason] };
    return { probability: phishingProbability(url), known: false, reasons: explain(url) };
  }

  return { scoreUrl, phishingProbability, knownDomain, explain, lexicalFeatures, registeredDomain, siteKey, normalize };
}
