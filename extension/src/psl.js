// Port of tldextract's extraction (ICANN section of the Public Suffix List,
// bundled snapshot, no network), so registered-domain splitting matches the
// Python feature code.

import { isIPv4 } from "./urlparse.js";

const ROOT_LABEL = /[.。．｡]+$/;
const LABEL_SEPARATORS = /[。．｡]/g;
const IPV4_LABELS = 4;

// RFC 3492 punycode decoding, for labels like 'xn--p1ai' in the suffix list.
function punycodeDecode(input) {
  const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
  const lastDelimiter = input.lastIndexOf("-");
  const output = lastDelimiter > 0 ? Array.from(input.slice(0, lastDelimiter)).map((c) => c.codePointAt(0)) : [];
  let n = 128, bias = 72, i = 0;

  const adapt = (delta, numPoints, first) => {
    delta = first ? Math.floor(delta / damp) : delta >> 1;
    delta += Math.floor(delta / numPoints);
    let k = 0;
    while (delta > ((base - tMin) * tMax) >> 1) {
      delta = Math.floor(delta / (base - tMin));
      k += base;
    }
    return k + Math.floor(((base - tMin + 1) * delta) / (delta + skew));
  };
  const digit = (code) => {
    if (code >= 48 && code <= 57) return code - 22;
    if (code >= 97 && code <= 122) return code - 97;
    throw new Error("bad punycode");
  };

  let index = lastDelimiter > 0 ? lastDelimiter + 1 : 0;
  while (index < input.length) {
    const oldI = i;
    for (let w = 1, k = base; ; k += base) {
      if (index >= input.length) throw new Error("bad punycode");
      const d = digit(input.charCodeAt(index++));
      i += d * w;
      const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
      if (d < t) break;
      w *= base - t;
    }
    const length = output.length + 1;
    bias = adapt(i - oldI, length, oldI === 0);
    n += Math.floor(i / length);
    i %= length;
    output.splice(i++, 0, n);
  }
  return String.fromCodePoint(...output);
}

function decodeLabel(label) {
  const lowered = label.toLowerCase();
  if (lowered.startsWith("xn--")) {
    try {
      return punycodeDecode(lowered.slice(4));
    } catch {
      return lowered;
    }
  }
  return lowered;
}

function buildTrie(rules) {
  const root = { matches: new Map(), end: false };
  for (const rule of rules) {
    let node = root;
    for (const label of rule.split(".").reverse()) {
      let next = node.matches.get(label);
      if (!next) {
        next = { matches: new Map(), end: false };
        node.matches.set(label, next);
      }
      node = next;
    }
    node.end = true;
  }
  return root;
}

// tldextract.lenient_netloc: reduce a host or URL-ish string to the bare host.
function lenientNetloc(text) {
  const doubleSlash = text.indexOf("//");
  if (doubleSlash === 0) text = text.slice(2);
  else if (doubleSlash >= 2 && text[doubleSlash - 1] === ":" && /^[A-Za-z0-9+.-]*$/.test(text.slice(0, doubleSlash - 1))) {
    text = text.slice(doubleSlash + 2);
  }
  let afterUserinfo = text.split("/")[0].split("?")[0].split("#")[0];
  afterUserinfo = afterUserinfo.slice(afterUserinfo.lastIndexOf("@") + 1);
  if (afterUserinfo.startsWith("[")) {
    const close = afterUserinfo.indexOf("]");
    if (close !== -1) return afterUserinfo.slice(0, close + 1);
  }
  const host = afterUserinfo.split(":")[0].trim();
  return host.replace(ROOT_LABEL, "");
}

export function createExtractor(rules) {
  const trie = buildTrie(rules);

  function suffixIndex(labels) {
    let node = trie;
    let i = labels.length;
    let j = i;
    for (let k = labels.length - 1; k >= 0; k--) {
      const decoded = decodeLabel(labels[k]);
      const child = node.matches.get(decoded);
      if (child) {
        j -= 1;
        node = child;
        if (node.end) i = j;
        continue;
      }
      if (node.matches.has("*")) {
        return node.matches.has("!" + decoded) ? j : j - 1;
      }
      break;
    }
    return i;
  }

  /** Returns {subdomain, domain, suffix} like tldextract.extract(host). */
  return function extract(text) {
    const netloc = lenientNetloc(text);
    const labels = netloc.replace(LABEL_SEPARATORS, ".").split(".");
    const index = suffixIndex(labels);
    if (index === labels.length && labels.length === IPV4_LABELS && isIPv4(netloc)) {
      return { subdomain: "", domain: netloc, suffix: "" };
    }
    return {
      suffix: index !== labels.length ? labels.slice(index).join(".") : "",
      subdomain: index >= 2 ? labels.slice(0, index - 1).join(".") : "",
      domain: index ? labels[index - 1] : "",
    };
  };
}
