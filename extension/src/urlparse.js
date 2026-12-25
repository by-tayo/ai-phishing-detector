// Port of the parts of Python's urllib.parse.urlsplit and ipaddress that the
// URL model's features depend on. The browser's URL class is deliberately not
// used: it lowercases, percent-encodes and punycode-converts, which would make
// the features differ from the ones the model was trained on.

const C0_OR_SPACE = /^[\u0000- ]+/;
const UNSAFE_CHARS = /[\t\r\n]/g;
const SCHEME_CHARS = /^[A-Za-z0-9+.-]+$/;

const IPV4 = /^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$/;
const HEX_GROUP = /^[0-9A-Fa-f]{1,4}$/;

export function isIPv4(text) {
  return IPV4.test(text) && text.split(".").every((o) => Number(o) <= 255);
}

export function isIPv6(text) {
  const zone = text.indexOf("%");
  if (zone !== -1) {
    if (zone === text.length - 1) return false;
    text = text.slice(0, zone);
  }
  let groups = 8;
  if (text.includes(".")) {
    const lastColon = text.lastIndexOf(":");
    if (lastColon === -1 || !isIPv4(text.slice(lastColon + 1))) return false;
    text = text.slice(0, lastColon + 1) + "0:0";
  }
  const halves = text.split("::");
  if (halves.length > 2) return false;
  const parse = (s) => (s === "" ? [] : s.split(":"));
  const head = parse(halves[0]);
  const tail = halves.length === 2 ? parse(halves[1]) : [];
  const all = [...head, ...tail];
  if (!all.every((g) => HEX_GROUP.test(g))) return false;
  return halves.length === 2 ? all.length < groups : all.length === groups;
}

export function isIPAddress(host) {
  return isIPv4(host) || isIPv6(host);
}

function checkNetloc(netloc) {
  // Python rejects netlocs whose NFKC form introduces URL delimiters.
  if (/^[\u0000-\u007f]*$/.test(netloc)) return;
  const stripped = netloc.replace(/[@:#?]/g, "");
  const normalized = stripped.normalize("NFKC");
  if (normalized === stripped) return;
  if (/[/?#@:]/.test(normalized)) throw new Error("netloc contains invalid characters under NFKC normalization");
}

/** Mirrors urlsplit(url): returns {scheme, netloc, path, query, fragment} or throws on the inputs Python rejects. */
export function urlsplit(input) {
  let url = input.replace(C0_OR_SPACE, "").replace(UNSAFE_CHARS, "");
  let scheme = "";
  let netloc = "";
  let query = "";
  let fragment = "";

  const colon = url.indexOf(":");
  if (colon > 0 && /^[A-Za-z]/.test(url) && SCHEME_CHARS.test(url.slice(0, colon))) {
    scheme = url.slice(0, colon).toLowerCase();
    url = url.slice(colon + 1);
  }

  if (url.startsWith("//")) {
    let end = url.length;
    for (const delim of "/?#") {
      const at = url.indexOf(delim, 2);
      if (at !== -1 && at < end) end = at;
    }
    netloc = url.slice(2, end);
    url = url.slice(end);
    const open = netloc.includes("[");
    const close = netloc.includes("]");
    if (open !== close) throw new Error("Invalid IPv6 URL");
    if (open && close) {
      const bracketed = netloc.slice(netloc.indexOf("[") + 1).split("]")[0];
      if (!isIPv6(bracketed) && !/^v[0-9a-fA-F]+\./.test(bracketed)) throw new Error("Invalid IPv6 URL");
    }
  }
  const hash = url.indexOf("#");
  if (hash !== -1) {
    fragment = url.slice(hash + 1);
    url = url.slice(0, hash);
  }
  const question = url.indexOf("?");
  if (question !== -1) {
    query = url.slice(question + 1);
    url = url.slice(0, question);
  }
  checkNetloc(netloc);
  return { scheme, netloc, path: url, query, fragment };
}

function hostinfo(netloc) {
  const hostPart = netloc.slice(netloc.lastIndexOf("@") + 1);
  const open = hostPart.indexOf("[");
  let hostname;
  let port;
  if (open !== -1) {
    const bracketed = hostPart.slice(open + 1);
    const close = bracketed.indexOf("]");
    hostname = close === -1 ? bracketed : bracketed.slice(0, close);
    const rest = close === -1 ? "" : bracketed.slice(close + 1);
    const colon = rest.indexOf(":");
    port = colon === -1 ? "" : rest.slice(colon + 1);
  } else {
    const colon = hostPart.indexOf(":");
    hostname = colon === -1 ? hostPart : hostPart.slice(0, colon);
    port = colon === -1 ? "" : hostPart.slice(colon + 1);
  }
  return { hostname, port: port === "" ? null : port };
}

export function hostnameOf(netloc) {
  const { hostname } = hostinfo(netloc);
  if (!hostname) return null;
  const pct = hostname.indexOf("%");
  return pct === -1 ? hostname.toLowerCase() : hostname.slice(0, pct).toLowerCase() + hostname.slice(pct);
}

/** Mirrors SplitResult.port: null when absent, throws when invalid. */
export function portOf(netloc) {
  const { port } = hostinfo(netloc);
  if (port === null) return null;
  if (!/^[0-9]+$/.test(port)) throw new Error("Port could not be cast to integer value");
  const value = Number(port);
  if (value > 65535) throw new Error("Port out of range 0-65535");
  return value;
}

/** Mirrors preprocess._parts: schemeless input is parsed as http://, unparseable input as http://invalid.
 *  Browsers read "\" as "/", so "https://evil.example\@paypal.com" opens evil.example and must be split that way. */
export function parts(url) {
  const text = (url || "").trim().replaceAll("\\", "/");
  let split;
  try {
    split = urlsplit(text.includes("://") ? text : "http://" + text);
  } catch {
    split = urlsplit("http://invalid");
  }
  return {
    ...split,
    hostname: hostnameOf(split.netloc),
    port: () => portOf(split.netloc),
  };
}
