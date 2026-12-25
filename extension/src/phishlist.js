// Optional check against PhishTank's public list of reported phishing pages. Off until the person turns it on.
//
// The whole list is downloaded and compared here, on the device. No visited address is ever sent: PhishTank only
// sees that this computer downloaded its public file. Being absent from the list says nothing about a page.

export const LIST_URL = "https://data.phishtank.com/data/online-valid.csv.gz";
// The download address redirects to the second host.
export const LIST_ORIGINS = ["https://data.phishtank.com/*", "https://cdn.phishtank.com/*"];
export const LISTED_REASON = "Reported as phishing on PhishTank";

const HOUR = 60 * 60 * 1000;
export const REFRESH_MS = 24 * HOUR; // PhishTank allows only a few downloads a day without a key
export const RETRY_MS = 6 * HOUR;
export const MAX_AGE_MS = 7 * 24 * HOUR; // an older copy is ignored: listed pages get cleaned up
const MAX_BYTES = 60_000_000; // unpacked; the real file is about 8 MB
const MAX_STORED_CHARS = 8_000_000; // extension storage holds 10 MB
const KEY = "phishList";

/** One form for equal addresses: no scheme, no fragment, no trailing slash. "" when it is not a web address. */
export function listKey(url) {
  try {
    const u = new URL(url);
    if (u.protocol !== "http:" && u.protocol !== "https:") return "";
    return u.host + u.pathname.replace(/\/+$/, "") + u.search;
  } catch {
    return "";
  }
}

/** The addresses in PhishTank's CSV. The second column is the address, in quotes when it contains a comma. */
export function parseList(csv) {
  const keys = new Set();
  let chars = 0;
  for (const [, quoted, plain] of csv.matchAll(/^\d+,(?:"((?:[^"\r\n]|"")*)"|([^,\r\n]*)),/gm)) {
    const key = listKey((quoted ?? plain).replaceAll('""', '"'));
    if (!key || keys.has(key)) continue;
    chars += key.length + 3;
    if (chars > MAX_STORED_CHARS) break;
    keys.add(key);
  }
  return keys;
}

async function unpack(response) {
  const reader = response.body.pipeThrough(new DecompressionStream("gzip")).getReader();
  const decoder = new TextDecoder();
  let text = "";
  let bytes = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return text + decoder.decode();
    bytes += value.length;
    if (bytes > MAX_BYTES) {
      await reader.cancel();
      throw new Error("The list is larger than expected");
    }
    text += decoder.decode(value, { stream: true });
  }
}

/**
 * @param store {get(key), set(object), remove(key)}  chrome.storage.local
 * @param isAllowed async () => boolean  whether the person has granted access to PhishTank (that is the on switch)
 */
export function createPhishList({ store, isAllowed, fetch, now = Date.now }) {
  let keys = new Set();
  let updated = 0;
  let tried = 0;
  let running = null;

  async function load() {
    if (!(await isAllowed())) return;
    const saved = (await store.get(KEY))[KEY];
    if (!saved || !Array.isArray(saved.keys)) return;
    keys = new Set(saved.keys);
    updated = saved.updated;
    tried = saved.updated;
  }

  async function download() {
    if (!(await isAllowed())) return false;
    tried = now();
    const response = await fetch(LIST_URL, { credentials: "omit", referrerPolicy: "no-referrer", cache: "no-store" });
    if (!response.ok) throw new Error(`PhishTank answered ${response.status}`);
    const fresh = parseList(await unpack(response));
    if (fresh.size === 0) throw new Error("The list was empty");
    // The person may have turned the check off while the file was downloading.
    if (!(await isAllowed())) return false;
    keys = fresh;
    updated = now();
    await store.set({ [KEY]: { updated, keys: [...fresh] } });
    return true;
  }

  function update() {
    running ??= download().catch(() => false).finally(() => { running = null; });
    return running;
  }

  return {
    load,
    update,
    /** Starts a download when the copy is a day old. A failed try is not repeated for a few hours. */
    refreshIfOld() {
      if (now() - updated < REFRESH_MS || now() - tried < RETRY_MS) return;
      update();
    },
    async clear() {
      keys = new Set();
      updated = 0;
      tried = 0;
      await store.remove(KEY);
    },
    has: (url) => keys.size > 0 && now() - updated < MAX_AGE_MS && keys.has(listKey(url)),
    status: () => ({ count: keys.size, updated }),
  };
}

/** The same scorer, except that a listed page is always reported, even on a well-known site. */
export function withPhishList(scorer, list) {
  return {
    ...scorer,
    scoreUrl(url) {
      const result = scorer.scoreUrl(url);
      if (!list.has(url)) return result;
      // Wrong reports happen. The front page of a well-known site is not phishing.
      if (result.known && !listKey(url).includes("/") && !new URL(url).search) return result;
      const reasons = result.known ? [] : result.reasons;
      return { ...result, known: false, unclear: false, probability: Math.max(result.probability, 0.99), reasons: [LISTED_REASON, ...reasons] };
    },
  };
}
