import { api, getSettings } from "./api.js";
import { analyzeSnapshot, sanitizeSnapshot } from "./pagesignals.js";
import { combine } from "./scoring.js";
import { analyzeEmail, MAX_INPUT_CHARS } from "./emailcheck.js";
import { createScorer } from "./scorer.js";
import { createWindowLimiter } from "./throttle.js";

const COLORS = { safe: "#2e7d32", suspicious: "#b45309", dangerous: "#c62828", allowlisted: "#546e7a" };
const MAX_URL_LENGTH = 2048;

// Everything the model needs ships inside the extension: no network is used.
async function loadScorer() {
  const load = (path) => fetch(api.runtime.getURL(path)).then((r) => r.json());
  const [model, psl, pslPrivate, knownSites] = await Promise.all([load("model/model.json"), load("model/psl.json"), load("model/psl_private.json"), load("model/known_sites.json")]);
  return { scorer: createScorer({ model, psl, pslPrivate, knownSites }), brandDomains: model.brand_domains };
}
const ready = loadScorer();

const memory = new Map();
const sessionStore = api.storage.session;

async function saveResult(tabId, result) {
  if (sessionStore) await sessionStore.set({ [`tab:${tabId}`]: result });
  else memory.set(tabId, result);
}

async function loadResult(tabId) {
  if (sessionStore) return (await sessionStore.get(`tab:${tabId}`))[`tab:${tabId}`];
  return memory.get(tabId);
}

// One tab can only ask for so much work. A page can fire events and DOM changes as fast as it likes, so the
// limit lives here in the worker, where the page cannot reach it. (The worker restarts now and then,
// which resets these counts; that only loosens the limit briefly.)
const scoreUrlLimit = createWindowLimiter({ max: 30, windowMs: 10_000 });
const pageLimit = createWindowLimiter({ max: 12, windowMs: 10_000 });

function isWebUrl(url) {
  return typeof url === "string" && url.length <= MAX_URL_LENGTH && /^https?:\/\//i.test(url);
}

async function evaluate(url, snapshot) {
  const { scorer, brandDomains } = await ready;
  const settings = await getSettings();
  // Per site, not per registered domain: allowing one blog on blogspot.com must not allow every blogspot.com blog.
  const domain = scorer.siteKey(url);
  if (settings.allowlist.includes(domain)) {
    return { score: 0, level: "allowlisted", urlScore: 0, pageScore: 0, known: false, reasons: ["You added this site to your allowlist"], domain, url };
  }
  const signals = snapshot && settings.pageAnalysis ? analyzeSnapshot(snapshot, { registeredDomain: scorer.registeredDomain, siteKey: scorer.siteKey, brandDomains }) : [];
  return { ...combine(scorer.scoreUrl(url), signals), domain, url };
}

async function showBadge(tabId, result) {
  const text = result.level === "allowlisted" ? "" : String(result.score);
  await api.action.setBadgeText({ tabId, text });
  await api.action.setBadgeBackgroundColor({ tabId, color: COLORS[result.level] });
}

const handlers = {
  async page(message, sender) {
    const url = sender.tab?.url ?? sender.url;
    if (!isWebUrl(url) || sender.tab?.id === undefined) return null;
    if (!pageLimit.allow(sender.tab.id)) return null;
    const result = await evaluate(url, sanitizeSnapshot(message.snapshot, url));
    await saveResult(sender.tab.id, result);
    await showBadge(sender.tab.id, result);
    return { level: result.level };
  },

  async "score-url"(message, sender) {
    if (!isWebUrl(message.url)) return null;
    if (sender.tab?.id !== undefined && !scoreUrlLimit.allow(sender.tab.id)) return null;
    const { score, level, reasons } = await evaluate(message.url, null);
    return { score, level, reasons };
  },

  // The pasted email is analysed here and the answer returned; nothing is stored or sent anywhere.
  async "check-email"(message, sender) {
    if (typeof message.text !== "string" || sender.url !== api.runtime.getURL("email/email.html")) return null;
    const { scorer, brandDomains } = await ready;
    // One character past the limit, so analyzeEmail can tell the person that the rest was not checked.
    return analyzeEmail(message.text.slice(0, MAX_INPUT_CHARS + 1), { scorer, brandDomains });
  },

  // Only the popup may read a tab's result. A content script runs inside a web page, and its sender.url is
  // that page's address, so it is refused: otherwise a compromised content script could read or overwrite
  // another tab's result. (Same check as check-email.)
  async "get-result"(message, sender) {
    if (sender.url !== api.runtime.getURL("popup/popup.html")) return null;
    if (!Number.isInteger(message.tabId) || typeof message.url !== "string") return null;
    const stored = await loadResult(message.tabId);
    if (stored && stored.url === message.url) return stored;
    if (!isWebUrl(message.url)) return null;
    const result = await evaluate(message.url, null);
    await saveResult(message.tabId, result);
    await showBadge(message.tabId, result);
    return result;
  },
};

api.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // Only this extension's own scripts may talk to the worker.
  if (sender.id !== api.runtime.id || typeof message?.type !== "string" || !Object.hasOwn(handlers, message.type)) return false;
  handlers[message.type](message, sender)
    .then(sendResponse)
    .catch(() => sendResponse(null));
  return true;
});

api.tabs.onRemoved.addListener((tabId) => {
  scoreUrlLimit.forget(tabId);
  pageLimit.forget(tabId);
  if (sessionStore) sessionStore.remove(`tab:${tabId}`);
  else memory.delete(tabId);
});
