import { api, getSettings } from "./api.js";
import { analyzeSnapshot, sanitizeSnapshot } from "./pagesignals.js";
import { combine } from "./scoring.js";
import { analyzeEmail, MAX_INPUT_CHARS } from "./emailcheck.js";
import { createScorer } from "./scorer.js";
import { createWindowLimiter } from "./throttle.js";
import { analyzeDownload } from "./downloadcheck.js";
import { withSharedSites } from "./sharedsites.js";
import { createPhishList, LIST_ORIGINS, withPhishList } from "./phishlist.js";

const COLORS = { safe: "#2e7d32", suspicious: "#b45309", dangerous: "#c62828", allowlisted: "#546e7a", unclear: "#57606a" };
const MAX_URL_LENGTH = 2048;

// Off until the person turns it on in settings, which is when Chrome asks for access to PhishTank. That access is
// the only switch, so the list can never be downloaded without it.
const phishList = createPhishList({
  store: api.storage.local,
  isAllowed: () => api.permissions.contains({ origins: LIST_ORIGINS }),
  fetch: (...args) => fetch(...args),
});
api.permissions.onAdded.addListener(() => { phishList.update(); });
api.permissions.onRemoved.addListener(async () => {
  if (!(await api.permissions.contains({ origins: LIST_ORIGINS }))) await phishList.clear();
});

// Everything the model needs ships inside the extension: scoring uses no network.
async function loadScorer() {
  const load = (path) => fetch(api.runtime.getURL(path)).then((r) => r.json());
  const [model, psl, pslPrivate, knownSites] = await Promise.all([load("model/model.json"), load("model/psl.json"), load("model/psl_private.json"), load("model/known_sites.json")]);
  await phishList.load().catch(() => {});
  return { scorer: withPhishList(withSharedSites(createScorer({ model, psl, pslPrivate, knownSites })), phishList), brandDomains: model.brand_domains };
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
  api.permissions.contains({ origins: LIST_ORIGINS }).then((on) => { if (on) phishList.refreshIfOld(); }).catch(() => {});
  const settings = await getSettings();
  // Per site, not per registered domain: allowing one blog on blogspot.com must not allow every blogspot.com blog.
  const domain = scorer.siteKey(url);
  if (settings.allowlist.includes(domain)) {
    return { score: 0, level: "allowlisted", urlScore: 0, pageScore: 0, known: false, reasons: ["You added this site to your allowlist"], domain, url };
  }
  const signals = snapshot && settings.pageAnalysis ? analyzeSnapshot(snapshot, { registeredDomain: scorer.registeredDomain, siteKey: scorer.siteKey, brandDomains }) : [];
  return { ...combine(scorer.scoreUrl(url), signals), domain, url };
}

// Asks the tab's content script to look at the page again. Null when there is no answer (no content script, or a
// page too busy to reply) or when the page has moved on to another address.
const SNAPSHOT_TIMEOUT_MS = 1000;

async function freshSnapshot(tabId, url) {
  const reply = await Promise.race([
    api.tabs.sendMessage(tabId, { type: "get-snapshot" }, { frameId: 0 }).catch(() => null),
    new Promise((resolve) => setTimeout(() => resolve(null), SNAPSHOT_TIMEOUT_MS)),
  ]);
  return reply?.url === url ? sanitizeSnapshot(reply.snapshot, url) : null;
}

// A risky download puts a "!" on the tab that was in front when it started (a download has no tab of its own).
// The marks live in session storage because the worker restarts often and would otherwise forget them.
const ALERT_KEY = "downloadAlertTabs";
const DOWNLOADS_KEY = "downloads";
const MAX_DOWNLOAD_WARNINGS = 10;

async function readSession(key, fallback) {
  if (sessionStore) return (await sessionStore.get(key))[key] ?? fallback;
  return memory.get(key) ?? fallback;
}

async function writeSession(key, value) {
  if (sessionStore) await sessionStore.set({ [key]: value });
  else memory.set(key, value);
}

async function showBadge(tabId, result) {
  const alert = (await readSession(ALERT_KEY, {}))[tabId];
  const text = alert ? "!" : result.level === "allowlisted" ? "" : result.level === "unclear" ? "?" : String(result.score);
  await api.action.setBadgeText({ tabId, text });
  await api.action.setBadgeBackgroundColor({ tabId, color: COLORS[alert ?? result.level] });
}

const fromPopup = (sender) => sender.url === api.runtime.getURL("popup/popup.html");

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
    if (!fromPopup(sender)) return null;
    if (!Number.isInteger(message.tabId) || typeof message.url !== "string") return null;
    const stored = await loadResult(message.tabId);
    if (stored && stored.url === message.url) return stored;
    if (!isWebUrl(message.url)) return null;
    // No result for this exact address: many sites change it without loading a new page. Look at the page again,
    // or the page warnings would be lost.
    const result = await evaluate(message.url, await freshSnapshot(message.tabId, message.url));
    await saveResult(message.tabId, result);
    await showBadge(message.tabId, result);
    return result;
  },

  // For the settings page: how many pages are on the list and when it was downloaded. update: download it now.
  async "phish-list"(message, sender) {
    if (sender.url !== api.runtime.getURL("options/options.html")) return null;
    await ready;
    if (message.update === true) await phishList.update();
    return phishList.status();
  },

  // The warnings about risky downloads, for the popup only.
  async "get-downloads"(message, sender) {
    if (!fromPopup(sender)) return null;
    return readSession(DOWNLOADS_KEY, []);
  },

  async "dismiss-downloads"(message, sender) {
    if (!fromPopup(sender)) return null;
    const alerts = await readSession(ALERT_KEY, {});
    await writeSession(DOWNLOADS_KEY, []);
    await writeSession(ALERT_KEY, {});
    for (const tabId of Object.keys(alerts).map(Number)) {
      const stored = await loadResult(tabId);
      if (stored) await showBadge(tabId, stored);
      else await api.action.setBadgeText({ tabId, text: "" });
    }
    return true;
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

// Downloads. Only the file name, the declared type and the link are looked at; the file is never read.
// A page can start downloads as fast as it likes, so the work is limited here, and the stored list is short.
const downloadLimit = createWindowLimiter({ max: 30, windowMs: 10_000 });
let downloadQueue = Promise.resolve(); // one read-change-write of the stored list at a time

async function recordDownload(id, verdict, host) {
  const list = (await readSession(DOWNLOADS_KEY, [])).filter((entry) => entry.id !== id);
  if (verdict.level === "safe") return writeSession(DOWNLOADS_KEY, list);
  const entry = { id, name: verdict.name, host, level: verdict.level, score: verdict.score, reasons: verdict.reasons, at: Date.now() };
  await writeSession(DOWNLOADS_KEY, [entry, ...list].slice(0, MAX_DOWNLOAD_WARNINGS));
  const [front] = await api.tabs.query({ active: true, lastFocusedWindow: true });
  if (front?.id === undefined) return;
  const alerts = await readSession(ALERT_KEY, {});
  alerts[front.id] = verdict.level;
  await writeSession(ALERT_KEY, alerts);
  await api.action.setBadgeText({ tabId: front.id, text: "!" });
  await api.action.setBadgeBackgroundColor({ tabId: front.id, color: COLORS[verdict.level] });
}

async function checkDownload(item) {
  const settings = await getSettings();
  if (!settings.downloadChecks || !item || !Number.isInteger(item.id)) return;
  const { scorer } = await ready;
  const url = [item.finalUrl, item.url].find(isWebUrl) ?? null;
  if (url && settings.allowlist.includes(scorer.siteKey(url))) return;
  const urlResult = url ? combine(scorer.scoreUrl(url), []) : null;
  const verdict = analyzeDownload({ filename: item.filename, url, mime: item.mime }, urlResult);
  const host = url ? new URL(url).hostname : "";
  await recordDownload(item.id, verdict, host);
}

function queueDownloadCheck(item) {
  if (!downloadLimit.allow("all")) return;
  downloadQueue = downloadQueue.then(() => checkDownload(item)).catch(() => {});
}

if (api.downloads) {
  api.downloads.onCreated.addListener(queueDownloadCheck);
  // Chrome often knows the real file name only after the download starts, so look again once it arrives.
  api.downloads.onChanged.addListener((delta) => {
    if (!delta.filename?.current) return;
    api.downloads.search({ id: delta.id }).then(([item]) => {
      if (item) queueDownloadCheck(item);
    }).catch(() => {});
  });
}

api.tabs.onRemoved.addListener((tabId) => {
  scoreUrlLimit.forget(tabId);
  pageLimit.forget(tabId);
  if (sessionStore) sessionStore.remove(`tab:${tabId}`);
  else memory.delete(tabId);
  readSession(ALERT_KEY, {}).then((alerts) => {
    if (alerts[tabId] === undefined) return;
    delete alerts[tabId];
    return writeSession(ALERT_KEY, alerts);
  }).catch(() => {});
});
