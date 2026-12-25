import { api, getSettings } from "../src/api.js";

const $ = (id) => document.getElementById(id);
const LABELS = { safe: "Looks safe", suspicious: "Suspicious", dangerous: "Likely phishing", allowlisted: "Trusted by you", unclear: "Can't tell from the link" };

function render(result) {
  const root = document.documentElement;
  root.dataset.level = result.level;
  $("gauge").dataset.level = result.level;
  $("gauge").style.setProperty("--pct", result.score);
  $("gauge").setAttribute("aria-label", result.level === "unclear" ? "Risk unknown" : `Risk score ${result.score} out of 100`);
  $("score").textContent = result.level === "unclear" ? "?" : result.score;
  $("level").textContent = LABELS[result.level];
  $("host").textContent = result.domain;

  const breakdown = $("breakdown");
  breakdown.hidden = result.level === "allowlisted";
  breakdown.textContent = `URL check ${result.unclear ? "can't tell" : `${result.urlScore}/100`} · page check ${result.pageScore}/100`;

  const reasons = $("reasons");
  reasons.replaceChildren(...(result.reasons.length ? result.reasons : ["No warning signs found"]).map((text) => {
    const li = document.createElement("li");
    li.textContent = text;
    return li;
  }));

  const allow = $("allow");
  allow.hidden = result.level === "allowlisted";
  allow.onclick = async () => {
    const settings = await getSettings();
    if (!settings.allowlist.includes(result.domain)) await api.storage.sync.set({ allowlist: [...settings.allowlist, result.domain] });
    allow.disabled = true;
    allow.textContent = "Trusted — reload the page";
  };
}

function renderDownloads(list) {
  $("downloads").hidden = !list.length;
  $("download-list").replaceChildren(...list.map((entry) => {
    const li = document.createElement("li");
    li.dataset.level = entry.level;
    const title = document.createElement("strong");
    title.textContent = `${entry.name} (${LABELS[entry.level]}${entry.host ? `, from ${entry.host}` : ""})`;
    const why = document.createElement("span");
    why.textContent = entry.reasons.join(". ");
    li.append(title, why);
    return li;
  }));
}

$("dismiss").onclick = async () => {
  await api.runtime.sendMessage({ type: "dismiss-downloads" });
  renderDownloads([]);
};

$("settings").onclick = (event) => {
  event.preventDefault();
  api.runtime.openOptionsPage();
};

$("email").onclick = async (event) => {
  event.preventDefault();
  await api.tabs.create({ url: api.runtime.getURL("email/email.html") });
  window.close();
};

const downloads = await api.runtime.sendMessage({ type: "get-downloads" });
if (Array.isArray(downloads)) renderDownloads(downloads);

const [tab] = await api.tabs.query({ active: true, currentWindow: true });
const result = tab && /^https?:\/\//i.test(tab.url || "") ? await api.runtime.sendMessage({ type: "get-result", tabId: tab.id, url: tab.url }) : null;
if (result) {
  render(result);
} else {
  $("level").textContent = "Not checked";
  $("host").textContent = "Only http and https pages are checked.";
  $("score").textContent = "–";
}
