import { api, getSettings } from "../src/api.js";
import { LIST_ORIGINS } from "../src/phishlist.js";

const list = document.getElementById("allowlist");
const empty = document.getElementById("empty");

async function renderAllowlist() {
  const { allowlist } = await getSettings();
  empty.hidden = allowlist.length > 0;
  list.replaceChildren(...allowlist.map((domain) => {
    const item = document.createElement("li");
    const label = document.createElement("span");
    label.textContent = domain;
    const remove = document.createElement("button");
    remove.type = "button";
    remove.textContent = "Remove";
    remove.onclick = async () => {
      await api.storage.sync.set({ allowlist: allowlist.filter((d) => d !== domain) });
      renderAllowlist();
    };
    item.append(label, remove);
    return item;
  }));
}

const settings = await getSettings();
for (const key of ["pageAnalysis", "hoverBadges", "downloadChecks"]) {
  const box = document.getElementById(key);
  box.checked = settings[key];
  box.onchange = () => api.storage.sync.set({ [key]: box.checked });
}
renderAllowlist();

// Chrome's own permission is the on switch, so there is no separate setting that could disagree with it.
const listBox = document.getElementById("phishList");
const listStatus = document.getElementById("phishListStatus");

async function renderPhishList(update = false) {
  listBox.checked = await api.permissions.contains({ origins: LIST_ORIGINS });
  if (!listBox.checked) {
    listStatus.textContent = "";
    return;
  }
  if (update) listStatus.textContent = "Downloading the list…";
  const status = await api.runtime.sendMessage({ type: "phish-list", update }).catch(() => null);
  if (!listBox.checked) return;
  if (!status?.count && !update) return renderPhishList(true); // on, but nothing downloaded yet
  listStatus.textContent = status?.count
    ? `${status.count.toLocaleString()} reported pages, downloaded ${new Date(status.updated).toLocaleString()}. List: PhishTank.`
    : "The list could not be downloaded. PhishSeeker will try again later.";
}

listBox.onchange = async () => {
  const wanted = listBox.checked;
  if (wanted) await api.permissions.request({ origins: LIST_ORIGINS });
  else await api.permissions.remove({ origins: LIST_ORIGINS });
  await renderPhishList(wanted);
};
renderPhishList();
