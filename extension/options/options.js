import { api, getSettings } from "../src/api.js";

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
