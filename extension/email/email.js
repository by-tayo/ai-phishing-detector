import { api } from "../src/api.js";

const $ = (id) => document.getElementById(id);
const LABELS = { safe: "No warning signs found", suspicious: "Suspicious", dangerous: "Likely phishing", unclear: "Can't tell from the links" };

const items = (list, texts) =>
  list.replaceChildren(
    ...texts.map((text) => {
      const li = document.createElement("li");
      li.textContent = text;
      return li;
    }),
  );

function render(result) {
  $("result").hidden = false;
  $("result").dataset.level = result.level;
  $("gauge").dataset.level = result.level;
  $("gauge").style.setProperty("--pct", result.score);
  $("gauge").setAttribute("aria-label", result.level === "unclear" ? "Risk unknown" : `Risk score ${result.score} out of 100`);
  $("score").textContent = result.level === "unclear" ? "?" : result.score;
  $("level").textContent = LABELS[result.level];
  $("breakdown").textContent = `Links ${result.unclear && !result.linkScore ? "can't tell" : `${result.linkScore}/100`} · sender, sign-in and wording ${result.wordingScore}/100`;

  items($("reasons"), result.reasons.length ? result.reasons : ["No warning signs found in the links, sender or wording."]);
  $("linksBlock").hidden = result.links.length === 0;
  items($("links"), result.links.map((link) => `${link.unclear ? "Can't tell" : `${link.score}/100`}${link.known ? " (well-known site)" : ""}: ${link.url}`));
  items($("notes"), result.notes);
  $("result").scrollIntoView({ block: "nearest" });
}

$("check").onclick = async () => {
  const text = $("input").value;
  if (!text.trim()) {
    $("input").focus();
    return;
  }
  $("check").disabled = true;
  try {
    const result = await api.runtime.sendMessage({ type: "check-email", text });
    if (result) render(result);
    else {
      $("result").hidden = true;
      alert("The check could not run. Reload the extension and try again.");
    }
  } finally {
    $("check").disabled = false;
  }
};

$("clear").onclick = () => {
  $("input").value = "";
  $("result").hidden = true;
  $("input").focus();
};
