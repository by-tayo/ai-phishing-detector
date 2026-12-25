// Measures the on-device email check on the hand-written modern email set used by the API
// (phishing-detector/ml/data/modern_email_eval.jsonl: label 1 = phishing, 0 = legitimate).
// Usage: node scripts/eval-emails.mjs [path/to/emails.jsonl] [--tricks path/to/tricks.jsonl]
//
// Prints counts only. The --tricks file comes from `ml/email_evasion_eval.py --dump-tricks` and has
// one {"trick", "text"} row per tricked email; each trick is applied only to phishing emails the check catches.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { analyzeEmail } from "../src/emailcheck.js";
import { THRESHOLDS } from "../src/scoring.js";
import { createScorer } from "../src/scorer.js";
import { withSharedSites } from "../src/sharedsites.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (path) => JSON.parse(readFileSync(join(root, path), "utf8"));
const model = read("model/model.json");
const scorer = withSharedSites(createScorer({ model, psl: read("model/psl.json"), pslPrivate: read("model/psl_private.json"), knownSites: read("model/known_sites.json") }));
const helpers = { scorer, brandDomains: model.brand_domains };

const args = process.argv.slice(2);
const trickAt = args.indexOf("--tricks");
const trickPath = trickAt >= 0 ? args.splice(trickAt, 2)[1] : null;
const dataPath = args[0] || join(root, "..", "phishing-detector", "ml", "data", "modern_email_eval.jsonl");

const rows = (path) => readFileSync(path, "utf8").split("\n").filter(Boolean).map((line) => JSON.parse(line));
const emails = rows(dataPath);
const scoreOf = (text) => analyzeEmail(text, helpers).score;

for (const [name, cutoff] of [["suspicious or worse", THRESHOLDS.suspicious], ["likely phishing", THRESHOLDS.dangerous]]) {
  const phishing = emails.filter((e) => e.label === 1);
  const legit = emails.filter((e) => e.label === 0);
  const caught = phishing.filter((e) => scoreOf(e.text) >= cutoff).length;
  const falseAlarms = legit.filter((e) => scoreOf(e.text) >= cutoff).length;
  console.log(`flag at "${name}" (score >= ${cutoff}): caught ${caught}/${phishing.length} phishing, ${falseAlarms}/${legit.length} legitimate flagged`);
}

if (trickPath) {
  const cutoff = THRESHOLDS.suspicious;
  const phishing = emails.filter((e) => e.label === 1);
  const caughtTexts = new Set(phishing.filter((e) => scoreOf(e.text) >= cutoff).map((e) => e.text));
  const byTrick = new Map();
  for (const row of rows(trickPath)) {
    if (!caughtTexts.has(row.source)) continue;
    const entry = byTrick.get(row.trick) || { applied: 0, kept: 0 };
    entry.applied += 1;
    if (scoreOf(row.text) >= cutoff) entry.kept += 1;
    byTrick.set(row.trick, entry);
  }
  console.log(`\nstill flagged (score >= ${cutoff}) after each trick, of the ${caughtTexts.size} phishing emails caught without it:`);
  for (const [trick, { applied, kept }] of byTrick) console.log(`  ${trick.padEnd(22)} ${kept}/${applied}`);
}
