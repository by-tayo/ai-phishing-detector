// Builds dist/chrome and dist/firefox from the shared sources.
// The two browsers declare the background script differently, so each gets its own manifest.
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const base = JSON.parse(readFileSync(join(root, "manifest.base.json"), "utf8"));

const targets = {
  chrome: { background: { service_worker: "src/background.js", type: "module" } },
  firefox: {
    background: { scripts: ["src/background.js"], type: "module" },
    browser_specific_settings: {
      gecko: {
        id: "phishseeker@by-tayo.github.io",
        strict_min_version: "140.0",
        // PhishSeeker collects and transmits no user data.
        data_collection_permissions: { required: ["none"] },
      },
      gecko_android: { strict_min_version: "142.0" },
    },
  },
};

for (const [name, extra] of Object.entries(targets)) {
  const out = join(root, "dist", name);
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  for (const dir of ["src", "popup", "options", "email", "model", "icons"]) cpSync(join(root, dir), join(out, dir), { recursive: true });
  writeFileSync(join(out, "manifest.json"), JSON.stringify({ ...base, ...extra }, null, 2) + "\n");
  console.log(`built dist/${name}`);
}
