// Builds dist/chrome from the shared sources.
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const base = JSON.parse(readFileSync(join(root, "manifest.base.json"), "utf8"));
const manifest = { ...base, background: { service_worker: "src/background.js", type: "module" } };

const out = join(root, "dist", "chrome");
rmSync(join(root, "dist"), { recursive: true, force: true });
mkdirSync(out, { recursive: true });
for (const dir of ["src", "popup", "options", "email", "model", "icons"]) cpSync(join(root, dir), join(out, dir), { recursive: true });
writeFileSync(join(out, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
console.log("built dist/chrome");
