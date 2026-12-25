import assert from "node:assert/strict";
import { test } from "node:test";

import { analyzeDownload, baseName, displayName } from "../src/downloadcheck.js";

// What the URL model would say about a link (shape of combine() in scoring.js).
const unknownLink = (score, reasons = []) => ({ score, level: score >= 70 ? "dangerous" : score >= 35 ? "suspicious" : "safe", known: false, reasons });
const knownLink = { score: 0, level: "safe", known: true, reasons: [] };
const quiet = unknownLink(5);

const run = (filename, extra = {}, urlResult = quiet) => analyzeDownload({ filename, url: "https://files.example.net/a", ...extra }, urlResult);

test("ordinary downloads from ordinary links raise no warning", () => {
  const names = ["report.pdf", "photo.jpg", "notes.txt", "budget.xlsx", "slides.pptx", "song.mp3", "data.csv", "README", "archive.zip", "thesis final.docx", "résumé.pdf", "setup.exe", "installer.msi", "tool.dmg", "build.jar"];
  for (const name of names) {
    const verdict = run(name);
    assert.equal(verdict.level, "safe", `${name}: ${verdict.reasons.join(" | ")}`);
  }
});

test("a program dressed up as a document is dangerous", () => {
  for (const name of ["invoice.pdf.exe", "Invoice.PDF.EXE", "photo.jpg.scr", "report.docx.js", "scan.pdf.iso", "notes.txt.bat"]) {
    const verdict = run(name);
    assert.equal(verdict.level, "dangerous", name);
    assert.match(verdict.reasons[0], /Looks like a \./);
  }
});

test("a name with an ordinary double ending is not a disguise", () => {
  for (const name of ["archive.tar.gz", "backup.2024.zip", "my.report.pdf", "v1.2.3.txt", "photo.jpg.zip"]) assert.equal(run(name).level, "safe", name);
});

test("trailing dots and spaces do not hide a program", () => {
  assert.equal(run("invoice.pdf.exe.").level, "dangerous");
  assert.equal(run("invoice.pdf.exe ").level, "dangerous");
  // The same trick without a decoy: the program is still a program, so it needs a second reason to warn.
  assert.equal(run("setup.exe.").level, "safe");
  assert.equal(run("setup.exe.", { url: "http://files.example.net/a" }).level, "suspicious");
});

test("hidden text-direction characters are dangerous and are made visible in the shown name", () => {
  const sneaky = "invoice\u202Efdp.exe"; // draws as "invoiceexe.pdf"
  const verdict = run(sneaky);
  assert.equal(verdict.level, "dangerous");
  assert.ok(verdict.reasons.some((r) => /hidden text-direction/.test(r)));
  assert.ok(!/[\u202a-\u202e\u2066-\u2069]/.test(verdict.name));
  assert.match(verdict.name, /·/);
});

test("a long run of spaces before the ending is dangerous", () => {
  const verdict = run("invoice.pdf                    .exe");
  assert.equal(verdict.level, "dangerous");
  assert.ok(!/ {4,}/.test(verdict.name));
  assert.equal(run("my  notes.pdf").level, "safe"); // two spaces are normal
});

test("a document sent by the server as a program is dangerous", () => {
  const verdict = run("statement.pdf", { mime: "application/x-msdownload" });
  assert.equal(verdict.level, "dangerous");
  assert.match(verdict.reasons[0], /server says it is a program/);
  assert.equal(run("statement.pdf", { mime: "application/pdf" }).level, "safe");
  assert.equal(run("statement.pdf", { mime: "application/x-msdownload; charset=binary" }).level, "dangerous");
  // The reverse is just an installer being an installer.
  assert.equal(run("setup.exe", { mime: "application/x-msdownload" }).level, "safe");
});

test("a program or script over plain http is suspicious; a script alone is too", () => {
  assert.equal(run("setup.exe", { url: "http://files.example.net/a" }).level, "suspicious");
  assert.equal(run("update.js").level, "suspicious");
  assert.equal(run("notes.pdf", { url: "http://files.example.net/a" }).level, "safe");
});

test("a download from a dangerous link is flagged, more so with a program", () => {
  const bad = unknownLink(92, ["Uses a raw IP address instead of a domain name"]);
  const pdf = run("statement.pdf", {}, bad);
  assert.equal(pdf.level, "suspicious");
  assert.match(pdf.reasons[0], /scores 92\/100.*uses a raw IP address/);
  assert.equal(run("setup.exe", {}, bad).level, "dangerous");
});

test("a suspicious link only counts when the file type is already odd", () => {
  const middling = unknownLink(50);
  assert.equal(run("statement.pdf", {}, middling).level, "safe");
  assert.equal(run("setup.exe", {}, middling).level, "suspicious");
});

test("the wording for a link with no specific reason is not repeated as a reason", () => {
  const vague = unknownLink(88, ["Flagged by the URL model from the link's overall pattern; nothing specific found, so this can be a false alarm"]);
  const verdict = run("statement.pdf", {}, vague);
  assert.equal(verdict.level, "suspicious");
  assert.ok(!verdict.reasons.join(" ").includes("Flagged by the URL model"));
});

test("a trusted https site gets half credit for the file type, but disguises still count in full", () => {
  assert.equal(run("update.js", {}, knownLink).level, "safe");
  assert.equal(run("setup.exe", {}, knownLink).level, "safe");
  assert.equal(run("invoice.pdf.exe", {}, knownLink).level, "dangerous");
  // Trusted over plain http is not trusted enough.
  assert.equal(run("update.js", { url: "http://files.example.net/a" }, knownLink).level, "suspicious");
});

test("macro documents, web page files and disk images only matter together with another reason", () => {
  assert.equal(run("budget.xlsm").level, "safe");
  assert.equal(run("budget.xlsm", { url: "http://files.example.net/a" }).level, "suspicious");
  assert.equal(run("page.html").level, "safe");
  assert.equal(run("linux.iso").level, "safe");
  assert.equal(run("linux.iso", { url: "http://files.example.net/a" }).level, "suspicious"); // 20 + 15 = 35
});

test("with no file name yet, the name from the link is used", () => {
  const verdict = analyzeDownload({ filename: "", url: "https://files.example.net/get/invoice.pdf.exe" }, quiet);
  assert.equal(verdict.level, "dangerous");
  assert.equal(verdict.name, "invoice.pdf.exe");
  assert.equal(analyzeDownload({ filename: "", url: "https://files.example.net/%E0%A4%A" }, quiet).level, "safe"); // bad escape: no crash
});

test("blob and data downloads have no link to score but are still judged by name", () => {
  assert.equal(analyzeDownload({ filename: "invoice.pdf.exe", url: null }, null).level, "dangerous");
  assert.equal(analyzeDownload({ filename: "setup.exe", url: null }, null).level, "safe");
});

test("a whole path is reduced to the file name, with either kind of slash", () => {
  assert.equal(baseName("C:\\Users\\sam\\Downloads\\a.pdf.exe"), "a.pdf.exe");
  assert.equal(baseName("/home/sam/Downloads/a.pdf"), "a.pdf");
  assert.equal(baseName(undefined), "");
  assert.equal(run("C:\\Users\\sam\\Downloads\\invoice.pdf.exe").level, "dangerous");
  // A folder called ".pdf.exe" does not make the file one.
  assert.equal(run("/tmp/x.pdf.exe/photo.jpg").level, "safe");
});

test("shown names are cut short and cannot carry control characters", () => {
  const long = `${"a".repeat(300)}.pdf`;
  assert.ok(displayName(long).length <= 80);
  assert.ok(displayName(long).endsWith(".pdf"));
  assert.equal(displayName("a\u0000b\nc"), "a·b·c");
});

test("odd input does not crash", () => {
  for (const item of [{}, { filename: null }, { filename: 5 }, { url: 7, mime: 3 }, { filename: "." }, { filename: ".." }, { filename: "a." }]) {
    assert.equal(analyzeDownload(item, null).level, "safe");
  }
});

test("scores stay between 0 and 100 and warnings always carry a reason", () => {
  const worst = analyzeDownload({ filename: "x.pdf\u202e.exe          .exe", url: "http://203.0.113.9/a", mime: "application/x-msdownload" }, unknownLink(99, ["Uses a raw IP address instead of a domain name"]));
  assert.ok(worst.score <= 100);
  assert.equal(worst.level, "dangerous");
  assert.ok(worst.reasons.length >= 3);
});

test("a half-finished download name is read without its temporary ending", () => {
  assert.equal(run("invoice.pdf.exe.crdownload").level, "dangerous");
  assert.equal(run("report.pdf.crdownload").level, "safe");
  assert.equal(run("Unconfirmed 123456.crdownload").level, "safe");
});

test("when the saved name has no file type, the link's own file name is read too and the worse reading wins", () => {
  const guid = "/tmp/dl/9503217f-a236-4b01-8449-e6683e42bb22";
  const verdict = analyzeDownload({ filename: guid, url: "https://files.example.net/get/invoice.pdf.exe" }, quiet);
  assert.equal(verdict.level, "dangerous");
  assert.equal(verdict.name, "invoice.pdf.exe");
  // A saved name that has a type is trusted over the link, which can differ from it by design.
  assert.equal(analyzeDownload({ filename: "report.pdf", url: "https://files.example.net/get/invoice.pdf.exe" }, quiet).level, "safe");
});

test("less common file types used to deliver malware are recognised", () => {
  for (const name of ["help.chm", "console.msc", "setup.appinstaller", "files.library-ms"]) assert.equal(run(name).level, "suspicious", name);
  for (const name of ["invoice.pdf.xll", "scan.pdf.wim", "report.docx.chm"]) assert.equal(run(name).level, "dangerous", name);
  // On their own these are ordinary, so they need a second reason.
  for (const name of ["notes.one", "page.mhtml", "backup.xz"]) assert.equal(run(name).level, "safe", name);
  assert.equal(run("notes.one", { url: "http://files.example.net/a" }).level, "suspicious");
});
