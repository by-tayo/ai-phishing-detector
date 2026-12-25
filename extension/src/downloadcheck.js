// Judges a download from what the browser already knows about it: the file name, the type the server
// declared, and where the link goes. The file itself is never opened or read, so this cannot tell an
// infected file from a clean one. It catches the tricks that phishing uses to get a file opened:
// a program dressed up as a document, and a download from a link the URL model rates as dangerous.

export const DOWNLOAD_THRESHOLDS = { suspicious: 30, dangerous: 55 };

// Points per kind of file. A program or script on its own stays under the suspicious line on purpose:
// people download installers all the time, and browsers already warn about those. A type only counts
// toward a warning when something else is wrong too (plain http, a dangerous link, a disguised name).
const SCRIPT_POINTS = 35;
const PROGRAM_POINTS = 25;
const DISK_IMAGE_POINTS = 20;
const MACRO_POINTS = 20;
const MARKUP_POINTS = 15;
const ARCHIVE_POINTS = 10;

const SCRIPT = new Set(["js", "jse", "vbs", "vbe", "wsf", "wsh", "hta", "ps1", "psm1", "bat", "cmd", "lnk", "url", "reg", "sh", "command", "scf", "chm", "msc", "application", "appinstaller", "library-ms", "search-ms", "settingcontent-ms", "iqy"]);
const PROGRAM = new Set(["exe", "msi", "msp", "scr", "com", "pif", "cpl", "dll", "jar", "apk", "dmg", "pkg", "appx", "msix", "deb", "rpm", "appimage", "xll"]);
const DISK_IMAGE = new Set(["iso", "img", "vhd", "vhdx", "wim"]);
const MACRO = new Set(["docm", "xlsm", "pptm", "dotm", "xlam", "xlsb", "one", "onepkg"]);
const MARKUP = new Set(["html", "htm", "shtml", "xhtml", "mht", "mhtml", "svg", "svgz"]);
const ARCHIVE = new Set(["zip", "rar", "7z", "gz", "tgz", "cab", "ace", "arj", "lzh", "xz"]);

// Names that look harmless. A program with one of these just before its real ending is a disguise.
const DECOY = new Set(["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "jpg", "jpeg", "png", "gif", "bmp", "mp3", "mp4", "wav", "avi", "mov", "odt", "ods"]);

// Types a server uses for programs. A file named like a document but sent as one of these is a disguise.
const PROGRAM_MIME = new Set([
  "application/x-msdownload",
  "application/x-msdos-program",
  "application/vnd.microsoft.portable-executable",
  "application/x-dosexec",
  "application/x-executable",
  "application/x-msi",
  "application/hta",
]);

// Hidden text-direction characters (they can reverse how the end of a name is drawn), and long runs of spaces
// (they push the real ending out of sight).
const BIDI = /[\u200e\u200f\u202a-\u202e\u2066-\u2069]/;
const BIDI_ALL = /[\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;
const SPACE_PADDING = /[ \u00a0\u2000-\u200a\u3000]{4,}/;
const MAX_NAME_SHOWN = 80;

/** The last part of a path, whichever slash the platform uses. */
export function baseName(pathOrName) {
  const text = typeof pathOrName === "string" ? pathOrName : "";
  return text.split(/[\\/]/).pop() ?? "";
}

function nameFromUrl(url) {
  if (typeof url !== "string") return "";
  try {
    const last = new URL(url).pathname.split("/").filter(Boolean).pop() ?? "";
    return decodeURIComponent(last);
  } catch {
    return "";
  }
}

/** A name that is safe to show: hidden direction characters and space padding are made visible, and it is cut short. */
export function displayName(name) {
  let text = String(name).replace(BIDI_ALL, "·").replace(/[ \u00a0\u2000-\u200a\u3000]{4,}/g, " … ");
  // eslint-disable-next-line no-control-regex
  text = text.replace(/[\u0000-\u001f\u007f]/g, "·");
  if (text.length > MAX_NAME_SHOWN) text = `${text.slice(0, MAX_NAME_SHOWN - 30)}…${text.slice(-29)}`;
  return text;
}

function classify(extension) {
  if (SCRIPT.has(extension)) return { points: SCRIPT_POINTS, label: "a script" };
  if (PROGRAM.has(extension)) return { points: PROGRAM_POINTS, label: "a program" };
  if (DISK_IMAGE.has(extension)) return { points: DISK_IMAGE_POINTS, label: "a disk image" };
  if (MACRO.has(extension)) return { points: MACRO_POINTS, label: "a document that can run macros or carry programs" };
  if (MARKUP.has(extension)) return { points: MARKUP_POINTS, label: "a web page file" };
  if (ARCHIVE.has(extension)) return { points: ARCHIVE_POINTS, label: "an archive" };
  return { points: 0, label: "" };
}

const PARTIAL_SUFFIX = /\.(crdownload|part|partial|download|opdownload|tmp)$/i;
const HAS_EXTENSION = /\.[^.\s/\\]{1,10}$/;

function judge(rawName, item, urlResult) {
  const name = displayName(rawName);
  const findings = [];
  const add = (points, reason) => findings.push({ points, reason });

  // Windows ignores spaces and dots at the end of a name, so "setup.exe." and "setup.exe " are programs too.
  const effective = rawName.replace(/[\s.\u00a0]+$/, "");
  const lower = effective.toLowerCase();
  const pieces = lower.split(".");
  const extension = pieces.length > 1 ? pieces.at(-1).trim() : "";
  const before = pieces.length > 2 ? pieces.at(-2).trim() : "";
  const kind = classify(extension);

  // Disguises. These are never ordinary, so they are not softened for trusted sites.
  if (BIDI.test(rawName)) add(60, "The file name has hidden text-direction characters that can disguise its real type");
  if (SPACE_PADDING.test(effective)) add(60, "The file name has a long run of spaces that can push its real ending out of view");
  if ((SCRIPT.has(extension) || PROGRAM.has(extension) || DISK_IMAGE.has(extension)) && DECOY.has(before)) {
    add(60, `Looks like a .${before} file but is really ${kind.label} (.${extension})`);
  }
  const mime = typeof item.mime === "string" ? item.mime.toLowerCase().split(";")[0].trim() : "";
  if (PROGRAM_MIME.has(mime) && DECOY.has(extension)) {
    add(55, `Named like a .${extension} file, but the server says it is a program`);
  }

  // What kind of file it is. A trusted https site gets half credit, because legitimate installers and scripts
  // come from such sites all the time.
  const https = typeof item.url === "string" && /^https:\/\//i.test(item.url);
  const trusted = Boolean(urlResult?.known) && https;
  const typePoints = trusted ? Math.floor(kind.points / 2) : kind.points;
  if (typePoints > 0) add(typePoints, `The file is ${kind.label} (.${extension})`);

  // Where it came from. Only plain http and the URL model are used, and only when the file type is already a little odd
  // or the link is clearly dangerous, so an ordinary document from a long tracking link does not raise an alarm.
  if (kind.points > 0 && typeof item.url === "string" && /^http:\/\//i.test(item.url)) {
    add(15, "It is downloaded over an unencrypted connection (http)");
  }
  if (urlResult && !urlResult.known) {
    const level = urlResult.level;
    if (level === "dangerous") {
      const specific = urlResult.reasons.find((r) => !r.startsWith("Flagged by the URL model"));
      add(30, `The download link scores ${urlResult.score}/100 in the URL check${specific ? `: ${specific.charAt(0).toLowerCase()}${specific.slice(1)}` : ""}`);
    } else if (level === "suspicious" && kind.points > 0) {
      add(10, `The download link scores ${urlResult.score}/100 in the URL check`);
    }
  }

  const score = Math.min(100, findings.reduce((sum, f) => sum + f.points, 0));
  const level = score >= DOWNLOAD_THRESHOLDS.dangerous ? "dangerous" : score >= DOWNLOAD_THRESHOLDS.suspicious ? "suspicious" : "safe";
  const reasons = findings.sort((a, b) => b.points - a.points).map((f) => f.reason);
  return { score, level, reasons, name };
}

/**
 * @param item {{filename?: string, url?: string|null, mime?: string}}  filename may be empty early in a download;
 *   url must be an http(s) address or null (blob: and data: downloads have no address worth scoring).
 * @param urlResult {{score: number, level: string, known: boolean, reasons: string[]}|null}  the URL model's verdict
 *   on the download link, from combine(); null when there is no link to score.
 * @returns {{score: number, level: "safe"|"suspicious"|"dangerous", reasons: string[], name: string}}
 */
export function analyzeDownload(item, urlResult = null) {
  // The saved name comes first. When it has no file type (it is empty early in a download, or the server chose a
  // plain name), the link's own last part is read too and the worse of the two readings is kept.
  const saved = baseName(item.filename).replace(PARTIAL_SUFFIX, "");
  const names = [saved];
  if (!HAS_EXTENSION.test(saved.trim())) names.push(nameFromUrl(item.url));
  return names.map((name) => judge(name, item, urlResult)).reduce((worst, next) => (next.score > worst.score ? next : worst));
}
