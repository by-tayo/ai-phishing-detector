// Big services where anyone can share a document or a form, and link shorteners. The address looks the same whether
// the content is harmless or phishing, so the URL model's score there is close to a guess, and it used to call
// ordinary links "likely phishing". For these the answer is "can't tell from the link", unless something specific is
// found: a reason in the address itself, a page warning, or an entry on the PhishTank list.
//
// This is not a trusted list. Hosts that serve whole websites (sites.google.com, github.io, ...) are left out on
// purpose, because there the site's own name does carry information.

// Matched as the exact host, with or without "www.".
const HOSTS = new Set([
  "docs.google.com", "drive.google.com", "forms.gle",
  "forms.office.com", "onedrive.live.com", "1drv.ms",
  "dropbox.com",
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rebrand.ly", "lnkd.in", "ow.ly", "amzn.to", "rb.gy",
  "t.ly", "tiny.cc", "shorturl.at",
]);
// Every organisation has its own name in front, such as contoso.sharepoint.com.
const PARENTS = [".sharepoint.com"];

export function isSharedSite(url) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  // A port or a name before "@" is never part of an ordinary link to these services.
  if (parsed.port || parsed.username || parsed.password) return false;
  const host = parsed.hostname.replace(/^www\./, "");
  return HOSTS.has(host) || PARENTS.some((parent) => host.endsWith(parent));
}

/** The same scorer, except that the model's pattern-only score is dropped on shared sites and marked as unclear. */
export function withSharedSites(scorer) {
  return {
    ...scorer,
    scoreUrl(url) {
      const result = scorer.scoreUrl(url);
      if (result.known || result.reasons.length || !isSharedSite(url)) return result;
      return { ...result, probability: 0, unclear: true };
    },
  };
}
