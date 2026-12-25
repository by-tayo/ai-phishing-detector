// Combines the URL model's output with page-level signals into one 0-100 risk
// score and a level. The score is a transparent heuristic, not a calibrated
// probability: the model's probabilities were never calibrated, so the UI says
// "risk score", never "% chance".

export const THRESHOLDS = { suspicious: 35, dangerous: 70 };

// Trusted sites (Tranco list) legitimately do things that look odd to simple
// page checks, e.g. sign in through a different domain, so their page signals
// count for less.
export const KNOWN_SITE_PAGE_WEIGHT = 0.3;

// Shown when the score is high but nothing specific explains it. A high URL-model score with no reason is
// usually the shape of the link (long, random-looking parts), which also describes some legitimate links,
// such as the tracking links in newsletters, so the wording says that it can be a false alarm.
export const NO_SPECIFIC_REASON =
  "Flagged by the URL model from the link's overall pattern; nothing specific found, so this can be a false alarm";

// Shown for shared documents, forms and short links when no check found anything (see sharedsites.js).
export const UNCLEAR_REASON =
  "Anyone can share content here or behind a short link, so the address alone can't show if it is safe. Make sure you trust who sent it";

export function levelFor(score) {
  if (score >= THRESHOLDS.dangerous) return "dangerous";
  if (score >= THRESHOLDS.suspicious) return "suspicious";
  return "safe";
}

/**
 * Evidence is combined like independent risks (noisy-OR): each source can
 * raise the score, none can lower it, and two moderate signals add up to more
 * than either alone.
 *
 * @param url {{probability: number, known: boolean, unclear?: boolean, reasons: string[]}} from the URL scorer
 * @param signals {{points: number, reason: string}[]} from analyzeSnapshot (may be empty)
 */
export function combine(url, signals = []) {
  const weight = url.known ? KNOWN_SITE_PAGE_WEIGHT : 1;
  const pagePoints = Math.min(100, signals.reduce((sum, s) => sum + s.points, 0)) * weight;
  const risk = 1 - (1 - url.probability) * (1 - pagePoints / 100);
  const score = Math.round(risk * 100);

  const pageReasons = [...signals].sort((a, b) => b.points - a.points).map((s) => s.reason);
  const reasons = [...url.reasons, ...pageReasons];
  if (score >= THRESHOLDS.suspicious && reasons.length === 0) reasons.push(NO_SPECIFIC_REASON);
  const unclear = Boolean(url.unclear);
  const undecided = unclear && score < THRESHOLDS.suspicious;
  if (undecided) reasons.unshift(UNCLEAR_REASON);
  return {
    score,
    level: undecided ? "unclear" : levelFor(score),
    unclear,
    urlScore: Math.round(url.probability * 100),
    pageScore: Math.round(pagePoints),
    known: url.known,
    reasons,
  };
}
