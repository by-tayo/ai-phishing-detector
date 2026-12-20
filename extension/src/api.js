// Chrome's extension API; in Manifest V3 its calls return promises.
export const api = globalThis.chrome;

export const DEFAULT_SETTINGS = { pageAnalysis: true, hoverBadges: true, downloadChecks: true, allowlist: [] };

export async function getSettings() {
  const stored = await api.storage.sync.get(DEFAULT_SETTINGS);
  return { ...DEFAULT_SETTINGS, ...stored };
}
