// Chrome exposes `chrome`, Firefox exposes `browser`; both support promises in Manifest V3.
export const api = globalThis.browser ?? globalThis.chrome;

export const DEFAULT_SETTINGS = { pageAnalysis: true, hoverBadges: true, downloadChecks: true, allowlist: [] };

export async function getSettings() {
  const stored = await api.storage.sync.get(DEFAULT_SETTINGS);
  return { ...DEFAULT_SETTINGS, ...stored };
}
