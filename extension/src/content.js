// Classic content script (content scripts can't be ES modules). It only reads
// the page and sends plain data to the background worker, which does the
// analysis; it never evaluates anything the page provides.
(() => {
  const api = globalThis.browser ?? globalThis.chrome;
  const defaults = { pageAnalysis: true, hoverBadges: true };
  const MAX_SENDS = 5;
  let sends = 0;

  function isHidden(el) {
    const style = getComputedStyle(el);
    const box = el.getBoundingClientRect();
    return style.display === "none" || style.visibility === "hidden" || Number(style.opacity) === 0 ||
      box.width <= 1 || box.height <= 1 || box.right < 0 || box.bottom < 0;
  }

  // Pages control these values, so a malformed one must not abort the snapshot.
  function resolve(attr) {
    try {
      return new URL(attr, document.baseURI).href;
    } catch {
      return "";
    }
  }

  // form.action can be clobbered by <input name="action">, so read the attribute.
  function formAction(form) {
    const attr = form.getAttribute("action");
    return attr === null ? location.href : resolve(attr);
  }

  function snapshot() {
    const refresh = document.querySelector('meta[http-equiv="refresh" i]');
    return {
      title: document.title,
      hasPasswordField: document.querySelector('input[type="password"]') !== null,
      forms: Array.from(document.forms).slice(0, 20).map((f) => ({
        action: formAction(f),
        hasPassword: f.querySelector('input[type="password"]') !== null,
      })),
      iframes: Array.from(document.querySelectorAll("iframe")).slice(0, 30).map((f) => ({
        src: f.getAttribute("src") ? resolve(f.getAttribute("src")) : "",
        hidden: isHidden(f),
      })),
      metaRefresh: refresh ? refresh.getAttribute("content") || "" : "",
      text: (document.body?.innerText || "").slice(0, 5000),
    };
  }

  function send() {
    if (sends >= MAX_SENDS) return;
    sends += 1;
    api.runtime.sendMessage({ type: "page", snapshot: snapshot() }).catch(() => {});
  }

  function watchForLateLoginForms() {
    let timer;
    new MutationObserver(() => {
      clearTimeout(timer);
      timer = setTimeout(() => {
        if (document.querySelector('input[type="password"]')) send();
      }, 700);
    }).observe(document.documentElement, { childList: true, subtree: true });
  }

  // Hover badge: a small tooltip beside a link showing the risk of its target.
  function setupHoverBadges() {
    const host = document.createElement("div");
    host.style.cssText = "all:initial;position:fixed;z-index:2147483647;pointer-events:none;display:none";
    const shadow = host.attachShadow({ mode: "closed" });
    const badge = document.createElement("div");
    badge.style.cssText = "font:12px/1.4 system-ui,sans-serif;color:#fff;padding:4px 8px;border-radius:6px;max-width:280px;box-shadow:0 2px 8px rgba(0,0,0,.3)";
    shadow.append(badge);
    document.documentElement.append(host);

    const colors = { safe: "#2e7d32", suspicious: "#b45309", dangerous: "#c62828", allowlisted: "#546e7a" };
    const cache = new Map();
    let timer;
    let current = null;

    function show(link, result) {
      if (current !== link || !result) return;
      badge.style.background = colors[result.level] || colors.suspicious;
      badge.textContent = `${result.level === "allowlisted" ? "Allowlisted" : `Risk ${result.score}/100 · ${result.level}`}${result.reasons[0] ? ` — ${result.reasons[0]}` : ""}`;
      const box = link.getBoundingClientRect();
      host.style.left = `${Math.max(4, Math.min(box.left, innerWidth - 300))}px`;
      host.style.top = `${box.bottom + 6 > innerHeight - 50 ? Math.max(4, box.top - 40) : box.bottom + 6}px`;
      host.style.display = "block";
    }

    document.addEventListener("mouseover", (event) => {
      const link = event.target instanceof Element ? event.target.closest("a[href]") : null;
      clearTimeout(timer);
      if (!link || !/^https?:$/.test(link.protocol)) {
        current = null;
        host.style.display = "none";
        return;
      }
      current = link;
      timer = setTimeout(async () => {
        const href = link.href;
        if (!cache.has(href)) cache.set(href, await api.runtime.sendMessage({ type: "score-url", url: href }).catch(() => null));
        show(link, cache.get(href));
      }, 250);
    }, { passive: true });
    document.addEventListener("scroll", () => { host.style.display = "none"; }, { passive: true, capture: true });
  }

  (async () => {
    const settings = { ...defaults, ...(await api.storage.sync.get(defaults)) };
    if (settings.pageAnalysis) {
      send();
      watchForLateLoginForms();
    } else {
      api.runtime.sendMessage({ type: "page", snapshot: {} }).catch(() => {});
    }
    if (settings.hoverBadges) setupHoverBadges();
  })();
})();
