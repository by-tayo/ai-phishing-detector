// Classic content script (content scripts can't be ES modules). It only reads
// the page and sends plain data to the background worker, which does the
// analysis; it never evaluates anything the page provides.
(() => {
  const api = globalThis.chrome;
  const defaults = { pageAnalysis: true, hoverBadges: true };
  // Snapshots are limited by time, not by a fixed count: a fixed count can be used up by a few cheap DOM
  // changes, after which a late login form would never be looked at. With a minimum gap between sends, the
  // latest state of the page is always sent soon after it settles. MAX_SENDS only stops a page that never
  // stops changing; the worker applies its own, stricter limit as well.
  const MIN_GAP_MS = 1500;
  const MAX_SENDS = 60;
  const MAX_CACHED_LINKS = 500;
  const CARD_FIELD = 'input[autocomplete~="cc-number" i], input[name="cardnumber" i], input[name="card_number" i], input[name="ccnumber" i]';
  const TEXT_FIELD = 'input:not([type]), input[type="text" i], input[type="password" i], textarea';
  const PHRASE = /\b(?:seed|recovery|secret|mnemonic|backup)[\s-]+(?:recovery[\s-]+)?phrase\b/i;
  // Wording worth another look when it appears after the page has loaded (fake captchas are often added late).
  // No word boundaries: textContent joins neighbouring paragraphs ("Ctrl + VPress Enter"). This only decides
  // whether to look again; pagesignals.js does the real check.
  const LATE_WORDING = /paste|(?:ctrl|control|cmd|command|⌘)\s*\+\s*v|(?:seed|recovery|secret|mnemonic|backup)[\s-]+(?:recovery[\s-]+)?phrase/i;
  let sends = 0;
  let lastSend = 0;
  let pending = null;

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

  // A box whose own label asks for the phrase. Only labels are read, never what the person typed.
  function asksForPhrase(fields) {
    return fields.some((f) => PHRASE.test([f.placeholder, f.getAttribute("aria-label"), ...Array.from(f.labels ?? [], (l) => l.textContent.slice(0, 200))].join(" ")));
  }

  function snapshot() {
    const fields = Array.from(document.querySelectorAll(TEXT_FIELD)).slice(0, 100);
    const refresh = document.querySelector('meta[http-equiv="refresh" i]');
    return {
      title: document.title,
      hasPasswordField: document.querySelector('input[type="password"]') !== null,
      hasCardField: document.querySelector(CARD_FIELD) !== null,
      asksForPhrase: asksForPhrase(fields),
      textInputs: fields.length,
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

  // force: a real form submission is always sent, even after a page has used up its sends.
  function sendNow(force = false) {
    if (sends >= MAX_SENDS && !force) return;
    sends += 1;
    lastSend = Date.now();
    api.runtime.sendMessage({ type: "page", snapshot: snapshot() }).catch(() => {});
  }

  // Send now if the last send was long enough ago, otherwise once the gap has passed. At most one send is
  // waiting at a time, and it reads the page when it fires, so it always sees the newest state.
  function send() {
    const wait = lastSend + MIN_GAP_MS - Date.now();
    if (wait <= 0) {
      sendNow();
    } else if (!pending) {
      pending = setTimeout(() => {
        pending = null;
        sendNow();
      }, wait);
    }
  }

  // A password form being submitted is the moment that matters most: send what it is about to post to,
  // whatever the page did before. Only real submissions count (a page script can fake the event).
  function watchSubmits() {
    document.addEventListener("submit", (event) => {
      if (!event.isTrusted) return;
      const form = event.target;
      if (form instanceof HTMLFormElement && form.querySelector('input[type="password"]')) sendNow(true);
    }, { capture: true, passive: true });
  }

  // The timer is left running when more changes arrive. Restarting it on every change would mean that a page
  // which never stops changing (a clock, a ticker) is never looked at again.
  function watchForLateChanges() {
    let timer = null;
    let wording = false;
    new MutationObserver((changes) => {
      wording ||= changes.some((c) => Array.from(c.addedNodes).slice(0, 50).some((n) => LATE_WORDING.test((n.textContent || "").slice(0, 5000))));
      if (timer) return;
      timer = setTimeout(() => {
        timer = null;
        if (wording || document.querySelector(`input[type="password"], ${CARD_FIELD}`)) send();
        wording = false;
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

    const colors = { safe: "#2e7d32", suspicious: "#b45309", dangerous: "#c62828", allowlisted: "#546e7a", unclear: "#57606a" };
    const labels = { allowlisted: "Allowlisted", unclear: "Can't tell from the link" };
    const cache = new Map();
    let timer;
    let current = null;

    function show(link, result) {
      if (current !== link || !result) return;
      badge.style.background = colors[result.level] || colors.suspicious;
      badge.textContent = `${labels[result.level] ?? `Risk ${result.score}/100 · ${result.level}`}${result.reasons[0] ? ` — ${result.reasons[0]}` : ""}`;
      const box = link.getBoundingClientRect();
      host.style.left = `${Math.max(4, Math.min(box.left, innerWidth - 300))}px`;
      host.style.top = `${box.bottom + 6 > innerHeight - 50 ? Math.max(4, box.top - 40) : box.bottom + 6}px`;
      host.style.display = "block";
    }

    document.addEventListener("mouseover", (event) => {
      const link = event.target instanceof Element ? event.target.closest("a[href]") : null;
      clearTimeout(timer);
      if (!event.isTrusted || !link || !/^https?:$/.test(link.protocol)) {
        current = null;
        host.style.display = "none";
        return;
      }
      current = link;
      timer = setTimeout(async () => {
        const href = link.href;
        if (!cache.has(href)) {
          const result = await api.runtime.sendMessage({ type: "score-url", url: href }).catch(() => null);
          if (!result) return; // not scored (too many requests, or an error): ask again next time instead of remembering "nothing"
          if (cache.size >= MAX_CACHED_LINKS) cache.delete(cache.keys().next().value);
          cache.set(href, result);
        }
        show(link, cache.get(href));
      }, 250);
    }, { passive: true });
    document.addEventListener("scroll", () => { host.style.display = "none"; }, { passive: true, capture: true });
  }

  // The worker asks for a fresh look when the address changed without a page load (history.pushState).
  api.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message?.type === "get-snapshot") sendResponse({ url: location.href, snapshot: snapshot() });
  });

  (async () => {
    const settings = { ...defaults, ...(await api.storage.sync.get(defaults)) };
    if (settings.pageAnalysis) {
      send();
      watchForLateChanges();
      watchSubmits();
    } else {
      api.runtime.sendMessage({ type: "page", snapshot: {} }).catch(() => {});
    }
    if (settings.hoverBadges) setupHoverBadges();
  })();
})();
