"use strict";
// Language support shared by the two screens (/report and /analyst). Each page registers its own
// dictionary with PGI18N.init({ ko: {...}, en: {...} }, onChange).
//
// Which language is shown: ?lang=ko|en in the address, else the visitor's last choice (kept in
// localStorage: only the language code, nothing else), else the server's APP_LANG, which the
// server writes into <html lang>. The Korean text stays in the HTML as the no-script fallback;
// elements marked data-i18n / data-i18n-placeholder / data-i18n-title / data-i18n-aria-label are
// filled from the dictionary. Everything is set through textContent / setAttribute.
(function () {
  const KEY = "pg-lang";
  const ok = (l) => (l === "ko" || l === "en" ? l : null);
  const fromUrl = () => ok(new URLSearchParams(location.search).get("lang"));
  const stored = () => { try { return ok(localStorage.getItem(KEY)); } catch (_) { return null; } };
  const save = (l) => { try { localStorage.setItem(KEY, l); } catch (_) { /* private mode */ } };

  let lang = fromUrl() || stored() || ok(document.documentElement.getAttribute("lang")) || "ko";
  if (fromUrl()) save(lang);
  let dict = { ko: {}, en: {} };
  const listeners = [];

  // t("key", a, b): the text for the current language, with {0}, {1} filled in. A key missing in
  // English falls back to Korean, and a key missing everywhere shows the key itself.
  function t(key, ...args) {
    const own = dict[lang] && dict[lang][key];
    const s = own !== undefined ? own : (dict.ko && dict.ko[key] !== undefined ? dict.ko[key] : key);
    return String(s).replace(/\{(\d+)\}/g, (_, i) => (args[Number(i)] === undefined ? "" : String(args[Number(i)])));
  }

  function apply() {
    document.documentElement.lang = lang;
    for (const n of document.querySelectorAll("[data-i18n]")) n.textContent = t(n.getAttribute("data-i18n"));
    for (const a of ["placeholder", "title", "aria-label"]) {
      for (const n of document.querySelectorAll("[data-i18n-" + a + "]")) n.setAttribute(a, t(n.getAttribute("data-i18n-" + a)));
    }
    const sw = document.getElementById("lang");
    if (sw) { sw.textContent = lang === "ko" ? "English" : "한국어"; sw.setAttribute("lang", lang === "ko" ? "en" : "ko"); }
  }

  function set(l) {
    if (!ok(l) || l === lang) return;
    lang = l; save(l); apply();
    for (const f of listeners) f(l);
  }

  function mountSwitch() {
    if (document.getElementById("lang")) return;
    const bar = document.querySelector("header.bar");
    if (!bar) return;
    const b = document.createElement("button");
    b.id = "lang"; b.type = "button"; b.className = "quiet lang";
    b.addEventListener("click", () => set(lang === "ko" ? "en" : "ko"));
    bar.append(b);
  }

  window.PGI18N = {
    init(d, onChange) { dict = d; if (onChange) listeners.push(onChange); mountSwitch(); apply(); },
    t,
    lang: () => lang,
    // the locale for dates and numbers
    locale: () => (lang === "ko" ? "ko-KR" : "en-US"),
  };
})();
