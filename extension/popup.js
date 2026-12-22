"use strict";
// Popup of the report button. DOM is built with textContent only (an attacker controls the
// profile text and the messages). The page is read only if the person turned that option on and
// presses "load from this page"; nothing is sent to the server before "신고하기".
(function () {
  const L = window.PGLib, I = window.PGI18N, t = I.t;
  const $ = (id) => document.getElementById(id);
  const WAIT_MS = 8000; // the server waits at most 10 s for the evaluation
  let server = "", token = "", page = null, msgTimer = null;
  let cfg = L.resolveConfig(null, null);

  const el = PGUI.el;
  function say(text, kind) {
    const m = $("msg"); m.textContent = text; m.className = "msg " + (kind || ""); m.hidden = false;
    clearTimeout(msgTimer); if (kind !== "err") msgTimer = setTimeout(() => (m.hidden = true), 6000);
  }
  function show(view) {
    for (const v of ["login", "report", "done"]) $(v).hidden = v !== view;
    $("disconnect").hidden = view === "login";
    if (view === "login") $("msg").hidden = true;
  }

  async function api(path, opts) {
    let res;
    try {
      res = await fetch(server + "/api/v1" + path, Object.assign(
        { headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" }, redirect: "error", credentials: "omit", cache: "no-store" }, opts));
    } catch (_) { throw new Error(t("no_server")); }
    let body = null; try { body = await res.json(); } catch (_) { /* no body */ }
    if (!res.ok) { const e = new Error(L.explain(res.status, body)); e.status = res.status; throw e; }
    return body;
  }

  // ---- connect ------------------------------------------------------------------------------
  async function loadConfig() {
    let managed = {};
    try { managed = await chrome.storage.managed.get(null); } catch (_) { /* no policy */ }
    const saved = await chrome.storage.local.get("server");
    cfg = L.resolveConfig(managed, saved);
    $("server").value = cfg.server; $("server").readOnly = cfg.serverLocked;
    $("sso-btn").hidden = !cfg.sso;
    const box = $("manual-box");
    box.hidden = !cfg.manualToken;
    $("read-box").hidden = !cfg.screenReading;
    box.open = !cfg.sso; box.classList.toggle("only", !cfg.sso);
    loginIntro();
  }
  function loginIntro() { $("login-intro").textContent = t(cfg.sso ? "intro_sso" : "intro_token"); }
  async function finish(newServer, newToken, exp) {
    server = newServer; token = newToken;
    await api("/reports?limit=1"); // the server accepts this token
    await chrome.storage.local.set({ server });
    await chrome.storage.session.set({ token, tokenExp: exp || 0 });
    $("token").value = "";
    await openForm();
  }
  // Manual token.
  async function connect(ev) {
    ev.preventDefault();
    const origin = L.serverOrigin($("server").value);
    const tok = $("token").value.trim();
    if (!origin) { say(t("need_https"), "err"); return; }
    if (!tok) { say(t("need_token"), "err"); return; }
    $("connect").disabled = true;
    try {
      // Must be the first await: the permission prompt needs the click that submitted the form.
      if (!(await chrome.permissions.request({ origins: [origin + "/*"] }))) { say(t("no_permission"), "err"); return; }
      await finish(origin, tok, 0);
    } catch (e) { token = ""; say(e.message, "err"); } finally { $("connect").disabled = false; }
  }

  // Company sign-in. `interactive: false` tries to renew silently (the IdP session may still be
  // valid) and fails quietly if it cannot.
  async function ssoLogin(interactive) {
    const S = window.PGSso;
    const origin = L.serverOrigin(cfg.server), issuer = L.serverOrigin(cfg.issuer);
    if (!origin) throw new Error(t("need_https"));
    if (!issuer) throw new Error(t("bad_idp"));
    const origins = [...new Set([origin, issuer])].map((o) => o + "/*");
    // First await on a click: the permission prompt needs the user gesture.
    const granted = interactive ? await chrome.permissions.request({ origins }) : await chrome.permissions.contains({ origins });
    if (!granted) throw new Error(t("no_permission_sso"));
    let doc;
    try { doc = await (await fetch(S.discoveryUrl(cfg.issuer), { redirect: "error", credentials: "omit", cache: "no-store", signal: AbortSignal.timeout(15000) })).json(); } catch (_) { throw new Error(t("idp_unreachable")); }
    const eps = S.checkDiscovery(doc, cfg.issuer);
    const { verifier, challenge } = await S.pkcePair();
    const state = S.random(16), nonce = S.random(16), redirectUri = chrome.identity.getRedirectURL();
    const url = S.buildAuthUrl({ endpoint: eps.authorization, clientId: cfg.clientId, redirectUri, scope: cfg.scope, state, nonce, challenge });
    let back;
    try { back = await chrome.identity.launchWebAuthFlow({ url, interactive }); } catch (_) { throw new Error(t("login_failed")); }
    if (!back) throw new Error(t("login_failed"));
    const code = S.parseRedirect(back, state);
    const got = await S.exchange({ tokenEndpoint: eps.token, clientId: cfg.clientId, redirectUri, code, verifier, nonce });
    await finish(origin, got.idToken, got.exp);
  }
  async function ssoClick() {
    $("sso-btn").disabled = true;
    try { await ssoLogin(true); } catch (e) { token = ""; say(e.message, "err"); } finally { $("sso-btn").disabled = false; }
  }
  // `keepDraft`: the server refused the token while a report was being written; what the person typed
  // is still there after they connect again.
  async function disconnect(keepDraft) {
    token = "";
    await chrome.storage.session.remove(["token", "tokenExp"].concat(keepDraft === true ? [] : ["draft"]));
    show("login");
  }

  // ---- form ---------------------------------------------------------------------------------
  const fillTypes = () => PGUI.fillTypes(L);
  const countMessages = () => PGUI.countMessages(L, t);
  // Profile details handed over from the quick check (company, domains, counts, joined month). They are
  // shown above the form and sent with the report, so the server scores what the person saw there.
  let carried = {};
  const CARRIED_LABEL = { claimedCompany: "carried_company", companyDomain: "carried_domain", senderEmail: "carried_email", followers: "carried_followers", following: "carried_following", posts: "carried_posts", joined: "carried_joined" };
  function showCarried() {
    const parts = Object.keys(CARRIED_LABEL).filter((k) => carried[k] !== undefined && carried[k] !== "").map((k) => t(CARRIED_LABEL[k]) + " " + carried[k]);
    $("carried-text").textContent = parts.length ? t("carried_note", parts.join(" · ")) : "";
    $("carried").hidden = !parts.length;
  }
  function values() {
    return Object.assign({}, carried, {
      handle: $("handle").value, profileUrl: $("profile_url").value, claimedTitle: $("claimed_title").value,
      requestTypes: [...$("types").querySelectorAll("input:checked")].map((c) => c.value),
      attachments: $("attachments").checked, channel: $("channel").value,
      messages: $("messages").value, summary: $("summary").value, actionTaken: $("action_taken").value,
      carried,
    });
  }
  function setValues(v) {
    carried = (v && v.carried) || {}; showCarried();
    $("handle").value = v.handle || ""; $("profile_url").value = v.profileUrl || ""; $("claimed_title").value = v.claimedTitle || "";
    for (const c of $("types").querySelectorAll("input")) c.checked = (v.requestTypes || []).includes(c.value);
    $("attachments").checked = !!v.attachments; $("channel").value = v.channel || "LINKEDIN";
    $("messages").value = v.messages || ""; $("summary").value = v.summary || ""; $("action_taken").value = v.actionTaken || "";
    countMessages();
  }
  // The popup closes whenever the page is clicked, so what was typed is kept for this browser
  // session (memory only) and dropped after the report is filed or on disconnect.
  async function saveDraft() { await chrome.storage.session.set({ draft: { at: page && page.profileUrl, v: values() } }); }

  async function readTab() {
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab || tab.id == null) return null;
      const [r] = await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: readLinkedInPage });
      return r && r.result;
    } catch (_) { return null; } // not a page the extension may read (chrome://, store, ...)
  }

  // Reading the page is an option the person turns on (once, after the notice), and it runs only
  // when they press the button. By default the form is filled by typing or pasting.
  function applyPage(raw) {
    page = L.prefill(raw);
    if (page.handle && !$("handle").value) $("handle").value = page.handle;
    if (page.profileUrl && !$("profile_url").value) $("profile_url").value = page.profileUrl;
    if (page.selection) {
      const cur = $("messages").value.trim();
      if (!cur.includes(page.selection.trim())) $("messages").value = (cur ? cur + "\n" : "") + page.selection.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).join("\n");
    }
    countMessages(); saveDraft();
  }
  async function readClick() {
    if (!cfg.screenReading) return;
    const { screenRead } = await chrome.storage.local.get("screenRead");
    if (!screenRead) { $("read-consent").hidden = false; return; }
    const raw = await readTab();
    if (!raw || !raw.onLinkedIn) { say(t("read_nothing"), "err"); return; }
    applyPage(raw);
    if (!page.profileUrl && !page.selection.trim()) say(t("read_nothing"), "err");
  }
  async function readOn() {
    await chrome.storage.local.set({ screenRead: true });
    $("read-consent").hidden = true;
    await readClick();
  }

  async function openForm() {
    show("report");
    page = L.prefill(null);
    $("hint").hidden = false; $("hint").textContent = t("hint_paste");
    $("who").hidden = true;
    $("read-consent").hidden = true; $("read-agree").checked = false; $("read-on").disabled = true;
    const { draft } = await chrome.storage.session.get("draft");
    setValues(draft ? draft.v : { channel: "LINKEDIN" });
    $("messages").focus();
  }

  // What is sent: the form with personal data hidden when the box is ticked (it is, by default).
  // Resident registration and card numbers are always hidden (no legitimate-interest basis covers
  // them); the box adds phone numbers and the name part of email addresses. The server hides the
  // first two again, for reports from other clients.
  function maskedValues() {
    const v = values();
    for (const k of ["messages", "summary", "actionTaken"]) v[k] = L.maskSensitive(v[k], !$("mask").checked).text;
    return v;
  }
  function showMask() {
    const n = ["messages", "summary", "action_taken"].reduce((a, id) => a + L.maskSensitive($(id).value, !$("mask").checked).count, 0);
    $("mask-count").textContent = n ? t("mask_found", n) : "";
  }
  async function submit(ev) {
    ev.preventDefault();
    let body;
    if (!$("confirm").checked) { say(t("confirm_needed"), "err"); return; }
    try { body = L.buildReport(maskedValues()); } catch (e) { say(e.message, "err"); return; }
    const btn = $("submit"); btn.disabled = true; btn.textContent = t("sending");
    try {
      const r = await api("/reports?wait_ms=" + WAIT_MS, { method: "POST", body: JSON.stringify(body) });
      await chrome.storage.session.remove("draft");
      renderDone(r);
    } catch (e) {
      say(e.message, "err");
      if (e.status === 401) { await saveDraft(); await disconnect(true); }
    } finally { btn.disabled = false; btn.textContent = t("submit"); }
  }

  function renderDone(r) {
    $("done-id").textContent = String(r.report_id || "").slice(0, 8);
    const a = r.assessment;
    $("result").hidden = !a; $("pending").hidden = !!a;
    if (a) {
      $("level").dataset.level = a.level; $("level").textContent = L.levelLabel(a.level);
      const sig = $("signals"); sig.textContent = "";
      for (const s of a.signals || []) sig.append(el("li", { text: s.label || s.rule }));
      const act = $("actions"); act.textContent = "";
      for (const t of a.recommended_actions || []) act.append(el("li", { text: String(t) }));
    }
    show("done");
  }

  // ---- language -------------------------------------------------------------------------------
  // Saved choice (language code only) > managed policy `language` > the browser's language.
  async function pickLang() {
    let managed = {}; try { managed = await chrome.storage.managed.get("language"); } catch (_) { /* no policy */ }
    const saved = (await chrome.storage.local.get("lang")).lang;
    I.setLang(I.norm(saved) || I.norm(managed.language) || I.norm(chrome.i18n.getUILanguage()) || "ko");
  }
  function applyLang() {
    document.documentElement.lang = I.lang();
    document.title = t("title");
    for (const n of document.querySelectorAll("[data-i18n]")) n.textContent = t(n.dataset.i18n);
    for (const n of document.querySelectorAll("[data-i18n-placeholder]")) n.setAttribute("placeholder", t(n.dataset.i18nPlaceholder));
    $("lang").textContent = t("switch_to");
    $("submit").textContent = t("submit");
    loginIntro(); fillTypes(); countMessages();
    if (page) $("hint").textContent = t("hint_paste");
    const lv = $("level"); if (lv.dataset.level) lv.textContent = L.levelLabel(lv.dataset.level);
  }
  async function switchLang() {
    const next = I.lang() === "ko" ? "en" : "ko";
    I.setLang(next); await chrome.storage.local.set({ lang: next }); applyLang();
  }

  // The offline check needs no server: it opens beside the page and scores pasted text on this device.
  let windowId = null;
  function openQuick() {
    // Called straight from the click (no await before it): the side panel needs the user gesture.
    if (!chrome.sidePanel || windowId == null) { say(t("qc_no_panel"), "err"); return; }
    chrome.sidePanel.open({ windowId }).then(() => window.close(), () => say(t("qc_no_panel"), "err"));
  }

  async function init() {
    try { windowId = (await chrome.windows.getCurrent()).id; } catch (_) { /* no side panel then */ }
    $("quick").addEventListener("click", openQuick);
    $("personal-quick").addEventListener("click", openQuick);
    await pickLang();
    $("lang").addEventListener("click", switchLang);
    fillTypes(); countMessages();
    $("login").addEventListener("submit", connect);
    $("sso-btn").addEventListener("click", ssoClick);
    $("report").addEventListener("submit", submit);
    $("read").addEventListener("click", readClick);
    $("read-agree").addEventListener("change", () => { $("read-on").disabled = !$("read-agree").checked; });
    $("read-on").addEventListener("click", readOn);
    $("report").addEventListener("reset", () => { setTimeout(() => { countMessages(); saveDraft(); }, 0); });
    $("report").addEventListener("input", () => { countMessages(); showMask(); saveDraft(); });
    $("mask").addEventListener("change", showMask);
    $("disconnect").addEventListener("click", disconnect);
    $("again").addEventListener("click", openForm);
    $("carried-drop").addEventListener("click", () => { carried = {}; showCarried(); saveDraft(); });
    await loadConfig(); applyLang();
    const { token: t, tokenExp } = await chrome.storage.session.get(["token", "tokenExp"]);
    const expired = tokenExp && tokenExp * 1000 < Date.now() + 30000;
    if (cfg.server && t && !expired) { server = L.serverOrigin(cfg.server) || ""; token = t; await openForm(); return; }
    if (cfg.sso && cfg.server && expired) { // the sign-in ran out: renew without a prompt if the IdP still knows the user
      try { await ssoLogin(false); return; } catch (_) { /* sign in again by hand */ }
    }
    // No organization server: the quick check is the whole extension for this person.
    $("personal").hidden = !!cfg.server;
    show("login");
  }
  init();
})();
