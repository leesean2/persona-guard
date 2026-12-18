"use strict";
// Popup of the report button. DOM is built with textContent only (an attacker controls the
// profile text and the messages). The page is read once, when the popup opens; nothing is sent to
// the server before "신고하기".
(function () {
  const L = window.PGLib;
  const $ = (id) => document.getElementById(id);
  const WAIT_MS = 8000; // the server waits at most 10 s for the evaluation
  let server = "", token = "", page = null, msgTimer = null;
  let cfg = L.resolveConfig(null, null);

  function el(tag, props, ...kids) {
    const n = document.createElement(tag);
    if (props) for (const [k, v] of Object.entries(props)) { if (k === "text") n.textContent = v; else n.setAttribute(k, v); }
    for (const k of kids) if (k != null) n.append(k);
    return n;
  }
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
        { headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" } }, opts));
    } catch (_) { throw new Error("서버에 연결하지 못했습니다. 주소와 네트워크(VPN)를 확인하세요."); }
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
    box.open = !cfg.sso; box.classList.toggle("only", !cfg.sso);
    $("login-intro").textContent = cfg.sso
      ? "회사 계정으로 로그인하면 됩니다. 로그인 정보는 브라우저를 닫으면 사라집니다."
      : "처음 한 번만 연결하면 됩니다. 토큰은 브라우저를 닫으면 사라집니다.";
  }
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
    const t = $("token").value.trim();
    if (!origin) { say("서버 주소는 https://로 시작해야 합니다.", "err"); return; }
    if (!t) { say("토큰을 입력하세요.", "err"); return; }
    $("connect").disabled = true;
    try {
      // Must be the first await: the permission prompt needs the click that submitted the form.
      if (!(await chrome.permissions.request({ origins: [origin + "/*"] }))) { say("서버에 접속할 권한이 허용되지 않았습니다.", "err"); return; }
      await finish(origin, t, 0);
    } catch (e) { token = ""; say(e.message, "err"); } finally { $("connect").disabled = false; }
  }

  // Company sign-in. `interactive: false` tries to renew silently (the IdP session may still be
  // valid) and fails quietly if it cannot.
  async function ssoLogin(interactive) {
    const S = window.PGSso;
    const origin = L.serverOrigin(cfg.server), issuer = L.serverOrigin(cfg.issuer);
    if (!origin) throw new Error("서버 주소는 https://로 시작해야 합니다.");
    if (!issuer) throw new Error("회사 로그인 서버(IdP) 주소가 올바르지 않습니다. 관리자에게 문의하세요.");
    const origins = [...new Set([origin, issuer])].map((o) => o + "/*");
    // First await on a click: the permission prompt needs the user gesture.
    const granted = interactive ? await chrome.permissions.request({ origins }) : await chrome.permissions.contains({ origins });
    if (!granted) throw new Error("서버와 로그인 서버에 접속할 권한이 허용되지 않았습니다.");
    let doc;
    try { doc = await (await fetch(S.discoveryUrl(cfg.issuer))).json(); } catch (_) { throw new Error("로그인 서버(IdP)에 연결하지 못했습니다."); }
    const eps = S.checkDiscovery(doc, cfg.issuer);
    const { verifier, challenge } = await S.pkcePair();
    const state = S.random(16), nonce = S.random(16), redirectUri = chrome.identity.getRedirectURL();
    const url = S.buildAuthUrl({ endpoint: eps.authorization, clientId: cfg.clientId, redirectUri, scope: cfg.scope, state, nonce, challenge });
    let back;
    try { back = await chrome.identity.launchWebAuthFlow({ url, interactive }); } catch (_) { throw new Error("로그인을 완료하지 못했습니다."); }
    if (!back) throw new Error("로그인을 완료하지 못했습니다.");
    const code = S.parseRedirect(back, state);
    const t = await S.exchange({ tokenEndpoint: eps.token, clientId: cfg.clientId, redirectUri, code, verifier, nonce });
    await finish(origin, t.idToken, t.exp);
  }
  async function ssoClick() {
    $("sso-btn").disabled = true;
    try { await ssoLogin(true); } catch (e) { token = ""; say(e.message, "err"); } finally { $("sso-btn").disabled = false; }
  }
  async function disconnect() {
    token = "";
    await chrome.storage.session.remove(["token", "tokenExp", "draft"]);
    show("login");
  }

  // ---- form ---------------------------------------------------------------------------------
  function fillTypes() {
    for (const [v, t] of L.REQUEST_TYPES) {
      $("types").append(el("label", { class: "check" }, el("input", { type: "checkbox", value: v }), " " + t));
    }
  }
  function countMessages() { $("msg-count").textContent = "메시지 " + L.parseMessages($("messages").value).length + "개 (최대 " + L.MAX_MESSAGES + "개)"; }
  function values() {
    return {
      handle: $("handle").value, profileUrl: $("profile_url").value, claimedTitle: $("claimed_title").value,
      requestTypes: [...$("types").querySelectorAll("input:checked")].map((c) => c.value),
      attachments: $("attachments").checked, channel: $("channel").value,
      messages: $("messages").value, summary: $("summary").value, actionTaken: $("action_taken").value,
    };
  }
  function setValues(v) {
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

  async function openForm() {
    show("report");
    const raw = await readTab();
    page = L.prefill(raw);
    const hint = $("hint"), who = $("who");
    hint.hidden = page.onLinkedIn && !!page.selection;
    hint.textContent = !page.onLinkedIn
      ? "LinkedIn 탭에서 이 아이콘을 누르면 프로필 정보가 채워집니다. 직접 적어도 됩니다."
      : "대화에서 신고할 부분을 드래그해 선택한 뒤 아이콘을 누르면 '받은 메시지'에 들어갑니다.";
    who.hidden = !page.name; who.textContent = page.name ? page.name + (page.headline ? " · " + page.headline : "") : "";
    const { draft } = await chrome.storage.session.get("draft");
    const same = draft && draft.at === page.profileUrl;
    setValues(same ? draft.v : { handle: page.handle, profileUrl: page.profileUrl, claimedTitle: page.headline, channel: "LINKEDIN" });
    if (page.selection) {
      const cur = $("messages").value.trim();
      if (!cur.includes(page.selection.trim())) $("messages").value = (cur ? cur + "\n" : "") + page.selection.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).join("\n");
      countMessages();
    }
    $("summary").focus();
  }

  async function submit(ev) {
    ev.preventDefault();
    let body;
    try { body = L.buildReport(values()); } catch (e) { say(e.message, "err"); return; }
    const btn = $("submit"); btn.disabled = true; btn.textContent = "접수 중…";
    try {
      const r = await api("/reports?wait_ms=" + WAIT_MS, { method: "POST", body: JSON.stringify(body) });
      await chrome.storage.session.remove("draft");
      renderDone(r);
    } catch (e) {
      say(e.message, "err");
      if (e.status === 401) await disconnect();
    } finally { btn.disabled = false; btn.textContent = "신고하기"; }
  }

  function renderDone(r) {
    $("done-id").textContent = String(r.report_id || "").slice(0, 8);
    const a = r.assessment;
    $("result").hidden = !a; $("pending").hidden = !!a;
    if (a) {
      $("level").textContent = L.LEVELS[a.level] || a.level;
      const sig = $("signals"); sig.textContent = "";
      for (const s of a.signals || []) sig.append(el("li", { text: s.label || s.rule }));
      const act = $("actions"); act.textContent = "";
      for (const t of a.recommended_actions || []) act.append(el("li", { text: String(t) }));
    }
    show("done");
  }

  async function init() {
    fillTypes(); countMessages();
    $("login").addEventListener("submit", connect);
    $("sso-btn").addEventListener("click", ssoClick);
    $("report").addEventListener("submit", submit);
    $("report").addEventListener("reset", () => { setTimeout(() => { countMessages(); saveDraft(); }, 0); });
    $("report").addEventListener("input", () => { countMessages(); saveDraft(); });
    $("disconnect").addEventListener("click", disconnect);
    $("again").addEventListener("click", openForm);
    await loadConfig();
    const { token: t, tokenExp } = await chrome.storage.session.get(["token", "tokenExp"]);
    const expired = tokenExp && tokenExp * 1000 < Date.now() + 30000;
    if (cfg.server && t && !expired) { server = L.serverOrigin(cfg.server) || ""; token = t; await openForm(); return; }
    if (cfg.sso && cfg.server && expired) { // the sign-in ran out: renew without a prompt if the IdP still knows the user
      try { await ssoLogin(false); return; } catch (_) { /* sign in again by hand */ }
    }
    show("login");
  }
  init();
})();
