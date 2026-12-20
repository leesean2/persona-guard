"use strict";
// Offline check (side panel): scores pasted text on this device with the bundled rule engine.
// No network, no storage of what was typed, no reading of the LinkedIn page. DOM is built with
// textContent only (the pasted text is the attacker's).
(function () {
  const L = window.PGLib, I = window.PGI18N, t = I.t;
  const $ = (id) => document.getElementById(id);
  let engine = null, last = null, checks = {};

  function el(tag, props, ...kids) {
    const n = document.createElement(tag);
    if (props) for (const [k, v] of Object.entries(props)) { if (k === "text") n.textContent = v; else n.setAttribute(k, v); }
    for (const k of kids) if (k != null) n.append(k);
    return n;
  }
  function say(text) { const m = $("msg"); m.textContent = text; m.className = "msg err"; m.hidden = false; }
  function fillTypes() {
    const keep = new Set([...$("types").querySelectorAll("input:checked")].map((c) => c.value));
    $("types").textContent = "";
    for (const [v, label] of L.requestTypes()) {
      const box = el("input", { type: "checkbox", value: v }); box.checked = keep.has(v);
      $("types").append(el("label", { class: "check" }, box, " " + label));
    }
  }
  function countMessages() { $("msg-count").textContent = t("msg_count", L.parseMessages($("messages").value).length, L.MAX_MESSAGES); }
  // The wording of the pasted messages may point to request types: offered, never ticked by itself.
  let suggested = { types: [], channel: "" };
  function showSuggest() {
    suggested = L.suggestTypes($("messages").value);
    const ticked = new Set([...$("types").querySelectorAll("input:checked")].map((c) => c.value));
    const fresh = suggested.types.filter((c) => !ticked.has(c));
    const label = Object.fromEntries(L.requestTypes());
    $("suggest-text").textContent = fresh.length ? t("qc_suggest", fresh.map((c) => label[c]).join(", ")) : "";
    $("suggest").hidden = !fresh.length;
  }
  function applySuggest() {
    for (const c of $("types").querySelectorAll("input")) if (suggested.types.includes(c.value)) c.checked = true;
    if (suggested.channel && $("channel").value === "LINKEDIN") $("channel").value = suggested.channel;
    showSuggest();
  }

  // The person's own indicator list lives on this device only.
  async function loadIocs() {
    const { iocs } = await chrome.storage.local.get("iocs");
    return iocs && Array.isArray(iocs.domains) ? iocs : { domains: [], handles: [] };
  }
  function iocText(iocs) { return [...iocs.domains, ...iocs.handles.map((h) => "@" + h)].join("\n"); }
  async function saveIocs() {
    const iocs = L.parseIocs($("ioc-text").value);
    await chrome.storage.local.set({ iocs });
    $("ioc-text").value = iocText(iocs);
    $("ioc-status").textContent = t("qc_ioc_saved", iocs.domains.length + iocs.handles.length);
  }
  const extras = async () => ({ iocs: await loadIocs(), domain_checks: checks });

  async function run(ev) {
    ev.preventDefault();
    $("msg").hidden = true;
    let body;
    try {
      body = L.buildCheck({
        messages: $("messages").value, claimedTitle: $("claimed_title").value, claimedCompany: $("claimed_company").value,
        requestTypes: [...$("types").querySelectorAll("input:checked")].map((c) => c.value),
        attachments: $("attachments").checked, channel: $("channel").value,
        handle: $("handle").value, companyDomain: $("company_domain").value, companyDomainVerified: $("company_domain_verified").checked,
        senderEmail: $("sender_email").value, profileText: $("profile_text").value,
      });
    } catch (e) { say(e.message); return; }
    try {
      if (!engine) engine = await PGEngine.create(await (await fetch(chrome.runtime.getURL("engine.wasm"))).arrayBuffer());
      last = { body, a: engine.evaluate(body, I.lang(), undefined, await extras()) };
    } catch (e) { say(t("qc_failed", e.message)); return; }
    render(last.a);
  }
  // What was found in the pasted profile text, shown so the person can see it was used.
  function showFound() {
    const f = L.findProfileFacts($("profile_text").value), parts = [];
    if (f.followers !== undefined) parts.push(t("qc_followers") + " " + f.followers);
    if (f.following !== undefined) parts.push(t("qc_following") + " " + f.following);
    if (f.posts !== undefined) parts.push(t("qc_posts") + " " + f.posts);
    if (f.joined) parts.push(t("qc_joined") + " " + f.joined);
    if (f.senderEmail) parts.push(t("qc_sender_email_short") + " " + f.senderEmail);
    if (f.handle) parts.push(t("qc_handle_short") + " " + f.handle);
    $("found").textContent = $("profile_text").value.trim() ? (parts.length ? t("qc_found", parts.join(" · ")) : t("qc_found_none")) : "";
  }
  // Pass what was entered on to the report form (kept in memory for this browser session only). Nothing is
  // sent: the person decides, writes what happened and presses Report there.
  async function handoff() {
    if (!last) return;
    const b = last.body, f = L.findProfileFacts($("profile_text").value);
    const handle = $("handle").value.trim().replace(/^@/, "") || f.handle || "";
    const carried = L.carryFields({
      profileText: $("profile_text").value, companyDomain: $("company_domain").value, companyDomainVerified: $("company_domain_verified").checked,
      senderEmail: $("sender_email").value, claimedCompany: $("claimed_company").value,
    });
    const v = {
      // A profile address only for a handle LinkedIn could have (no spaces, slashes, ? or #).
      handle, profileUrl: ((L.linkedinProfile("https://www.linkedin.com/in/" + encodeURIComponent(handle) + "/") || {}).url) || "", claimedTitle: $("claimed_title").value,
      requestTypes: b.request_types, attachments: b.attachments_received, channel: b.channel,
      messages: $("messages").value, summary: "", actionTaken: "", carried,
    };
    await chrome.storage.session.set({ draft: { at: v.profileUrl || null, v } });
    let opened = false;
    try { if (chrome.action && chrome.action.openPopup) { await chrome.action.openPopup(); opened = true; } } catch (_) { /* needs a recent Chrome and a click */ }
    $("handoff-note").textContent = opened ? t("qc_handoff_opened") : t("qc_handoff_manual");
  }
  function render(a) {
    $("level").dataset.level = a.level; $("level").textContent = L.levelLabel(a.level);
    $("score").textContent = "(" + Math.round(a.score) + "/100)";
    $("stop").hidden = !L.mustStop(a.level);
    const sig = $("signals"); sig.textContent = "";
    for (const s of a.signals || []) sig.append(el("li", { text: s.explanation || s.rule }));
    const act = $("actions"); act.textContent = "";
    for (const x of a.recommended_actions || []) act.append(el("li", { text: String(x) }));
    $("rdap-row").hidden = !(a.lookup_domains && a.lookup_domains.length);
    $("rdap").hidden = !!a.lookup_domains && a.lookup_domains.every((d) => checks[d]);
    $("result").hidden = false;
  }
  // One line per looked-up domain, so the person sees the lookup happened even when it adds no signal.
  function rdapLine(c) {
    if (!c || c.status === "UNKNOWN") return t("qc_rdap_r_unknown");
    if (c.status === "NOT_FOUND") return t("qc_rdap_r_nf");
    if (!c.registered_at) return t("qc_rdap_r_nodate");
    const days = Math.max(0, Math.floor((Date.now() - new Date(c.registered_at).getTime()) / 86400000));
    return t("qc_rdap_r_date", c.registered_at.slice(0, 10), days);
  }
  // Optional: ask the domains' registries when they were registered. Only domain names go out.
  async function rdap() {
    if (!last) return;
    const btn = $("rdap"); btn.disabled = true;
    try {
      Object.assign(checks, await PGRdap.lookup(last.a.lookup_domains));
      render(last.a = engine.evaluate(last.body, I.lang(), undefined, await extras()));
      const out = $("rdap-result"); out.textContent = "";
      for (const d of last.a.lookup_domains) out.append(el("li", { text: d + ": " + rdapLine(checks[d]) }));
      const unknown = last.a.lookup_domains.filter((d) => !checks[d] || checks[d].status === "UNKNOWN");
      if (unknown.length) say(t("qc_rdap_unknown", unknown.join(", ")));
    } catch (e) { say(t("qc_failed", e.message)); } finally { btn.disabled = false; }
  }

  async function pickLang() {
    let managed = {}; try { managed = await chrome.storage.managed.get("language"); } catch (_) { /* no policy */ }
    const saved = (await chrome.storage.local.get("lang")).lang;
    I.setLang(I.norm(saved) || I.norm(managed.language) || I.norm(chrome.i18n.getUILanguage()) || "ko");
  }
  function applyLang() {
    document.documentElement.lang = I.lang();
    document.title = t("qc_title");
    for (const n of document.querySelectorAll("[data-i18n]")) n.textContent = t(n.dataset.i18n);
    for (const n of document.querySelectorAll("[data-i18n-placeholder]")) n.setAttribute("placeholder", t(n.dataset.i18nPlaceholder));
    $("lang").textContent = t("switch_to");
    fillTypes(); countMessages(); showSuggest();
    // Explanations come from the engine in one language: score again in the new one.
    if (last && engine) extras().then((x) => render(last.a = engine.evaluate(last.body, I.lang(), undefined, x)));
  }
  async function switchLang() {
    I.setLang(I.lang() === "ko" ? "en" : "ko"); await chrome.storage.local.set({ lang: I.lang() }); applyLang();
  }

  async function init() {
    await pickLang();
    $("lang").addEventListener("click", switchLang);
    $("check").addEventListener("submit", run);
    $("rdap").addEventListener("click", rdap);
    $("handoff").addEventListener("click", handoff);
    $("profile_text").addEventListener("input", showFound);
    $("suggest-apply").addEventListener("click", applySuggest);
    $("check").addEventListener("input", showSuggest);
    $("ioc-save").addEventListener("click", saveIocs);
    $("ioc-text").value = iocText(await loadIocs());
    $("check").addEventListener("input", countMessages);
    $("check").addEventListener("reset", () => { setTimeout(() => { countMessages(); showFound(); showSuggest(); }, 0); $("result").hidden = true; last = null; checks = {}; $("rdap-result").textContent = ""; });
    applyLang();
  }
  init();
})();
