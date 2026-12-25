"use strict";
// Pure helpers of the report button: no DOM, no network, no `chrome.*`. Loaded by the popup as a
// plain script (global `PGLib`) and by `node --test` as a module.
(function (root) {
  const I = typeof module === "object" && module.exports ? require("./i18n.js") : root.PGI18N;
  const t = I.t;
  const MAX_MESSAGES = 200, MAX_URLS = 20, MAX_MESSAGE_CHARS = 10000;
  // The server takes a report body up to 2 MiB (MAX_REPORT_BODY_BYTES).
  const MAX_BODY_BYTES = 2 * 1024 * 1024;
  const OUTBOUND = /^\s*(나|me)\s*[:：]\s*/i;

  const TYPE_CODES = ["JOB_OFFER", "CODING_TEST", "FILE_INSTALL", "LINK_CLICK", "CHANNEL_MOVE", "INVESTMENT", "VIDEO_CALL_AVOID", "OTHER"];
  // [code, label] in the current language.
  const requestTypes = () => TYPE_CODES.map((c) => [c, t("ty_" + c)]);
  const levelLabel = (l) => (["LOW", "MEDIUM", "HIGH", "CRITICAL"].includes(l) ? t("lv_" + l) : String(l));

  // `https://www.linkedin.com/in/<slug>/` for a member profile link, else null.
  function linkedinProfile(raw) {
    let u;
    try { u = new URL(String(raw || "").trim()); } catch (_) { return null; }
    if (u.protocol !== "https:" && u.protocol !== "http:") return null;
    if (u.username || u.password) return null;
    const host = u.hostname.toLowerCase().replace(/\.$/, "");
    if (host !== "linkedin.com" && !host.endsWith(".linkedin.com")) return null;
    const segs = u.pathname.split("/").filter(Boolean);
    if (segs[0] !== "in" || !segs[1]) return null;
    let slug;
    try { slug = decodeURIComponent(segs[1]); } catch (_) { return null; }
    if (slug.length < 3 || slug.length > 100 || !/^[\p{L}\p{N}_-]+$/u.test(slug)) return null;
    return { slug, url: "https://www.linkedin.com/in/" + segs[1] + "/" };
  }

  // The server's origin, or null. https only; plain http just for this computer, because the
  // token travels in every request.
  function serverOrigin(raw) {
    let u;
    try { u = new URL(String(raw || "").trim()); } catch (_) { return null; }
    const local = ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
    if (u.protocol !== "https:" && !(u.protocol === "http:" && local)) return null;
    if (u.username || u.password) return null;
    return u.origin;
  }

  // One line per message; a line starting with "나:" is the reporter's own.
  function parseMessages(text) {
    return String(text || "").split(/\r?\n/).filter((l) => l.trim()).map((l) => {
      const out = OUTBOUND.test(l);
      return { direction: out ? "OUTBOUND" : "INBOUND", body: (out ? l.replace(OUTBOUND, "") : l).trim() };
    }).filter((m) => m.body);
  }

  // Optional profile facts the person typed: counts as whole numbers, domains without any "@name" part.
  function profileFields(f) {
    const num = (v) => { const s = String(v == null ? "" : v).replace(/[,\s]/g, ""); return /^\d{1,9}$/.test(s) ? Number(s) : undefined; };
    const dom = (v) => { const s = String(v || "").trim().toLowerCase().replace(/^[a-z][a-z0-9+.-]*:\/\//, "").split(/[\/?#\s]/)[0].replace(/^.*@/, "").replace(/^www\./, "").replace(/\.+$/, ""); return /^[a-z0-9.-]+\.[a-z0-9-]{2,}$/.test(s) ? s : undefined; };
    const out = {};
    const fo = num(f.followers), fg = num(f.following), po = num(f.posts);
    if (fo !== undefined) out.followers_count = fo;
    if (fg !== undefined) out.following_count = fg;
    if (po !== undefined) out.post_count = po;
    // "YYYY-MM" from the profile's "joined" line: the first of that month is the earliest it can be.
    if (/^\d{4}-(0[1-9]|1[0-2])$/.test(String(f.joined || ""))) out.account_created_at = f.joined + "-01T00:00:00Z";
    const sd = dom(f.senderEmail), cd = dom(f.companyDomain);
    if (sd) out.sender_email_domain = sd;
    if (cd) { out.claimed_company_domain = cd; out.claimed_company_domain_source = f.companyDomainVerified ? "VERIFIED" : "CONTACT"; }
    return out;
  }

  // Numbers and addresses found in profile text the person pasted ("팔로워 2,915명", "1,200 followers",
  // an email, a profile link). Nothing is read from the page; the panel shows what was found.
  // Text analysed on the device is cut to this many characters first: the patterns below scan it
  // on every keystroke, and a huge paste must not freeze the panel.
  const MAX_ANALYSED = 50000;
  function findProfileFacts(text) {
    const s = String(text || "").slice(0, MAX_ANALYSED);
    const n = (v) => { const x = String(v || "").replace(/[,\s]/g, ""); return /^\d{1,9}$/.test(x) ? Number(x) : undefined; };
    const pick = (res) => { for (const re of res) { const m = s.match(re); if (m) { const v = n(m[1] || m[2]); if (v !== undefined) return v; } } return undefined; };
    const out = {};
    const fo = pick([/팔로워\s{0,3}([\d,]{1,12})\s{0,3}명?/, /([\d,]{1,12})\s{0,3}(?:\+\s{0,3})?(?:followers?|팔로워)/i]);
    const fg = pick([/팔로잉\s{0,3}([\d,]{1,12})\s{0,3}명?/, /([\d,]{1,12})\s{0,3}following/i]);
    const po = pick([/게시물\s{0,3}([\d,]{1,12})\s{0,3}개?/, /([\d,]{1,12})\s{0,3}posts?\b/i]);
    if (fo !== undefined) out.followers = fo;
    if (fg !== undefined) out.following = fg;
    if (po !== undefined) out.posts = po;
    // LinkedIn's "About this profile" says when the account joined ("가입: 2021년 3월", "Joined March 2021").
    const months = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
    let jy, jm;
    const jk = s.match(/가입[^\d\n]{0,8}(\d{4})\s*년\s*(\d{1,2})\s*월/);
    const je = s.match(/joined[^\w\n]{0,4}([a-z]{3,9})\.?\s+(\d{4})/i);
    if (jk) { jy = Number(jk[1]); jm = Number(jk[2]); } else if (je) { jy = Number(je[2]); jm = months.indexOf(je[1].slice(0, 3).toLowerCase()) + 1; }
    if (jy >= 2003 && jy <= 2100 && jm >= 1 && jm <= 12) out.joined = jy + "-" + String(jm).padStart(2, "0");
    const em = s.match(/[A-Za-z0-9._%+-]{1,64}@([A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,24})/);
    if (em) out.senderEmail = em[1].toLowerCase();
    const link = s.match(/https?:\/\/[^\s)]{0,200}linkedin\.com\/in\/[^\s)]{1,200}/i);
    const prof = link && linkedinProfile(link[0]);
    if (prof) out.handle = prof.slug;
    return out;
  }

  // Request types (and the channel the contact moved to) that the wording of pasted messages points
  // to. Only a suggestion: the person ticks the boxes. Plain keyword matching, runs on the device.
  function suggestTypes(text) {
    const s = String(text || "").slice(0, MAX_ANALYSED);
    const has = (re) => re.test(s);
    const types = [];
    if (has(/채용|이직|포지션|리크루터|헤드헌|면접|스카우트|recruit|job offer|hiring|position|opportunity|interview/i)) types.push("JOB_OFFER");
    if (has(/코딩\s*테스트|과제|사전\s*과제|coding (test|challenge)|take[- ]home|assignment/i)) types.push("CODING_TEST");
    if (has(/git\s+clone|npm\s+(i|install)|pip\s+install|저장소|레포|repository|\brepo\b|다운로드|설치|실행해|\.exe\b|\.zip\b|\.msi\b|download|install|run (it|the)/i)) types.push("FILE_INSTALL");
    if (has(/https?:\/\/|www\.\S+\.\S+/i)) types.push("LINK_CLICK");
    if (has(/텔레그램|카카오톡|카톡|왓츠앱|디스코드|위챗|시그널|메신저|telegram|whatsapp|discord|wechat|signal\b|kakao/i)) types.push("CHANNEL_MOVE");
    if (has(/투자|코인|가상\s*자산|비트코인|crypto|bitcoin|usdt|invest/i)) types.push("INVESTMENT");
    if (has(/카메라\s*(꺼|끄|없)|화상\s*(없|말고|대신)|음성만|no camera|audio only|without video/i)) types.push("VIDEO_CALL_AVOID");
    const ch = [[/텔레그램|telegram/i, "TELEGRAM"], [/카카오톡|카톡|kakao/i, "KAKAO"], [/디스코드|discord/i, "DISCORD"]].find(([re]) => re.test(s));
    return { types, channel: ch ? ch[1] : "" };
  }

  // Profile facts to carry from the quick check into the report form, merged the way the check used
  // them (typed values win over what was found in the pasted profile text).
  function carryFields(f) {
    const m = Object.assign({}, findProfileFacts(f.profileText), stripEmpty(f));
    const out = {};
    for (const k of ["claimedCompany", "companyDomain", "senderEmail", "followers", "following", "posts", "joined"]) if (m[k] !== undefined && m[k] !== "") out[k] = m[k];
    if (out.companyDomain) out.companyDomainVerified = !!m.companyDomainVerified;
    // Only the domain is used, so only the domain is kept and shown (not the person's address).
    if (out.senderEmail) out.senderEmail = String(out.senderEmail).trim().replace(/^.*@/, "");
    return out;
  }

  // Hides personal data that detection does not need before a report leaves the device: resident
  // registration numbers (also those of registered foreigners, 7th digit 5-8), phone numbers, payment card numbers (Luhn-checked), and the part of an email
  // address before the "@" (the domain stays: look-alike and mismatch rules use it). Links, domains and
  // wording stay. Returns the new text and how many things were hidden. Input is cut like the rest.
  const luhn = (digits) => {
    let sum = 0, alt = false;
    for (let i = digits.length - 1; i >= 0; i--) { let d = digits.charCodeAt(i) - 48; if (alt) { d *= 2; if (d > 9) d -= 9; } sum += d; alt = !alt; }
    return sum % 10 === 0;
  };
  const CARD_PREFIX = [19, 18, 17, 16, 15, 14, 13].map((k) => new RegExp("^(?:\\d[ -]?){" + (k - 1) + "}\\d"));
  // `idsOnly`: just the identifiers that are always hidden (resident registration and card numbers).
  function maskSensitive(text, idsOnly) {
    let n = 0;
    const hide = (label) => { n++; return label; };
    let s = String(text || "");
    if (!idsOnly) s = s.replace(/(?<![\w.-])[A-Za-z0-9._%+-]{1,64}@([A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,24})/g, (m, d) => hide("***@" + d));
    s = s.replace(/(?<!\d)(?:\d{6}[-\s]?[1-4]|\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])[-\s]?[5-8])\d{6}(?!\d)/g, () => hide(t("mask_rrn")));
    // The match may run into the next number ("…1111 010-1234"): try its 19..13-digit prefixes.
    s = s.replace(/(?<![\d-])(?:\d[ -]?){13,19}(?!\d)/g, (m) => {
      for (const re of CARD_PREFIX) {
        const p = m.match(re);
        if (p && !/^\d/.test(m.slice(p[0].length)) && luhn(p[0].replace(/\D/g, ""))) return hide(t("mask_card")) + m.slice(p[0].length);
      }
      return m;
    });
    if (!idsOnly) s = s.replace(/(?<![\w])(?:\+82[-.\s]?(?:0?1\d|\d{1,2})|0\d{1,2})[-.\s]?\d{3,4}[-.\s]?\d{4}(?!\d)/g, () => hide(t("mask_phone")));
    return { text: s, count: n };
  }

  // The request body of `POST /reports`, or throws an Error with a sentence for the reporter.
  function buildReport(f) {
    const handle = String(f.handle || "").trim();
    const summary = String(f.summary || "").trim();
    if (!handle) throw new Error(t("need_handle"));
    if (!summary) throw new Error(t("need_summary"));
    const profileUrl = String(f.profileUrl || "").trim();
    if (profileUrl && !/^https?:\/\//i.test(profileUrl)) throw new Error(t("bad_profile_url"));
    const messages = parseMessages(f.messages);
    if (messages.length > MAX_MESSAGES) throw new Error(t("too_many_messages", MAX_MESSAGES));
    if (messages.some((m) => m.body.length > MAX_MESSAGE_CHARS)) throw new Error(t("message_too_long"));
    const urls = String(f.urls || "").split(/\s+/).map((u) => u.trim()).filter(Boolean);
    if (urls.length > MAX_URLS) throw new Error(t("too_many_links", MAX_URLS));
    if (urls.some((u) => !/^https?:\/\//i.test(u))) throw new Error(t("bad_link"));
    const opt = (v) => { const s = String(v || "").trim(); return s || null; };
    const body = {
      platform: "LINKEDIN",
      handle,
      profile_url: opt(profileUrl),
      channel: f.channel || "LINKEDIN",
      summary,
      request_types: (f.requestTypes || []).filter((x) => TYPE_CODES.includes(x)),
      attachments_received: !!f.attachments,
      action_taken: opt(f.actionTaken),
      urls,
      snapshot: Object.assign({ claimed_title: opt(f.claimedTitle), claimed_company: opt(f.claimedCompany) }, profileFields(f)),
      messages,
    };
    if (new TextEncoder().encode(JSON.stringify(body)).length > MAX_BODY_BYTES) throw new Error(t("too_long"));
    return body;
  }

  const stripEmpty = (o) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== "" && v != null));
  // The body the offline check scores on this device: a report body without who or what happened
  // (nothing is filed). Throws when there is nothing to score.
  function buildCheck(f) {
    f = Object.assign({}, findProfileFacts(f.profileText), stripEmpty(f));
    const has = String(f.messages || "").trim() || String(f.claimedTitle || "").trim() || String(f.claimedCompany || "").trim()
      || String(f.handle || "").trim() || Object.keys(profileFields(f)).length
      || (f.requestTypes || []).length || f.attachments || (f.channel && f.channel !== "LINKEDIN");
    if (!has) throw new Error(t("qc_empty"));
    return buildReport(Object.assign({}, f, { handle: String(f.handle || "").trim().replace(/^@/, "") || "quick-check", summary: "quick check", profileUrl: "", actionTaken: "" }));
  }
  // The person's own indicator list, one entry per line: `@name` is an account, anything else a
  // domain (a pasted link is cut down to its host). Kept on this device only.
  function parseIocs(text) {
    const domains = new Set(), handles = new Set();
    for (const raw of String(text || "").split(/\r?\n/)) {
      // Threat lists write `evil[.]example` so that nobody clicks it.
      const line = raw.trim().toLowerCase().replace(/\[(\.|dot)\]|\((\.|dot)\)/g, ".");
      if (!line || line.startsWith("#")) continue;
      if (line.startsWith("@")) { const h = line.slice(1).trim(); if (h && h.length <= 300) handles.add(h); continue; }
      let host = line.replace(/^[a-z][a-z0-9+.-]*:\/\//, "").split(/[\/?#\s]/)[0].replace(/\.+$/, "");
      if (/^[a-z0-9.-]+\.[a-z0-9-]{2,}$/.test(host) || /^xn--/.test(host)) domains.add(host);
    }
    return { domains: [...domains].slice(0, 5000), handles: [...handles].slice(0, 5000) };
  }
  // From HIGH up the side panel tells the user to stop before trusting the contact.
  const mustStop = (level) => level === "HIGH" || level === "CRITICAL";
  // Text alone seldom reaches HIGH (the strongest text rule is worth 20 of 100), so a lure shaped like
  // "move to another app, then run something" can still read LOW. Show a notice for it anyway.
  const SEQUENCE_RULES = ["SEQ_GROOMING_TO_PAYLOAD", "SEQ_DIRECT_PAYLOAD"];
  const chainSeen = (a) => !mustStop(a.level) && (a.signals || []).some((s) => SEQUENCE_RULES.includes(s.rule));

  // Server messages (English) a reporter can act on, in the popup's language.
  function explain(status, body) {
    const m = (body && body.error && body.error.message) || "";
    if (status === 401) return t("e401");
    if (status === 403) return t("e403");
    if (status === 413) return t("too_long");
    if (status === 429) return t("e429");
    if (/profile_url/.test(m)) return t("bad_profile_url");
    if (/handle/.test(m)) return t("e_handle");
    if (/summary/.test(m)) return t("e_summary");
    if (/url/.test(m)) return t("e_url");
    if (/messages|body/.test(m)) return t("e_messages");
    return m ? t("e_other_msg", m) : t("e_other", status);
  }

  // What the page reader returns (see `readLinkedInPage` in popup.js), made ready for the form.
  function prefill(page) {
    const p = (page && linkedinProfile(page.url)) || null;
    return {
      onLinkedIn: !!(page && page.onLinkedIn),
      handle: p ? p.slug : "",
      profileUrl: p ? p.url : "",
      selection: (page && page.selection) || "",
    };
  }

  // Where the popup gets its settings: the organization's policy (`storage.managed`) wins over
  // what the user typed. SSO is offered only when the policy names both the issuer and the client.
  function resolveConfig(managed, saved) {
    const m = managed || {}, s = saved || {};
    const str = (v) => (typeof v === "string" ? v.trim() : "");
    const oidc = !!(str(m.oidcIssuer) && str(m.oidcClientId));
    return {
      server: str(m.serverUrl) || str(s.server),
      serverLocked: !!str(m.serverUrl),
      sso: oidc,
      issuer: oidc ? str(m.oidcIssuer) : "",
      clientId: oidc ? str(m.oidcClientId) : "",
      scope: str(m.oidcScope) || "openid",
      // With SSO the token box stays hidden unless the policy allows it.
      manualToken: oidc ? m.allowManualToken === true : true,
      // The organization decides whether people may turn on screen reading at all.
      screenReading: m.allowScreenReading !== false,
    };
  }

  const api = { maskSensitive, findProfileFacts, suggestTypes, carryFields, profileFields, resolveConfig, linkedinProfile, serverOrigin, parseMessages, buildReport, buildCheck, parseIocs, mustStop, chainSeen, explain, prefill, requestTypes, levelLabel, MAX_MESSAGES };
  if (typeof module === "object" && module.exports) module.exports = api; else root.PGLib = api;
})(typeof self !== "undefined" ? self : this);
