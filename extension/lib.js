"use strict";
// Pure helpers of the report button: no DOM, no network, no `chrome.*`. Loaded by the popup as a
// plain script (global `PGLib`) and by `node --test` as a module.
(function (root) {
  const MAX_MESSAGES = 200, MAX_URLS = 20, MAX_MESSAGE_CHARS = 10000;
  // The server takes a report body up to 2 MiB (MAX_REPORT_BODY_BYTES).
  const MAX_BODY_BYTES = 2 * 1024 * 1024;
  const OUTBOUND = /^\s*(나|me)\s*[:：]\s*/i;
  const TOO_LONG = "대화가 너무 깁니다. 신고 한 건은 약 2MB까지 보낼 수 있습니다. 중요한 부분만 남겨 주세요.";

  const REQUEST_TYPES = [
    ["JOB_OFFER", "채용·이직 제안"],
    ["CODING_TEST", "코딩 테스트·과제"],
    ["FILE_INSTALL", "파일·프로그램 설치나 실행"],
    ["LINK_CLICK", "링크 클릭"],
    ["CHANNEL_MOVE", "다른 메신저로 옮기자고 함"],
    ["INVESTMENT", "투자·코인 권유"],
    ["VIDEO_CALL_AVOID", "화상 통화를 피함"],
    ["OTHER", "기타"],
  ];
  const LEVELS = { LOW: "낮음", MEDIUM: "보통", HIGH: "높음", CRITICAL: "매우 높음" };

  // `https://www.linkedin.com/in/<slug>/` for a member profile link, else null. Same shape the
  // server accepts for a profile lookup (src/enrich.rs).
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

  // The request body of `POST /reports`, or throws an Error with a sentence for the reporter.
  function buildReport(f) {
    const handle = String(f.handle || "").trim(), summary = String(f.summary || "").trim();
    if (!handle) throw new Error("상대 계정을 적어 주세요.");
    if (!summary) throw new Error("어떤 일이 있었는지 적어 주세요.");
    const profileUrl = String(f.profileUrl || "").trim();
    if (profileUrl && !/^https?:\/\//i.test(profileUrl)) throw new Error("프로필 주소는 http:// 또는 https://로 시작해야 합니다.");
    const messages = parseMessages(f.messages);
    if (messages.length > MAX_MESSAGES) throw new Error("메시지는 " + MAX_MESSAGES + "개까지 보낼 수 있습니다. 중요한 부분만 남겨 주세요.");
    if (messages.some((m) => m.body.length > MAX_MESSAGE_CHARS)) throw new Error("메시지 한 줄은 1만 자까지입니다.");
    const urls = String(f.urls || "").split(/\s+/).map((u) => u.trim()).filter(Boolean);
    if (urls.length > MAX_URLS) throw new Error("링크는 " + MAX_URLS + "개까지입니다.");
    if (urls.some((u) => !/^https?:\/\//i.test(u))) throw new Error("링크는 http:// 또는 https://로 시작해야 합니다.");
    const opt = (v) => { const s = String(v || "").trim(); return s || null; };
    const body = {
      platform: "LINKEDIN",
      handle,
      profile_url: opt(profileUrl),
      channel: f.channel || "LINKEDIN",
      summary,
      request_types: (f.requestTypes || []).filter((t) => REQUEST_TYPES.some(([v]) => v === t)),
      attachments_received: !!f.attachments,
      action_taken: opt(f.actionTaken),
      urls,
      snapshot: { claimed_title: opt(f.claimedTitle), claimed_company: opt(f.claimedCompany) },
      messages,
    };
    if (new TextEncoder().encode(JSON.stringify(body)).length > MAX_BODY_BYTES) throw new Error(TOO_LONG);
    return body;
  }

  // Server messages (English) a reporter can act on, in Korean.
  function explain(status, body) {
    const m = (body && body.error && body.error.message) || "";
    if (status === 401) return "토큰이 잘못되었거나 만료되었습니다. 다시 연결하세요.";
    if (status === 403) return "이 토큰으로는 신고할 수 없습니다.";
    if (status === 413) return TOO_LONG;
    if (status === 429) return "1시간에 접수할 수 있는 신고 수를 넘었습니다. 잠시 뒤 다시 시도하세요.";
    if (/profile_url/.test(m)) return "프로필 주소는 http:// 또는 https://로 시작해야 합니다.";
    if (/handle/.test(m)) return "상대 계정을 확인하세요 (1~300자).";
    if (/summary/.test(m)) return "상황 설명을 확인하세요 (1~5000자).";
    if (/url/.test(m)) return "링크를 확인하세요 (http:// 또는 https://, 최대 20개).";
    if (/messages|body/.test(m)) return "메시지를 확인하세요 (최대 200개, 한 줄에 1만 자까지).";
    return m ? "접수하지 못했습니다: " + m : "접수하지 못했습니다 (" + status + ").";
  }

  // What the page reader returns (see `readLinkedInPage` in popup.js), made ready for the form.
  function prefill(page) {
    const p = (page && (linkedinProfile(page.profileHref) || linkedinProfile(page.url))) || null;
    return {
      onLinkedIn: !!(page && page.onLinkedIn),
      handle: p ? p.slug : "",
      profileUrl: p ? p.url : "",
      name: (page && page.name) || "",
      headline: (page && page.headline) || "",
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
    };
  }

  const api = { resolveConfig, linkedinProfile, serverOrigin, parseMessages, buildReport, explain, prefill, REQUEST_TYPES, LEVELS, MAX_MESSAGES };
  if (typeof module === "object" && module.exports) module.exports = api; else root.PGLib = api;
})(typeof self !== "undefined" ? self : this);
