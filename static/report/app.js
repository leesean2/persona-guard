"use strict";
// Report form for members. It only files reports and lists the member's own ones with their
// review status. It shows no score or signals: the reporter needs "received, being reviewed",
// and the analysts make the call. DOM is built with textContent only.
(function () {
  const $ = (id) => document.getElementById(id);

  // ---- texts (Korean is the default; English is the second language) ---------------------------
  const DICT = {
    ko: {
      title: "persona-guard 의심 접촉 신고", brand_sub: "신고", token: "토큰", token_ph: "신고자 Bearer 토큰", connect: "연결",
      connected: "연결됨", disconnect: "연결 해제",
      gate_title: "의심스러운 연락을 받으셨나요?",
      gate_body: "채용 제안, 코딩 과제, 투자 권유, 화상 통화 중 원격 제어 요청처럼 수상한 접촉을 신고하면 보안 분석가가 검토합니다. 오른쪽 위에 토큰을 입력하면 신고 양식이 열립니다. 토큰은 이 탭의 메모리에만 있고 탭을 닫으면 사라집니다.",
      gate_demo: "시연 환경이라 토큰을 직접 입력합니다. 운영 환경에서는 회사 SSO 로그인으로 바뀝니다.",
      form_title: "의심 접촉 신고", form_intro: "아는 만큼만 적어도 됩니다.", form_intro2: "표시만 필수입니다. 받은 링크나 파일은 신고 후에도 열지 마세요.",
      lg_who: "누가 연락했나요", platform: "처음 연락이 온 곳", handle: "상대 계정", handle_ph: "예: @recruiter_kim, kim@acme-c0rp.top",
      profile_url: "상대 프로필 주소", lg_asked: "무엇을 요청했나요", attachments: "파일을 받았어요 (압축 파일, 실행 파일, 문서 등)",
      lg_convo: "대화", channel: "대화를 옮겨 간 곳 (없으면 처음과 같음)", channel_same: "처음과 같음", first_contact: "처음 연락 받은 날",
      messages: "받은 메시지", messages_ph: "받은 순서대로 한 줄에 하나씩 붙여 넣으세요.\n내가 보낸 메시지는 앞에 '나:'를 붙이면 구분됩니다.",
      urls: "받은 링크", urls_ph: "한 줄에 하나씩 (최대 20개). 메시지 안의 링크는 자동으로 찾습니다.",
      lg_claimed: "상대가 밝힌 정보", optional: "(선택)", company: "회사", title_field: "직함", sender_email: "보낸 이메일 주소",
      sender_email_ph: "도메인만 저장됩니다", company_domain: "회사 공식 도메인", company_domain_ph: "예: acme.com",
      domain_verified: "회사 공식 도메인은 제가 회사 공식 홈페이지에서 직접 확인했어요",
      lg_summary: "상황 설명", summary: "어떤 일이 있었나요",
      summary_ph: "예: 리크루터가 텔레그램으로 옮기자고 한 뒤, 코딩 과제라며 저장소를 받아 실행하라고 했습니다.",
      action_taken: "이미 한 조치", action_taken_ph: "예: 링크는 열지 않았고 차단했습니다",
      submit: "신고하기", submitting: "접수 중…", reset: "지우기",
      done_title: "신고가 접수되었습니다", done_id: "접수 번호",
      done_body: "보안 분석가가 검토합니다. 위험도가 높으면 보안 담당 채널로 바로 전달됩니다. 그동안 받은 링크나 파일은 열지 말고, 상대에게 개인 정보나 회사 자료를 보내지 마세요.",
      again: "다른 건 신고하기", mine_title: "내 신고", mine_title_all: "최근 신고 (분석가 토큰: 전체)", reload: "새로고침", mine_empty: "아직 신고한 건이 없습니다.",
      msg_count: "메시지 {0}개 (최대 {1}개)",
      st_NEW: "접수됨", st_IN_REVIEW: "검토 중", st_CLOSED: "검토 완료",
      pf_EMAIL: "이메일", pf_TELEGRAM: "텔레그램", pf_KAKAO: "카카오톡", pf_DISCORD: "디스코드", pf_X: "X (트위터)", pf_OTHER: "기타",
      ty_JOB_OFFER: "채용·이직 제안", ty_CODING_TEST: "코딩 테스트·과제", ty_FILE_INSTALL: "파일·프로그램 설치나 실행", ty_LINK_CLICK: "링크 클릭",
      ty_CHANNEL_MOVE: "다른 메신저로 옮기자고 함", ty_INVESTMENT: "투자·코인 권유", ty_COLLAB: "협업·프로젝트 제안", ty_VIDEO_CALL_AVOID: "화상 통화를 피함",
      ty_UNSCHEDULED_CALL: "갑자기 통화하자고 재촉함", ty_DURING_CALL: "화상 통화 중에 요청함", ty_SCREEN_SHARE: "화면 공유 요청",
      ty_REMOTE_CONTROL: "원격 제어·원격 지원 프로그램 요청", ty_OTHER: "기타",
      too_long: "대화가 너무 깁니다. 신고 한 건은 약 2MB(한글 약 60만 자)까지 보낼 수 있습니다. 중요한 부분만 남겨 주세요.",
      e401: "토큰이 잘못되었거나 만료되었습니다. 다시 입력하세요.", e403: "이 토큰으로는 신고할 수 없습니다.",
      e429: "1시간에 접수할 수 있는 신고 수를 넘었습니다. 잠시 뒤 다시 시도하세요.",
      e_profile_url: "상대 프로필 주소는 http:// 또는 https://로 시작해야 합니다.", e_sender_email: "보낸 이메일 주소의 형식이 올바르지 않습니다.",
      e_company_domain: "회사 공식 도메인의 형식이 올바르지 않습니다 (예: acme.com).", e_handle: "상대 계정을 확인하세요 (1~300자).",
      e_summary: "상황 설명을 확인하세요 (1~5000자).", e_first_contact: "처음 연락 받은 날을 확인하세요.",
      e_url: "링크를 확인하세요 (http:// 또는 https://, 최대 20개).", e_messages: "메시지를 확인하세요 (최대 200개, 한 줄에 1만 자까지).",
      e_other: "접수하지 못했습니다: {0}", e_status: "접수하지 못했습니다 ({0}).",
      b_handle: "상대 계정을 적어 주세요.", b_summary: "어떤 일이 있었는지 적어 주세요.",
      b_messages: "메시지는 {0}개까지 보낼 수 있습니다. 중요한 부분만 남겨 주세요.", b_message_chars: "메시지 한 줄은 1만 자까지입니다.",
      b_urls: "링크는 {0}개까지입니다.", b_urls_scheme: "링크는 http:// 또는 https://로 시작해야 합니다.",
      b_future: "처음 연락 받은 날은 오늘이나 그 이전이어야 합니다.",
    },
    en: {
      title: "persona-guard: report a suspicious contact", brand_sub: "report", token: "Token", token_ph: "Reporter bearer token", connect: "Connect",
      connected: "Connected", disconnect: "Disconnect",
      gate_title: "Did someone contact you suspiciously?",
      gate_body: "Report suspicious contact such as a job offer, a coding test, an investment pitch or a request for remote control during a video call, and a security analyst will review it. Enter your token at the top right to open the report form. The token stays in this tab's memory only and disappears when you close the tab.",
      gate_demo: "This is a demo setup, so you enter the token yourself. In production this becomes a company SSO sign-in.",
      form_title: "Report a suspicious contact", form_intro: "Write only what you know.", form_intro2: "marks the required fields. Do not open links or files you received, even after reporting.",
      lg_who: "Who contacted you", platform: "Where the contact started", handle: "Their account", handle_ph: "e.g. @recruiter_kim, kim@acme-c0rp.top",
      profile_url: "Their profile address", lg_asked: "What did they ask for", attachments: "I received a file (archive, executable, document, ...)",
      lg_convo: "Conversation", channel: "Where the conversation moved to (leave as is if it did not)", channel_same: "Same as the start", first_contact: "Date of first contact",
      messages: "Messages received", messages_ph: "Paste them in the order received, one per line.\nPut 'me:' in front of messages you sent so they are told apart.",
      urls: "Links received", urls_ph: "One per line (up to 20). Links inside the messages are found automatically.",
      lg_claimed: "What they said about themselves", optional: "(optional)", company: "Company", title_field: "Job title", sender_email: "E-mail address they wrote from",
      sender_email_ph: "Only the domain is stored", company_domain: "Company's official domain", company_domain_ph: "e.g. acme.com",
      domain_verified: "I checked the company's official domain myself on the company's official website",
      lg_summary: "What happened", summary: "Describe what happened",
      summary_ph: "e.g. The recruiter asked me to move to Telegram, then told me to download a repository and run it as a coding test.",
      action_taken: "What you already did", action_taken_ph: "e.g. I did not open the link and blocked them",
      submit: "Report", submitting: "Sending…", reset: "Clear",
      done_title: "Your report was received", done_id: "Reference",
      done_body: "A security analyst will review it. If the risk is high it goes straight to the security channel. Meanwhile do not open the links or files you received, and do not send the other person personal or company information.",
      again: "Report another", mine_title: "My reports", mine_title_all: "Recent reports (analyst token: everyone's)", reload: "Refresh", mine_empty: "You have not reported anything yet.",
      msg_count: "{0} messages (up to {1})",
      st_NEW: "Received", st_IN_REVIEW: "In review", st_CLOSED: "Reviewed",
      pf_EMAIL: "E-mail", pf_TELEGRAM: "Telegram", pf_KAKAO: "KakaoTalk", pf_DISCORD: "Discord", pf_X: "X (Twitter)", pf_OTHER: "Other",
      ty_JOB_OFFER: "Job or career offer", ty_CODING_TEST: "Coding test or assignment", ty_FILE_INSTALL: "Install or run a file or program", ty_LINK_CLICK: "Click a link",
      ty_CHANNEL_MOVE: "Asked to move to another messenger", ty_INVESTMENT: "Investment or crypto pitch", ty_COLLAB: "Collaboration or project offer", ty_VIDEO_CALL_AVOID: "Avoids video calls",
      ty_UNSCHEDULED_CALL: "Pushed for a sudden call", ty_DURING_CALL: "Asked for something during a video call", ty_SCREEN_SHARE: "Asked to share my screen",
      ty_REMOTE_CONTROL: "Asked for a remote-control or remote-support program", ty_OTHER: "Other",
      too_long: "The conversation is too long. One report can carry about 2 MB (roughly 600,000 Korean characters). Keep only the important parts.",
      e401: "The token is wrong or has expired. Enter it again.", e403: "This token cannot file reports.",
      e429: "You have reached the number of reports allowed per hour. Try again in a while.",
      e_profile_url: "The profile address must start with http:// or https://.", e_sender_email: "The e-mail address is not in a valid format.",
      e_company_domain: "The company domain is not in a valid format (e.g. acme.com).", e_handle: "Check their account (1 to 300 characters).",
      e_summary: "Check the description (1 to 5000 characters).", e_first_contact: "Check the date of first contact.",
      e_url: "Check the links (http:// or https://, up to 20).", e_messages: "Check the messages (up to 200, up to 10,000 characters per line).",
      e_other: "Could not send the report: {0}", e_status: "Could not send the report ({0}).",
      b_handle: "Enter their account.", b_summary: "Describe what happened.",
      b_messages: "You can send up to {0} messages. Keep only the important parts.", b_message_chars: "A message line can have up to 10,000 characters.",
      b_urls: "You can add up to {0} links.", b_urls_scheme: "Links must start with http:// or https://.",
      b_future: "The date of first contact must be today or earlier.",
    },
  };
  const I = window.PGI18N, t = I.t;
  const PLATFORMS = ["LINKEDIN", "EMAIL", "TELEGRAM", "KAKAO", "DISCORD", "GITHUB", "X", "OTHER"];
  const PLATFORM_NAME = (v) => (v === "LINKEDIN" || v === "GITHUB" ? v === "LINKEDIN" ? "LinkedIn" : "GitHub" : t("pf_" + v));
  const TYPES = ["JOB_OFFER", "CODING_TEST", "FILE_INSTALL", "LINK_CLICK", "CHANNEL_MOVE", "INVESTMENT", "COLLAB",
    "VIDEO_CALL_AVOID", "UNSCHEDULED_CALL", "DURING_CALL", "SCREEN_SHARE", "REMOTE_CONTROL", "OTHER"];
  const MAX_MESSAGES = 200, MAX_URLS = 20, MAX_MESSAGE_CHARS = 10000;
  // The server accepts a report body up to 2 MiB (MAX_REPORT_BODY_BYTES); check it here first.
  const MAX_BODY_BYTES = 2 * 1024 * 1024;
  const OUTBOUND = /^\s*(나|me)\s*[:：]\s*/i;

  let token = "";
  let msgTimer = null;

  function el(tag, props, ...kids) {
    const n = document.createElement(tag);
    if (props) for (const [k, v] of Object.entries(props)) {
      if (k === "class") n.className = v; else if (k === "text") n.textContent = v; else n.setAttribute(k, v);
    }
    for (const k of kids) if (k != null) n.append(k);
    return n;
  }
  function say(text, kind) {
    const m = $("msg"); m.textContent = text; m.className = "msg " + (kind || ""); m.hidden = false;
    clearTimeout(msgTimer); if (kind !== "err") msgTimer = setTimeout(() => (m.hidden = true), 7000);
  }
  const when = (iso) => { try { return new Date(iso).toLocaleString(I.locale(), { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit" }); } catch (_) { return ""; } };

  // Server messages (English) that a reporter can act on, in the page's language.
  function explain(status, body) {
    const m = (body && body.error && body.error.message) || "";
    if (status === 401) return t("e401");
    if (status === 403) return t("e403");
    if (status === 413) return t("too_long");
    if (status === 429) return t("e429");
    if (/profile_url/.test(m)) return t("e_profile_url");
    if (/sender_email_domain/.test(m)) return t("e_sender_email");
    if (/claimed_company_domain/.test(m)) return t("e_company_domain");
    if (/handle/.test(m)) return t("e_handle");
    if (/summary/.test(m)) return t("e_summary");
    if (/first_contact/.test(m)) return t("e_first_contact");
    if (/url/.test(m)) return t("e_url");
    if (/messages|body/.test(m)) return t("e_messages");
    return m ? t("e_other", m) : t("e_status", status);
  }
  async function api(path, opts) {
    const res = await fetch("/api/v1" + path, Object.assign({ headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" } }, opts));
    let body = null; try { body = await res.json(); } catch (_) { /* no body */ }
    if (!res.ok) { const e = new Error(explain(res.status, body)); e.status = res.status; throw e; }
    return body;
  }

  // ---- form ---------------------------------------------------------------------------------
  // (Re)builds the option lists in the current language, keeping what was chosen.
  function fill() {
    for (const id of ["platform", "channel"]) {
      const s = $(id), keep = s.value;
      s.replaceChildren();
      if (id === "channel") s.append(el("option", { value: "", text: t("channel_same") }));
      for (const v of PLATFORMS) s.append(el("option", { value: v, text: PLATFORM_NAME(v) }));
      if (keep && [...s.options].some((o) => o.value === keep)) s.value = keep;
    }
    const checked = new Set([...$("types").querySelectorAll("input:checked")].map((c) => c.value));
    $("types").replaceChildren();
    for (const v of TYPES) {
      const box = el("input", { type: "checkbox", value: v });
      box.checked = checked.has(v);
      $("types").append(el("label", { class: "check" }, box, " " + t("ty_" + v)));
    }
    $("first_contact").max = localDay(new Date());
  }
  function messages() {
    return $("messages").value.split(/\r?\n/).filter((l) => l.trim()).map((l) => {
      const out = OUTBOUND.test(l);
      return { direction: out ? "OUTBOUND" : "INBOUND", body: (out ? l.replace(OUTBOUND, "") : l).trim() };
    }).filter((m) => m.body);
  }
  function countMessages() {
    const n = messages().length;
    $("msg-count").textContent = t("msg_count", n, MAX_MESSAGES);
    $("msg-count").classList.toggle("over", n > MAX_MESSAGES);
  }
  // YYYY-MM-DD of the reporter's own calendar (toISOString would give the UTC date, which in
  // Korea is still yesterday until 09:00).
  function localDay(d) {
    const p = (n) => String(n).padStart(2, "0");
    return d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate());
  }
  // The picked day at local noon, but never later than now (today, before noon).
  function contactAt(day) {
    if (!day) return null;
    const t = new Date(day + "T12:00:00"), now = new Date();
    return (t > now ? now : t).toISOString();
  }
  const trimmed = (id) => $(id).value.trim();
  const opt = (id) => trimmed(id) || null;

  function build() {
    const handle = trimmed("handle"), summary = trimmed("summary");
    if (!handle) { $("handle").focus(); throw new Error(t("b_handle")); }
    if (!summary) { $("summary").focus(); throw new Error(t("b_summary")); }
    const msgs = messages();
    if (msgs.length > MAX_MESSAGES) throw new Error(t("b_messages", MAX_MESSAGES));
    if (msgs.some((m) => m.body.length > MAX_MESSAGE_CHARS)) throw new Error(t("b_message_chars"));
    const urls = $("urls").value.split(/\s+/).map((u) => u.trim()).filter(Boolean);
    if (urls.length > MAX_URLS) throw new Error(t("b_urls", MAX_URLS));
    if (urls.some((u) => !/^https?:\/\//i.test(u))) throw new Error(t("b_urls_scheme"));
    const platform = $("platform").value;
    const day = $("first_contact").value;
    if (day && day > localDay(new Date())) { $("first_contact").focus(); throw new Error(t("b_future")); }
    const companyDomain = opt("company_domain");
    return {
      platform,
      handle,
      profile_url: opt("profile_url"),
      channel: $("channel").value || platform,
      first_contact_at: contactAt(day),
      summary,
      request_types: [...$("types").querySelectorAll("input:checked")].map((c) => c.value),
      attachments_received: $("attachments").checked,
      action_taken: opt("action_taken"),
      urls,
      snapshot: {
        claimed_company: opt("claimed_company"),
        claimed_title: opt("claimed_title"),
        sender_email_domain: opt("sender_email"),
        claimed_company_domain: companyDomain,
        claimed_company_domain_source: companyDomain ? ($("domain_verified").checked ? "VERIFIED" : "CONTACT") : null,
      },
      messages: msgs,
    };
  }

  async function submit(ev) {
    ev.preventDefault();
    let body;
    try { body = build(); } catch (e) { say(e.message, "err"); return; }
    const json = JSON.stringify(body);
    if (new TextEncoder().encode(json).length > MAX_BODY_BYTES) { say(t("too_long"), "err"); return; }
    const btn = $("submit"); btn.disabled = true; btn.textContent = t("submitting");
    try {
      const r = await api("/reports", { method: "POST", body: json });
      $("report").reset(); countMessages();
      $("report").hidden = true;
      $("done-id").textContent = String(r.report_id || "").slice(0, 8);
      $("done").hidden = false;
      $("msg").hidden = true;
      loadMine();
    } catch (e) {
      say(e.message, "err");
      if (e.status === 401) disconnect();
    } finally {
      btn.disabled = false; btn.textContent = t("submit");
    }
  }

  // ---- my reports ---------------------------------------------------------------------------
  async function loadMine() {
    try {
      const r = await api("/reports?limit=20");
      const list = $("mine-list"); list.textContent = "";
      for (const it of r.items || []) {
        const st = t("st_" + it.status) === "st_" + it.status ? it.status : t("st_" + it.status);
        list.append(el("li", null,
          el("span", { class: "who", text: it.handle }),
          el("span", { class: "muted", text: when(it.created_at) }),
          el("span", { class: "state " + String(it.status || "").toLowerCase(), text: st })));
      }
      $("mine-empty").hidden = (r.items || []).length > 0;
      // Analysts and admins get everyone's reports from the same endpoint; say so.
      $("mine-title").textContent = mineTitle();
      $("mine").hidden = false;
    } catch (e) {
      say(e.message, "err");
    }
  }

  function mineTitle() { return role() === "MEMBER" ? t("mine_title") : t("mine_title_all"); }

  // Role claim, for the list title only (the server decides what the token may see).
  function role() {
    try {
      const p = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
      return JSON.parse(atob(p + "===".slice((p.length + 3) % 4))).role || "";
    } catch (_) { return ""; }
  }

  // ---- session ------------------------------------------------------------------------------
  async function connect(ev) {
    ev.preventDefault();
    const t = $("token").value.trim();
    if (!t) return;
    token = t; $("token").value = "";
    try {
      await loadMine();
      if ($("mine").hidden) { token = ""; return; }
      $("login").hidden = true; $("session").hidden = false;
      $("gate").hidden = true; $("report").hidden = false; $("done").hidden = true;
      $("handle").focus();
    } catch (_) { token = ""; }
  }
  function disconnect() {
    token = "";
    $("login").hidden = false; $("session").hidden = true;
    $("gate").hidden = false; $("report").hidden = true; $("done").hidden = true; $("mine").hidden = true;
    $("mine-list").textContent = "";
  }

  I.init(DICT, () => {
    // the language was switched: rebuild what the script builds itself
    fill(); countMessages(); $("mine-title").textContent = mineTitle();
    if (token && !$("mine").hidden) loadMine();
  });
  fill();
  countMessages();
  $("login").addEventListener("submit", connect);
  $("disconnect").addEventListener("click", disconnect);
  $("report").addEventListener("submit", submit);
  $("report").addEventListener("reset", () => setTimeout(countMessages, 0));
  $("messages").addEventListener("input", countMessages);
  // a tab left open past midnight still offers the new day
  $("first_contact").addEventListener("focus", () => { $("first_contact").max = localDay(new Date()); });
  $("again").addEventListener("click", () => { $("done").hidden = true; $("report").hidden = false; $("handle").focus(); });
  $("mine-reload").addEventListener("click", loadMine);
})();
