"use strict";
// Analyst screen. DOM is built with textContent only: report fields are attacker-controlled.
(function () {
  const $ = (id) => document.getElementById(id);

  // ---- texts (Korean is the default; English is the second language) ---------------------------
  const DICT = {
    ko: {
      title: "persona-guard 분석가 화면", brand_sub: "분석가", token: "토큰", token_ph: "분석가 Bearer 토큰", connect: "연결", disconnect: "연결 해제",
      conn_state: "연결됨 · 실시간 자동 갱신", gate_title: "판정 대기 케이스",
      gate_body: "분석가 토큰을 입력하면 케이스 목록이 열립니다. 토큰은 이 탭의 메모리에만 있고, 탭을 닫으면 사라집니다.",
      cases_nav: "케이스", filter: "필터", tab_open: "대기", tab_closed: "완료", tab_all: "전체", reload: "새로고침", case_list: "케이스 목록",
      empty: "표시할 케이스가 없음", key_move: "이동", key_open: "열기", pick_case: "왼쪽에서 케이스를 고르세요",
      lv_LOW: "낮음", lv_MEDIUM: "중간", lv_HIGH: "높음", lv_CRITICAL: "치명",
      v_TRUE_POSITIVE: "정탐", vm_TRUE_POSITIVE: "사칭·악성 요청이 확인됨",
      v_FALSE_POSITIVE: "오탐", vm_FALSE_POSITIVE: "진짜 접촉으로 확인됨",
      v_UNDETERMINED: "판단 불가", vm_UNDETERMINED: "확인할 수 없음",
      st_NEW: "신규", st_IN_REVIEW: "검토 중", st_CLOSED: "완료", done: "완료",
      stale: "분석가 화면이 새 버전으로 바뀌었습니다. 이 탭은 이전 화면이라 버튼과 안내가 다를 수 있습니다. 새로고침(F5)한 뒤 토큰을 다시 입력하세요.",
      e401: "토큰이 잘못되었거나 만료되었습니다. 다시 입력하세요.",
      e_sso: "회사 SSO로 로그인한 토큰만 투표할 수 있습니다. (공유 시크릿으로 만든 토큰은 한 사람임을 증명하지 못합니다)",
      e_reporter: "본인이 신고한 케이스에는 투표할 수 없습니다.",
      e_admin: "케이스 투표와 재검토는 분석가만 할 수 있습니다. 관리자 토큰으로는 투표하거나 다시 열 수 없습니다.",
      e403: "이 작업에 필요한 권한이 없는 토큰입니다.", e_req: "요청 실패 ({0})",
      admin_novote: "관리자(투표 안 함)", not_voted: "미투표",
      vs_closed: "투표 결과: {0}/{1} (확정 완료{2})", vs_round: ", 재검토 {0}차", vs_split: " · 정탐 {0} · 오탐 {1} · 판단 불가 {2}", vs_mine: " · 내 판정: {0}",
      vs_open: "투표 현황: 현재 {0}/{1}{2}, 같은 판정 {3}표가 모이면 확정 (남은 투표 최대 {4}표)", vs_open_round: " (재검토 {0}차)", vs_hidden: " · 다른 분석가의 판정은 확정 후 공개됩니다",
      new_reports: "새 신고 {0}건이 접수되었습니다", loading: "불러오는 중",
      score_aria: "점수 {0} / 100", score_over: "신호 합계 {0} → 점수는 100까지만 올라갑니다 (눈금 밖은 잘림). 강조색은 가장 크게 더한 신호입니다.",
      score_note: "막대의 칸은 신호별 가산점(0~100 눈금)이고, 강조색은 가장 크게 더한 신호입니다.",
      convo: "받은 대화", purged: "보관기간이 지나 대화 원문이 파기되었습니다", no_convo: "신고자가 대화를 첨부하지 않았습니다",
      convo_note: "링크는 누를 수 없게 글자로만 보여 줍니다. 확인이 필요하면 격리된 환경에서 여세요.", reporter: "신고자", contact: "상대", no_body: "(내용 없음)",
      received: "접수 {0}", case_id: "케이스 {0}", no_assessment: "아직 평가가 없습니다", report_h: "신고 내용",
      req_types: "요청 유형 {0}", attach_recv: " · 첨부 수신", action_taken: "신고자가 한 조치 {0}",
      signals_h: "탐지된 신호", no_signals: "탐지된 신호가 없습니다", signal_ok_q: "{0} 신호가 맞았는지",
      fb_none: "판단 안 함", fb_correct: "신호가 맞음", fb_wrong: "신호가 틀림", evidence: "근거", checks_h: "확인 절차",
      final_label: "확정된 판정: {0}{1}. 닫힌 케이스는 판정을 바꿀 수 없으며, 분석가가 사유를 남기고 재검토로 다시 열면 투표를 처음부터 다시 받고, 재확정 시 재검토 알림이 전송됩니다.",
      no_majority: " (세 판정이 갈려 과반 없음 → 판단 불가로 확정)",
      fb_correct_s: " 맞음", fb_wrong_s: " 틀림", analyst_n: "분석가 {0} ({1}) · {2}", no_note: " — 메모 없음", signal_judgement: "신호 판단: {0}",
      compare: "분석가별 판정과 근거 비교", reopen_admin: "재검토는 분석가만 열 수 있습니다. 관리자 토큰으로는 다시 열거나 투표할 수 없습니다.",
      verdict_h: "판정", reason_ph: "재검토 사유 (필수, 5자 이상 — 예: 신고자가 추가 증거를 제출함)", reason_aria: "재검토 사유",
      reopen_btn: "재검토를 위해 다시 열기 (분석가)", reason_short: "재검토 사유를 5자 이상 입력하세요. 사유 없이는 닫힌 케이스를 다시 열 수 없습니다.",
      reopened: "케이스를 다시 열었습니다. 새 투표 라운드가 시작됩니다.",
      admin_note: "관리자는 투표하지 않습니다. 판정은 분석가 {0}명 중 같은 판정 {1}표가 모이면 확정됩니다.",
      voted: "이미 투표했습니다 (내 판정: {0}). 투표는 변경할 수 없으며, 다른 분석가의 투표로 과반이 모이면 케이스가 닫힙니다.",
      pick_verdict: "판정 선택 (저장한 투표는 변경할 수 없습니다)", note_ph: "판정 근거 (예: 공식 대표번호로 담당자 확인)", note_aria: "판정 메모", save: "판정 저장",
      hint_quorum: "한 번 더 누르면 저장되며, 저장한 투표는 변경할 수 없습니다. 같은 판정이 과반({0}/{1}) 모이면 케이스가 닫히고 최종 판정 알림이 전송됩니다.",
      hint_single: "한 번 더 누르면 저장됩니다. 접수 알림이 갔던 케이스는 저장 후 최종 판정 알림이 채널로 전송됩니다.",
      pick_first: "판정을 먼저 고르세요", save_armed: "저장 · {0}",
      closed_ok: "판정이 확정되었습니다: {0} ({1}/{2}). {3}", alert_sent: "최종 판정 알림을 보냈습니다. 설정된 채널(Mattermost·Slack)에서 확인하세요.",
      alert_none: "이 케이스는 최종 판정 알림 대상이 아닙니다 (접수 알림이 가지 않았거나, 알림이 꺼져 있음).",
      vote_saved: "투표를 저장했습니다: 현재 {0}/{1}, 남은 투표 최대 {2}표 · 내 판정: {3}. 확정 전에는 알림이 가지 않습니다.",
      connected_ok: "연결되었습니다 (3초마다 실시간 자동 갱신)", date_locale: "ko-KR",
    },
    en: {
      title: "persona-guard analyst console", brand_sub: "analyst", token: "Token", token_ph: "Analyst bearer token", connect: "Connect", disconnect: "Disconnect",
      conn_state: "Connected · live updates", gate_title: "Cases awaiting a verdict",
      gate_body: "Enter an analyst token to open the case list. The token stays in this tab's memory only and disappears when you close the tab.",
      cases_nav: "Cases", filter: "Filter", tab_open: "Open", tab_closed: "Closed", tab_all: "All", reload: "Refresh", case_list: "Case list",
      empty: "No cases to show", key_move: "move", key_open: "open", pick_case: "Pick a case on the left",
      lv_LOW: "Low", lv_MEDIUM: "Medium", lv_HIGH: "High", lv_CRITICAL: "Critical",
      v_TRUE_POSITIVE: "True positive", vm_TRUE_POSITIVE: "Impersonation or a malicious request was confirmed",
      v_FALSE_POSITIVE: "False positive", vm_FALSE_POSITIVE: "Confirmed to be a genuine contact",
      v_UNDETERMINED: "Undetermined", vm_UNDETERMINED: "Could not be verified",
      st_NEW: "New", st_IN_REVIEW: "In review", st_CLOSED: "Closed", done: "Closed",
      stale: "The analyst console was updated. This tab still runs the old version, so buttons and hints may differ. Reload (F5) and enter your token again.",
      e401: "The token is wrong or has expired. Enter it again.",
      e_sso: "Only tokens from a company SSO sign-in can vote. (A token made from the shared secret does not prove it is one person.)",
      e_reporter: "You cannot vote on a case you reported yourself.",
      e_admin: "Only analysts vote on and re-review cases. An admin token cannot vote or reopen a case.",
      e403: "This token does not have the permission this action needs.", e_req: "Request failed ({0})",
      admin_novote: "Admin (does not vote)", not_voted: "Not voted",
      vs_closed: "Vote result: {0}/{1} (closed{2})", vs_round: ", re-review round {0}", vs_split: " · true positive {0} · false positive {1} · undetermined {2}", vs_mine: " · my verdict: {0}",
      vs_open: "Votes: {0}/{1} so far{2}; {3} matching votes close the case ({4} votes at most left)", vs_open_round: " (re-review round {0})", vs_hidden: " · other analysts' verdicts are shown once the case closes",
      new_reports: "{0} new report(s) received", loading: "Loading",
      score_aria: "Score {0} / 100", score_over: "Signals add up to {0}; the score stops at 100 (the part beyond the scale is cut). The accent colour marks the signal that added the most.",
      score_note: "Each segment of the bar is one signal's points (on the 0-100 scale); the accent colour marks the signal that added the most.",
      convo: "Conversation received", purged: "The retention period has passed and the conversation text was deleted", no_convo: "The reporter did not attach a conversation",
      convo_note: "Links are shown as plain text so they cannot be clicked. If you need to check one, open it in an isolated environment.", reporter: "Reporter", contact: "Contact", no_body: "(no content)",
      received: "Received {0}", case_id: "Case {0}", no_assessment: "No assessment yet", report_h: "Report",
      req_types: "Request types {0}", attach_recv: " · attachment received", action_taken: "Action taken by the reporter: {0}",
      signals_h: "Detected signals", no_signals: "No signals detected", signal_ok_q: "Was the {0} signal right",
      fb_none: "No opinion", fb_correct: "Signal is right", fb_wrong: "Signal is wrong", evidence: "Evidence", checks_h: "Verification steps",
      final_label: "Final verdict: {0}{1}. A closed case cannot be changed. If an analyst reopens it for re-review with a reason, voting starts again from scratch and a re-review alert is sent when it closes.",
      no_majority: " (the three verdicts split, no majority: closed as undetermined)",
      fb_correct_s: " right", fb_wrong_s: " wrong", analyst_n: "Analyst {0} ({1}) · {2}", no_note: " — no note", signal_judgement: "Signal judgement: {0}",
      compare: "Each analyst's verdict and reasoning", reopen_admin: "Only analysts can reopen a case for re-review. An admin token cannot reopen or vote.",
      verdict_h: "Verdict", reason_ph: "Reason for re-review (required, 5+ characters, e.g. the reporter sent more evidence)", reason_aria: "Reason for re-review",
      reopen_btn: "Reopen for re-review (analyst)", reason_short: "Enter a reason of 5 or more characters. A closed case cannot be reopened without one.",
      reopened: "The case was reopened. A new voting round starts.",
      admin_note: "Admins do not vote. The verdict is final once {1} of the {0} analysts give the same verdict.",
      voted: "You already voted (my verdict: {0}). A vote cannot be changed; the case closes when other analysts' votes reach a majority.",
      pick_verdict: "Choose a verdict (a saved vote cannot be changed)", note_ph: "Reasoning (e.g. confirmed the person through the official main number)", note_aria: "Verdict note", save: "Save verdict",
      hint_quorum: "Press again to save; a saved vote cannot be changed. When the same verdict reaches a majority ({0}/{1}) the case closes and the final-verdict alert is sent.",
      hint_single: "Press again to save. For a case that already had a first alert, the final-verdict alert goes to the channel after saving.",
      pick_first: "Choose a verdict first", save_armed: "Save · {0}",
      closed_ok: "The verdict is final: {0} ({1}/{2}). {3}", alert_sent: "The final-verdict alert was sent. Check the configured channel (Mattermost, Slack).",
      alert_none: "This case is not subject to a final-verdict alert (no first alert was sent, or alerts are off).",
      vote_saved: "Vote saved: {0}/{1} so far, {2} votes at most left · my verdict: {3}. No alert is sent before the case closes.",
      connected_ok: "Connected (live updates every 3 seconds)", date_locale: "en-US",
    },
  };
  const I = window.PGI18N, t = I.t;
  const LEVEL = (l) => { const k = "lv_" + l; const v = t(k); return v === k ? l : v; };
  // [label, meaning] for a verdict code
  const VERDICT = (v) => (["TRUE_POSITIVE", "FALSE_POSITIVE", "UNDETERMINED"].includes(v) ? [t("v_" + v), t("vm_" + v)] : [v, ""]);
  const VERDICT_CODES = ["TRUE_POSITIVE", "FALSE_POSITIVE", "UNDETERMINED"];
  const STATUS = (s) => { const k = "st_" + s; const v = t(k); return v === k ? s : v; };
  const THRESHOLDS = [30, 55, 80]; // MEDIUM, HIGH, CRITICAL start here
  const POLL_MS = 3000;

  let token = "";
  let cases = [];
  let selected = null; // case id
  let filter = "open";
  let msgTimer = null;
  let pollTimer = null;
  let polling = false;
  let sessionEpoch = 0;

  // Reported text can hold characters that render as nothing or reverse what follows (a
  // right-to-left override shows "exe.jpg" for "gpj.exe"). They are written out as [U+202E].
  // Joiners stay: emoji and some scripts need them.
  const HIDDEN = /[\u00ad\u061c\u115f\u1160\u180e\u200b\u200e\u200f\u202a-\u202e\u2060-\u206f\u2800\u3164\ufeff\uffa0]/g;
  const reveal = (s) => String(s).replace(HIDDEN, (c) => "[U+" + c.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0") + "]");

  function el(tag, props, ...kids) {
    const n = document.createElement(tag);
    if (props) for (const [k, v] of Object.entries(props)) {
      if (k === "class") n.className = v; else if (k === "text") n.textContent = v == null ? "" : reveal(v);
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v); else n.setAttribute(k, v);
    }
    for (const k of kids) if (k != null) n.append(k);
    return n;
  }
  function say(text, kind) {
    const m = $("msg"); m.textContent = text; m.className = "msg " + (kind || ""); m.hidden = false;
    clearTimeout(msgTimer); if (kind !== "err") msgTimer = setTimeout(() => (m.hidden = true), 9000);
  }
  const dot = (level) => el("span", { class: "dot " + (level || ""), "aria-hidden": "true" });
  const when = (iso) => { try { return new Date(iso).toLocaleString(I.locale(), { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit" }); } catch (_) { return ""; } };

  // The server sends a fingerprint of the screen files it serves. A tab left open across a
  // deployment keeps running the old screen code (the token lives only in this tab, so people
  // avoid reloading); when the fingerprint changes, ask for a reload instead of silently
  // showing outdated buttons and texts.
  let uiVersion = null, staleShown = false;
  function checkUiVersion(v) {
    if (!v) return;
    if (uiVersion === null) { uiVersion = v; return; }
    if (v !== uiVersion && !staleShown) {
      staleShown = true;
      say(t("stale"), "err");
    }
  }
  async function api(path, opts) {
    const res = await fetch("/api/v1" + path, Object.assign({ headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" } }, opts));
    checkUiVersion(res.headers.get("X-UI-Version"));
    let body = null; try { body = await res.json(); } catch (_) { /* no body */ }
    if (res.status === 401) throw new Error(t("e401"));
    if (res.status === 403) {
      // a rule about this action (not the role) says why: show that instead of the generic text
      const why = body && body.error && body.error.message;
      if (why && /SSO token/.test(why)) throw new Error(t("e_sso"));
      if (why && /reporter cannot vote/.test(why)) throw new Error(t("e_reporter"));
      if (why && /only analysts review/.test(why)) throw new Error(t("e_admin"));
      throw new Error(t("e403"));
    }
    if (!res.ok) throw new Error((body && body.error && body.error.message) || t("e_req", res.status));
    return body;
  }

  // ---- queue ----------------------------------------------------------------------------------
  const isOpen = (c) => c.status !== "CLOSED";
  function visible() { return cases.filter((c) => filter === "all" || (filter === "closed" ? !isOpen(c) : isOpen(c))); }
  function voteStatusText(c) {
    const vt = c.votes || { round: 1, quorum: 1, majority: 1, cast: 0, remaining: 1, my_verdict: null };
    const closed = c.status === "CLOSED";
    const myVerdictLabel = vt.can_review === false ? t("admin_novote") : vt.my_verdict ? VERDICT(vt.my_verdict)[0] : t("not_voted");
    if (closed) {
      // the tally is only sent once the case is closed (blind voting while it is open)
      const tl = vt.tally;
      const split = tl ? t("vs_split", tl.TRUE_POSITIVE || 0, tl.FALSE_POSITIVE || 0, tl.UNDETERMINED || 0) : "";
      return t("vs_closed", vt.cast, vt.quorum, vt.round > 1 ? t("vs_round", vt.round) : "") + split + t("vs_mine", myVerdictLabel);
    }
    return t("vs_open", vt.cast, vt.quorum, vt.round > 1 ? t("vs_open_round", vt.round) : "", vt.majority, vt.remaining) + t("vs_mine", myVerdictLabel) + t("vs_hidden");
  }
  function caseKey(c) {
    const vt = c.votes || {};
    return [c.id, c.status, c.verdict, c.verdict_basis, c.score, c.level, vt.round, vt.cast, vt.remaining, vt.my_verdict].join("|");
  }
  function renderList() {
    $("n-open").textContent = cases.filter(isOpen).length;
    $("n-closed").textContent = cases.filter((c) => !isOpen(c)).length;
    for (const b of $("tabs").querySelectorAll("[data-f]")) b.setAttribute("aria-pressed", String(b.dataset.f === filter));
    const ul = $("cases");
    const focusedCase = ul.contains(document.activeElement) && document.activeElement.dataset ? document.activeElement.dataset.case : null;
    ul.replaceChildren();
    const rows = visible();
    $("empty").hidden = rows.length > 0;
    for (const c of rows) {
      const vt = c.votes;
      const voteTag = isOpen(c) && vt && vt.quorum > 1 ? " · " + vt.cast + "/" + vt.quorum : "";
      const state = isOpen(c) ? (STATUS(c.status) + voteTag) : (c.verdict ? VERDICT(c.verdict)[0] : t("done"));
      const hi = c.level === "HIGH" || c.level === "CRITICAL";
      const li = el("li", { class: hi && isOpen(c) ? "hi" : "", role: "option", tabindex: "0", "aria-selected": String(c.id === selected), "data-case": c.id },
        dot(c.level),
        el("div", { class: "row-main" }, el("b", { text: c.handle }), el("span", { text: c.platform + " · " + state })),
        el("span", { class: "row-score", text: c.score == null ? "–" : String(Math.round(c.score)) }));
      li.addEventListener("click", () => openCase(c));
      li.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openCase(c); }
        else if (e.key === "ArrowDown" && li.nextElementSibling) { e.preventDefault(); li.nextElementSibling.focus(); }
        else if (e.key === "ArrowUp" && li.previousElementSibling) { e.preventDefault(); li.previousElementSibling.focus(); }
      });
      ul.append(li);
      if (focusedCase && c.id === focusedCase) li.focus();
    }
  }
  async function loadCases() {
    const epoch = sessionEpoch;
    try {
      const data = await api("/cases");
      if (epoch !== sessionEpoch || !token) return;
      cases = data.items;
      renderList();
    }
    catch (e) {
      if (epoch === sessionEpoch) say(e.message, "err");
      throw e;
    }
  }
  async function pollCases() {
    if (!token || polling || document.visibilityState === "hidden") return;
    polling = true;
    const epoch = sessionEpoch;
    try {
      const prevById = new Map(cases.map((c) => [c.id, c]));
      const prevSig = cases.map(caseKey).join(";");
      const fresh = (await api("/cases")).items;
      if (epoch !== sessionEpoch || !token) return;
      const nextSig = fresh.map(caseKey).join(";");
      const newCount = prevById.size > 0 ? fresh.filter((c) => !prevById.has(c.id)).length : 0;
      cases = fresh;
      if (prevSig !== nextSig) renderList();
      if (newCount > 0) say(t("new_reports", newCount), "ok");
      if (selected) {
        const prev = prevById.get(selected);
        const cur = fresh.find((c) => c.id === selected);
        if (cur && prev) {
          const vs = $("detail").querySelector(".vote-status");
          if (vs) vs.textContent = voteStatusText(cur);
          const prevRound = (prev.votes && prev.votes.round) || 1;
          const curRound = (cur.votes && cur.votes.round) || 1;
          if (prev.status !== cur.status || prevRound !== curRound || prev.score !== cur.score) {
            await openCase(cur);
          }
        }
      }
    } catch (_) { /* background poll keeps quiet unless user interacts */ }
    finally { polling = false; }
  }

  // ---- detail ---------------------------------------------------------------------------------
  async function openCase(c) {
    const epoch = sessionEpoch;
    selected = c.id; renderList();
    const box = $("detail"); box.classList.remove("enter");
    box.replaceChildren(el("p", { class: "muted pad", text: t("loading") }));
    try {
      const r = await api("/reports/" + c.report_id);
      if (epoch !== sessionEpoch || !token || selected !== c.id) return;
      // a closed case also shows each analyst's vote and note side by side (sent only once closed)
      let ballots = null;
      if (c.status === "CLOSED") {
        try {
          const d = await api("/cases/" + c.id);
          if (epoch !== sessionEpoch || !token || selected !== c.id) return;
          ballots = (d.votes || {}).ballots || null;
        } catch (_) { /* the verdict is shown without them */ }
      }
      renderDetail(Object.assign({}, c, { ballots: ballots }), r);
    } catch (e) {
      if (epoch !== sessionEpoch || !token) return;
      box.replaceChildren(el("p", { class: "pad", text: e.message }));
      say(e.message, "err");
    }
  }

  // How the signals added up: segments sized by contribution, the largest in the accent, ticks
  // at the level thresholds. The total is capped at 100, so a longer sum is said so.
  function scoreCard(a) {
    const total = a.signals.reduce((t, s) => t + s.contribution, 0) || 1;
    const lead = a.signals.reduce((m, s) => (s.contribution > m ? s.contribution : m), 0);
    const fill = el("div", { class: "bar-fill" });
    for (const s of a.signals) {
      const seg = el("div", { class: "seg" + (s.contribution === lead ? " lead" : ""), title: s.rule + " +" + s.contribution });
      seg.style.flex = "0 0 " + Math.max(0, s.contribution) + "%"; // points, on the same 0-100 scale as the ticks
      fill.append(seg);
    }
    const track = el("div", { class: "bar-track", role: "img", "aria-label": t("score_aria", Math.round(a.score)) }, fill);
    const ticks = el("div", { class: "ticks" }, el("span", { text: "0" }));
    for (const t of THRESHOLDS) {
      const line = el("div", { class: "tickline" }); line.style.left = t + "%"; track.append(line);
      const lab = el("span", { text: String(t) }); lab.style.left = t + "%"; ticks.append(lab);
    }
    const end = el("span", { text: "100" }); end.style.left = "100%"; ticks.append(end);
    const card = el("div", { class: "score " + a.level },
      el("div", { class: "score-top" }, el("span", { class: "score-fig", text: String(Math.round(a.score)) }),
        el("span", { class: "score-lv" }, dot(a.level), el("span", { text: LEVEL(a.level) }))),
      track, ticks);
    if (total > 100) card.append(el("p", { class: "score-note", text: t("score_over", Math.round(total)) }));
    else card.append(el("p", { class: "score-note", text: t("score_note") }));
    return card;
  }

  // The conversation the reporter attached. Message text comes from the attacker: textContent
  // only, and links stay plain text (never clickable) so nobody opens them from here.
  function conversation(r) {
    const msgs = r.messages || [];
    const wrap = el("section", { class: "convo" }, el("h3", { text: t("convo") + (msgs.length ? " " + msgs.length : "") }));
    if (!msgs.length) {
      const purged = r.retention_until && new Date(r.retention_until) < new Date();
      wrap.append(el("p", { class: "none", text: purged ? t("purged") : t("no_convo") }));
      return wrap;
    }
    wrap.append(el("p", { class: "muted convo-note", text: t("convo_note") }));
    const list = el("ol", { class: "msgs" });
    for (const m of msgs) {
      const mine = m.direction === "OUTBOUND";
      list.append(el("li", { class: "msg-row" + (mine ? " out" : "") },
        el("span", { class: "who", text: (mine ? t("reporter") : t("contact")) + (m.sent_at ? " · " + when(m.sent_at) : "") }),
        el("p", { class: "bubble", text: m.body == null ? t("no_body") : m.body })));
    }
    wrap.append(list);
    return wrap;
  }

  function renderDetail(c, r) {
    const box = $("detail"); box.replaceChildren(); box.classList.add("enter");
    const a = r.assessment;
    box.append(el("div", { class: "head" },
      el("h2", { text: r.account.handle }),
      el("p", { class: "meta" }, el("span", { text: r.account.platform + " · " + r.channel }),
        el("span", { text: t("received", when(r.created_at)) }), el("span", { class: "mono", text: t("case_id", c.id) }))));
    if (a) box.append(scoreCard(a)); else box.append(el("p", { class: "muted", text: t("no_assessment") }));

    box.append(el("h3", { text: t("report_h") }), el("p", { class: "summary", text: r.summary }));
    if (r.request_types && r.request_types.length) box.append(el("p", { class: "req", text: t("req_types", r.request_types.join(" · ")) + (r.attachments_received ? t("attach_recv") : "") }));
    if (r.action_taken) box.append(el("p", { class: "req", text: t("action_taken", r.action_taken) }));
    box.append(conversation(r));

    const vt = c.votes || { round: 1, quorum: 1, majority: 1, cast: 0, remaining: 1, my_verdict: null, my_note: null, my_signal_feedback: {} };
    const closed = c.status === "CLOSED";
    // only analysts vote and reopen; an admin reads the case but does not judge it
    const reviewer = vt.can_review !== false;
    const feedback = Object.assign({}, (!closed && vt.my_signal_feedback) || {});
    box.append(el("h3", { text: t("signals_h") + (a && a.signals.length ? " " + a.signals.length : "") }));
    if (a && a.signals.length === 0) box.append(el("p", { class: "none", text: t("no_signals") }));
    else if (a) {
      const list = el("div", { class: "signals" });
      for (const s of a.signals) {
        const ctl = el("div", { class: "seg-ctl", role: "group", "aria-label": t("signal_ok_q", s.rule) });
        const choices = [["", t("fb_none")], ["CORRECT", t("fb_correct")], ["WRONG", t("fb_wrong")]];
        const initVal = feedback[s.rule] || "";
        const buttons = choices.map(([val, label]) => {
          const b = el("button", { type: "button", "aria-pressed": String(val === initVal), text: label });
          b.disabled = closed || !reviewer;
          b.addEventListener("click", () => {
            if (val) feedback[s.rule] = val; else delete feedback[s.rule];
            for (const x of buttons) x.setAttribute("aria-pressed", String(x === b));
          });
          return b;
        });
        ctl.append(...buttons);
        list.append(el("div", { class: "signal" },
          el("div", { class: "sig-row" }, el("div", { class: "sig-text" }, el("p", { text: s.explanation }), el("div", { class: "code", text: s.rule })),
            el("span", { class: "plus", text: "+" + s.contribution })),
          ctl,
          el("details", {}, el("summary", { text: t("evidence") }), el("pre", { text: JSON.stringify(s.evidence, null, 2) }))));
      }
      box.append(list);
    }
    if (a && a.recommended_actions && a.recommended_actions.length) {
      box.append(el("h3", { text: t("checks_h") }), el("ul", { class: "actions-list" }, ...a.recommended_actions.map((t) => el("li", { text: typeof t === "string" ? t : (t.text || JSON.stringify(t)) }))));
    }

    // ---- verdict (quorum voting; closed cases refuse further votes until an analyst reopens them; admins never vote or reopen)
    const panel = el("div", { class: "verdict" });
    panel.append(el("p", { class: "vote-status", text: voteStatusText(c) }));

    if (closed) {
      const finalLabel = c.verdict ? VERDICT(c.verdict)[0] : t("done");
      const basisNote = c.verdict_basis === "NO_MAJORITY" ? t("no_majority") : "";
      panel.append(el("p", { class: "closed-note", text: t("final_label", finalLabel, basisNote) }));
      if (c.ballots && c.ballots.length > 1) {
        // the analysts' votes and reasons next to each other; ids are shortened, names are not sent
        const list = el("ul", { class: "ballots" });
        c.ballots.forEach((b, i) => {
          const fb = Object.entries(b.signal_feedback || {}).map(([rule, j]) => rule + (j === "CORRECT" ? t("fb_correct_s") : t("fb_wrong_s"))).join(", ");
          list.append(el("li", {},
            el("b", { text: t("analyst_n", i + 1, String(b.analyst_id).slice(0, 8), VERDICT(b.verdict)[0]) }),
            el("span", { text: b.note ? " — " + b.note : t("no_note") }),
            fb ? el("div", { class: "code", text: t("signal_judgement", fb) }) : ""));
        });
        panel.append(el("p", { class: "muted", text: t("compare") }), list);
      }
      if (!reviewer) {
        panel.append(el("p", { class: "muted", text: t("reopen_admin") }));
        box.append(el("h3", { text: t("verdict_h") }), panel);
        return;
      }
      const reason = el("textarea", { maxlength: "1000", placeholder: t("reason_ph"), "aria-label": t("reason_aria") });
      const reopen = el("button", { type: "button", text: t("reopen_btn") });
      reopen.addEventListener("click", async () => {
        const why = reason.value.trim();
        if (why.length < 5) { say(t("reason_short"), "err"); reason.focus(); return; }
        reopen.disabled = true;
        try {
          await api("/cases/" + c.id, { method: "PATCH", body: JSON.stringify({ status: "IN_REVIEW", reason: why }) });
          say(t("reopened"), "ok");
          await loadCases(); const fresh = cases.find((x) => x.id === c.id); if (fresh) await openCase(fresh);
        } catch (e) { say(e.message, "err"); reopen.disabled = false; }
      });
      panel.append(reason, el("div", { class: "save-row" }, reopen));
    } else if (!reviewer) {
      panel.append(el("p", { class: "closed-note", text: t("admin_note", vt.quorum, vt.majority) }));
    } else if (vt.my_verdict) {
      // one vote per analyst per round: nothing left to do here until the case closes
      panel.append(el("p", { class: "closed-note", text: t("voted", VERDICT(vt.my_verdict)[0]) }));
    } else {
      const fs = el("fieldset", { class: "opts" });
      fs.append(el("legend", { class: "muted", text: t("pick_verdict") }));
      for (const v of VERDICT_CODES) {
        const [label, meaning] = VERDICT(v);
        const input = el("input", { type: "radio", name: "verdict", value: v });
        if (vt.my_verdict === v) input.checked = true;
        fs.append(el("label", { class: "opt" }, input, el("div", {}, el("b", { text: label }), el("span", { text: meaning }))));
      }
      const note = el("textarea", { maxlength: "2000", placeholder: t("note_ph"), "aria-label": t("note_aria") });
      if (vt.my_note) note.value = vt.my_note;
      const defaultBtnText = t("save");
      const save = el("button", { type: "button", class: "primary", text: defaultBtnText });
      const hint = el("span", { class: "hint", text: vt.quorum > 1 ? t("hint_quorum", vt.majority, vt.quorum) : t("hint_single") });
      let armed = null;
      const reset = () => { armed = null; save.textContent = defaultBtnText; save.classList.remove("armed"); };
      save.addEventListener("click", async () => {
        const v = (fs.querySelector("input:checked") || {}).value;
        if (!v) { say(t("pick_first"), "err"); return; }
        if (!armed) { // two clicks: a vote can close the case and notify the channel
          save.textContent = t("save_armed", VERDICT(v)[0]); save.classList.add("armed");
          armed = setTimeout(reset, 6000); return;
        }
        clearTimeout(armed); armed = null; save.disabled = true;
        try {
          const out = await api("/cases/" + c.id + "/verdict", { method: "POST", body: JSON.stringify({ verdict: v, note: note.value.trim() || null, signal_feedback: feedback, round: vt.round }) });
          const ov = out.votes || vt;
          if (out.status === "CLOSED") {
            say(t("closed_ok", VERDICT(out.verdict)[0], ov.cast, ov.quorum, out.alert_queued ? t("alert_sent") : t("alert_none")), "ok");
          } else {
            say(t("vote_saved", ov.cast, ov.quorum, ov.remaining, VERDICT(out.my_verdict)[0]), "ok");
          }
          await loadCases(); const fresh = cases.find((x) => x.id === c.id); if (fresh) await openCase(fresh);
        } catch (e) { say(e.message, "err"); save.disabled = false; reset(); }
      });
      panel.append(fs, note, el("div", { class: "save-row" }, save, hint));
    }
    box.append(el("h3", { text: t("verdict_h") }), panel);
  }

  // ---- session --------------------------------------------------------------------------------
  function connected(on) {
    $("app").hidden = !on; $("gate").hidden = on;
    $("login").hidden = on; $("session").hidden = !on;
    clearInterval(pollTimer); pollTimer = null;
    if (on) pollTimer = setInterval(pollCases, POLL_MS);
  }
  $("login").addEventListener("submit", async (e) => {
    e.preventDefault();
    sessionEpoch += 1;
    token = $("token").value.trim().replace(/^Bearer\s+/i, "");
    $("token").value = "";
    if (!token) return;
    try { await loadCases(); connected(true); say(t("connected_ok"), "ok"); }
    catch (_) { sessionEpoch += 1; token = ""; connected(false); }
  });
  $("disconnect").addEventListener("click", () => {
    sessionEpoch += 1;
    token = ""; cases = []; selected = null; connected(false);
    $("detail").replaceChildren(el("p", { class: "muted pad", text: t("pick_case") }));
    $("token").focus();
  });
  $("tabs").addEventListener("click", (e) => { const f = e.target.closest("[data-f]"); if (f) { filter = f.dataset.f; renderList(); } });
  $("reload").addEventListener("click", () => loadCases().catch(() => {}));
  document.addEventListener("visibilitychange", () => {
    if (token && document.visibilityState === "visible") pollCases();
  });
  // Language switch: the static texts are redone by PGI18N; rebuild what this script builds.
  I.init(DICT, () => {
    if (!token) return;
    renderList();
    const cur = cases.find((x) => x.id === selected);
    if (cur) openCase(cur);
  });
})();
