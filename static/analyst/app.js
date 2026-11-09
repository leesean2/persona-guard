"use strict";
// Analyst screen. DOM is built with textContent only: report fields are attacker-controlled.
(function () {
  const $ = (id) => document.getElementById(id);
  const LEVELS = { LOW: "낮음", MEDIUM: "중간", HIGH: "높음", CRITICAL: "치명" };
  const VERDICTS = {
    TRUE_POSITIVE: ["정탐", "사칭·악성 요청이 확인됨"],
    FALSE_POSITIVE: ["오탐", "진짜 접촉으로 확인됨"],
    UNDETERMINED: ["판단 불가", "확인할 수 없음"],
  };
  const STATUS = { NEW: "신규", IN_REVIEW: "검토 중", CLOSED: "완료" };
  const THRESHOLDS = [30, 55, 80]; // MEDIUM, HIGH, CRITICAL start here

  let token = "";
  let cases = [];
  let selected = null; // case id
  let filter = "open";
  let msgTimer = null;

  function el(tag, props, ...kids) {
    const n = document.createElement(tag);
    if (props) for (const [k, v] of Object.entries(props)) {
      if (k === "class") n.className = v; else if (k === "text") n.textContent = v;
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
  const when = (iso) => { try { return new Date(iso).toLocaleString("ko-KR", { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit" }); } catch (_) { return ""; } };

  async function api(path, opts) {
    const res = await fetch("/api/v1" + path, Object.assign({ headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" } }, opts));
    let body = null; try { body = await res.json(); } catch (_) { /* no body */ }
    if (res.status === 401) throw new Error("토큰이 잘못되었거나 만료되었습니다. 다시 입력하세요.");
    if (res.status === 403) throw new Error("분석가 권한이 필요한 토큰입니다.");
    if (!res.ok) throw new Error((body && body.error && body.error.message) || ("요청 실패 (" + res.status + ")"));
    return body;
  }

  // ---- queue ----------------------------------------------------------------------------------
  const isOpen = (c) => c.status !== "CLOSED";
  function visible() { return cases.filter((c) => filter === "all" || (filter === "closed" ? !isOpen(c) : isOpen(c))); }
  function renderList() {
    $("n-open").textContent = cases.filter(isOpen).length;
    $("n-closed").textContent = cases.filter((c) => !isOpen(c)).length;
    for (const b of $("tabs").querySelectorAll("[data-f]")) b.setAttribute("aria-pressed", String(b.dataset.f === filter));
    const ul = $("cases"); ul.replaceChildren();
    const rows = visible();
    $("empty").hidden = rows.length > 0;
    for (const c of rows) {
      const state = isOpen(c) ? (STATUS[c.status] || c.status) : ((VERDICTS[c.verdict] || [c.verdict || "완료"])[0]);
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
    }
  }
  async function loadCases() {
    try { cases = (await api("/cases")).items; renderList(); }
    catch (e) { say(e.message, "err"); throw e; }
  }

  // ---- detail ---------------------------------------------------------------------------------
  async function openCase(c) {
    selected = c.id; renderList();
    const box = $("detail"); box.classList.remove("enter");
    box.replaceChildren(el("p", { class: "muted pad", text: "불러오는 중" }));
    try {
      const r = await api("/reports/" + c.report_id);
      renderDetail(c, r);
    } catch (e) { box.replaceChildren(el("p", { class: "pad", text: e.message })); say(e.message, "err"); }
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
    const track = el("div", { class: "bar-track", role: "img", "aria-label": "점수 " + Math.round(a.score) + " / 100" }, fill);
    const ticks = el("div", { class: "ticks" }, el("span", { text: "0" }));
    for (const t of THRESHOLDS) {
      const line = el("div", { class: "tickline" }); line.style.left = t + "%"; track.append(line);
      const lab = el("span", { text: String(t) }); lab.style.left = t + "%"; ticks.append(lab);
    }
    const end = el("span", { text: "100" }); end.style.left = "100%"; ticks.append(end);
    const card = el("div", { class: "score " + a.level },
      el("div", { class: "score-top" }, el("span", { class: "score-fig", text: String(Math.round(a.score)) }),
        el("span", { class: "score-lv" }, dot(a.level), el("span", { text: LEVELS[a.level] || a.level }))),
      track, ticks);
    if (total > 100) card.append(el("p", { class: "score-note", text: "신호 합계 " + Math.round(total) + " → 점수는 100까지만 올라갑니다 (눈금 밖은 잘림). 강조색은 가장 크게 더한 신호입니다." }));
    else card.append(el("p", { class: "score-note", text: "막대의 칸은 신호별 가산점(0~100 눈금)이고, 강조색은 가장 크게 더한 신호입니다." }));
    return card;
  }

  function renderDetail(c, r) {
    const box = $("detail"); box.replaceChildren(); box.classList.add("enter");
    const a = r.assessment;
    box.append(el("div", { class: "head" },
      el("h2", { text: r.account.handle }),
      el("p", { class: "meta" }, el("span", { text: r.account.platform + " · " + r.channel }),
        el("span", { text: "접수 " + when(r.created_at) }), el("span", { class: "mono", text: "케이스 " + c.id }))));
    if (a) box.append(scoreCard(a)); else box.append(el("p", { class: "muted", text: "아직 평가가 없습니다" }));

    box.append(el("h3", { text: "신고 내용" }), el("p", { class: "summary", text: r.summary }));
    if (r.request_types && r.request_types.length) box.append(el("p", { class: "req", text: "요청 유형 " + r.request_types.join(" · ") + (r.attachments_received ? " · 첨부 수신" : "") }));

    const feedback = {};
    box.append(el("h3", { text: "탐지된 신호" + (a && a.signals.length ? " " + a.signals.length : "") }));
    if (a && a.signals.length === 0) box.append(el("p", { class: "none", text: "탐지된 신호가 없습니다" }));
    else if (a) {
      const list = el("div", { class: "signals" });
      for (const s of a.signals) {
        const ctl = el("div", { class: "seg-ctl", role: "group", "aria-label": s.rule + " 신호가 맞았는지" });
        const choices = [["", "판단 안 함"], ["CORRECT", "신호가 맞음"], ["WRONG", "신호가 틀림"]];
        const buttons = choices.map(([val, label]) => {
          const b = el("button", { type: "button", "aria-pressed": String(val === ""), text: label });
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
          el("details", {}, el("summary", { text: "근거" }), el("pre", { text: JSON.stringify(s.evidence, null, 2) }))));
      }
      box.append(list);
    }
    if (a && a.recommended_actions && a.recommended_actions.length) {
      box.append(el("h3", { text: "확인 절차" }), el("ul", { class: "actions-list" }, ...a.recommended_actions.map((t) => el("li", { text: typeof t === "string" ? t : (t.text || JSON.stringify(t)) }))));
    }

    // ---- verdict
    const panel = el("div", { class: "verdict" });
    if (c.status === "CLOSED") panel.append(el("p", { class: "closed-note", text: "이미 판정됨: " + ((VERDICTS[c.verdict] || [c.verdict])[0]) + ". 다른 판정으로 바꾸면 변경 알림이 다시 전송될 수 있고, 같은 판정을 다시 저장하면 알림은 가지 않습니다." }));
    const fs = el("fieldset", { class: "opts" });
    fs.append(el("legend", { class: "muted", text: "판정 선택" }));
    for (const [v, [label, meaning]] of Object.entries(VERDICTS)) {
      fs.append(el("label", { class: "opt" }, el("input", { type: "radio", name: "verdict", value: v }), el("div", {}, el("b", { text: label }), el("span", { text: meaning }))));
    }
    const note = el("textarea", { maxlength: "2000", placeholder: "판정 근거 (예: 공식 대표번호로 담당자 확인)", "aria-label": "판정 메모" });
    const save = el("button", { type: "button", class: "primary", text: "판정 저장" });
    const hint = el("span", { class: "hint", text: "한 번 더 누르면 저장됩니다. 접수 알림이 갔던 케이스는 저장 후 최종 판정 알림이 채널로 전송됩니다." });
    let armed = null;
    const reset = () => { armed = null; save.textContent = "판정 저장"; save.classList.remove("armed"); };
    save.addEventListener("click", async () => {
      const v = (fs.querySelector("input:checked") || {}).value;
      if (!v) { say("판정을 먼저 고르세요", "err"); return; }
      if (!armed) { // two clicks: a verdict closes the case and can notify the channel
        save.textContent = "저장 · " + VERDICTS[v][0]; save.classList.add("armed");
        armed = setTimeout(reset, 6000); return;
      }
      clearTimeout(armed); armed = null; save.disabled = true;
      try {
        const out = await api("/cases/" + c.id + "/verdict", { method: "POST", body: JSON.stringify({ verdict: v, note: note.value.trim() || null, signal_feedback: feedback }) });
        say("판정을 저장했습니다: " + ((VERDICTS[out.verdict] || [out.verdict])[0]) + ". " + (out.alert_queued
          ? "최종 판정 알림을 보냈습니다. 설정된 채널(Mattermost·Slack)에서 확인하세요."
          : "이 판정은 알림 대상이 아닙니다 (같은 판정이거나, 접수 알림이 가지 않은 케이스이거나, 알림이 꺼져 있음)."), "ok");
        await loadCases(); const fresh = cases.find((x) => x.id === c.id); if (fresh) await openCase(fresh);
      } catch (e) { say(e.message, "err"); save.disabled = false; reset(); }
    });
    panel.append(fs, note, el("div", { class: "save-row" }, save, hint));
    box.append(el("h3", { text: "판정" }), panel);
  }

  // ---- session --------------------------------------------------------------------------------
  function connected(on) {
    $("app").hidden = !on; $("gate").hidden = on;
    $("login").hidden = on; $("session").hidden = !on;
  }
  $("login").addEventListener("submit", async (e) => {
    e.preventDefault();
    token = $("token").value.trim().replace(/^Bearer\s+/i, "");
    $("token").value = "";
    if (!token) return;
    try { await loadCases(); connected(true); say("연결되었습니다", "ok"); }
    catch (_) { token = ""; connected(false); }
  });
  $("disconnect").addEventListener("click", () => {
    token = ""; cases = []; selected = null; connected(false);
    $("detail").replaceChildren(el("p", { class: "muted pad", text: "왼쪽에서 케이스를 고르세요" }));
    $("token").focus();
  });
  $("tabs").addEventListener("click", (e) => { const f = e.target.closest("[data-f]"); if (f) { filter = f.dataset.f; renderList(); } });
  $("reload").addEventListener("click", () => loadCases().catch(() => {}));
})();
