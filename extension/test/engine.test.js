"use strict";
// The offline check's engine (extension/engine.wasm, built by scripts/build-engine-wasm.sh) is the
// server's own rule code: these check it loads, scores like the server and never throws away
// input errors as a crash.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const L = require("../lib.js");
const I = require("../i18n.js");
const E = require("../engine.js");

const NOW = new Date("2026-12-19T00:00:00Z");
const engine = E.create(fs.readFileSync(path.join(__dirname, "..", "engine.wasm")));

test("a lure (job offer, move to Telegram, run our repo) is at least HIGH and says why", async () => {
  const e = await engine;
  const body = L.buildCheck({
    messages: "Great profile! Let's continue on Telegram.\nPlease clone our repo and run npm install before the interview.",
    requestTypes: ["JOB_OFFER", "CHANNEL_MOVE", "FILE_INSTALL"], channel: "TELEGRAM",
  });
  const a = e.evaluate(body, "en", NOW);
  assert.ok(L.mustStop(a.level), JSON.stringify(a));
  assert.ok(a.signals.length > 0 && a.signals.every((s) => s.explanation));
  assert.ok(a.recommended_actions.length > 0);
  // Same input, Korean text.
  const ko = e.evaluate(body, "ko", NOW);
  assert.equal(ko.level, a.level);
  assert.match(ko.signals[0].explanation, /[가-힣]/);
});

test("an ordinary message stays LOW", async () => {
  const a = (await engine).evaluate(L.buildCheck({ messages: "Thanks for connecting, nice to meet you." }), "en", NOW);
  assert.equal(a.level, "LOW");
  assert.equal(L.mustStop(a.level), false);
});

test("input errors come back as errors, the engine keeps working", async () => {
  const e = await engine;
  assert.throws(() => e.evaluate({ platform: "LINKEDIN", handle: "", channel: "LINKEDIN", summary: "x" }, "en", NOW), /handle/);
  assert.equal(e.evaluate(L.buildCheck({ messages: "hello" }), "en", NOW).level, "LOW");
});

test("the offline check needs something to score and files nothing about the contact", () => {
  I.setLang("en");
  assert.throws(() => L.buildCheck({ messages: "  ", channel: "LINKEDIN" }), /Enter at least one/);
  const b = L.buildCheck({ claimedTitle: "CEO", profileUrl: "https://www.linkedin.com/in/someone/" });
  assert.equal(b.handle, "quick-check");
  assert.equal(b.profile_url, null);
  I.setLang("ko");
});

test("a link is found when it is glued to Korean text or hides invisible characters", async () => {
  const e = await engine;
  const iocs = L.parseIocs("hxxps://bad-recruit[.]example");
  for (const messages of ["링크:https://bad-recruit.example/a", "여기서 받으세요(https://bad-recruit.example/a)입니다",
    "https://bad-recruit.example에서 받으세요", "\u200bhttps://bad-\u200brecruit.example/a"]) {
    const a = e.evaluate(L.buildCheck({ messages }), "ko", NOW, { iocs });
    assert.ok(a.signals.some((s) => s.rule === "IOC_DOMAIN_MATCH"), messages + JSON.stringify(a));
  }
});

test("the person's own indicator list makes the IOC rules work on the device", async () => {
  const e = await engine;
  const body = L.buildCheck({ messages: "Interview here: https://jobs.bad-recruit.example/apply", requestTypes: ["JOB_OFFER"] });
  assert.ok(!e.evaluate(body, "en", NOW).signals.some((s) => s.rule === "IOC_DOMAIN_MATCH"));
  const a = e.evaluate(body, "en", NOW, { iocs: L.parseIocs("bad-recruit.example\n@fake_hr") });
  assert.ok(a.signals.some((s) => s.rule === "IOC_DOMAIN_MATCH"), JSON.stringify(a));
  assert.ok(L.mustStop(a.level), a.level);
});

test("a registry answer (young domain) makes the domain rules work, and the engine says which domains to ask about", async () => {
  const e = await engine;
  const body = L.buildCheck({ messages: "Please see https://careers-acme-example.com/role", requestTypes: ["JOB_OFFER"] });
  const a = e.evaluate(body, "en", NOW);
  assert.ok(a.lookup_domains.includes("careers-acme-example.com"), JSON.stringify(a.lookup_domains));
  const young = new Date(NOW.getTime() - 5 * 86400000).toISOString();
  const b = e.evaluate(body, "en", NOW, { domain_checks: { "careers-acme-example.com": { status: "REGISTERED", registered_at: young } } });
  assert.ok(b.signals.some((s) => s.rule === "NET_LINK_DOMAIN_NEW"), JSON.stringify(b.signals));
  // An unknown answer never becomes a signal.
  const c = e.evaluate(body, "en", NOW, { domain_checks: { "careers-acme-example.com": { status: "UNKNOWN" } } });
  assert.deepEqual(c.signals.map((s) => s.rule), a.signals.map((s) => s.rule));
});

test("the steps are worded for one person, not for a security team", async () => {
  const e = await engine;
  for (const lang of ["ko", "en"]) {
    const a = e.evaluate(L.buildCheck({ messages: "Run our repo", requestTypes: ["FILE_INSTALL", "JOB_OFFER", "CHANNEL_MOVE"], channel: "TELEGRAM" }), lang, NOW);
    const text = a.recommended_actions.join(" ");
    assert.doesNotMatch(text, /보안팀 검토를 기다리|wait for the security team/);
    assert.doesNotMatch(text, /Report again|다시 신고/);
  }
});

test("a profile alone (no conversation) can raise a signal on the device", async () => {
  const e = await engine;
  const body = L.buildCheck({ claimedCompany: "Acme", companyDomain: "acme.com", senderEmail: "hr@acme-careers.net", followers: "4", posts: "0", claimedTitle: "CEO" });
  const a = e.evaluate(body, "en", NOW);
  assert.ok(a.signals.length > 0, JSON.stringify(a));
  assert.ok(a.signals.some((s) => /^(META|IDENT)_/.test(s.rule)), JSON.stringify(a.signals));
});

test("a lure chain that stays LOW still gets a notice; HIGH and plain chats do not", () => {
  const L = require("../lib.js");
  assert.ok(L.chainSeen({ level: "LOW", signals: [{ rule: "SEQ_GROOMING_TO_PAYLOAD" }] }));
  assert.ok(L.chainSeen({ level: "MEDIUM", signals: [{ rule: "SEQ_DIRECT_PAYLOAD" }] }));
  assert.equal(L.chainSeen({ level: "HIGH", signals: [{ rule: "SEQ_DIRECT_PAYLOAD" }] }), false); // the stop notice covers it
  assert.equal(L.chainSeen({ level: "LOW", signals: [{ rule: "NET_MEETING_LOOKALIKE" }] }), false);
  assert.equal(L.chainSeen({ level: "LOW", signals: [] }), false);
  assert.equal(L.chainSeen({ level: "LOW" }), false);
});

test("text only (no request types): the chain is LOW or MEDIUM, and the notice shows", async () => {
  const a = (await engine).evaluate(L.buildCheck({
    messages: "Can we move to Telegram?\nPlease git clone https://bitbucket.org/nova-labs-hiring/assessment then npm install && npm start before the call.",
  }), "en", NOW);
  assert.ok(a.signals.some((s) => /^SEQ_/.test(s.rule)), JSON.stringify(a));
  assert.equal(L.mustStop(a.level), false);
  assert.ok(L.chainSeen(a));
});
