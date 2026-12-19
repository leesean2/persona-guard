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
  assert.throws(() => L.buildCheck({ messages: "  ", channel: "LINKEDIN" }), /Paste at least one/);
  const b = L.buildCheck({ claimedTitle: "CEO", profileUrl: "https://www.linkedin.com/in/someone/" });
  assert.equal(b.handle, "quick-check");
  assert.equal(b.profile_url, null);
  I.setLang("ko");
});
