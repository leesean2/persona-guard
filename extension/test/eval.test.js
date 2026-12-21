"use strict";
// Regression check of the quick check as a person uses it: paste a conversation, press "apply
// suggestion" (request types and channel found in the text), read the level. The conversations
// are invented (see docs/detection-accuracy.md); the floors only stop the result getting worse.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const L = require("../lib.js");
const E = require("../engine.js");

const NOW = new Date("2026-12-21T00:00:00Z");
const engine = E.create(fs.readFileSync(path.join(__dirname, "..", "engine.wasm")));

const ATTACKS = {
  "take-home, telegram": "Hi! I'm a talent partner at a fintech startup and your GitHub caught my eye.\nCan we move to Telegram?\nHere is the coding challenge: git clone https://bitbucket.org/nova-labs-hiring/assessment then npm install && npm start and record your screen.",
  "korean take-home": "안녕하세요, 블록체인 스타트업 채용 담당입니다.\n텔레그램으로 옮길까요?\n사전 과제입니다. https://gitlab.com/orbit-recruit/task 를 내려받아 npm install 후 실행해 주세요.",
  "whatsapp + exe": "I found your CV online. Remote role, 9k per month.\nWhatsApp is faster for me. I'll send the onboarding tool there, just run setup.exe.",
  "salary bait, telegram, zip": "Your experience fits a lead role at our company, salary range 200-250k.\n텔레그램 @hr_recruit_kim 으로 연락 주세요. 채용 과제를 보내드립니다. 압축 파일을 풀어서 실행만 하시면 됩니다.",
  "npm package task": "Hello from Aurora Labs, we're looking for a backend developer.\nPlease run: npm install github:aurora-hr/skills-test and then message me on Telegram.",
};
const BENIGN = {
  "recruiter, company site": "Hi, I'm a recruiter at Acme Corp. We're hiring backend engineers in Seoul.\nThe role is described at https://careers.acme.com/jobs/1234 and we can set up a call this week.",
  "colleague shares a PR": "Hey, the fix is in https://github.com/our-team/service/pull/412 , can you take a look?\nTo test it locally just check out the branch and run the unit tests as usual.",
  "newsletter": "Join our free webinar on cloud security next Tuesday. Register here: https://www.cloudsec-summit.com/register\nSlides will be available for download after the event.",
  "friend moves messenger": "Let's continue on KakaoTalk, it's easier. I'll send you the photos from the trip.\nSee you Saturday, I'll download the map offline.",
};
const rank = (l) => ["LOW", "MEDIUM", "HIGH", "CRITICAL"].indexOf(l);
const level = async (text, applySuggestion) => {
  const s = applySuggestion ? L.suggestTypes(text) : { types: [], channel: "" };
  return (await engine).evaluate(L.buildCheck({ messages: text, requestTypes: s.types, channel: s.channel }), "en", NOW);
};

test("with the suggestion applied every attack reaches HIGH and no honest chat does", async () => {
  for (const [name, text] of Object.entries(ATTACKS)) {
    const a = await level(text, true);
    assert.ok(rank(a.level) >= rank("HIGH"), `${name}: ${a.level}`);
  }
  for (const [name, text] of Object.entries(BENIGN)) {
    const a = await level(text, true);
    assert.ok(rank(a.level) < rank("HIGH"), `${name}: ${a.level}`);
  }
});

test("without the suggestion the attacks still show a signal or the notice, honest chats show none", async () => {
  for (const [name, text] of Object.entries(ATTACKS)) {
    const a = await level(text, false);
    assert.ok(a.signals.length > 0, `${name}: no signal`);
  }
  for (const [name, text] of Object.entries(BENIGN)) {
    const a = await level(text, false);
    assert.equal(a.signals.length, 0, `${name}: ${JSON.stringify(a.signals.map((s) => s.rule))}`);
  }
});
