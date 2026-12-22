"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const L = require("../lib.js");
const { readLinkedInPage } = require("../page-reader.js");

test("only member profile links count, in canonical form", () => {
  assert.deepEqual(L.linkedinProfile("https://kr.linkedin.com/in/jane-doe-123/?trk=x#a"),
    { slug: "jane-doe-123", url: "https://www.linkedin.com/in/jane-doe-123/" });
  assert.equal(L.linkedinProfile("https://www.linkedin.com/in/%EA%B9%80%EC%B2%A0%EC%88%98").slug, "김철수");
  for (const bad of [
    "https://www.linkedin.com/company/acme", "https://www.linkedin.com/in/", "https://www.linkedin.com/in/ab",
    "https://linkedin.com.evil.example/in/jane", "https://evil-linkedin.com/in/jane",
    "https://lіnkedin.com/in/jane", "https://u:p@www.linkedin.com/in/jane", "ftp://www.linkedin.com/in/jane",
    "https://www.linkedin.com/in/a%2Fb%2Fc", "javascript:alert(1)", "", null,
  ]) assert.equal(L.linkedinProfile(bad), null, String(bad));
});

test("the server must be https, or http on this computer", () => {
  assert.equal(L.serverOrigin(" https://pg.example.com/some/path "), "https://pg.example.com");
  assert.equal(L.serverOrigin("http://localhost:8080"), "http://localhost:8080");
  for (const bad of ["http://pg.example.com", "https://u:p@pg.example.com", "pg.example.com", "ftp://x.example", ""])
    assert.equal(L.serverOrigin(bad), null, bad);
});

test("messages: one per line, '나:' marks the reporter's own", () => {
  assert.deepEqual(L.parseMessages("안녕하세요\n\n 나: 네 \nme: ok\n   "), [
    { direction: "INBOUND", body: "안녕하세요" },
    { direction: "OUTBOUND", body: "네" },
    { direction: "OUTBOUND", body: "ok" },
  ]);
});

test("buildReport makes the POST /reports body and refuses what the server would", () => {
  const body = L.buildReport({
    handle: " jane-doe ", profileUrl: "https://www.linkedin.com/in/jane-doe/", claimedTitle: "CTO at Acme",
    requestTypes: ["CODING_TEST", "NOPE"], attachments: true, channel: "TELEGRAM", messages: "git clone x\n나: 알겠습니다",
    summary: "  과제라며 저장소 실행을 요구  ", urls: "https://a.example/x", actionTaken: "",
  });
  assert.equal(body.platform, "LINKEDIN");
  assert.equal(body.handle, "jane-doe");
  assert.equal(body.channel, "TELEGRAM");
  assert.deepEqual(body.request_types, ["CODING_TEST"]);
  assert.equal(body.summary, "과제라며 저장소 실행을 요구");
  assert.equal(body.action_taken, null);
  assert.deepEqual(body.snapshot, { claimed_title: "CTO at Acme", claimed_company: null });
  assert.equal(body.messages.length, 2);
  const need = (f, re) => assert.throws(() => L.buildReport({ handle: "h", summary: "s", ...f }), re);
  need({ handle: " " }, /상대 계정/);
  need({ summary: "" }, /어떤 일/);
  need({ profileUrl: "javascript:alert(1)" }, /http/);
  need({ urls: "ftp://x" }, /링크/);
  need({ urls: Array.from({ length: 21 }, (_, i) => "https://a.example/" + i).join(" ") }, /20개/);
  need({ messages: Array.from({ length: 201 }, (_, i) => "m" + i).join("\n") }, /200개/);
  need({ messages: "x".repeat(10001) }, /1만 자/);
  need({ messages: Array.from({ length: 150 }, () => "가".repeat(9000)).join("\n") }, /2MB/);
});

test("server errors are explained in Korean", () => {
  assert.match(L.explain(401, null), /토큰/);
  assert.match(L.explain(429, null), /1시간/);
  assert.match(L.explain(400, { error: { message: "handle must be 1-300 characters" } }), /상대 계정/);
  assert.match(L.explain(500, null), /500/);
});

// ---- page reader, with a fake page ---------------------------------------------------------
const fakeDoc = ({ h1, headline, link, selection } = {}) => {
  const node = (t, extra = {}) => ({ textContent: t, ...extra });
  const main = {
    querySelector(sel) {
      if (sel === "h1") return h1 ? node(h1) : null;
      if (sel.startsWith("div.text-body-medium")) return headline ? node(headline) : null;
      if (sel.startsWith("a[href")) return link ? node(link.text, { href: link.href }) : null;
      return null;
    },
  };
  return { querySelector: (s) => (s === "main" ? main : null), getSelection: () => selection || "" };
};
const loc = (href) => { const u = new URL(href); return { href, hostname: u.hostname, pathname: u.pathname }; };

test("page reader: profile page gives the address and the selected text only", () => {
  const r = readLinkedInPage(fakeDoc({ h1: "  Jane   Doe ", headline: "Senior Recruiter at Acme", selection: "hello" }),
    loc("https://www.linkedin.com/in/jane-doe/"));
  assert.deepEqual(r, { onLinkedIn: true, url: "https://www.linkedin.com/in/jane-doe/", selection: "hello" });
  const form = L.prefill(r);
  assert.equal(form.handle, "jane-doe");
  assert.equal(form.profileUrl, "https://www.linkedin.com/in/jane-doe/");
});

test("page reader: conversation gives only the selected text", () => {
  const r = readLinkedInPage(fakeDoc({ link: { text: "Jane Doe", href: "https://www.linkedin.com/in/jane-doe/" }, selection: "Jane Doe\n10:01\nhi" }),
    loc("https://www.linkedin.com/messaging/thread/2-abc/"));
  assert.equal(L.prefill(r).handle, "");
  assert.equal(L.prefill(r).selection, "Jane Doe\n10:01\nhi");
});

test("page reader: other sites are not read", () => {
  const r = readLinkedInPage(fakeDoc({ h1: "secret" }), loc("https://bank.example.com/in/jane"));
  assert.deepEqual(r, { onLinkedIn: false });
  assert.equal(L.prefill(r).handle, "");
  assert.equal(L.prefill(null).onLinkedIn, false);
});

test("english: errors, labels and levels follow the chosen language", () => {
  const I = require("../i18n.js");
  try {
    I.setLang("en-US");
    assert.equal(I.lang(), "en");
    assert.throws(() => L.buildReport({ handle: " ", summary: "x" }), /account/);
    assert.match(L.explain(429, null), /hourly/);
    assert.match(L.explain(400, { error: { message: "summary too long" } }), /description/);
    assert.equal(L.levelLabel("CRITICAL"), "Very high");
    assert.equal(L.requestTypes()[0][1], "Job or recruiting offer");
    assert.equal(I.t("msg_count", 3, 200), "3 messages (max 200)");
  } finally { I.setLang("ko"); }
  assert.equal(L.levelLabel("LOW"), "낮음");
});

test("every key exists in both languages and the popup only uses known keys", () => {
  const I = require("../i18n.js");
  const ko = Object.keys(I.DICT.ko).sort(), en = Object.keys(I.DICT.en).sort();
  assert.deepEqual(ko, en);
  const html = require("node:fs").readFileSync(require("node:path").join(__dirname, "../popup.html"), "utf8");
  for (const m of html.matchAll(/data-i18n(?:-placeholder)?="([^"]+)"/g)) assert.ok(ko.includes(m[1]), m[1]);
  assert.equal(I.norm("ko-KR"), "ko"); assert.equal(I.norm("fr"), null);
  // No Hangul in the English dictionary.
  for (const [k, v] of Object.entries(I.DICT.en)) if (k !== "switch_to") assert.ok(!/[가-힣]/.test(v), k);
});

test("the indicator list: @ is an account, links are cut down to the host, junk is dropped", () => {
  assert.deepEqual(L.parseIocs("Bad.Example\n# note\nhttps://evil.test/path?x=1\n@Fake_HR\nnot a domain\n\nx"),
    { domains: ["bad.example", "evil.test"], handles: ["fake_hr"] });
});

test("quick check: a profile alone is enough, with typed counts and domains", () => {
  const b = L.buildCheck({ handle: "@jane-doe", companyDomain: "https://www.Acme.com/about", companyDomainVerified: true,
    senderEmail: "Recruiter@acme-corp.com", followers: "1,200", following: "x", posts: "3" });
  assert.equal(b.handle, "jane-doe");
  assert.equal(b.snapshot.followers_count, 1200);
  assert.equal(b.snapshot.following_count, undefined);
  assert.equal(b.snapshot.post_count, 3);
  assert.equal(b.snapshot.sender_email_domain, "acme-corp.com");
  assert.equal(b.snapshot.claimed_company_domain, "acme.com");
  assert.equal(b.snapshot.claimed_company_domain_source, "VERIFIED");
  assert.throws(() => L.buildCheck({}), /./);
});

test("profile facts are found in pasted text and used by the check", () => {
  const f = L.findProfileFacts("Jane Doe\nSenior Recruiter\n팔로워 2,915명\n500+명 1촌\nhttps://www.linkedin.com/in/jane-doe-1/\nmail jane@Acme-Corp.com");
  assert.deepEqual(f, { followers: 2915, senderEmail: "acme-corp.com", handle: "jane-doe-1" });
  assert.equal(L.findProfileFacts("1,200 followers · 80 following").following, 80);
  const b = L.buildCheck({ profileText: "팔로워 12명 팔로잉 900명" });
  assert.equal(b.snapshot.followers_count, 12);
  assert.equal(b.snapshot.following_count, 900);
});

test("profile facts: the join date becomes the account's creation month", () => {
  assert.equal(L.findProfileFacts("이 프로필 정보\n가입: 2026년 11월").joined, "2026-11");
  assert.equal(L.findProfileFacts("About this profile\nJoined March 2021").joined, "2021-03");
  assert.equal(L.findProfileFacts("Joined Sept. 2019").joined, "2019-09");
  assert.equal(L.findProfileFacts("가입 1999년 3월").joined, undefined); // before LinkedIn existed
  assert.equal(L.findProfileFacts("팔로워 12명").joined, undefined);
  const b = L.buildCheck({ profileText: "가입: 2026년 11월", claimedTitle: "CEO" });
  assert.equal(b.snapshot.account_created_at, "2026-11-01T00:00:00Z");
});

test("wording in messages suggests request types and a channel, nothing more", () => {
  const s = L.suggestTypes("좋은 포지션이 있어 연락드립니다. 텔레그램으로 옮겨 주세요. git clone https://git.example/x 후 npm install 실행해 주세요.");
  for (const c of ["JOB_OFFER", "CHANNEL_MOVE", "FILE_INSTALL", "LINK_CLICK"]) assert.ok(s.types.includes(c), c);
  assert.equal(s.channel, "TELEGRAM");
  assert.deepEqual(L.suggestTypes("Thanks for connecting, nice to meet you."), { types: [], channel: "" });
});

test("details handed to the report form reach the report body the quick check scored", () => {
  const input = { profileText: "팔로워 12명 가입: 2026년 11월", companyDomain: "acme.com", senderEmail: "x@gmail.com", claimedCompany: "Acme" };
  const carried = L.carryFields(input);
  const rep = L.buildReport(Object.assign({ handle: "jane", summary: "s", claimedTitle: "CEO" }, carried));
  const chk = L.buildCheck(Object.assign({ claimedTitle: "CEO" }, input));
  assert.deepEqual(rep.snapshot, chk.snapshot);
  assert.equal(rep.snapshot.account_created_at, "2026-11-01T00:00:00Z");
});

test("hardening: huge pasted text is cut before analysis and stays fast; {n} in pasted text is not expanded", () => {
  const worst = ["a".repeat(400000), "a.".repeat(200000), " www." + "a.".repeat(200000), "1,".repeat(200000), "a@".repeat(200000), "https://" + "a".repeat(400000)];
  for (const text of worst) {
    const t0 = Date.now();
    L.findProfileFacts(text); L.suggestTypes(text);
    assert.ok(Date.now() - t0 < 500, "analysis of a huge paste must stay fast (" + (Date.now() - t0) + " ms)");
  }
  const I = require("../i18n.js");
  assert.equal(I.t("qc_found", "{1} $& {0}"), "찾은 값: {1} $& {0}");
});

test("profile facts: hostile long text is handled quickly", () => {
  for (const s of ["1,".repeat(9999) + "x", "a.".repeat(10000), "a@" + "a.".repeat(10000), "-".repeat(20000) + "@", "http://" + "a".repeat(20000)]) {
    const t0 = Date.now(); L.findProfileFacts(s); assert.ok(Date.now() - t0 < 300, s.slice(0, 12) + " took " + (Date.now() - t0) + "ms");
  }
});

test("carried profile details keep only the email's domain", () => {
  assert.equal(L.carryFields({ senderEmail: "Talent@Gmail.com" }).senderEmail, "Gmail.com");
});

test("masking hides ID, phone and card numbers and the start of emails, and keeps what detection needs", () => {
  const src = "연락처 010-1234-5678, +82 10 9876 5432 / 주민번호 900101-1234567 / 카드 4539 1488 0343 6467 / mail jane.doe@acme-corp.com\nhttps://evil.example/x 텔레그램으로 옮기자 12345678";
  const r = L.maskSensitive(src);
  assert.equal(r.count, 5);
  assert.ok(!/010-1234|9876 5432|900101|4539|jane\.doe/.test(r.text), r.text);
  assert.ok(/\*\*\*@acme-corp\.com/.test(r.text) && r.text.includes("https://evil.example/x") && r.text.includes("텔레그램으로 옮기자"));
  assert.ok(r.text.includes("12345678"), "an ordinary number is left alone");
  assert.equal(L.maskSensitive("4539 1488 0343 6468").count, 0, "digits that fail the card check stay");
  const t0 = Date.now(); L.maskSensitive("1 ".repeat(100000) + "a@".repeat(100000)); assert.ok(Date.now() - t0 < 1500, "masking a huge paste stays fast");
});

test("resident registration and card numbers are hidden even with the option off", () => {
  const r = L.maskSensitive("900101-1234567 4111 1111 1111 1111 010-1234-5678 jane@acme.com", true);
  assert.equal(r.count, 2);
  assert.ok(r.text.includes("010-1234-5678") && r.text.includes("jane@acme.com"), r.text);
  assert.ok(!r.text.includes("1234567 ") && !r.text.includes("4111"), r.text);
  assert.equal(L.maskSensitive("외국인 900101-5234567, 9912318234567", true).count, 2, "foreign registration numbers too");
  assert.equal(L.maskSensitive("1734567890123, 991301-5234567, 900101-9234567", true).count, 0, "timestamps and impossible dates stay");
});
