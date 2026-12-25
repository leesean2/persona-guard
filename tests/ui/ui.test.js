"use strict";
// Browser tests of the two screens served by the app: the report form and the analyst console.
// They start the real binary against PostgreSQL (DATABASE_URL) and drive it with Chromium, so
// they catch what unit tests cannot: a broken script, a missing translation, a lost selection,
// a token written to storage, markup injected from report text.
//
//   cargo build && npm ci && npx playwright install chromium && node --test
//
// Env: DATABASE_URL (required), PG_BIN (default ../../target/debug/persona-guard),
// PW_CHROMIUM (path of a Chromium binary, optional).
const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const path = require("node:path");
const { spawn } = require("node:child_process");
const { chromium } = require("playwright");

const SECRET = "ui-test-secret-0123456789abcdef-xyz";
const BIN = process.env.PG_BIN || path.join(__dirname, "../../target/debug/persona-guard");
const HANGUL = /[가-힣]/;

const b64 = (o) => Buffer.from(typeof o === "string" ? o : JSON.stringify(o)).toString("base64url");
function jwt(sub, role) {
  const head = b64({ alg: "HS256", typ: "JWT" });
  const body = b64({ sub, role, exp: Math.floor(Date.now() / 1000) + 3600 });
  const sig = crypto.createHmac("sha256", SECRET).update(head + "." + body).digest("base64url");
  return head + "." + body + "." + sig;
}
const MEMBER = jwt("11111111-1111-4111-8111-111111111111", "MEMBER");
const ANALYST = jwt("33333333-3333-4333-8333-333333333333", "ANALYST");

async function startServer(port, lang) {
  assert.ok(process.env.DATABASE_URL, "DATABASE_URL is required");
  const child = spawn(BIN, [], {
    env: { ...process.env, JWT_SECRET: SECRET, BIND_ADDR: `127.0.0.1:${port}`, APP_LANG: lang,
      DOMAIN_CHECKS: "false", EVAL_WORKERS: "2", RUST_LOG: "warn" },
    stdio: ["ignore", "inherit", "inherit"],
  });
  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 100; i++) {
    try { if ((await fetch(base + "/ready")).ok) return { child, base }; } catch (_) { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 200));
  }
  child.kill();
  throw new Error("server did not become ready");
}

let browser;
test.before(async () => {
  browser = await chromium.launch(process.env.PW_CHROMIUM ? { executablePath: process.env.PW_CHROMIUM } : {});
});
test.after(async () => { await browser.close(); });

async function newPage(locale) {
  const ctx = await browser.newContext({ locale, viewport: { width: 1200, height: 900 } });
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push("pageerror: " + e.message));
  page.on("console", (m) => { if (m.type() === "error") errors.push("console: " + m.text()); });
  return { page, errors, ctx };
}

test("English server: report form and analyst console, language switch, no injection", async () => {
  const { child, base } = await startServer(18231, "en");
  try {
    const { page, errors } = await newPage("ko-KR"); // the server default wins over the browser
    await page.goto(base + "/report");
    assert.equal(await page.getAttribute("html", "lang"), "en");
    await page.fill("#token", MEMBER);
    await page.click("#login button[type=submit]");
    await page.waitForSelector("#report:not([hidden])");
    assert.equal(await page.$eval("#platform", (e) => e.options[e.selectedIndex].text), "LinkedIn");

    // Switching language keeps what was typed and chosen, and translates the options.
    await page.fill("#handle", "ui-recruiter");
    await page.selectOption("#platform", "TELEGRAM");
    await page.click("#lang");
    assert.equal(await page.getAttribute("html", "lang"), "ko");
    assert.equal(await page.inputValue("#handle"), "ui-recruiter");
    assert.equal(await page.$eval("#platform", (e) => e.value), "TELEGRAM");
    assert.match(await page.$eval("#platform", (e) => e.options[e.selectedIndex].text), HANGUL);
    await page.click("#lang");
    assert.equal(await page.getAttribute("html", "lang"), "en");
    await page.selectOption("#platform", "LINKEDIN");

    // Only the language code is stored; never the token.
    const stored = await page.evaluate(() => JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage }) + document.cookie);
    assert.ok(!stored.includes(MEMBER) && !stored.includes("eyJ"), "token must not be stored");
    assert.match(stored, /"pg-lang":"en"/);

    // File a report whose text is hostile markup; it must show as text.
    await page.fill("#profile_url", "https://www.linkedin.com/in/ui-recruiter/");
    await page.fill("#messages", "Hi, let us move to Telegram\nPlease git clone https://github.com/x/y and npm install then run");
    await page.fill("#summary", "<img src=x onerror=window.__xss=1> asked me to run a repo named cv\u202Egpj.exe");
    await page.click("#submit");
    await page.waitForSelector("#done:not([hidden])", { timeout: 15000 });
    assert.equal(await page.evaluate(() => window.__xss), undefined);
    assert.ok(!HANGUL.test(await page.textContent("#done")), "English result has no Korean text");

    // Analyst console.
    const a = await newPage("ko-KR");
    await a.page.goto(base + "/analyst");
    await a.page.fill("#token", ANALYST);
    await a.page.click("#login button");
    await a.page.waitForSelector("#cases li", { timeout: 15000 });
    await a.page.click("#cases li");
    await a.page.waitForFunction(() => document.querySelector("#detail").textContent.includes("ui-recruiter"));
    assert.equal(await a.page.evaluate(() => window.__xss), undefined);
    const detail = await a.page.textContent("#detail");
    assert.ok(detail.includes("cv[U+202E]gpj.exe"), "a right-to-left override is shown, not obeyed");
    assert.ok(!HANGUL.test(detail.replace(/한국어/g, "")), "English console shows no Korean text");
    await a.page.click("#lang");
    assert.match(await a.page.textContent("#detail"), HANGUL, "after the switch the detail is Korean");
    assert.equal(await a.page.getAttribute("html", "lang"), "ko");

    // A bad token is refused with a message and the app stays hidden.
    const bad = await newPage("en-US");
    await bad.page.goto(base + "/analyst");
    await bad.page.fill("#token", "bad.token.here");
    await bad.page.click("#login button");
    await bad.page.waitForSelector("#msg:not([hidden])");
    assert.equal(await bad.page.$eval("#app", (e) => e.hidden), true);

    assert.deepEqual([...errors, ...a.errors], [], "no script or console errors");
  } finally { child.kill("SIGTERM"); }
});

test("Korean server: default language and ?lang override", async () => {
  const { child, base } = await startServer(18232, "ko");
  try {
    const { page, errors } = await newPage("en-US");
    await page.goto(base + "/report");
    assert.equal(await page.getAttribute("html", "lang"), "ko");
    await page.goto(base + "/report?lang=en");
    assert.equal(await page.getAttribute("html", "lang"), "en");
    await page.goto(base + "/analyst/"); // trailing slash
    assert.equal(await page.getAttribute("html", "lang"), "en"); // the earlier choice is remembered
    assert.deepEqual(errors, []);
  } finally { child.kill("SIGTERM"); }
});
