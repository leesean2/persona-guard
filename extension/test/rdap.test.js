"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const R = require("../rdap.js");

const BOOT = { services: [[["com", "net"], ["https://rdap.example-registry.test/"]], [["kr"], ["http://insecure.test/", "https://rdap.kr.test/"]]] };
const res = (status, body) => ({ status, json: async () => body });

test("the registry for a top level comes from IANA's bootstrap, https only", () => {
  assert.equal(R.serviceFor(BOOT, "acme.com"), "https://rdap.example-registry.test");
  assert.equal(R.serviceFor(BOOT, "acme.co.kr"), "https://rdap.kr.test");
  assert.equal(R.serviceFor(BOOT, "acme.xyz"), null);
});

test("lookup reads the registration date, 404 as not found, and failures as unknown", async () => {
  const seen = [];
  const fetchFn = async (url) => {
    seen.push(url);
    if (url.startsWith("https://data.iana.org/")) return res(200, BOOT);
    if (url.endsWith("/domain/young.com")) return res(200, { events: [{ eventAction: "registration", eventDate: "2026-12-14T00:00:00Z" }] });
    if (url.endsWith("/domain/ghost.com")) return res(404, null);
    if (url.endsWith("/domain/odd.net")) return res(500, null);
    throw new Error("network");
  };
  const out = await R.lookup(["Young.com", "ghost.com", "odd.net", "x.xyz", "boom.kr"], fetchFn);
  assert.deepEqual(out["young.com"], { status: "REGISTERED", registered_at: "2026-12-14T00:00:00.000Z" });
  assert.deepEqual(out["ghost.com"], { status: "NOT_FOUND" });
  assert.deepEqual(out["odd.net"], { status: "UNKNOWN" });
  assert.deepEqual(out["x.xyz"], { status: "UNKNOWN" });
  assert.deepEqual(out["boom.kr"], { status: "UNKNOWN" });
  // Only domain names and the public bootstrap are asked for: nothing else leaves.
  assert.ok(seen.every((u) => u.startsWith("https://data.iana.org/") || /\/domain\/[a-z0-9.-]+$/.test(u)), seen.join(" "));
});

test("without a bootstrap everything stays unknown", async () => {
  const out = await R.lookup(["a.com"], async () => { throw new Error("offline"); });
  assert.deepEqual(out, { "a.com": { status: "UNKNOWN" } });
});
