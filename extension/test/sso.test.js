"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const crypto = require("node:crypto");
const S = require("../sso.js");
const L = require("../lib.js");

const b64u = (b) => Buffer.from(b).toString("base64url");
const jwt = (claims) => `${b64u(JSON.stringify({ alg: "RS256" }))}.${b64u(JSON.stringify(claims))}.sig`;
const future = () => Math.floor(Date.now() / 1000) + 3600;

test("PKCE challenge is the S256 of the verifier", async () => {
  const { verifier, challenge } = await S.pkcePair();
  assert.ok(verifier.length >= 43 && /^[A-Za-z0-9_-]+$/.test(verifier));
  assert.equal(challenge, crypto.createHash("sha256").update(verifier).digest("base64url"));
  assert.notEqual((await S.pkcePair()).verifier, verifier);
});

test("discovery must be about this issuer and use safe endpoints", () => {
  const doc = { issuer: "https://idp.example.com/realms/corp/", authorization_endpoint: "https://idp.example.com/auth", token_endpoint: "https://idp.example.com/token" };
  assert.deepEqual(S.checkDiscovery(doc, "https://idp.example.com/realms/corp"), { authorization: "https://idp.example.com/auth", token: "https://idp.example.com/token" });
  assert.equal(S.discoveryUrl("https://idp.example.com/realms/corp/"), "https://idp.example.com/realms/corp/.well-known/openid-configuration");
  assert.throws(() => S.checkDiscovery({ ...doc, issuer: "https://evil.example" }, "https://idp.example.com/realms/corp"), /IdP/);
  assert.throws(() => S.checkDiscovery({ ...doc, token_endpoint: "http://idp.example.com/token" }, doc.issuer), /https/);
  assert.throws(() => S.checkDiscovery({ ...doc, authorization_endpoint: "javascript:alert(1)" }, doc.issuer), /https/);
  assert.throws(() => S.checkDiscovery(null, doc.issuer), /IdP/);
  assert.ok(S.endpointOk("http://localhost:9000/token"), "a test IdP on this computer");
  assert.equal(S.endpointOk("http://idp.internal/token"), null);
});

test("authorization url carries PKCE, state and nonce", () => {
  const u = new URL(S.buildAuthUrl({ endpoint: "https://idp.example.com/auth", clientId: "persona-guard", redirectUri: "https://abc.chromiumapp.org/", scope: "openid roles", state: "S", nonce: "N", challenge: "C" }));
  const q = Object.fromEntries(u.searchParams);
  assert.deepEqual(q, { response_type: "code", client_id: "persona-guard", redirect_uri: "https://abc.chromiumapp.org/", scope: "openid roles", state: "S", nonce: "N", code_challenge: "C", code_challenge_method: "S256" });
});

test("the redirect back is checked before its code is used", () => {
  assert.equal(S.parseRedirect("https://abc.chromiumapp.org/?code=XYZ&state=S", "S"), "XYZ");
  assert.throws(() => S.parseRedirect("https://abc.chromiumapp.org/?code=XYZ&state=other", "S"), /확인할 수 없습니다/);
  assert.throws(() => S.parseRedirect("https://abc.chromiumapp.org/?code=XYZ", "S"), /확인할 수 없습니다/);
  assert.throws(() => S.parseRedirect("https://abc.chromiumapp.org/?error=access_denied&state=S", "S"), /access_denied/);
  assert.throws(() => S.parseRedirect("https://abc.chromiumapp.org/?state=S", "S"), /코드/);
});

// A token endpoint on this computer.
function fakeIdp(reply) {
  const seen = [];
  const server = http.createServer((req, res) => {
    let body = ""; req.on("data", (d) => (body += d)); req.on("end", () => {
      seen.push({ method: req.method, type: req.headers["content-type"], form: Object.fromEntries(new URLSearchParams(body)) });
      const [status, json] = reply(seen.length);
      res.writeHead(status, { "Content-Type": "application/json" }); res.end(JSON.stringify(json));
    });
  });
  return new Promise((ok) => server.listen(0, "127.0.0.1", () => ok({ seen, url: `http://127.0.0.1:${server.address().port}/token`, close: () => server.close() })));
}
const base = (idp, extra = {}) => ({ tokenEndpoint: idp.url, clientId: "persona-guard", redirectUri: "https://abc.chromiumapp.org/", code: "CODE", verifier: "VERIFIER", nonce: "N", ...extra });

test("the code is traded for an ID token with the PKCE verifier", async () => {
  const exp = future();
  const idp = await fakeIdp(() => [200, { id_token: jwt({ sub: "u1", aud: "persona-guard", nonce: "N", exp }), access_token: "ignored" }]);
  try {
    const t = await S.exchange(base(idp));
    assert.equal(t.exp, exp);
    assert.equal(S.jwtPayload(t.idToken).sub, "u1");
    assert.equal(idp.seen[0].method, "POST");
    assert.match(idp.seen[0].type, /x-www-form-urlencoded/);
    assert.deepEqual(idp.seen[0].form, { grant_type: "authorization_code", code: "CODE", redirect_uri: "https://abc.chromiumapp.org/", client_id: "persona-guard", code_verifier: "VERIFIER" });
  } finally { idp.close(); }
});

test("a wrong nonce, an expired token and IdP errors are refused", async () => {
  let idp = await fakeIdp(() => [200, { id_token: jwt({ nonce: "other", exp: future() }) }]);
  await assert.rejects(S.exchange(base(idp)), /확인할 수 없습니다/); idp.close();
  idp = await fakeIdp(() => [200, { id_token: jwt({ nonce: "N", exp: 1000 }) }]);
  await assert.rejects(S.exchange(base(idp)), /만료/); idp.close();
  idp = await fakeIdp(() => [400, { error: "invalid_grant" }]);
  await assert.rejects(S.exchange(base(idp)), /invalid_grant/); idp.close();
  idp = await fakeIdp(() => [200, { access_token: "only" }]);
  await assert.rejects(S.exchange(base(idp)), /토큰을 주지 않았습니다/); idp.close();
  idp = await fakeIdp(() => [200, { id_token: "garbage" }]);
  await assert.rejects(S.exchange(base(idp)), /올바른 토큰/); idp.close();
  await assert.rejects(S.exchange(base({ url: "http://127.0.0.1:9/token" })), /연결하지 못했습니다/);
});

test("policy settings win and SSO needs both issuer and client", () => {
  assert.deepEqual(L.resolveConfig(null, { server: "https://typed.example.com" }), { server: "https://typed.example.com", serverLocked: false, sso: false, issuer: "", clientId: "", scope: "openid", manualToken: true, screenReading: true });
  const managed = { serverUrl: " https://pg.corp.example ", oidcIssuer: "https://idp.corp.example/realms/corp", oidcClientId: "persona-guard", oidcScope: "openid roles" };
  assert.deepEqual(L.resolveConfig(managed, { server: "https://typed.example.com" }), { server: "https://pg.corp.example", serverLocked: true, sso: true, issuer: managed.oidcIssuer, clientId: "persona-guard", scope: "openid roles", manualToken: false, screenReading: true });
  assert.equal(L.resolveConfig({ allowScreenReading: false }, {}).screenReading, false, "the policy can turn screen reading off");
  assert.equal(L.resolveConfig({ ...managed, allowManualToken: true }, {}).manualToken, true);
  assert.equal(L.resolveConfig({ oidcIssuer: "https://idp.corp.example" }, {}).sso, false, "a client id is needed too");
});
