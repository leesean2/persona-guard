"use strict";
// Company sign-in for the popup: OpenID Connect authorization code flow with PKCE, run through
// `chrome.identity.launchWebAuthFlow` (the IdP's own login page, so the extension never sees a
// password). The ID token it gets back is what the server already verifies for `OIDC_ISSUER`
// (`aud` = the client id, i.e. the server's `OIDC_AUDIENCE`). No `chrome.*` here: the popup passes
// the browser pieces in, and `node --test` runs this file against a fake IdP.
(function (root) {
  const I = typeof module === "object" && module.exports ? require("./i18n.js") : root.PGI18N;
  const t = I.t;
  const b64url = (bytes) =>
    btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const random = (n) => { const b = new Uint8Array(n); crypto.getRandomValues(b); return b64url(b); };

  // https, or http on this computer (a test IdP); no credentials.
  function endpointOk(raw) {
    let u;
    try { u = new URL(String(raw || "")); } catch (_) { return null; }
    const local = ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
    if (u.protocol !== "https:" && !(u.protocol === "http:" && local)) return null;
    if (u.username || u.password) return null;
    return u.href;
  }

  async function pkcePair() {
    const verifier = random(48);
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
    return { verifier, challenge: b64url(digest) };
  }

  const discoveryUrl = (issuer) => String(issuer).replace(/\/+$/, "") + "/.well-known/openid-configuration";

  // The two endpoints out of a discovery document, after checking it is about this issuer.
  function checkDiscovery(doc, issuer) {
    const trim = (s) => String(s || "").replace(/\/+$/, "");
    if (!doc || trim(doc.issuer) !== trim(issuer)) throw new Error(t("idp_bad_config"));
    const authorization = endpointOk(doc.authorization_endpoint), token = endpointOk(doc.token_endpoint);
    if (!authorization || !token) throw new Error(t("idp_no_https"));
    return { authorization, token };
  }

  function buildAuthUrl(p) {
    const u = new URL(p.endpoint);
    u.searchParams.set("response_type", "code");
    u.searchParams.set("client_id", p.clientId);
    u.searchParams.set("redirect_uri", p.redirectUri);
    u.searchParams.set("scope", p.scope || "openid");
    u.searchParams.set("state", p.state);
    u.searchParams.set("nonce", p.nonce);
    u.searchParams.set("code_challenge", p.challenge);
    u.searchParams.set("code_challenge_method", "S256");
    return u.href;
  }

  // The `code` of the redirect back to the extension; anything else is an error to show.
  function parseRedirect(redirectUrl, expectedState) {
    const u = new URL(redirectUrl);
    const q = u.searchParams;
    if (q.get("error")) throw new Error(t("login_denied", q.get("error")));
    if (!q.get("state") || q.get("state") !== expectedState) throw new Error(t("login_bad_state"));
    const code = q.get("code");
    if (!code) throw new Error(t("login_no_code"));
    return code;
  }

  function jwtPayload(token) {
    try {
      const p = String(token).split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
      return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(p + "===".slice((p.length + 3) % 4)), (c) => c.charCodeAt(0))));
    } catch (_) { return null; }
  }

  // Trades the code for the ID token. The server checks the signature; here only what is cheap
  // and tells the user early: it is a token for this login (nonce) and not already expired.
  async function exchange(p) {
    const body = new URLSearchParams({
      grant_type: "authorization_code", code: p.code, redirect_uri: p.redirectUri,
      client_id: p.clientId, code_verifier: p.verifier,
    });
    let res;
    try {
      res = await (p.fetchImpl || fetch)(p.tokenEndpoint, {
        method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" }, body,
        redirect: "error", credentials: "omit", cache: "no-store", signal: AbortSignal.timeout(15000),
      });
    } catch (_) { throw new Error(t("idp_unreachable")); }
    let json = null; try { json = await res.json(); } catch (_) { /* no body */ }
    if (!res.ok || !json || !json.id_token) throw new Error(t("idp_no_token", json && json.error ? " (" + json.error + ")" : ""));
    const claims = jwtPayload(json.id_token);
    if (!claims || !claims.exp) throw new Error(t("idp_bad_token"));
    if (p.nonce && claims.nonce !== p.nonce) throw new Error(t("login_bad_state"));
    if (claims.exp * 1000 <= Date.now()) throw new Error(t("token_expired"));
    return { idToken: json.id_token, exp: claims.exp };
  }

  const api = { endpointOk, pkcePair, random, discoveryUrl, checkDiscovery, buildAuthUrl, parseRedirect, jwtPayload, exchange };
  if (typeof module === "object" && module.exports) module.exports = api; else root.PGSso = api;
})(typeof self !== "undefined" ? self : this);
