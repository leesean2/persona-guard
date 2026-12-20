"use strict";
// Optional registry lookup for the quick check: when did a domain in the pasted text get
// registered? Only the domain names are sent, to IANA's public bootstrap file and to the
// registry that runs the domain's top level (RDAP, the registries' public protocol). Nothing the
// person pasted is sent, and nothing is stored. Runs only when the person presses the button.
// Global `PGRdap` in the side panel, module in `node --test` (with a fake fetch).
(function (root) {
  const BOOTSTRAP = "https://data.iana.org/rdap/dns.json";
  const MAX_DOMAINS = 5;

  async function getJson(fetchFn, url) {
    const ctl = typeof AbortController === "function" ? new AbortController() : null;
    const timer = ctl ? setTimeout(() => ctl.abort(), 8000) : null;
    try {
      const res = await fetchFn(url, { headers: { Accept: "application/rdap+json, application/json" }, signal: ctl && ctl.signal, credentials: "omit", redirect: "follow" });
      // A redirect must still end on https, never on a plain http or other address.
      if (res.url && !/^https:\/\//i.test(res.url)) return { status: 0, body: null };
      let body = null; try { body = await res.json(); } catch (_) { /* no body */ }
      return { status: res.status, body };
    } finally { if (timer) clearTimeout(timer); }
  }

  // The registry's RDAP base url for a domain's top level, from IANA's bootstrap file.
  function serviceFor(bootstrap, domain) {
    const tld = String(domain).toLowerCase().split(".").pop();
    for (const entry of (bootstrap && bootstrap.services) || []) {
      if (Array.isArray(entry) && Array.isArray(entry[0]) && entry[0].includes(tld)) {
        const url = (entry[1] || []).find((u) => /^https:\/\//i.test(u));
        return url ? url.replace(/\/+$/, "") : null;
      }
    }
    return null;
  }

  // `{ [domain]: { status: "REGISTERED"|"NOT_FOUND"|"UNKNOWN", registered_at? } }`. A failure of
  // any kind is UNKNOWN, which no rule turns into a signal.
  async function lookup(domains, fetchFn) {
    const f = fetchFn || (typeof fetch === "function" ? fetch.bind(root) : null);
    const out = {};
    const list = [...new Set((domains || []).map((d) => String(d).toLowerCase()))].slice(0, MAX_DOMAINS);
    if (!f || !list.length) return out;
    let bootstrap = null;
    try { const r = await getJson(f, BOOTSTRAP); if (r.status === 200) bootstrap = r.body; } catch (_) { /* unknown below */ }
    for (const d of list) {
      out[d] = { status: "UNKNOWN" };
      const base = serviceFor(bootstrap, d);
      if (!base) continue;
      try {
        const r = await getJson(f, base + "/domain/" + encodeURIComponent(d));
        if (r.status === 404) out[d] = { status: "NOT_FOUND" };
        else if (r.status === 200 && r.body) {
          const ev = (r.body.events || []).find((e) => e && e.eventAction === "registration" && e.eventDate);
          const at = ev && new Date(ev.eventDate);
          out[d] = { status: "REGISTERED" };
          if (at && !isNaN(at)) out[d].registered_at = at.toISOString();
        }
      } catch (_) { /* stays UNKNOWN */ }
    }
    return out;
  }

  const api = { lookup, serviceFor, MAX_DOMAINS };
  if (typeof module === "object" && module.exports) module.exports = api; else root.PGRdap = api;
})(typeof self !== "undefined" ? self : this);
