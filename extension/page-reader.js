"use strict";
// Injected into the LinkedIn tab by `chrome.scripting.executeScript` when the reporter opens the
// popup (the toolbar click grants `activeTab`). It reads what is on screen once and returns it:
// no network, no listeners, nothing stays in the page. Self-contained, because only the source
// text of the function is sent to the tab. `doc`/`loc` are parameters so tests can pass fakes.
function readLinkedInPage(doc = document, loc = location) {
  const clean = (s) => String(s || "").replace(/\s+/g, " ").trim();
  const text = (el) => (el ? clean(el.textContent) : "");
  const host = String(loc.hostname || "").toLowerCase();
  const onLinkedIn = host === "linkedin.com" || host.endsWith(".linkedin.com");
  if (!onLinkedIn) return { onLinkedIn: false, url: String(loc.href || "") };

  const main = doc.querySelector("main") || doc;
  const isProfile = /^\/in\/[^/]+/.test(loc.pathname || "");
  let name = "", headline = "", profileHref = "";
  if (isProfile) {
    name = text(main.querySelector("h1"));
    headline = text(main.querySelector("div.text-body-medium.break-words") || main.querySelector("div.text-body-medium"));
  } else {
    // A conversation: the other person's link is in the thread header.
    const link = main.querySelector('a[href*="/in/"]');
    if (link) { profileHref = link.href; name = text(link); }
  }
  const sel = typeof doc.getSelection === "function" ? doc.getSelection() : null;
  return {
    onLinkedIn: true,
    url: String(loc.href || ""),
    profileHref,
    name: name.slice(0, 200),
    headline: headline.slice(0, 300),
    selection: sel ? String(sel).slice(0, 200000) : "",
  };
}
if (typeof module === "object" && module.exports) module.exports = { readLinkedInPage };
