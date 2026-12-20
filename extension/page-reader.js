"use strict";
// Injected into the LinkedIn tab by `chrome.scripting.executeScript` when the reporter opens the
// popup (the toolbar click grants `activeTab`). It returns only the address and the text the person
// selected themselves; it does not scrape names or titles from the page layout (which LinkedIn changes
// often and which its terms discourage):
// no network, no listeners, nothing stays in the page. Self-contained, because only the source
// text of the function is sent to the tab. `doc`/`loc` are parameters so tests can pass fakes.
function readLinkedInPage(doc = document, loc = location) {
  const host = String(loc.hostname || "").toLowerCase();
  const onLinkedIn = host === "linkedin.com" || host.endsWith(".linkedin.com");
  if (!onLinkedIn) return { onLinkedIn: false }; // nothing about other sites leaves the tab

  const sel = typeof doc.getSelection === "function" ? doc.getSelection() : null;
  return {
    onLinkedIn: true,
    url: String(loc.href || ""),
    selection: sel ? String(sel).slice(0, 200000) : "",
  };
}
if (typeof module === "object" && module.exports) module.exports = { readLinkedInPage };
