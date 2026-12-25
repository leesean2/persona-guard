"use strict";
// Small DOM helpers the popup and the side panel share (the report form and the quick check both
// have the request-type boxes and the message counter). Text is always set with textContent or
// setAttribute, never as HTML: what is pasted into the forms may come from a stranger.
(function (root) {
  const byId = (id) => document.getElementById(id);

  // Characters that render as nothing or reverse what follows (a right-to-left override shows
  // "exe.jpg" for "gpj.exe") are written out as [U+202E]. Joiners stay: emoji need them.
  const HIDDEN = /[\u00ad\u061c\u115f\u1160\u180e\u200b\u200e\u200f\u202a-\u202e\u2060-\u206f\u2800\u3164\ufeff\uffa0]/g;
  const reveal = (s) => String(s).replace(HIDDEN, (c) => "[U+" + c.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0") + "]");

  function el(tag, props, ...kids) {
    const n = document.createElement(tag);
    if (props) for (const [k, v] of Object.entries(props)) { if (k === "text") n.textContent = v == null ? "" : reveal(v); else n.setAttribute(k, v); }
    for (const k of kids) if (k != null) n.append(k);
    return n;
  }

  // (Re)draws the request-type boxes in the current language, keeping what was ticked.
  function fillTypes(L) {
    const box = byId("types");
    const keep = new Set([...box.querySelectorAll("input:checked")].map((c) => c.value));
    box.textContent = "";
    for (const [v, label] of L.requestTypes()) {
      const cb = el("input", { type: "checkbox", value: v }); cb.checked = keep.has(v);
      box.append(el("label", { class: "check" }, cb, " " + label));
    }
  }

  function countMessages(L, t) {
    byId("msg-count").textContent = t("msg_count", L.parseMessages(byId("messages").value).length, L.MAX_MESSAGES);
  }

  root.PGUI = { el, fillTypes, countMessages };
})(typeof self !== "undefined" ? self : this);
