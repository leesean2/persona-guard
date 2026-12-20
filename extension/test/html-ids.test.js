"use strict";
// Every element id a script asks for with $("id") must exist in its page: a missing one throws
// in the middle of init() and leaves the popup blank (this happened once, after a button was
// removed from the form).
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const dir = path.join(__dirname, "..");
const read = (f) => fs.readFileSync(path.join(dir, f), "utf8");

for (const [script, page] of [["popup.js", "popup.html"], ["check.js", "check.html"]]) {
  test(script + " only uses ids that exist in " + page, () => {
    const html = read(page);
    const have = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]));
    // Ids the script creates itself are written as el("tag", { id: "..." }).
    const made = new Set([...read(script).matchAll(/\bid:\s*"([^"]+)"/g)].map((m) => m[1]));
    const used = [...read(script).matchAll(/\$\("([^"]+)"\)/g)].map((m) => m[1]);
    const missing = [...new Set(used)].filter((id) => !have.has(id) && !made.has(id));
    assert.deepEqual(missing, []);
  });
}

test("ui.js (shared by both pages) only uses ids that exist in both, and both pages load it", () => {
  const ids = [...read("ui.js").matchAll(/byId\("([^"]+)"\)/g)].map((m) => m[1]);
  for (const page of ["popup.html", "check.html"]) {
    const html = read(page);
    for (const id of new Set(ids)) assert.ok(html.includes('id="' + id + '"'), page + " lacks #" + id);
    assert.ok(html.includes('src="ui.js"'), page + " must load ui.js");
  }
});

test("every extension script parses (the page scripts are not loaded by the other tests)", () => {
  const { execFileSync } = require("node:child_process");
  for (const f of fs.readdirSync(dir).filter((n) => n.endsWith(".js"))) {
    execFileSync(process.execPath, ["--check", path.join(dir, f)], { stdio: "pipe" });
  }
});
