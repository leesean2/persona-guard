# persona-guard report extension (Chrome / Edge)

[한국어](README.md) | **English**

Report a suspicious LinkedIn contact (fake recruiter, "coding test" malware lure, …) to persona-guard **with one click**. It uses the server's existing `POST /api/v1/reports`, so no server change is needed.

## What it does and does not do
- **It reads the page once, at the moment you click the icon.** The profile URL, name, headline and any text you selected by dragging are pre-filled into the form. There is no always-on script and no background collection (`activeTab` permission).
- **Nothing leaves the browser until you press "Report".** Every field can be edited or cleared first.
- It does not scrape whole conversations. Only the part you select goes into "messages received".
- Right after filing it shows the server's automatic assessment (risk level, reasons, recommended actions). Analysts make the final call.
- Sign-in is **company SSO (OIDC authorization code + PKCE)** or a pasted token. Tokens live in `chrome.storage.session` (browser memory) and disappear when the browser closes. Only the server address is remembered.

## Offline check (no server, no report)
Works before connecting to any server. **Offline check** at the top of the popup opens a side panel. **Paste** what the contact sent (one message per line, yours start with `me:`) and the profile's title and company, tick what they asked for, and press **Check risk**.
- `engine.wasm`, the server's rule code (`src/detection`) built for WebAssembly, scores it on this device. What you paste is **not sent or stored**, and this mode does not read the LinkedIn page (the side panel does not change the page).
- From HIGH up it tells you not to accept files, links or meeting invites until the contact is verified through official channels.
- For reference only: genuine recruiters can trigger it, and LOW does not mean safe. Offline, the IOC list, domain-age lookups and the "seen on another report" rules do not run.
- Needs Chrome or Edge 116 or later (side panel).

## Install (developer mode)
0. Build `extension/engine.wasm` from the repository with `bash scripts/build-engine-wasm.sh` (needs Rust and `rustup target add wasm32-unknown-unknown`). The release zip already contains it.
1. Open `chrome://extensions` (`edge://extensions` on Edge) and turn on **Developer mode**.
2. **Load unpacked** and pick this `extension/` folder.
3. Pin **persona-guard report** from the puzzle-piece menu.

## Use
1. First time: click the icon, then **Sign in with company SSO** (if policy is set), or enter the server address (`https://…`) and a reporter token and press **Connect**. The browser asks once whether it may reach that server.
2. Open a LinkedIn profile or message view and drag-select the part of the conversation you want to report.
3. Click the icon, check the form, tick what was requested, describe what happened, and press **Report**.

The popup closes when you click the page, so what you typed is kept in memory for the browser session and cleared after filing or disconnecting.

## Server address rule
Only `https://` is accepted because the token goes with every request. `http://localhost:8080` is allowed for local testing. No server-side CORS setting is needed.

## Limits
- If LinkedIn changes its layout, name and headline auto-fill may come back empty. The profile URL and handle come from the address bar, so those keep working.
- Company-wide rollout (private store listing, forced install by policy, SSO presets) is in [`docs/extension-deployment.en.md`](../docs/extension-deployment.en.md). `bash scripts/pack-extension.sh` builds the zip for the store.
- If the server has `LINKEDIN_ENRICH` on, empty fields such as title and company are filled server-side from the reported profile URL.

## Development
```bash
bash scripts/build-engine-wasm.sh && node --test extension/test/lib.test.js extension/test/sso.test.js extension/test/engine.test.js   # pure logic, page reader, SSO and rule engine (WASM) tests
```
Files: `lib.js` (pure functions), `sso.js` (OIDC + PKCE), `page-reader.js` (function injected into the tab), `popup.*` (UI), `managed_schema.json` (settings delivered by policy).
