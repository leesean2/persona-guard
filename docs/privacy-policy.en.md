# persona-guard browser extension privacy policy (draft)

> **Draft.** Not yet reviewed by a lawyer. The publisher fills in the bracketed (`[ ]`) items before posting it to a store. Legal questions: `docs/legal-review.md`. 한국어: `privacy-policy.md`.

- Effective date: [YYYY-MM-DD]
- Publisher: [name of the organization or person publishing the extension]
- Contact: [contact]

## 1. Scope

This policy explains how the persona-guard browser extension (Chrome, Edge) handles information. The extension helps people check whether a contact from LinkedIn and elsewhere may be phishing or fraud and, if they choose, report it to their own organization.

persona-guard is open-source, self-hosted software. **Reports go only to the server of the organization the user connected to.** The publisher runs no report server and receives no report data. Information stored on an organization's server is governed by that organization's privacy policy and retention rules.

## 2. Information handled, by feature

### 2-1. Quick check (side panel)
- What the user pastes or types (messages and profile details such as the contact's account, title, company, company domain, the email they wrote from, follower, following and post counts, join date) is scored **on this device only**. It is not sent anywhere and not stored.
- Numbers, the join date and request types found in the pasted text are shown as suggestions; the user ticks the boxes.
- Exception 1. **Domain registration lookup** (optional): only when the user presses the button, the domain names in the messages (up to 5) are sent to IANA's public bootstrap list and to the domain's registry (RDAP). The pasted text is not sent.
- Exception 2. **My threat indicator list** (optional): domains and accounts the user saves are kept in the extension's storage on this device only.

### 2-2. Reports
Only when the user presses **Report** is the following sent to their organization's server:
- the contact's account and profile URL, title, company, company domain, the **domain** of the email they wrote from (never the full address), follower, following and post counts, join month
- the messages received, the user's own description and actions taken, request types, and the channel the conversation moved to

**Send to report** in the quick check fills these into the report form. The user sees what was carried over above the form and can remove it; nothing is sent before they press Report.

### 2-3. Load from this page (optional)
- Off by default. After the user reads a notice, turns it on and presses the button, the extension reads **only the address of the current LinkedIn tab and the text the user selected**.
- Nothing else on the page (names, photos, lists) is read. Nothing is read from tabs that are not LinkedIn.

### 2-4. Sign-in
- The user signs in to the organization's server the way the organization chose (an access token or company SSO). Company SSO runs on the company's own sign-in page (IdP); the extension never sees a password.
- The token is kept in browser session memory only and is removed when the browser closes or the user disconnects.

## 3. Stored on this device

| Where | What | How to remove |
|---|---|---|
| Extension storage (`storage.local`) | server address, display language, whether page reading is on, my threat indicator list | uninstall the extension or clear the list |
| Session memory (`storage.session`) | sign-in token, the report form being written | close the browser, disconnect, or file the report |

## 4. What the extension does not do
- background collection, bulk lookups, calls to LinkedIn's internal APIs, changes to LinkedIn pages
- advertising, profiling, credit scoring, selling or sharing data with third parties
- sending text to AI training or outside analytics services
- usage statistics or tracking code

**Limited Use:** user data handled by this extension follows the Limited Use requirements of the Chrome Web Store User Data Policy. It is used only for the single purpose of checking phishing and fraud risk and filing in-house security reports.

## 5. Permissions and why

| Permission | Why |
|---|---|
| `activeTab`, `scripting` | to read the address and the selected text of a tab once, when the user presses "Load from this page" |
| `storage` | to keep the settings and list in section 3 on this device |
| `identity` | to open the company SSO sign-in window |
| `sidePanel` | to open the quick check beside the page |
| optional host permissions (`https://*/*` and others) | the organization hosts its own server, so its address is not known in advance. Nothing is granted at install; when the user enters a server address, the browser asks for that **one** server only |

## 6. Retention (organization server)

The organization sets how long report data is kept. The software's defaults:
- messages and profile details are deleted after 90 days
- the contact's account and profile URL, and the user's description, are pseudonymized at the same time

## 7. Your rights
- Requests to access, correct, delete or stop processing information on the organization's server go to that organization (the controller). This also applies to people who were reported.
- Information on this device can be removed as described in section 3.

## 8. Changes
Changes are announced in this document and in the store listing, with an effective date.
