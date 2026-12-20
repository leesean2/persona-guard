# Rolling out the report extension in your organization

[한국어](extension-deployment.md) | **English**

How to deploy the LinkedIn report extension (`extension/`) to company PCs so staff sign in with **company SSO** and report. No server code changes; it uses the OIDC settings the server already has.

## 0. What you need
- An **https address** of the persona-guard server that staff PCs can reach (e.g. `https://persona-guard.corp.example`)
- Permission to create a client in your IdP (Keycloak, AD FS, …)
- A Chrome Web Store (or Edge Add-ons) developer account, and a tool that manages Chrome/Edge policy (GPO, MDM, …)
- Staff browsers must be **Chrome or Edge 116 or later** (the side panel of the quick check). The manifest's `minimum_chrome_version` enforces it, so older browsers cannot install the extension.

## 1. Package and publish
```bash
bash scripts/pack-extension.sh      # dist/persona-guard-extension-<version>.zip
```
1. Upload the zip to the Chrome Web Store dashboard with visibility **Private (organization only) or Unlisted**. On Edge use Edge Add-ons the same way.
2. Publishing assigns the **extension ID** (32 letters), used as `<extension-id>` below.
3. To release an update, raise `version` in `extension/manifest.json`, repackage and upload. Force-installed PCs update automatically.

## 2. Register a client in the IdP
The extension signs in as a **public client (no secret) using authorization code + PKCE** and sends the resulting **ID token** to the server.

| Item | Value |
|---|---|
| Client type | Public (no client secret), standard authorization-code flow, PKCE S256 required |
| Client ID | e.g. `persona-guard` (must equal the server's `OIDC_AUDIENCE`) |
| Redirect URI | `https://<extension-id>.chromiumapp.org/` (with the trailing `/`, exact match) |
| Token | the ID token's `aud` must be the client ID and `iss` the issuer URL |
| Roles (groups) | map the claim the server reads (`OIDC_ROLE_CLAIM`, default `roles`) into the **ID token** |

Without a role claim sign-in still works and the user is a `MEMBER` (can report), which is enough for this extension.

## 3. Server settings (existing variables)
```bash
export OIDC_ISSUER=https://idp.corp.example/realms/corp     # IdP issuer, https required
export OIDC_AUDIENCE=persona-guard                          # the client ID above
# export OIDC_ROLE_CLAIM=realm_access.roles                 # only if needed
# once SSO works, unset JWT_SECRET (see README "Authentication")
```
No CORS setting is needed (the extension reaches the server through its host permission).

## 4. Force-install and preconfigure by policy
Deploy by management policy so staff never type a server address. Linux example (`/etc/opt/chrome/policies/managed/persona-guard.json`); on Windows use the same names and values through GPO/registry, on macOS a configuration profile.

```json
{
  "ExtensionSettings": {
    "<extension-id>": {
      "installation_mode": "force_installed",
      "update_url": "https://clients2.google.com/service/update2/crx",
      "toolbar_pin": "force_pinned"
    }
  },
  "3rdparty": {
    "extensions": {
      "<extension-id>": {
        "serverUrl": "https://persona-guard.corp.example",
        "oidcIssuer": "https://idp.corp.example/realms/corp",
        "oidcClientId": "persona-guard",
        "oidcScope": "openid roles"
      }
    }
  }
}
```
- On Edge `update_url` is `https://edge.microsoft.com/extensionwebstorebase/v1/crx` and the policy path is `Microsoft Edge`.
- In the Windows registry use `HKLM\SOFTWARE\Policies\Google\Chrome\3rdparty\extensions\<extension-id>\policy`, strings (REG_SZ) for `serverUrl` etc. and a DWORD (1/0) for `allowManualToken` and `allowScreenReading`.
- Settings: `serverUrl` (locks the field), `oidcIssuer` + `oidcClientId` (both needed for the "Sign in with SSO" button), `oidcScope` (default `openid`), `allowManualToken` (show the token box next to SSO; hidden by default), `allowScreenReading` (whether people may turn on screen reading; allowed by default, set `false` until the sites' terms have been reviewed), `language` (`ko` or `en`: the popup's default language until the user picks one with the switch in the header; empty follows the browser language).

## 5. What staff see
1. The **persona-guard report** icon is pinned to the toolbar.
2. They type or paste what the contact sent (or, if they turned on "Load selected text", select the part of the conversation and press that button).
3. The first time they press **Sign in with company SSO**; the company login window opens and the browser asks once whether the extension may reach the server and the IdP (optional host permissions cannot be pre-granted by policy).
4. They check the form and press **Report**; the automatic assessment appears at once.
The sign-in lives in browser memory only. An expired ID token is renewed silently while the IdP session is alive, otherwise the user is asked to sign in again.

## 6. Post-rollout checklist
- [ ] On one test PC, `chrome://policy` shows `ExtensionSettings` and the extension's policy values
- [ ] Clicking the icon shows only "Sign in with SSO" and the server field is locked
- [ ] A test report is accepted and appears in the analyst console (`/analyst`)
- [ ] The SSO user is created (`AUTO_PROVISION_USERS=true`)
- [ ] If the login window reports "redirect_uri mismatch", check that `https://<extension-id>.chromiumapp.org/` is registered exactly

## Store listing notes (reviewer notes and description)
- **Why the optional `https://*/*` permission** (put it in the reviewer notes): the server is hosted by each organization, so its address differs per organization and cannot be fixed in advance. The permission is not granted at install (`optional_host_permissions`); when the user (or policy) enters the server address and connects, the browser asks to allow **that one server** only.
- **Description wording**: do not use "collect / extract / scrape LinkedIn profiles". Describe it as a phishing and fraud risk check for text the user types or selects, plus an in-house security report tool. Say that reading the screen is an option the user turns on and that pasting is the default.
- **Limited Use and data-usage disclosure**: state that user data is used only for the single purpose of phishing/fraud risk checks and in-house security reports, never for ads, profiling, sale to third parties or AI training, and say the same in the privacy policy, with its link published.
- Listings can be taken down after a rights-holder complaint, so prepare a private in-house distribution route (for example the Google Workspace admin console) as well.
- Legal questions are collected in `docs/legal-review.md`.

## Known limits
- The extension ID exists only after publishing, so IdP registration (step 2) and policy (step 4) come after publishing.
- Screen reading takes only the address and the text the person selected (no name or headline from the page layout). The profile URL and handle come from the address bar.
- Privacy policy draft for the store listing: `docs/privacy-policy.en.md`.
- Only Chrome/Edge (Manifest V3) are covered.
