# persona-guard

**English** | [한국어](README.ko.md)

[![CI](https://github.com/leesean2/persona-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/leesean2/persona-guard/actions/workflows/ci.yml) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

An open, self-hostable triage service that helps organizations catch **fake-persona social engineering** — fake recruiters, "coding test" malware lures, spear-phishing, deepfake video-call tricks — *after one of their own people reports it*.

Members report a suspicious outside contact. persona-guard scores the report with **25 explainable rules**, opens a case, and lets a **quorum of human analysts** make the final call, with real-time alerts to Slack or Mattermost. It is a defensive tool: it never looks up accounts on its own, and a person always decides.

---

## Why it exists
Targeted attackers increasingly approach employees on LinkedIn and chat apps as recruiters, investors or partners, build trust over days, then move the conversation to another messenger and ask the target to clone a repository, run a "take-home task", install a "meeting app" or share their screen. The first person to see this is the one who got the message. persona-guard turns that person's report into a fast, consistent, auditable review, and turns every reviewed case into labeled data for tuning the rules.

## How it works
```text
 member ──▶ report (web form or LinkedIn browser extension)
              │
              ▼
        evaluation queue ──▶ 25 explainable rules ──▶ score + risk level (LOW/MEDIUM/HIGH/CRITICAL)
              │                  (RDAP domain facts, IOC list, campaign reuse, conversation flow)
              ▼
        case + alert (Slack / Mattermost) ──▶ analyst quorum votes (odd 3–9, majority closes)
              │
              ▼
        final verdict alert, audit trail, labeled data for rule tuning
```

## Features

**Intake**
- **Web report form** (`/report`) for members: account, requests received, conversation, claimed company/title, what happened.
- **LinkedIn report-button browser extension** (Chrome / Edge, Manifest V3, `extension/`): a member types or pastes what happened (reading the LinkedIn page is an option the member turns on, and runs only when they press a button); nothing is sent until the member presses **Report**. It is deliberately not a passive monitor. Needs Chrome or Edge 116 or later. Company SSO sign-in (OIDC + PKCE) and policy-based rollout are supported.
- Conversations are filed with the report, so the very first evaluation already sees the order of events.

**Detection — 25 explainable rules, each with a plain-language reason**
- *Account metadata*: very new account claiming a senior title, thin activity with big claims, mass-follow patterns (account age is measured at first contact, not at evaluation time).
- *Identity and look-alikes*: sender e-mail domain imitating the claimed company, protected-brand look-alikes, fake meeting-platform domains (Zoom, Teams, Meet, Webex, Calendly).
- *Registry facts (RDAP)*: unregistered, newly registered or freshly linked domains; results are cached and lookups only reach public IPs.
- *Requests*: file install/run, external-repository coding tests, move to an unofficial messenger, avoiding video calls, remote-control tools, actions demanded during a call, unscheduled urgent calls.
- *Conversation flow*: "build rapport → move channel → run/install payload" chains (`git clone`, `npm install`, VS Code Workspace Trust, …) with Unicode-evasion folding.
- *Campaign reuse*: same profile-photo hash or near-duplicate outreach template across reported accounts, clustered in `/clusters`; plus an IOC list (a hit is always `CRITICAL`).
- Rule weights and parameters are editable at runtime (versioned), and **rule simulation** replays changes against past reports to show precision/recall before you ship them.

**Human review**
- **Analyst console** (`/analyst`): live-updating queue, conversation view, per-signal "correct/wrong" feedback, case comments and timeline.
- **Quorum voting**: a case closes when a majority of an odd-sized quorum (3–9) agrees; if everyone voted and there is no majority it closes as *undetermined*. Votes are blind while a case is open, one vote per person, reporters cannot vote on their own case, and with SSO enabled only SSO tokens can vote.
- **Reopen with a reason** starts a new voting round; every round is kept for audit.

**Alerts**
- Slack/Mattermost-compatible webhooks through a durable outbox (at-least-once, idempotency key, exponential backoff, manual retry).
- Initial alert at your chosen risk level, and one **final-verdict** alert when a case is decided (with vote counts and re-review changes). Alert detail is configurable (`minimal` / `reasons` / `full`).

**Labels and tuning**
- Every decided case becomes a label with a confidence (`UNANIMOUS`, `MAJORITY`, `NO_MAJORITY`, `SINGLE`); `/stats/labels` reports reopen rate, analyst agreement and contested rules; `/labels/export` gives a de-identified dataset.

**Identity, access and audit**
- HS256 shared secret for development, or **company SSO (OIDC)** with RS256/ES256 verification against the IdP's JWKS; roles `MEMBER` / `ANALYST` / `ADMIN` mapped from group claims; users auto-provisioned; deactivation takes effect within a minute.
- Append-only audit log of views, votes, rule changes and reassessments.

**Privacy and data minimization**
- Raw messages and profile snapshots are deleted after `RETENTION_DAYS` (default 90); assessments and verdicts stay without personal detail.
- Reporters see a receipt (and, in the extension, a risk level with plain reasons) but never IOC contents; analysts see everything.
- Optional, off by default: enrich a *reported* LinkedIn profile URL via a third-party API (see below).

**Operations**
- Single Rust binary + PostgreSQL. Health (`/health`) and readiness (`/ready`) probes, graceful shutdown, rate limit per reporter (`REPORTS_PER_HOUR`), Docker image and compose file.
- Built for closed networks: RDAP goes through an internal relay, alerts through an internal webhook, and an on-prem simulation (`scripts/onprem-test.sh`) exercises the whole flow with Mattermost.

## Design principles
1. **Person-initiated only.** Nothing is looked up on its own: no crawling, no bulk or arbitrary lookup API. Everything starts from a member's report. A planned pre-check will look at the one profile a member explicitly asks about, store nothing and never block; until it ships, only reports are processed.
2. **Explainable, not magical.** Every signal has a stable code, a weight and a human-readable reason; the score tells analysts what to check first, not what to conclude.
3. **Humans decide.** Final verdicts come from an analyst quorum, never from the score.
4. **Minimal data, minimal reach.** Short retention, no passive collection, the browser extension does not read pages unless the member turns that on and presses a button, outbound connections are listed below and off unless needed.
5. **Safe by default.** Attacker-controlled text is rendered with `textContent` under a strict CSP, SSRF-safe lookups, HS256-only/`none`-rejecting JWT backend, no committed secrets.

---

## Quick start
Requirements: Docker (or Rust 1.80+ and PostgreSQL 14+).

```bash
export POSTGRES_PASSWORD=$(openssl rand -hex 16)
export JWT_SECRET=$(openssl rand -hex 32)       # development only; use OIDC SSO in production
docker compose up --build                        # app on http://127.0.0.1:8080
curl http://127.0.0.1:8080/ready                 # -> ready
```

Mint development tokens (HS256) and open the two screens:
```bash
mint() { python3 - "$1" <<'PY'
import hmac, hashlib, base64, json, sys, time, uuid, os
b = lambda d: base64.urlsafe_b64encode(d).rstrip(b"=")
h = b(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
p = b(json.dumps({"sub": str(uuid.uuid4()), "role": sys.argv[1], "exp": int(time.time()) + 3600}).encode())
print((h + b"." + p + b"." + b(hmac.new(os.environ["JWT_SECRET"].encode(), h + b"." + p, hashlib.sha256).digest())).decode())
PY
}
mint MEMBER    # paste into http://127.0.0.1:8080/report   (file a report)
mint ANALYST   # paste into http://127.0.0.1:8080/analyst  (review, vote)
```
Without Docker: `export DATABASE_URL=postgres://… JWT_SECRET=…` then `cargo run --release` (migrations and the 25 default rules are applied at start-up).

## Configuration
Everything is an environment variable; the full list with defaults is in [README.ko.md](README.ko.md#실행-및-환경-변수) and `docker-compose.yml`. The ones you will touch first:

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | PostgreSQL connection string (required) |
| `JWT_SECRET` / `OIDC_ISSUER` + `OIDC_AUDIENCE` | Authentication: shared secret (dev) or company SSO (one of them is required) |
| `METRICS_TOKEN` | Enables `GET /metrics` (Prometheus text format: queue, alert and case counts, no report content) for this bearer token, 16+ characters. Empty = the endpoint does not exist |
| `APP_LANG` | Default language: `ko` (default) or `en`. Sets the text the server writes (signal explanations, recommended actions, alerts) and which language the report form and analyst console open in; both screens have a language switch (or `?lang=en`) |
| `RETENTION_DAYS` | How long raw messages and snapshots are kept (default 90) |
| `VERDICT_QUORUM` | Analysts per case, odd 3–9 (default 3) |
| `ALERT_WEBHOOK_URL`, `ALERT_MIN_LEVEL`, `ALERT_DETAIL`, `ALERT_VERDICT` | Slack/Mattermost alerts |
| `REPORTS_PER_HOUR` | Per-reporter rate limit (default 30, `0` = off) |
| `DOMAIN_CHECKS`, `RDAP_RELAY_URL` | RDAP domain lookups, or route them through an internal relay |
| `LINKEDIN_ENRICH`, `LINKEDIN_ENRICH_API_KEY` | Optional profile enrichment (off by default) |

### What the server connects to
| To | When | What is sent | Turn off |
|---|---|---|---|
| Domain registries (RDAP) | domains in a report (default on) | domain names | `DOMAIN_CHECKS=false`, or `RDAP_RELAY_URL` for closed networks |
| Alert webhook | high-risk assessments and verdicts, only if `ALERT_WEBHOOK_URL` is set | alert text (`ALERT_DETAIL` controls detail) | leave unset |
| LinkedIn profile API (Monid) | only if `LINKEDIN_ENRICH=true` | one reported `linkedin.com/in/<slug>/` URL | off by default |
| Your IdP | OIDC key (JWKS) fetch | nothing | leave `OIDC_ISSUER` unset |

## Authentication
Tokens are verified by their `alg`: HS256 with `JWT_SECRET` (`{"sub": <uuid>, "role": "MEMBER|ANALYST|ADMIN", "exp": <unix>}`), or RS256/ES256 from your IdP via OIDC (`OIDC_ISSUER`, `OIDC_AUDIENCE`, `OIDC_ROLE_CLAIM`, `OIDC_ADMIN_ROLES`, `OIDC_ANALYST_ROLES`, `OIDC_JWKS_URL`, `OIDC_CA_FILE`). Anything else, including `none`, is rejected. While both are configured HS256 stays valid, which lets anyone who knows the secret mint admin tokens, so **unset `JWT_SECRET` once SSO works**. With SSO configured only SSO tokens may vote. Details: [README.ko.md](README.ko.md#인증-및-사내-sso-연동-jwt--oidc).

## API at a glance (`/api/v1`)
| Method | Path | Role | Purpose |
|---|---|---|---|
| POST | `/reports` | MEMBER+ | File a report, optionally with the conversation (`messages`); `?wait_ms=N` (≤10 s) returns the assessment inline |
| GET | `/reports`, `/reports/:id` | owner / ANALYST+ | Report, conversation, latest assessment (analysts also see enrichment) |
| POST | `/reports/:id/messages`, `/reports/:id/reassess` | owner / ANALYST+ | Add conversation messages; re-evaluate with current rules/IOCs |
| POST | `/assessments/preview` | ANALYST+ | Dry-run the rule engine without storing |
| POST | `/precheck` | MEMBER+ | Quick check of one profile/conversation the member entered: stateless, nothing stored, labels only (no evidence), advice never blocks |
| GET, PATCH | `/cases`, `/cases/:id` | ANALYST+ | Queue, timeline, status/assignee, reopen with a reason |
| POST | `/cases/:id/verdict`, `/cases/:id/comments` | ANALYST | Vote (with per-signal feedback), comment |
| GET, PUT, POST | `/rules`, `/rules/:code`, `/rules/simulate` | ANALYST+ / ADMIN | Inspect and tune rules; replay a change on past reports |
| GET, POST | `/iocs`, `/iocs/import` | ANALYST+ / ADMIN | Threat indicators (domains, handles) |
| GET | `/clusters` | ANALYST+ | Accounts sharing photos, templates or claimed companies |
| GET | `/stats/*`, `/labels/export` | ANALYST+ / ADMIN | Queue, summary, signal and label-quality statistics; label dataset |
| GET, POST | `/jobs`, `/alerts` (+ `/retry`) | ANALYST+ / ADMIN | Evaluation jobs and webhook deliveries |
| GET | `/audit-logs` | ADMIN | Audit trail |

## LinkedIn report-button extension
`extension/` — Chrome / Edge, Manifest V3, plain JavaScript without dependencies.
- By default the report form is filled by typing or pasting. **Load from this page** is an option the member turns on once (after a notice about the website's terms) and that reads the profile or conversation only at the moment the button is pressed (`activeTab`); nothing is sent until you press **Report**.
- Shows the automatic assessment (risk level, plain reasons, recommended actions) right after filing.
- **Quick check (no server, no report)**: the popup's **Quick check** opens a side panel where the user pastes what the contact sent and what the profile says, and sees the risk level, the reasons and what to do next in about a second. The server's own rule code runs in the extension as WebAssembly (`engine-wasm/`), so nothing leaves the device, nothing is stored and the LinkedIn page is not read. From HIGH up it tells the user to stop until the contact is verified through official channels. The result is an automatic, rule-based reference, not a fact. Optionally the user can load their own threat-indicator list (kept on the device) and look up the domains' registration dates (only domain names go to the registries, only when asked). The steps it suggests are worded for one person, not for a security team.
- Signs in with company SSO (authorization code + PKCE through `chrome.identity`) or a pasted token; the token lives in browser memory only.
- IT can push the server address and IdP settings and force-install it through browser policy (`storage.managed`).

Install for development: run `bash scripts/build-engine-wasm.sh`, open `chrome://extensions`, enable Developer mode, **Load unpacked**, pick `extension/`. Rollout guide: [`docs/extension-deployment.en.md`](docs/extension-deployment.en.md). Notes: [`extension/README.en.md`](extension/README.en.md).

## Optional LinkedIn profile enrichment
Off by default. With `LINKEDIN_ENRICH=true` and an API key, the evaluation worker looks up the *reported* profile URL once through a third-party profile API (default: Monid's free `sft` provider), stores the answer with the report's retention period, and fills only the snapshot fields the reporter left empty (title, company, location, bio, followers); the reporter's input always wins. Only the canonical profile URL is sent, there is no search, lookups never block scoring, and a daily limit (`LINKEDIN_ENRICH_DAILY_LIMIT`, default 30) applies. The data comes from the provider's own sources rather than LinkedIn's official API, so review privacy and platform terms before enabling it.

## Detection rules at a glance
| Group | Codes |
|---|---|
| Account metadata | `META_NEW_ACCOUNT`, `META_CLAIM_MISMATCH`, `META_LOW_ACTIVITY_HIGH_CLAIM`, `META_FOLLOW_IMBALANCE` |
| Sender identity | `META_SENDER_DOMAIN_LOOKALIKE`, `META_SENDER_DOMAIN_MISMATCH`, `NET_BRAND_LOOKALIKE`, `NET_MEETING_LOOKALIKE` |
| Registry facts | `NET_DOMAIN_UNREGISTERED`, `NET_DOMAIN_NEW`, `NET_LINK_DOMAIN_NEW` |
| Requests | `REQ_FILE_INSTALL`, `REQ_CODING_TEST_EXTERNAL`, `REQ_CHANNEL_MOVE`, `REQ_VIDEO_AVOID`, `REQ_REMOTE_CONTROL`, `REQ_ACTION_DURING_CALL`, `REQ_UNSCHEDULED_CALL` |
| Conversation flow and reuse | `SEQ_GROOMING_TO_PAYLOAD`, `SEQ_DIRECT_PAYLOAD`, `IMG_HASH_REUSE`, `TEXT_TEMPLATE_REUSE` |
| Threat indicators | `IOC_DOMAIN_MATCH`, `IOC_HANDLE_MATCH`, `IOC_DOMAIN_LOOKALIKE` |

Score = sum of fired weights (max 100): `LOW` < 30 ≤ `MEDIUM` < 55 ≤ `HIGH` < 80 ≤ `CRITICAL`; an IOC hit is always `CRITICAL`. What analysts check for each signal: [`docs/analyst-guide.en.md`](docs/analyst-guide.en.md).

Running it in production (TLS proxy, backups, upgrades, key rotation, monitoring): [`docs/operations.en.md`](docs/operations.en.md). Release images: `ghcr.io/leesean2/persona-guard:<version>`; changes: [`CHANGELOG.md`](CHANGELOG.md).

## Repository layout
```text
src/detection/    rule trait, the 25 rules, engine        src/quorum.rs     majority and no-majority logic
src/api/          REST handlers                           src/notify.rs     webhook alerts and delivery worker
src/queue.rs      evaluation workers                      src/oidc.rs       SSO token verification
src/domaincheck.rs RDAP lookups + cache                   src/enrich.rs     optional profile enrichment
src/retention.rs  data minimization jobs                  migrations/       PostgreSQL schema (0001…)
static/report/    member report form                      static/analyst/   analyst console
extension/        LinkedIn report-button extension        scripts/          dev, on-prem simulation, packaging
tests/            smoke, corpus, PostgreSQL integration   docs/             analyst guide, extension rollout
```

## Development and tests
```bash
./scripts/dev.sh check        # fmt + clippy + tests + PostgreSQL integration, in Docker (same as CI)
cargo test                    # unit, HTTP smoke, corpus tests (no database or network)
DATABASE_URL=postgres://user:pass@localhost:5432/postgres cargo test --features db-tests
bash scripts/build-engine-wasm.sh && node --test extension/test/lib.test.js extension/test/sso.test.js extension/test/engine.test.js extension/test/rdap.test.js   # extension (Node 20+)
./scripts/onprem-test.sh      # closed-network simulation with Mattermost, RDAP and alert relays
```

## Documentation
The detailed operations manual — quorum rules, alert formats, analyst console, label statistics, on-prem simulation — is in [README.ko.md](README.ko.md). The analyst guide, extension rollout guide and extension notes are available in English (`*.en.md`) and Korean.

## Contributing, security and license
Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems privately as described in [SECURITY.md](SECURITY.md), and never put real reports, tokens or keys in issues, tests or fixtures.

Licensed under the [Apache License 2.0](LICENSE).
