# Analyst guide

[한국어](analyst-guide.md) | **English**

persona-guard scores reported outside contacts with **explainable signals**. The score tells you **what to check first**, not the verdict; the final call is the analyst's. This guide explains how to read each signal, what to verify, and how to record a verdict.

## 1. Score and level
- Score = sum of fired rule weights (max 100). `LOW` < 30 ≤ `MEDIUM` < 55 ≤ `HIGH` < 80 ≤ `CRITICAL`.
- A critical rule (`IOC_DOMAIN_MATCH`, `IOC_HANDLE_MATCH`) forces `CRITICAL` regardless of score.
- Weights can change at runtime via `PUT /rules/:code`; the tables show defaults.
- The alert webhook fires **once**, the first time a report reaches HIGH or above; re-assessments do not repeat it.

## 2. What to check per signal
Split signals into **is the person fake** (identity) and **is the request dangerous** (behavior). A genuine recruiter's repository can be malicious and an account can be hijacked, so never ignore behavior signals because identity looks real.

### Identity (account and domain)
| Rule | Default weight | Meaning | What to check | Common false positive |
|---|---|---|---|---|
| `META_NEW_ACCOUNT` | 15 | Account under 90 days old at first contact | creation date, activity history | genuine account made just after changing jobs |
| `META_CLAIM_MISMATCH` | 20 | New account claims a senior title | does the company's official page/press list this person | executive who just joined |
| `META_LOW_ACTIVITY_HIGH_CLAIM` | 10 | Almost no activity but big claims | are posts and connections real | real user who simply does not post |
| `META_FOLLOW_IMBALANCE` | 10 | Follows many, few followers | are follows concentrated in one industry | sales or recruiter accounts |
| `META_SENDER_DOMAIN_LOOKALIKE` | 35 | Sender domain **imitates** the claimed company's domain | evidence `kind` (confusable characters, appended word, subdomain disguise) | rare; if the company really uses another domain add it to `allow_domains` |
| `META_SENDER_DOMAIN_MISMATCH` | 15 | Claims a company but uses free mail, an unrelated domain or another TLD | does the company use agencies or country domains | headhunters, multinationals |
| `NET_DOMAIN_UNREGISTERED` | 30 | Sender/company domain is **not registered** | rule out a reporter typo first | reporter mistyped the domain |
| `NET_DOMAIN_NEW` | 30 | Domain registered within 180 days of first contact | evidence `registered_at`, company founding date | a real new startup |
| `NET_LINK_DOMAIN_NEW` | 20 | A reported link points to a domain registered within 30 days of first contact | evidence `hosts`, `domain_age_days`; did the reporter log in, install or download there | genuinely new event/service sites; alone it stays LOW, no alert |
| `NET_BRAND_LOOKALIKE` | 35 | Link/sender domain imitates **our own (protected) domain** | evidence `source` (`LINK`/`SENDER_EMAIL`) | does not fire if the protected list is empty |
| `NET_MEETING_LOOKALIKE` | 35 | Link/sender domain imitates a **meeting/scheduling platform** (Zoom, Teams, Meet, Webex, Skype, GoTo, Whereby, Jitsi, Calendly); needs no configuration | evidence `platform`, `kind`, `source`; what did the reporter install or paste there | "zoom" used as a camera term, accidental "teams"+"app"; add to `allow_domains` if it repeats |
| `IOC_DOMAIN_MATCH` | critical | Link/sender domain matches a threat indicator | share with security at once, block the link | stale indicator, domain changed hands |
| `IOC_DOMAIN_LOOKALIKE` | 35 | Imitates a threat-indicator domain | evidence: matching indicator and type | benign domain with a similar name |
| `IOC_HANDLE_MATCH` | critical | Account handle matches a threat indicator | share with security at once | handle reuse (rare) |
| `IMG_HASH_REUSE` | 20 | Same profile photo on other reported accounts | linked accounts in `/clusters` | accounts using a company logo |
| `TEXT_TEMPLATE_REUSE` | 20 | Same message template as other reported accounts | how many accounts share it in the cluster | a hiring platform's standard wording |

**The source of `claimed_company_domain` matters.** Check `claimed_company_domain_source` in the evidence.
- `VERIFIED`: the reporter confirmed the domain on the company's official site. A different sender domain is a meaningful signal.
- `CONTACT`: the domain the other party gave. Attackers name their own domain as the company's, so **a match proves nothing**; look at `NET_DOMAIN_NEW` / `NET_DOMAIN_UNREGISTERED` (registry facts) instead.
- Empty: source unknown; ask the reporter if needed.

### Behavior (requests)
| Rule | Default weight | Meaning | What to check |
|---|---|---|---|
| `REQ_FILE_INSTALL` | 25 | Asked to install/run a file, or an attachment arrived | did the reporter already run it (if so, start device isolation) |
| `REQ_CODING_TEST_EXTERNAL` | 25 | Task requires fetching and running an external repository | repo owner, recent commits, install scripts in `package.json` |
| `REQ_CHANNEL_MOVE` | 10 | Pushed to an unofficial messenger | weak alone; real recruiters do it too |
| `REQ_VIDEO_AVOID` | 15 | Repeatedly avoids video calls | the reasons given, how often |
| `REQ_REMOTE_CONTROL` | 25 | Asked to allow remote control or install remote-access tools | did the reporter already allow it (if so, disconnect and isolate) |
| `REQ_ACTION_DURING_CALL` | 15 | Install/remote control/link demanded during or right after a video call | evidence `requests`, `screen_shared`; verify the caller via official contacts |
| `REQ_UNSCHEDULED_CALL` | 10 | Unannounced or urgent call | weak alone; read with other demands |
| `SEQ_GROOMING_TO_PAYLOAD` | 20 | After moving channels, asked to run/install/download | read the messages at evidence `stages` / `message_positions` |
| `SEQ_DIRECT_PAYLOAD` | 10 | Run/install requested directly in a hiring or video-call-trouble context without a channel move (lures that stay inside LinkedIn, InMail or a fake meeting page, and "fix your camera by pasting this terminal command" lures) | message at `payload_position`; is `hiring_context` `MESSAGE` or `REQUEST_TYPE` (reporter's choice) |

`SEQ_GROOMING_TO_PAYLOAD` also fires for **requests genuine companies make**, such as "clone this repo and run it" (every genuine-looking task in the validation set fires it). Do not call a case fake from this rule alone; combine it with identity signals and the checks below.

`SEQ_DIRECT_PAYLOAD` has the same limit more strongly: with no channel move as extra evidence it looks identical to an honest task brief. Its weight is therefore low and it never triggers an alert alone. Its job is to lift a hijacked old account offering a coding task inside LinkedIn from LOW to MEDIUM so it **gets reviewed**. The two sequence rules never fire together (if a channel move comes first only `SEQ_GROOMING_TO_PAYLOAD` fires).

"Open the folder in your IDE and click Trust" counts as a payload too. VS Code can run `.vscode/tasks.json` tasks of a trusted folder on open, so code runs even with no download request. If the reported repository has `.vscode/tasks.json`, check entries with `runOn: folderOpen` and the commands.
Conversely a sentence like "I trust you'll enjoy VS Code" can also match, so read the real sentence at the evidence's message position.

**A video call is not proof of identity.** Even in a real Zoom/Teams meeting the other face can be generated live. When a call signal fires, follow the alert's `verification procedure`: verify the person through an official contact on the company's site (main number, official recruiting mail) and approve no install, remote-control or link request from the call before that. Quick checks such as covering the face with a hand or showing a profile view can disturb generated video, but looking natural does not mean real.

## 3. Verifying a recruiting contact
When identity signals are ambiguous, check in this order, **always outside the conversation** (never use links or numbers the other party gave).
1. **Company exists**: search for the company's official site yourself.
2. **Posting exists**: look for the job on the company's careers page or an official platform (LinkedIn company page, Greenhouse, Lever, …).
3. **Person exists**: ask the company's main mail/phone whether that person made this offer; the reporter may do this.
4. **Domain check**: record the official domain from step 1 as the report's `claimed_company_domain` (source `VERIFIED`) and reassess (`POST /reports/:id/reassess`). Sender-domain comparison is meaningful from then on.
5. **The request**: if it asks to run or install anything, tell the reporter not to run it on a work device, or on a personal one signed in to work accounts, even if the company is real (VM or isolated environment only). If they already ran it, even on a personal device, isolate the device and revoke its sign-in sessions, Git tokens, SSH keys and cloud keys.

## 4. Recording a verdict (`POST /cases/:id/verdict`)

### In the console (`/analyst`)
You can decide in the browser at `https://<server>/analyst` without calling the API. The page is static and served by the server; all data comes from the same API with **your own analyst token**. The page grants no extra permissions.

1. Paste your analyst token and **Connect**. The token stays in this tab's memory only (no cookie, storage or URL) and disappears when the tab closes. With SSO, paste the analyst token issued by SSO the same way. While connected, lists and vote status refresh **every 3 seconds (and immediately on tab switch)**, and a banner announces new reports.
2. Pick a case in the **pending** list on the left (by severity). The right side shows the report, detected signals with evidence, and the verification steps. Text inside a report (account name, summary) is attacker-written, so the page always shows it as plain text.
3. For each signal you may mark **correct / wrong** (`signal_feedback`); leave it blank when unsure.
4. Choose a verdict (true positive / false positive / undetermined), add a note and press **Save verdict** twice (the second press confirms). **A saved vote cannot be changed.** Each person votes once per round, so save only after finishing the checks. The top shows only the **vote status (`1/3 now · my verdict`)**; **how other analysts voted stays hidden until the case is decided.** Do not ask or tell each other your verdicts before voting.
   - On production servers (company SSO configured) you can vote **only with a token obtained by SSO sign-in**, to stop one person voting through several accounts.
   - **You cannot vote on a case you reported.** Hand it to another analyst.
5. With the analyst quorum (`VERDICT_QUORUM`, odd, minimum and default 3), the case closes **the moment the same verdict reaches a majority (`quorum ÷ 2 + 1`, i.e. 2 of 3)**. If an alert had been sent for the case, a **final-verdict alert** with vote counts goes to the channel (#persona-alerts, Mattermost/Slack). If every quorum member voted and the three verdicts split with no majority, it closes as `UNDETERMINED` (`NO_MAJORITY`). No alert goes out during voting, and a case with votes cannot be reassessed (`reassess`) until it closes.
6. **A closed case rejects verdicts (409 CONFLICT).** To review again, an analyst gives a **reason** (required, 5+ characters) and uses the **reopen for review** button or `PATCH /cases/:id` (`{"status": "IN_REVIEW", "reason": "..."}`). The reason is kept in the case timeline and audit log. Voting restarts from scratch (earlier rounds are preserved as history), and when the re-review is decided the channel gets a message titled "Re-review (round 2) final verdict" showing the previous and new verdicts.
7. **Admins do not judge cases.** An admin token cannot vote or reopen a closed case (403). Admins manage rules, IOCs, jobs and the audit log and can only view cases, because someone who can read the audit log and change rules should not also control the verdict table.
8. On a closed case the **per-analyst verdicts and notes appear side by side**. If they split, find where the reasoning differed; if the criteria were ambiguous, ask for this document to be clarified.

Verdicts drive rule tuning (true/false-positive counts in `/stats/top-signals`, precision/recall in `/rules/simulate`), so consistency matters.

| Verdict | When |
|---|---|
| `TRUE_POSITIVE` | Impersonation or a malicious request is confirmed (company/person denies it, malicious file found, indicator match, …) |
| `FALSE_POSITIVE` | Confirmed as a genuine contact (person verified through an official channel) |
| `UNDETERMINED` | Cannot be verified (no contact, company silent). Do not force one of the other two |

- The verdict is about **whether the person was fake**. A risky task from a real company is `FALSE_POSITIVE`.
- **Also record whether each signal was right** (`signal_feedback`), judged separately from the verdict on whether the signal's **own claim** is true.

  ```json
  { "verdict": "FALSE_POSITIVE", "note": "confirmed the contact via the official main number",
    "signal_feedback": { "SEQ_GROOMING_TO_PAYLOAD": "CORRECT", "META_NEW_ACCOUNT": "WRONG" } }
  ```
  - `CORRECT`: what the signal said is true (the conversation did ask to run code; the domain is new). It can be CORRECT even if the person was genuine.
  - `WRONG`: the signal misread (not an execution request, wrong creation date entered).
  - Leave unsure signals blank; rules that did not fire cannot be marked.
  - Without this feedback `SEQ_GROOMING_TO_PAYLOAD` in the example is counted only as a "false positive" and the rule gets tuned the wrong way.
- Put your reasoning in the verdict `note` or a comment. Notes are not included in the export (`/labels/export`).

### Review sample (weekly recommended)
LOW and MEDIUM cases are low priority, so few verdicts get recorded, and then **attacks the rules missed** go unseen.
1. `POST /cases/review-sample` `{"level": "LOW", "n": 10}` (same for MEDIUM) returns random cases, marks them as samples and never draws them again.
2. Review and judge them with **exactly the same criteria and procedure** as any case; sloppy closing skews the estimate.
3. `GET /cases?sampled=true` lists samples still open.
4. `by_level.LOW.sampled_attack_rate` in `GET /stats/labels` estimates **the share classified LOW that were really attacks**; with a few dozen samples or fewer, treat it as a hint.

### Progress
See the number of decisive verdicts (TRUE/FALSE_POSITIVE) under `progress` in `GET /stats/labels`.
- 100+ (`ready_for_weight_tuning`): comparing weight changes with `POST /rules/simulate` (`labeled_only: true`) becomes worthwhile.
- 300+ (`ready_for_ml_review`): worth revisiting a trained model. Get the data with `GET /labels/export` (ADMIN).

## 5. Operational checks
- `domain_checks` in `GET /stats/queue`: if `lookups_enabled` is false or `failed_last_24h` / `stale_answers` keep growing, registry lookups have stalled and `NET_DOMAIN_*` rules will not fire meanwhile.
- Domains that were undetermined are re-assessed automatically when an answer arrives (every 15 minutes). Reassess IDN (e.g. Korean) domains manually.
