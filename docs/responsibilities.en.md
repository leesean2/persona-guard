# Who is responsible for what

> Not legal advice. Responsibility is set by law and contract; no table or disclaimer here removes a legal duty. Have a lawyer and your privacy officer review before rollout. Korean: [responsibilities.md](responsibilities.md)

persona-guard is a **self-hosted open-source tool**. The project runs no server and receives no report data. The organization that installs it is the personal-data controller.

| Party | Responsible for |
|---|---|
| **Project (source provider)** | Code and documentation, security fixes, safe defaults (screen reading off, masking on, no automatic verdicts), publishing legal questions and limits. It does not operate a service, keep data or give user support |
| **Adopting organization (controller)** | Purpose and legal basis (`docs/legitimate-interest-record.md`), a published privacy notice (`docs/privacy-policy.en.md`), retention, access control and SSO, handling access/correction/deletion requests, deciding whether to enable screen reading and reviewing the target site's terms, member training, alert channel scope |
| **Reporter (member)** | Writing only facts, no speculation or insults, including third parties in a conversation only as far as needed, following the site's terms and organization rules when using screen reading. The confirmation tick before reporting records this |
| **Analyst (member)** | Treating scores as hints, checking evidence before deciding, deciding by quorum, not using reporter or subject data beyond its purpose |

## Where the user decides
- Screen reading is off by default, turned on only after the notice, and reads just the page address and text you selected.
- Quick check runs on the device; whether to hand it over as a report is the user's call.
- A profile alone cannot be reported (a description is required).
- Masking of personal data before sending is on by default, and each report needs the confirmation tick (facts, site terms, organization rules).
- Scores and verdicts are advisory; nothing is blocked automatically.

## What cannot be passed on
User confirmations and notices are **notice and record** only. They do not move the controller's duties (legal basis, safeguards, data-subject rights) to users. That is why risky features stay off by default and run only where the organization decides to enable them.
