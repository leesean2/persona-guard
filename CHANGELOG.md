# Changelog

All notable changes. Versions follow [Semantic Versioning](https://semver.org/); the first tag is `v0.1.0`.
주요 변경 사항입니다. 버전은 유의적 버전을 따르며 첫 태그는 `v0.1.0`입니다.

## Unreleased

## 0.4.1 - 2026-12-25

### Upgrading from 0.4.0 / 0.4.0에서 올릴 때
- No database migrations, new settings or compose changes: move the image to `ghcr.io/leesean2/persona-guard:0.4.1` and the extension to 0.5.1. Coming from 0.3.1 or earlier, follow the 0.4.0 steps below as well. 마이그레이션, 새 설정, compose 변경이 없습니다. 이미지를 0.4.1로, 확장을 0.5.1로 올리면 됩니다. 0.3.1 이하에서 올릴 때는 아래 0.4.0 안내도 따르세요.

### Security / 보안
- **Links written as `hxxps://evil[.]example` were not checked.** Careful reporters and threat lists write links this way so that nobody clicks them, and exactly those skipped the indicator, look-alike and registration checks. They are now read in reports, messages, the quick check and when indicators are added, on the server and in the extension (which dropped such lines from the personal list without a word). 클릭을 막으려고 `hxxps://evil[.]example`처럼 바꿔 쓴 링크가 도메인 점검에서 빠지던 문제를 고쳤습니다. 신고·메시지·빠른 확인·지표 등록에서 모두 읽습니다.
- A later report about the same account could replace the profile address shown with earlier cases. The first one given now stays. 같은 계정에 대한 나중 신고가 이전 사건에 표시되는 프로필 주소를 바꿀 수 있던 문제를 고쳤습니다.
- Quick check: pressing "check" in the first seconds after the browser started could reload the panel and lose the pasted text. 브라우저를 켠 직후 빠른 확인을 누르면 붙여 넣은 글이 사라질 수 있던 문제를 고쳤습니다.
- The weekly image scan also checks the Rust crates of the released version. 주간 이미지 점검이 배포 버전의 Rust 의존성도 확인합니다.

## 0.4.0 - 2026-12-25

### Upgrading from 0.3.1 / 0.3.1에서 올릴 때
- No database migrations and no new settings. Take the new `docker-compose.yml` as well as the image (`ghcr.io/leesean2/persona-guard:0.4.0`), then run `docker compose pull && docker compose up -d --no-build`: this also updates PostgreSQL to 16.16. 마이그레이션과 새 설정이 없습니다. 이미지와 함께 새 `docker-compose.yml`을 받아 `docker compose pull && docker compose up -d --no-build`를 실행하면 PostgreSQL도 16.16으로 올라갑니다.
- **Back up first.** The first retention run cuts the stored copies of alerts for expired reports down to their headline (`ALERT_DETAIL=full` only), which cannot be undone. 먼저 백업하세요. `ALERT_DETAIL=full`로 저장된 기한 지난 알림 사본이 첫 보존 작업에서 제목만 남고 되돌릴 수 없습니다.
- **The image has no shell and no curl any more.** Replace health checks and scripts of your own that run `curl` or `sh` inside the container with `persona-guard healthcheck`. 이미지에 셸과 curl이 없으니, 컨테이너 안에서 이를 쓰던 상태 확인이나 스크립트를 `persona-guard healthcheck`로 바꾸세요.
- **Extension 0.5.0:** the quick check finds links glued to other text, ignores invisible characters and shows text-reversing ones. 확장 0.5.0: 빠른 확인이 글자에 붙은 링크를 찾고, 보이지 않는 문자를 무시하며, 순서를 뒤집는 문자를 드러냅니다.

### Security / 보안
- The server now closes a connection that has not sent a complete request header within 75 seconds, which includes idle keep-alive connections. Before, a client could stay connected without sending anything for as long as it liked. Requests that take long to answer are not affected. 요청 헤더를 75초 안에 다 보내지 않는 연결(유휴 연결 포함)을 서버가 끊습니다.
- **PostgreSQL 16.16:** `docker-compose.yml` now names the exact version. Hosts that installed earlier may still run an old `postgres:16-alpine` with known flaws (CVE-2026-116331 and others, fixed on 2026-11-12), because the upgrade steps only refreshed the app image. Take the new compose file and run `docker compose pull && docker compose up -d --no-build`. PostgreSQL을 16.16으로 고정했습니다. 기존 설치는 옛 이미지를 계속 쓰고 있을 수 있으니 새 compose 파일을 받아 함께 올리세요.
- The app container runs with a read-only file system, without Linux capabilities and without privilege escalation. 앱 컨테이너를 읽기 전용, 권한 없음으로 실행합니다.
- **Smaller image without a shell or curl.** The image now holds only the C library, CA certificates and the server (Debian 13, distroless). curl was there for the health check alone and brought in packages with many known vulnerabilities; `persona-guard healthcheck` replaces it. `docker compose exec app sh` and health checks of your own that call `curl` inside the container no longer work: use `persona-guard healthcheck` there. The user is given as a number (10001, unchanged), which Kubernetes needs for `runAsNonRoot`. A weekly job scans the released image. 이미지에서 셸과 curl을 없애고 서버 실행에 필요한 것만 남겼습니다. 컨테이너 안에서 `sh`나 `curl`을 쓰던 설정은 `persona-guard healthcheck`로 바꾸세요. 배포된 이미지는 매주 자동으로 점검합니다.
- Build and release: GitHub Actions are pinned to commits, builds use the lock file strictly, the extension engine's dependencies are audited too, and dependency updates wait seven days after a release (security updates do not). `pin-project-lite` moves to 0.2.19 because earlier releases were withdrawn. tokio 1.55, tracing 0.1.45 and mio 1.2.6, and current major versions of the release actions, are included. 빌드·배포에 쓰는 GitHub Actions를 커밋으로 고정하고, 확장 엔진의 의존성도 점검합니다.
- **Links glued to other text were not checked.** A link was only recognised after a space, so `링크:https://…`, `받으세요(https://…)입니다` or `[text](https://…)` skipped the indicator, look-alike and registration checks, and `https://evil.example에서` was read as another domain. Links are now found wherever they start, in the conversation rules too. 앞뒤 글자에 붙은 링크(`링크:https://…`, `(https://…)입니다`, `https://evil.example에서`)가 도메인 점검에서 빠지던 문제를 고쳤습니다.
- **Invisible characters could get around the checks.** One inside a handle made a listed account look like a new one, one before a link hid the link, and several kinds (Hangul fillers, tag characters, decomposed Hangul) still broke up keywords. They are now ignored in these checks. Handles stored earlier with such characters are not rewritten. 핸들·링크·키워드에 보이지 않는 문자를 넣어 점검을 피하던 방법을 막았습니다. 이미 저장된 핸들은 바뀌지 않습니다.
- The analyst screen and the extension write out hidden and text-reversing characters as `[U+202E]`, and chat alerts replace them with `�`, so a file name such as `gpj.exe` can no longer pose as `exe.jpg`. 글자 순서를 뒤집어 파일 이름이나 주소를 속이는 문자를 화면과 알림에 드러냅니다.

### Privacy / 개인정보
- With `ALERT_DETAIL=full`, the server's copy of an alert (handle, links, analyst note) could outlive `RETENTION_DAYS`. It is now cut down to the headline together with the report. Messages already sent to Slack or Mattermost are not affected; set a retention period there. `ALERT_DETAIL=full`로 저장된 알림 사본이 보존 기간 뒤에도 남을 수 있던 문제를 고쳤습니다. 이미 채팅방에 보낸 메시지는 그 서비스에서 보존 기간을 정해야 합니다.

### Changed / 변경
- Advice for "run this" requests now covers personal devices that are signed in to work accounts, says what to do if it was already run (isolate the device, revoke sessions, Git tokens, SSH and cloud keys), and also appears when only the conversation shows the lure. 실행 요구에 대한 안내에 개인 기기와 이미 실행한 경우의 조치를 넣었고, 대화에서만 수법이 보일 때도 표시합니다.

### Fixed / 수정
- **The server did not start when `POSTGRES_PASSWORD` contained `/`, `@`, `#` or similar characters** (as `openssl rand -base64` often produces): it became part of the database address. The compose file now passes the password separately (`PGPASSWORD`), so take the new `docker-compose.yml`. DB 비밀번호에 `/`, `@`, `#` 같은 문자가 있으면 서버가 시작되지 않던 문제를 고쳤습니다. 새 `docker-compose.yml`이 필요합니다.
- The image's health check follows the port in `BIND_ADDR`; it always asked 8080, so a container on another port was reported unhealthy. 상태 확인이 `BIND_ADDR`의 포트를 따릅니다.
- Logs no longer contain colour codes when they are not written to a terminal (`docker compose logs`, log collectors). 컨테이너 로그에 섞이던 색상 코드를 없앴습니다.
- Analyst console: the case counts no longer wrap below the English filter labels, and the start screen has a proper heading. 분석가 화면의 영어 필터에서 건수가 아래 줄로 밀리던 문제를 고쳤습니다.
- Secondary text on the web screens and in the extension has enough contrast (WCAG AA) in light and dark mode. 보조 글자의 명암비를 높였습니다.
- README: the minimum Rust version is 1.94, the quick start shows how to get English screens and how a case closes, and the quick check is described as shipped. README의 최소 Rust 버전, 영어 화면 설정, 빠른 확인 설명을 바로잡았습니다.

## 0.3.1 - 2026-12-22

### Upgrading from 0.3.0 / 0.3.0에서 올릴 때
- No database migrations and no new settings: replace the image (`ghcr.io/leesean2/persona-guard:0.3.1`) and restart. A backup first is still good practice: the first retention run also pseudonymizes expired accounts whose handle starts with `removed-`, which cannot be undone. 마이그레이션과 새 설정이 없으니 이미지를 바꾸고 다시 시작하면 됩니다. 핸들이 `removed-`로 시작하는 기한 지난 계정이 첫 보존 작업에서 가명화되며 되돌릴 수 없으니 먼저 백업하세요.
- **Extension 0.4.1:** stricter sign-in requests and hiding of foreign registration numbers. 로그인 요청 강화와 외국인등록번호 가리기가 들어 있습니다.

### Security / 보안
- **One request could occupy a CPU core for many seconds.** Every link of a report or `/precheck` was compared with every threat indicator: 5,000 links (90 KB) against 5,000 indicators took 29 s in a release build on the test machine. The comparison now uses an index with the same results (checked against the old method in a randomized test) and takes about 0.1 s. 링크가 많은 요청 하나가 CPU를 오래 점유하던 문제를 고쳤습니다(결과는 같습니다).
- Registry (RDAP) lookups of one request run at the same time instead of one after another, and a failed download of IANA's service list is remembered for 30 seconds (an older copy is used meanwhile). A network outage no longer multiplies the wait by the number of domains. 도메인 조회를 동시에 실행하고, 실패를 30초간 기억합니다.
- A JSON request body must arrive within 60 seconds (408 otherwise). Slow request headers are still the reverse proxy's job. 본문 전송이 60초를 넘으면 408로 끊습니다.
- At most two rule simulations run at once; further ones wait. 규칙 시뮬레이션은 동시에 2개까지 실행됩니다.
- Extension: the sign-in requests to the identity provider refuse redirects, send no cookies and give up after 15 seconds. 로그인 요청이 리디렉션을 따르지 않고 쿠키를 보내지 않습니다.

### Privacy / 개인정보
- An account whose real handle starts with `removed-` was taken for already pseudonymized and kept its handle and profile URL after `RETENTION_DAYS`. It is now pseudonymized by the next retention run. 실제 핸들이 `removed-`로 시작하는 계정이 가명화에서 빠지던 문제를 고쳤습니다.
- Messages added later are deleted together with their report, not `RETENTION_DAYS` after they were added; a report past its retention period takes no new messages (409). 나중에 추가한 메시지도 신고와 같은 날 삭제됩니다.
- Registration numbers of foreigners (7th digit 5-8) are hidden like resident registration numbers, by the server and the extension. The server now also hides ID and card numbers in the claimed company, title and location and in analysts' comments and vote notes. 외국인등록번호와 프로필 칸·분석가 메모의 식별번호도 가립니다. 기존 저장 내용은 바뀌지 않습니다.

### Fixed / 수정
- A manual re-assessment that ran at the same moment as the first vote could still replace the assessment that vote was about. 수동 재평가와 첫 투표가 겹치면 평가 결과가 바뀔 수 있던 문제를 고쳤습니다.
- Extension: when the server refuses the token while a report is sent, the report being written is kept until the person connects again. 신고 전송 중 토큰이 거부되어도 작성하던 내용이 남습니다.
- A queued re-evaluation (late registry answer, admin retry) no longer replaces the assessment while its case is being voted on; it waits until the round is closed. 투표 중에는 대기열의 재평가가 평가 결과를 바꾸지 않습니다.
- Dates outside the years 1900-9999 are answered with 400 instead of 500. 범위를 벗어난 날짜는 500 대신 400으로 답합니다.

## 0.3.0 - 2026-12-21

### Upgrading from 0.2.0 / 0.2.0에서 올릴 때
- No database migrations and no new settings: replace the image (`ghcr.io/leesean2/persona-guard:0.3.0`) and restart. A backup first is still good practice. 마이그레이션과 새 설정이 없으므로 이미지만 바꾸고 재시작하면 됩니다(백업은 여전히 권장).
- **ID and card numbers are hidden from now on, not retroactively.** Reports stored before the upgrade keep any resident registration or card numbers they contain until `RETENTION_DAYS` removes them; search and erase them by hand if you know of any. 주민등록번호·카드번호 가림은 업그레이드 뒤 들어오는 신고부터 적용되며, 이전 신고는 보존 기간이 지나야 지워집니다. 알고 있는 건은 직접 지우세요.
- **Extension 0.4.0:** reporters now tick a confirmation before each report; the popup offers the quick check first when no server is configured (organizations that set `serverUrl` by policy see no change); the new policy `allowScreenReading: false` turns screen reading off for everyone. Policy-installed copies update by themselves. 확장 0.4.0: 신고 전 확인 체크, 서버가 없을 때 빠른 확인 우선, 화면 읽기를 끄는 정책.
- `POST /precheck` now answers 429 after 30 calls per minute per user. 빠른 확인 API는 사용자당 분당 30회로 제한됩니다.

### Detection / 탐지
- `SEQ_DIRECT_PAYLOAD` now also fires when a video-call trouble story (camera, microphone, cannot join) is followed by a download-and-run command (curl, wget, PowerShell iex, `| bash`), and "technical exercise", "coding exercise", "skills test" and "trial task" count as hiring words. On the 34 evaluation conversations the rules now signal 16/16 attacks and 0/18 honest chats; on 8 fresh probes 3/4 and 1/4 (see `docs/detection-accuracy.md`). 화상 회의 접속 문제를 핑계로 한 명령 붙여넣기 수법을 탐지.
- Quick check: when a lure chain (`SEQ_*`) fires but the level stays below HIGH, the side panel says that "low" does not mean safe and not to download, run or install anything (scores unchanged). 빠른 확인에서 연쇄 신호가 보이면 '낮음'이어도 주의 안내.
- `tests/engine_eval.rs` and `docs/detection-accuracy.md`: an end-to-end check of the default rules on 34 held-out invented conversations, with the honest result (text alone signals 14/16 attacks and 0/18 honest chats but never reaches HIGH).

### Privacy / 개인정보
- Resident registration numbers and payment card numbers are always hidden: the extension masks them even when the masking option is off, and the server replaces them in the summary, action taken, profile bio and messages before storing (reports from the web form and the API included). Phone numbers and email names stay an option (on by default). A card number that runs into the next number is now caught too. 주민등록번호·카드번호는 확장과 서버에서 항상 가림.
- `docs/legitimate-interest-record.md` reviewed: scope limited to the reported person and third parties, PIPA art. 20 source notice and reporter protection, data that must not be processed and an erase-on-discovery step, pseudonymization and log-retention wording, outsourcing / cross-border transfer, alert-channel limits.

### Extension / 확장
- Extension without a company server: the popup leads with the quick check ("빠른 확인 열기"), and the side panel hides "신고하기로 넘기기", so one person can use it alone. Store description updated. 회사 서버 없이 개인이 빠른 확인을 쓸 수 있게 함.
- Extension policy `allowScreenReading` (default `true`): with `false` the organization turns screen reading off for everyone. 조직이 화면 읽기를 끌 수 있는 정책.
- A responsibilities table (`docs/responsibilities*.md`) and a confirmation tick (facts, site terms, organization rules) before each report.
- `docs/extension-store.md` (public web-store listing: texts, permission reasons, data-use answers, checks) and `docs/extension-privacy.md` (extension privacy notice, ko/en). 웹 스토어 공개 준비 문서.

### Server / 서버
- `POST /precheck` is limited to 30 calls per minute per user (HTTP 429), in addition to the cap of 10 registry lookups per request. The endpoint stores nothing, so the report limit did not cover it. `/precheck`는 사용자당 분당 30회로 제한.
- A single request now starts at most 10 registry (RDAP) lookups (`domaincheck::MAX_LOOKUPS_PER_CALL`). A message can hold hundreds of distinct links and any signed-in reporter can call `/precheck`; the remaining domains are looked up by later calls. 한 요청이 시작하는 도메인 등록 조회를 10건으로 제한.

### Operations and docs / 운영·문서
- A pre-adoption checklist in the operations guide (section 0): legal basis record, public privacy policy, processors, retention, log retention, alerts, data subject requests. 도입 전 체크리스트.
- `scripts/pilot-report.py` (precision, recall, false-positive rate and per-rule accuracy from `GET /labels/export`, optional CSV) and a pilot plan (`docs/pilot-plan.md`).
- CI runs every extension test file (`extension/test/*.test.js`, including the new evaluation test of suggested request types) and the pilot report self-test.
- Internal: large modules split without behaviour change (`detection/mod.rs` into `context.rs`, `specs.rs`, `tests.rs`; tests of `notify`, `oidc`, `domaincheck`, `detection/sequence` moved out; the verdict handler moved to `api/cases/verdict.rs`).

## 0.2.0 - 2026-12-20

### Upgrading from 0.1.0 / 0.1.0에서 올릴 때
- **Back up first. / 먼저 백업하세요.** Two migrations run on start and cannot be undone: `0015` drops the `profile_enrichments` table (the optional profile enrichment was removed); `0016` adds `reports.anonymized_at`. 시작할 때 마이그레이션 두 개가 적용되며 되돌릴 수 없습니다. `0015`는 `profile_enrichments` 테이블을 삭제하고(프로필 보강 기능 제거), `0016`은 `reports.anonymized_at` 칼럼을 더합니다.
- **Pseudonymization starts at the first run. / 첫 실행부터 가명화가 시작됩니다.** The hourly retention job now also pseudonymizes reports older than `RETENTION_DAYS` (free text, rule explanations that quote handles or links, and the account handle once all its reports are past retention). Old reports are treated at the first run after the upgrade, and this cannot be undone; restore from the backup to get the original text back. 시간당 보존 작업이 `RETENTION_DAYS`가 지난 신고를 가명화합니다(자유 서술, 계정 핸들·링크를 인용한 규칙 설명, 모든 신고가 기간을 넘긴 계정의 핸들). 업그레이드 뒤 첫 실행에서 옛 신고도 처리되며 되돌릴 수 없습니다.
- `LINKEDIN_ENRICH*` settings are ignored now and can be removed from your environment. `LINKEDIN_ENRICH*` 설정은 무시되므로 환경에서 지워도 됩니다.
- **Extension 0.3.0:** needs Chrome or Edge 116+; screen reading is off by default and turned on by each person after a notice; the quick check (side panel) works without a server. Push the new extension through your policy. 확장 0.3.0은 Chrome/Edge 116 이상이 필요하고, 화면 읽기는 기본 꺼짐이며 사용자가 안내를 읽고 켭니다. 빠른 확인(사이드 패널)은 서버 없이 동작합니다.
- Make sure the reverse proxy and any APM do not log request bodies (see the operations guide). 리버스 프록시와 APM이 요청 본문을 기록하지 않는지 확인하세요(운영 가이드 참고).

### Added
- **Quick check** (extension, side panel; Chrome/Edge 116+): scores pasted messages and profile details on the device with the server's own rule code built as WebAssembly (`engine-wasm/`, `scripts/build-engine-wasm.sh`). Nothing is sent to a server or stored. 확장 빠른 확인: 붙여 넣은 내용을 서버 없이 기기 안에서 평가.
  - Profile-only check: optional account, company domain, email domain; follower/following/post counts, email, profile link and the join month are found in pasted profile text and shown (not typed). 대화 없이 프로필만으로 점검.
  - The wording of the messages suggests request types and the channel ("제안 적용"; never ticked by itself). 메시지 표현에서 요청 유형 제안.
  - Optional: your own threat-indicator list (kept on the device) and a registration-date lookup that sends only domain names to the registries. 내 위협 지표 목록, 도메인 등록일 조회(도메인 이름만 전송).
  - "신고하기로 넘기기" / "Continue to a report" pre-fills the report form after the person has seen the result, including the profile details (shown above the form, removable). The description stays required: nobody is filed on a profile alone. 확인한 뒤 신고 양식으로 넘기기. 상황 설명은 필수.
  - Wording of the recommended steps is for one person.
- `POST /precheck` (server, members): stateless rule check of one pasted profile or conversation, labels only. Not used by the extension, kept for integrations.
- Pseudonymization after `RETENTION_DAYS` (migration 0016): the reporter's write-up, rule explanations that quote the handle or links, and the reported handle and profile URL; rule codes, scores and verdicts stay. 보존 기간 뒤 가명화.
- Legal brief `docs/legal-review.md` (not legal advice) and profile-check design `docs/profile-check-design.md`.

### Changed
- **Screen reading** in the report form is off by default; a person turns it on once after a notice about the website's terms. It now returns only the page address and the text the person selected, no longer names or titles scraped from the page layout (that stopped working on current LinkedIn pages and carried terms risk). Button: "선택한 글 불러오기" / "Load selected text". 화면 읽기: 기본 꺼짐, 주소와 선택한 글만.
- **Removed** the optional LinkedIn profile enrichment (Monid, `LINKEDIN_ENRICH*`) after legal review; the `profile_enrichments` table is dropped (migration 0015) and the variables are ignored. 외부 프로필 API 보강 기능 제거.
- Extension hardening after an attack-surface review: pasted text is cut to 50,000 characters and the patterns are bounded (a huge paste could freeze the panel), `{n}` in pasted text is never expanded, handles are URL-encoded in profile addresses, server requests refuse redirects and send no cookies, registry redirects must stay on https, the carried email keeps only its domain. 확장 공격 표면 점검 후 보강.
- Code cleanup: the popup and the side panel share `extension/ui.js`; `VERDICT_QUORUM` parsing simplified; a test checks every extension script parses. 코드 정리(동작 변화 없음).

## 0.1.0 - 2026-12-19

### Added
- Report-driven review service: 25 explainable rules, evaluation queue, analyst quorum voting, alert webhook and final-verdict alerts, audit log, labeled-data export. 신고 기반 검토 서비스.
- Browser extension (Manifest V3) with a report button and company SSO (OIDC + PKCE), enterprise policy kit.
- Korean and English everywhere: server text (`APP_LANG`), report form and analyst console (language switch), extension popup. 서버 문구·웹 화면·확장 팝업 한/영 지원.
- Bilingual README, analyst guide, extension deployment guide, operations guide; Apache-2.0 license, SECURITY, CONTRIBUTING.
- Release workflow publishing the container image to GHCR and the extension zip to GitHub Releases; issue and pull request templates.
- `GET /metrics` (Prometheus), enabled by `METRICS_TOKEN`; off by default.
- Release image can include linux/arm64 (repository variable `RELEASE_ARM64=true`).
- Browser UI tests (Playwright) in CI: report form, analyst console, language switch, hostile markup.

### Fixed
- `/analyst/` and `/report/` with a trailing slash no longer return 404.
- Malformed request bodies return the JSON error envelope (400) instead of plain text.
- A score of `-0` no longer appears in assessments.
