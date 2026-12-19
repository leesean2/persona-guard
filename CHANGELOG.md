# Changelog

All notable changes. Versions follow [Semantic Versioning](https://semver.org/); the first tag is `v0.1.0`.
주요 변경 사항입니다. 버전은 유의적 버전을 따르며 첫 태그는 `v0.1.0`입니다.

## Unreleased

### Added
- Quick check (`POST /precheck`, popup "빠른 확인"): a member checks one profile or conversation they typed or pasted, before reporting. Stateless, nothing stored, advice only. It reads nothing from LinkedIn on its own and does not use Monid. 사전 확인(빠른 확인): 직접 입력·붙여넣은 한 건을 저장 없이 점검.
- Extension offline check (0.3.0, popup "오프라인 확인"): a side panel that scores pasted messages and profile text on the device with the server's rule code built as WebAssembly (`engine-wasm/`, `scripts/build-engine-wasm.sh`); no server, no report, nothing sent or stored. 확장 오프라인 확인: 붙여 넣은 내용을 서버 없이 기기 안에서 평가.
- Report-driven review service: 25 explainable rules, evaluation queue, analyst quorum voting, alert webhook and final-verdict alerts, audit log, labeled-data export. 신고 기반 검토 서비스.
- Optional LinkedIn profile enrichment of the reported profile URL (`LINKEDIN_ENRICH`, off by default).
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
