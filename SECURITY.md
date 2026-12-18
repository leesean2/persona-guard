# Security policy / 보안 정책

## Reporting a vulnerability / 취약점 신고
Please **do not open a public issue** for security problems. Use GitHub's private vulnerability reporting (repository **Security → Report a vulnerability**) so maintainers can fix it before details are public.
보안 문제는 공개 이슈로 올리지 말고, 저장소의 **Security → Report a vulnerability**(비공개 취약점 신고)로 알려 주세요.

Please include / 포함할 내용: affected version or commit, steps to reproduce, impact. Never include real reports, tokens, API keys or personal data; use synthetic examples. 실제 신고 내용·토큰·API 키·개인정보는 넣지 마세요.

## Scope / 범위
The server (`src/`), the web screens (`static/`), and the browser extension (`extension/`). Deployment hardening (TLS, network policy, secrets management) is the operator's responsibility; see the README. 배포 환경의 TLS·네트워크·비밀 관리는 운영자 책임입니다.

## Secrets / 비밀 값
Never commit `JWT_SECRET`, `LINKEDIN_ENRICH_API_KEY`, `POSTGRES_PASSWORD` or tokens. If one leaks, rotate it immediately. 유출되면 즉시 재발급하세요.
