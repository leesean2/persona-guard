## What and why / 무엇을, 왜

<!-- One purpose per PR. 한 PR에는 한 가지 목적만. -->

## How it was checked / 확인한 방법

- [ ] `./scripts/dev.sh check` (fmt, clippy, tests, PostgreSQL integration) or the equivalent cargo commands
- [ ] `node --test extension/test/lib.test.js extension/test/sso.test.js` (if the extension changed)
- [ ] Tests added for new rules or behavior / 새 규칙·동작에 테스트 추가

## Checklist / 확인 사항

- [ ] Keeps the design principles: report-driven, explainable, humans decide, minimal data / 설계 원칙 유지
- [ ] User-visible text exists in both Korean and English / 화면·알림 문구는 한국어와 영어 모두
- [ ] No real reports, personal data, tokens or keys in code, tests or this PR / 실제 신고·개인정보·키 없음
- [ ] Docs and CHANGELOG updated if behavior or settings changed / 동작·설정이 바뀌면 문서와 CHANGELOG 갱신
