# Contributing / 기여 안내

Thanks for helping. Issues and pull requests are welcome. 이슈와 PR을 환영합니다.

1. Fork, create a branch, and keep each PR focused. 한 PR에는 한 가지 목적만 담아 주세요.
2. Run the checks before opening a PR / PR 전에 검사를 실행하세요:
   ```bash
   ./scripts/dev.sh check                                              # fmt + clippy + tests + PostgreSQL integration (Docker)
   cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
   bash scripts/build-engine-wasm.sh && node --test extension/test/lib.test.js extension/test/sso.test.js extension/test/engine.test.js   # extension
   (cd tests/ui && npm ci && npx playwright install chromium && DATABASE_URL=postgres://… node --test)   # screens in a real browser; needs `cargo build` first and an empty database
   ```
3. Add tests for new rules or behavior. A new detection rule needs a stable code, a weight, a human-readable reason and corpus cases. 새 탐지 규칙에는 고정 코드·가중치·읽을 수 있는 근거·코퍼스 사례가 필요합니다.
4. Keep the design principles (README): report-driven only, explainable signals, humans decide, minimal data. These are not negotiable without discussion. 설계 원칙(신고 기반만, 설명 가능, 사람이 결정, 최소 수집)을 바꾸는 변경은 먼저 이슈로 논의해 주세요.
5. Do not put real reports, personal data, tokens or keys in issues, tests or fixtures. 실제 신고·개인정보·토큰·키를 이슈나 테스트에 넣지 마세요.
6. Security problems: see [SECURITY.md](SECURITY.md). Be kind: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

By contributing you agree your work is licensed under the project's [Apache-2.0 license](LICENSE). 기여한 내용은 프로젝트 라이선스(Apache-2.0)로 제공됩니다.
