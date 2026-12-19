# persona-guard

[English](README.md) | **한국어**

[![CI](https://github.com/leesean2/persona-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/leesean2/persona-guard/actions/workflows/ci.yml) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

조직 구성원이 **신고한** 외부 접촉 계정(채용 사칭·스피어피싱·딥페이크 통화 유도·악성 과제 설치 유도 등)을 **설명 가능한 25개 탐지 규칙**으로 평가하고, 분석가 **쿼럼(다수결) 투표**와 실시간 알림(Mattermost·Slack)으로 대응하는 오픈소스 방어용 서비스입니다. 직접 서버에 올려(self-host) 쓸 수 있습니다.

최종 판단은 언제나 사람(분석가)이 하며, 스스로 계정을 찾아 조회하거나 임의의 계정을 대량 조회하는 기능은 의도적으로 두지 않습니다.

## 어떤 서비스인가요
공격자는 채용 담당자·투자자·파트너를 사칭해 LinkedIn이나 메신저로 접근한 뒤 며칠간 신뢰를 쌓고, 다른 메신저로 대화를 옮겨 저장소 clone, "과제" 실행, "회의 앱" 설치, 화면 공유를 요구합니다. 가장 먼저 이를 보는 사람은 메시지를 받은 구성원입니다. persona-guard는 그 구성원의 신고를 빠르고 일관되며 감사 가능한 검토 절차로 바꾸고, 검토가 끝난 사건을 규칙 개선용 라벨 데이터로 남깁니다.

```text
 구성원 ──▶ 신고 (웹 양식 또는 LinkedIn 브라우저 확장)
              │
              ▼
        평가 큐 ──▶ 설명 가능한 25개 규칙 ──▶ 점수 + 위험 등급 (LOW/MEDIUM/HIGH/CRITICAL)
              │        (RDAP 도메인 사실, IOC 목록, 캠페인 재사용, 대화 흐름)
              ▼
        케이스 + 알림 (Slack / Mattermost) ──▶ 분석가 쿼럼 투표 (홀수 3~9, 과반 확정)
              │
              ▼
        최종 판정 알림 · 감사 기록 · 규칙 튜닝용 라벨
```

## 기능 구성
**신고 접수**
- **웹 신고 양식**(`/report`): 계정, 받은 요청, 대화, 주장하는 회사·직함, 상황을 입력합니다.
- **LinkedIn 신고 버튼 확장**(Chrome/Edge, Manifest V3, `extension/`): 상대 정보와 메시지를 직접 적거나 붙여 넣어 신고합니다(화면 읽기는 사용자가 직접 켜고 버튼을 누를 때만 동작하는 선택 기능). **신고하기**를 눌러야만 전송되며 수동 감시 도구가 아닙니다. Chrome·Edge 116 이상이 필요합니다. 회사 SSO 로그인(OIDC + PKCE)과 브라우저 정책 기반 배포를 지원합니다.
- 대화를 신고와 함께 접수하므로 첫 평가부터 사건의 순서를 반영합니다.

**탐지 (설명 가능한 25개 규칙, 신호마다 사람이 읽는 근거)**
- 계정 메타데이터: 신규 계정의 고위 직함 주장, 활동 대비 과한 주장, 대량 팔로우 패턴(계정 나이는 평가 시점이 아니라 첫 접촉 시점 기준)
- 신원·유사 도메인: 회사 사칭 발신 도메인, 보호 브랜드 유사 도메인, 가짜 회의 도메인(Zoom·Teams·Meet·Webex·Calendly)
- 등록 정보(RDAP): 미등록·신규 등록·최근 연결된 도메인(캐시 사용, 공인 IP로만 조회)
- 요청 유형: 파일 설치·실행, 외부 저장소 코딩 테스트, 비공식 메신저 이동, 영상통화 회피, 원격 제어 도구, 통화 중 행동 요구, 예정 없는 긴급 통화
- 대화 흐름: "신뢰 형성 → 채널 이동 → 설치·실행" 연쇄(`git clone`, `npm install`, VS Code Workspace Trust 등, 유니코드 우회 보정)
- 캠페인 재사용: 같은 프로필 사진 해시·유사 안내문 재사용을 `/clusters`로 군집화, IOC 목록 일치는 항상 `CRITICAL`
- 규칙 가중치·파라미터는 실행 중 수정(버전 관리)할 수 있고, **규칙 시뮬레이션**으로 과거 신고에 재적용해 정밀도·재현율을 미리 확인합니다.

**사람의 검토**
- **분석가 콘솔**(`/analyst`): 실시간 대기열, 대화 보기, 신호별 정오 피드백, 케이스 댓글·타임라인
- **쿼럼 투표**: 홀수(3~9) 쿼럼의 과반이 일치하면 확정, 전원 투표 후 과반이 없으면 *판단 불가*로 종결. 진행 중에는 블라인드, 1인 1표, 신고자는 자기 건에 투표 불가, SSO 사용 시 SSO 토큰만 투표 가능
- **사유와 함께 재오픈**하면 새 투표 라운드가 시작되고 모든 라운드가 감사용으로 남습니다.

**알림**
- Slack/Mattermost 호환 웹훅, 내구성 있는 아웃박스(최소 1회 전달, 멱등 키, 지수 백오프, 수동 재시도)
- 지정한 위험 등급의 초기 알림과, 판정이 확정되면 보내는 **최종 판정 알림**(투표 수·재검토 변경 포함). 상세도는 `minimal` / `reasons` / `full`

**라벨과 튜닝**
- 확정된 케이스는 신뢰도(`UNANIMOUS`·`MAJORITY`·`NO_MAJORITY`·`SINGLE`)와 함께 라벨이 되고, `/stats/labels`로 재오픈율·분석가 일치도·논쟁 규칙을, `/labels/export`로 비식별 데이터셋을 얻습니다.

**인증·권한·감사**
- 개발용 HS256 공유 비밀 또는 **사내 SSO(OIDC)**(IdP JWKS로 RS256/ES256 검증), 그룹 클레임 → `MEMBER`/`ANALYST`/`ADMIN` 매핑, 사용자 자동 생성, 비활성화는 1분 안에 반영
- 조회·투표·규칙 변경·재평가를 남기는 추가 전용 감사 로그

**개인정보 최소화**
- 원문 메시지·프로필 스냅샷은 `RETENTION_DAYS`(기본 90일) 후 삭제하고 평가·판정은 개인정보 없이 남깁니다.
- 신고자는 접수 영수증(확장에서는 위험 등급과 쉬운 설명)만 보고 IOC 내용은 보지 못합니다.
- 선택 기능(기본 꺼짐): *신고된* LinkedIn 프로필 URL을 외부 API로 보충 조회

**운영**
- 단일 Rust 바이너리 + PostgreSQL, `/health`·`/ready`, 우아한 종료, 신고자별 속도 제한(`REPORTS_PER_HOUR`), Docker 이미지·compose 제공
- 폐쇄망 대응: RDAP는 내부 중계, 알림은 내부 웹훅, `scripts/onprem-test.sh`로 Mattermost 포함 전체 흐름 시뮬레이션

## 설계 원칙
1. **사람이 시작할 때만.** 스스로 조회하지 않으며, 수집(크롤링)이나 임의·대량 조회 API가 없습니다. 모든 것은 구성원의 신고에서 시작합니다. 예정된 사전 확인은 구성원이 직접 요청한 프로필 한 건만 보고, 아무것도 저장하지 않으며, 차단하지 않습니다. 출시 전까지는 신고만 처리합니다.
2. **마법이 아닌 설명.** 모든 신호는 고정 코드·가중치·읽을 수 있는 근거를 가지며, 점수는 결론이 아니라 무엇부터 확인할지를 알려 줍니다.
3. **사람이 결정.** 최종 판정은 점수가 아니라 분석가 쿼럼이 합니다.
4. **최소 수집, 최소 통신.** 짧은 보관기간, 수동 수집 없음, 확장은 사용자가 켜고 버튼을 누를 때만 화면을 읽고, 외부 통신은 아래 표에 있는 것뿐이며 필요 없으면 꺼집니다.
5. **기본값이 안전.** 공격자가 쓴 텍스트는 엄격한 CSP 아래 `textContent`로만 그리고, SSRF 방어 조회, `none` 토큰 거부, 비밀 값 커밋 금지.

## 빠른 시작
요구 사항: Docker (또는 Rust 1.80+ 와 PostgreSQL 14+).
```bash
export POSTGRES_PASSWORD=$(openssl rand -hex 16)
export JWT_SECRET=$(openssl rand -hex 32)       # 개발용. 운영은 OIDC SSO 사용
docker compose up --build                        # http://127.0.0.1:8080
curl http://127.0.0.1:8080/ready                 # -> ready
```
개발용 토큰은 `scripts/onprem-token.sh` 또는 아래 [인증](#인증-및-사내-sso-연동-jwt--oidc) 절의 형식으로 만들어 `/report`(신고), `/analyst`(분석가)에 붙여 넣습니다. 영어 문서: [README.md](README.md).

> 아래부터는 운영·구성 상세 문서입니다. 분석가 안내, 확장 배포 문서는 한국어와 영어(`*.en.md`)로 제공됩니다. 기여는 [CONTRIBUTING.md](CONTRIBUTING.md), 보안 신고는 [SECURITY.md](SECURITY.md), 라이선스는 [Apache-2.0](LICENSE)입니다.

---

## 스택 및 아키텍처
- **백엔드**: Rust · Axum 0.8 · sqlx 0.9 (PostgreSQL, 런타임 쿼리) · tokio · jsonwebtoken / ring (HS256 및 OIDC RS256·ES256)
- **분석가 콘솔 (`/analyst`)**: 외부 의존성 없는 정적 웹 UI (`textContent` 전용 렌더링, 엄격한 CSP 적용, 3초 주기 실시간 자동 새로고침 지원)
- **신고 화면**: 웹 양식(`/report`)과 Chrome/Edge 확장(Manifest V3, 의존성 없는 순수 JS, 회사 SSO 로그인과 정책 사전 설정 지원)
- **비동기 처리**: PostgreSQL 기반 평가 큐(`evaluation_jobs`) 및 알림 아웃박스(`alert_deliveries`, `FOR UPDATE SKIP LOCKED` + 지수 백오프)

## 디렉터리 구조
```text
migrations/0001..0014.sql  스키마 (신고·케이스·쿼럼 투표·라운드 기록·평가 큐·알림 아웃박스·도메인 캐시·군집·보관기간)
src/detection/             Rule trait + 탐지 규칙 25개 (metadata / sender / registration / request / ioc / brand / meeting / image / content / sequence), Engine
src/domaincheck.rs         발신·회사·링크 도메인의 등록 여부·등록일을 RDAP로 조회하고 domain_checks에 캐시
src/enrich.rs              (선택, 기본 꺼짐) 신고된 LinkedIn 프로필 URL의 공개 프로필을 외부 API로 조회해 snapshot 빈칸 보충
src/scoring.rs             점수 합산·위험 등급(LOW/MEDIUM/HIGH/CRITICAL)·권장 조치
src/quorum.rs              분석가 판정 쿼럼(홀수 3~9, 과반 일치 시 확정, 1인 1표) 과반 집계·3방향 불일치 처리·신호 피드백 과반 병합
src/notify.rs              Slack/Mattermost 호환 웹훅 알림 구성(자동 판별 소견·공격 유형 요약·최종 판정 알림) 및 전송 워커
src/cluster.rs             프로필 이미지 해시·메시지 SimHash·동일 회사 주장 계정 군집화
src/queue.rs               비동기 평가 워커 및 만료 리스 회수
src/oidc.rs                사내 SSO(OIDC/JWKS) RS256·ES256 토큰 검증 및 키 캐시
src/provision.rs           SSO 사용자 자동 생성 및 역할 동기화
src/retention.rs           보관기간 만료 원문·스냅샷·전송 완료 알림 자동 파기(1시간 주기)
src/api/                   REST API (reports · cases · rules · iocs · clusters · jobs · alerts · stats · labels · audit · ui)
static/report/             구성원 신고 양식 (/report)
extension/                 LinkedIn 신고 버튼 브라우저 확장 (Chrome/Edge, 기본은 직접 입력·붙여넣기, 화면 읽기는 선택 기능, 회사 SSO 로그인 지원 — extension/README.md, 사내 배포는 docs/extension-deployment.md)
static/analyst/            분석가 웹 화면 (/analyst — 실시간 자동 갱신, 쿼럼 투표, 신호별 정오 피드백)
docs/                      분석가 확인 절차(analyst-guide.md), 확장 사내 배포 가이드(extension-deployment.md), 운영 가이드(operations.md), 법무 검토 의견서 초안(legal-review.ko.md)
scripts/                   온프레미스 시뮬레이션(onprem-test.sh, RDAP·알림 중계, Mattermost 브리지), 개발 스크립트(dev.sh), 확장 패키징(pack-extension.sh)
tests/                     단위·스모크(api_smoke)·시퀀스 말뭉치(sequence_corpus)·DB 통합(db_integration, alert_delivery, oidc_flow)
extension/test/            확장 단위 테스트 (Node 내장 테스트 러너, 의존성 없음)
```

---

## 실행 및 환경 변수
```bash
export DATABASE_URL=postgres://user:pass@localhost:5432/persona_guard
export JWT_SECRET=<32자 이상>          # HS256 공유 비밀. 사내 SSO(OIDC_ISSUER)만 쓰면 생략 가능
export BIND_ADDR=127.0.0.1:8080         # 기본 0.0.0.0:8080
export METRICS_TOKEN=               # 16자 이상이면 GET /metrics(Prometheus 형식: 큐·알림·케이스 건수만, 신고 내용 없음)를 이 Bearer 토큰으로 엽니다. 비우면 엔드포인트가 없음
export APP_LANG=ko                      # 기본 언어 ko(기본) | en: 서버가 쓰는 문구(근거·권장 조치·알림)와 신고·분석가 화면의 첫 언어. 화면 오른쪽 위 버튼이나 ?lang=en 으로 바꿀 수 있음
export RETENTION_DAYS=90                # 원문·스냅샷 보관 일수 (기본 90)
export EVAL_WORKERS=2                   # 평가 워커 수 (기본 2, 0이면 큐 적재만 수행)
export VERDICT_QUORUM=3                 # 케이스 판정 쿼럼 (3~9 홀수, 기본 3. 3 미만·짝수는 기동 거부)
export REPORTS_PER_HOUR=30              # 한 사용자가 1시간에 접수할 수 있는 신고 수 (기본 30, 0=제한 없음, 초과 시 429)
export ALERT_WEBHOOK_URL=https://...    # Slack/Mattermost Incoming Webhook URL (선택)
export ALERT_MIN_LEVEL=HIGH             # 초기 평가 알림 최소 등급 (LOW|MEDIUM|HIGH|CRITICAL, 기본 HIGH)
export ALERT_DETAIL=reasons             # 알림 상세도 (minimal|reasons|full, 기본 reasons)
export ALERT_VERDICT=alerted            # 최종 판정 알림 대상 (alerted|all|off, 기본 alerted)
export AUTO_PROVISION_USERS=true        # 검증된 토큰으로 users 행 자동 생성 (기본 true)
export USER_SYNC_TTL_SECS=60            # 역할·활성 상태 캐시 TTL (기본 60초)
export DOMAIN_CHECKS=true               # 발신·회사·링크 도메인 RDAP 등록일 조회 (기본 true)
export RDAP_BOOTSTRAP_URL=https://data.iana.org/rdap/dns.json   # 기본값 (https만 허용)
# export RDAP_RELAY_URL=http://rdap-relay:8080   # 폐쇄망: RDAP 조회를 내부 중계로만 전달
# export LINKEDIN_ENRICH=true                      # 신고된 LinkedIn 프로필 자동 조회 (기본 꺼짐, 아래 절 참고)
# export LINKEDIN_ENRICH_API_KEY=...               #   위를 켤 때 필수 (Monid 키). 레포·로그에 남기지 말고 비밀 저장소로 주입
# export LINKEDIN_ENRICH_DAILY_LIMIT=30            #   하루 조회 상한 (기본 30, 0=제한 없음)
cargo run --release
```
시작 시 마이그레이션을 적용하고 `RULE_SPECS`의 기본 규칙 25개를 `detection_rules`에 시드합니다(이미 있으면 기존 설정을 보존).

### 서버가 밖으로 보내는 통신
| 대상 | 언제 | 무엇을 보내나 | 끄는 방법 |
|---|---|---|---|
| 도메인 등록 기관(RDAP) | 신고의 발신·회사·링크 도메인 조회 (기본 켜짐) | 도메인 이름 | `DOMAIN_CHECKS=false`, 폐쇄망은 `RDAP_RELAY_URL` |
| 알림 웹훅(Slack/Mattermost) | 높은 등급 평가·최종 판정 (`ALERT_WEBHOOK_URL`을 설정했을 때만) | 알림 문구(`ALERT_DETAIL`로 상세도 조절) | `ALERT_WEBHOOK_URL` 비우기 |
| LinkedIn 프로필 API(Monid) | `LINKEDIN_ENRICH=true`일 때만 | 신고된 `linkedin.com/in/<slug>/` 주소 하나 | 기본 꺼짐 |
| 사내 IdP | OIDC 토큰 검증용 공개 키(JWKS) 조회 | 없음(키만 받아 옴) | `OIDC_ISSUER` 비우기 |

---

## 인증 및 사내 SSO 연동 (JWT / OIDC)
인증 토큰은 헤더의 `alg`에 따라 두 경로로 검증하며, 그 밖의 알고리즘과 `none`은 거부합니다.
- **HS256 공유 비밀 (`JWT_SECRET`)**: `{ "sub": <uuid>, "role": "MEMBER|ANALYST|ADMIN", "exp": <unix>, "email"?: …, "name"?: … }`.
- **사내 SSO (`OIDC_ISSUER`)**: Keycloak·AD FS 등 IdP가 서명한 RS256/ES256 토큰을 공개 키(JWKS)로 검증합니다(비밀 공유 불필요).
- `JWT_SECRET`과 `OIDC_ISSUER` 중 하나는 반드시 있어야 하며, 전환 기간에는 둘 다 설정해 양쪽 토큰을 허용할 수 있습니다. 이 상태로 기동하면 경고 로그가 남습니다. 공유 비밀을 아는 사람은 SSO·MFA를 거치지 않고 관리자 토큰을 만들 수 있으므로(투표만 SSO 토큰 전용), **SSO 전환이 끝나면 `JWT_SECRET`을 비우세요.**

### 사용자 자동 생성 (`AUTO_PROVISION_USERS=true`)
검증된 토큰으로 첫 요청이 오면 `sub`를 기준으로 `users` 행을 자동 생성(감사 로그 `PROVISION_USER`)하고, 이후 요청에서 역할 변경 시 즉시 동기화(`SYNC_ROLE`)합니다.
- **계정 차단**: `users.is_active=false`로 설정하면 유효한 토큰이어도 최대 `USER_SYNC_TTL_SECS`(기본 60초) 이내에 `403 FORBIDDEN`으로 차단됩니다(`users` 행을 직접 `DELETE`하지 마세요).

### OIDC 환경 변수
| 환경 변수 | 설명 |
|---|---|
| `OIDC_ISSUER` | 토큰의 `iss`와 정확히 일치해야 하는 발급자 URL (`https` 필수) |
| `OIDC_AUDIENCE` | 토큰의 `aud`에 포함되어야 하는 클라이언트 ID (**필수**) |
| `OIDC_JWKS_URL` | 공개 키 목록 주소 (비우면 `<issuer>/.well-known/openid-configuration`의 `jwks_uri` 사용) |
| `OIDC_ROLE_CLAIM` | 역할/그룹 클레임 경로 (기본 `roles`, 예: `realm_access.roles`) |
| `OIDC_ADMIN_ROLES`, `OIDC_ANALYST_ROLES` | 쉼표로 구분한 그룹 이름. 일치하면 `ADMIN`/`ANALYST`(`ADMIN` 우선), 그 외는 `MEMBER` |
| `OIDC_LEEWAY_SECS` | `exp`/`nbf` 시계 오차 허용 초 (기본 60, 최대 300) |
| `OIDC_CA_FILE` | 사내 사설 CA 인증서 PEM 파일 경로 (공인 CA면 불필요) |

---

## LinkedIn 프로필 보충 조회 (`LINKEDIN_ENRICH`, 기본 꺼짐)
신고에 LinkedIn 프로필 주소(`profile_url`, `linkedin.com/in/...`)가 있으면, 평가 워커가 외부 프로필 API(기본: Monid `sft` 공급자의 `/free/linkedin/enrich`)로 그 공개 프로필을 **한 번** 조회해 `profile_enrichments`에 저장하고, 신고자가 비워 둔 snapshot 항목만 채웁니다.
- **채우는 항목**: `claimed_title`(현재 직함, 없으면 헤드라인), `claimed_company`, `claimed_location`, `bio_text`, `followers_count`. **신고자가 입력한 값이 항상 우선**합니다. 그래서 예컨대 생성 5일 된 계정이 프로필에 "CTO"를 내걸고 있으면 신고자가 직함을 적지 않았어도 `META_CLAIM_MISMATCH`가 동작합니다.
- **보내는 것**: 정규화한 `https://www.linkedin.com/in/<slug>/` 하나뿐입니다. 신고 내용·신고자 정보는 보내지 않고, 회사 페이지·게시물·유사 도메인(`lіnkedin.com` 등)·다른 사이트 주소는 조회하지 않습니다. **검색 API는 쓰지 않습니다**(신고되지 않은 계정은 조회하지 않는다는 원칙 유지).
- **재현성**: 재평가와 규칙 시뮬레이션은 저장된 답만 읽고 다시 호출하지 않습니다. 조회 실패(네트워크·한도·응답 형식)는 경고 로그만 남기고 평가는 그대로 진행하며, 저장된 답이 없으므로 다음 재평가 때 다시 시도합니다.
- **보관**: 신고의 `retention_until`을 따르며 snapshot과 함께 파기됩니다. 분석가는 `GET /reports/:id`의 `enrichment`에서 출처·조회 시각·원래 값을 봅니다(신고자에게는 보이지 않음).
- **주의**: 데이터는 LinkedIn 공식 API가 아니라 API 사업자의 제3자 공급자에게서 옵니다. 신고된 프로필 주소가 외부(미국) 사업자에게 전송되고 호출 기록이 남으므로, 켜기 전에 사내 개인정보·법무 검토를 거치세요. 기동 시 켜져 있으면 경고 로그를 남깁니다.

| 환경 변수 | 설명 |
|---|---|
| `LINKEDIN_ENRICH` | `true`일 때만 동작 (기본 `false`). 꺼져 있는데 아래 변수가 있으면 기동 거부 |
| `LINKEDIN_ENRICH_API_KEY` | API 키 (**필수**). `Authorization: Bearer`로 설정한 호스트에만 전송, 리다이렉트는 따르지 않음 |
| `LINKEDIN_ENRICH_API_URL` | 기본 `https://api.monid.ai`. 폐쇄망에서는 내부 중계 주소(http 허용) |
| `LINKEDIN_ENRICH_PROVIDER`, `LINKEDIN_ENRICH_ENDPOINT` | 기본 `sft`, `/free/linkedin/enrich`. 다른 공급자는 `POST /v1/discover`·`/v1/inspect`로 확인(입력은 `{"body":{"url":...}}`) |
| `LINKEDIN_ENRICH_DAILY_LIMIT` | UTC 하루 조회 상한 (기본 30 = Monid 무료 한도, 0 = 제한 없음). 넘으면 조회 없이 평가 |

---

## API 요약 (`/api/v1`)
| Method | Path | 권한 | 설명 |
|---|---|---|---|
| POST | `/reports` | MEMBER+ | 신고 접수 (`?wait_ms=N`, 최대 10000ms 대기 가능. 기본은 비동기 `PENDING`. 동시에 대기하는 요청이 16개를 넘으면 기다리지 않고 바로 `PENDING`. 사용자별 시간당 `REPORTS_PER_HOUR`건 초과 시 `429 TOO_MANY_REQUESTS`). 대화 원문을 `messages`(`[{"direction":"INBOUND"|"OUTBOUND","body":…,"sent_at"?:…}]`, 최대 200개)로 함께 보내면 첫 평가부터 대화 순서 규칙에 반영. 요청 본문은 2MB까지(다른 API는 512KB) |
| GET | `/reports`, `/reports/:id` | 본인 / ANALYST+ | 신고 상세, 첨부된 대화 원문(`messages`, 순서대로) 및 최신 평가·신호 조회 (비소유 일반 사용자는 404). 분석가 이상에게는 LinkedIn 프로필 보충 조회 결과(`enrichment`, `LINKEDIN_ENRICH` 사용 시)도 함께 보여 줌 |
| POST | `/reports/:id/messages` | 신고 소유자만 | 대화 원문 메시지 추가 (신고와 동일한 보관기간 적용) |
| POST | `/reports/:id/reassess` | ANALYST+ | 최신 메시지·규칙·IOC 기준으로 재평가 수행 |
| POST | `/assessments/preview` | ANALYST+ | 저장 없이 규칙 엔진 드라이런 평가 |
| POST | `/precheck` | MEMBER+ | 구성원이 직접 입력·붙여넣은 프로필/대화 한 건의 빠른 확인: 저장 없음, 근거 없이 라벨만, 조언일 뿐 차단하지 않음 |
| GET | `/cases`, `/cases/:id` | ANALYST+ | 케이스 목록(심각도순, 투표 현황 `votes` 포함) 및 타임라인 조회 |
| PATCH | `/cases/:id` | ANALYST+ | 상태(`NEW`/`IN_REVIEW`)·담당자 변경 (**닫힌 케이스 재오픈은 사유와 함께 `ANALYST`만**, 관리자는 불가) |
| POST | `/cases/:id/comments` | ANALYST+ | 케이스 코멘트 작성 |
| POST | `/cases/:id/verdict` | ANALYST만 | 판정 투표 (`TRUE_POSITIVE`/`FALSE_POSITIVE`/`UNDETERMINED` + `signal_feedback`). 같은 판정이 과반에 이르면 케이스 종료. 투표는 1인 1회이며 재투표·닫힌 케이스·지난 라운드(`round` 불일치)는 `409 CONFLICT` |
| POST | `/cases/review-sample` | ANALYST+ | 미탐률 추정용 `LOW`/`MEDIUM` 무작위 검토 표본 추출 |
| GET, PUT | `/rules`, `/rules/:code` | ANALYST+ / ADMIN | 탐지 규칙 조회 및 가중치·활성 여부·파라미터 수정(버전 증가) |
| POST | `/rules/simulate` | ANALYST+ | 규칙 변경안을 과거 신고에 가상 적용해 등급 전이 및 정밀도·재현율 비교 |
| GET, POST | `/iocs`, `/iocs/import` | ANALYST+ / ADMIN | 위협 지표(IOC) 단건 등록·조회 및 일괄 등록(최대 1000건) |
| GET | `/clusters`, `/clusters/:id` | ANALYST+ | 동일 이미지·유사 메시지·동일 회사 주장 계정 군집 조회 |
| GET | `/stats/queue`, `/stats/summary`, `/stats/top-signals`, `/stats/labels` | ANALYST+ | 큐·도메인 조회 상태, 요약 통계, 상위 발동 신호 및 정오 피드백, 라벨(재오픈 비율·분석가 일치도·과반 없음 비율 포함) 수집 진행률 |
| GET | `/labels/export` | ADMIN | 개인정보를 제외한 학습·분석용 라벨 데이터셋 내보내기 |
| GET, POST | `/jobs`, `/jobs/:id/retry` | ANALYST+ / ADMIN | 평가 작업 목록 조회 및 실패 작업 재시도 |
| GET, POST | `/alerts`, `/alerts/:id/retry` | ADMIN | 웹훅 알림 전달 내역(`ASSESSMENT`/`VERDICT`) 조회 및 재전송 |
| GET | `/audit-logs` | ADMIN | 감사 로그 조회 |
| GET | `/analyst` | 없음 | 분석가 정적 웹 콘솔 (데이터는 Bearer 토큰으로 API 호출 시에만 로드) |
| GET | `/report` | 없음 | 구성원용 신고 양식 (신고자 토큰으로 `POST /reports`를 호출. 내 신고의 처리 상태만 보여 주고 점수·근거는 보여 주지 않음) |

---

## 신고 양식 (`/report`)
구성원이 의심 접촉을 직접 신고하는 화면입니다. 분석가 화면과 같은 방식(외부 의존성 없는 정적 페이지, `textContent` 전용 렌더링, 엄격한 CSP, 토큰은 탭 메모리에만)으로 앱이 직접 제공합니다.
- **입력:** 상대 계정·플랫폼·프로필 주소, 요청 유형(체크), 파일 수신 여부, 대화를 옮겨 간 곳, 처음 연락 받은 날, 받은 메시지, 링크, 상대가 밝힌 회사·직함·이메일·회사 도메인, 상황 설명(필수), 이미 한 조치.
- **받은 메시지:** 받은 순서대로 한 줄에 하나씩 붙여 넣습니다. `나:`로 시작하는 줄은 내가 보낸 메시지(`OUTBOUND`)로 저장합니다. 메시지는 신고와 같은 요청(`messages`)으로 함께 저장되므로, 분석가가 재평가하지 않아도 첫 평가부터 "친밀감 형성 → 채널 이동 → 파일/링크 요청" 같은 순서 규칙이 대화를 봅니다.
- **결과 화면:** 접수 번호와 행동 안내(링크·파일을 열지 말 것)만 보여 주고, 위험 점수와 탐지 근거는 보여 주지 않습니다. 판단은 분석가 쿼럼이 하고, 높은 등급은 알림 채널로 바로 전달됩니다. `내 신고`에는 처리 상태(접수됨·검토 중·검토 완료)만 나옵니다.
- **로그인:** 시연·온프렘 테스트에서는 신고자 토큰을 직접 입력합니다. 운영에서는 회사 SSO(OIDC)로 받은 토큰을 쓰는 것을 전제로 하며, 이 웹 화면 자체에 SSO 로그인 흐름은 아직 없습니다. SSO 로그인이 필요한 구성원 배포는 아래 브라우저 확장을 쓰세요.

## LinkedIn 신고 버튼 확장 (`extension/`)
LinkedIn에서 받은 의심스러운 접촉(가짜 리크루터, 코딩 과제로 위장한 악성코드 등)을 **한 번의 클릭으로 신고**하는 Chrome/Edge 확장입니다. 서버의 기존 `POST /api/v1/reports`를 그대로 쓰므로 서버 쪽 변경이 없고, 확장 권한으로 접속하므로 서버 CORS 설정도 필요 없습니다.
- **자동 감시가 아니라 사용자가 누를 때만 동작합니다.** 기본은 직접 적거나 붙여 넣는 방식입니다. **이 화면에서 불러오기**는 사용자가 안내문을 읽고 한 번 켜는 선택 기능이며, 켠 뒤에도 버튼을 누른 순간(`activeTab`)의 프로필 주소·이름·소개 문구와 드래그해 둔 대화만 읽어 신고 양식에 채웁니다. 상시 실행되는 스크립트나 백그라운드 수집은 없고, **"신고하기"를 눌러야** 서버로 전송합니다.
- **빠른 확인(서버·신고 없이)**: 팝업 위쪽의 **빠른 확인** 버튼으로 사이드 패널을 열고, 상대가 보낸 메시지와 프로필 내용을 붙여 넣으면 약 1초 안에 위험도·이유·권장 조치를 보여 줍니다. 서버의 규칙 코드를 WebAssembly(`engine-wasm/`)로 확장 안에서 그대로 돌리므로 내용이 기기 밖으로 나가지 않고 저장되지 않으며, LinkedIn 화면도 읽지 않습니다. 위험도가 높음 이상이면 공식 채널로 신원을 확인하기 전까지 멈추라고 안내합니다. 결과는 자동 규칙으로 계산한 참고 지표이지 확정된 사실이 아닙니다. 원하면 내 위협 지표 목록을 넣고(이 기기에만 저장), 도메인 등록일을 조회할 수 있습니다(조회할 때만, 도메인 이름만 등록 기관에 보냅니다). 권장 조치는 보안팀이 아니라 개인 사용자 기준으로 안내합니다.
- **접수 직후 결과**: `?wait_ms=8000`으로 자동 평가의 위험도·이유·권장 조치(신고자용 화면, 점수 제외)를 바로 보여 줍니다. 최종 판단은 분석가가 합니다.
- **로그인**: 회사 SSO(OIDC 인가 코드 + PKCE, `chrome.identity`)로 받은 ID 토큰을 Bearer로 보냅니다(서버 `OIDC_ISSUER`/`OIDC_AUDIENCE` 설정과 그대로 맞물림). SSO가 없는 환경에서는 서버 주소와 토큰을 직접 입력합니다. 토큰은 브라우저 메모리(`storage.session`)에만 두고 브라우저를 닫으면 사라집니다. 서버 주소는 https만 허용합니다(이 컴퓨터의 localhost는 http 가능).
- **사내 배포**: 관리 정책(`storage.managed`)으로 서버 주소·IdP 정보를 미리 넣고 강제 설치할 수 있어 직원은 "SSO로 로그인" 버튼만 누르면 됩니다. `bash scripts/pack-extension.sh`가 스토어에 올릴 zip을 만들고, 절차는 [`docs/extension-deployment.md`](docs/extension-deployment.md)에 있습니다.
- 설치(개발자 모드)·사용법·한계는 [`extension/README.md`](extension/README.md)를 보세요.

## 분석가 웹 콘솔 (`/analyst`) 및 쿼럼 투표 (`VERDICT_QUORUM`)

### 1. 실시간 분석가 화면 (`/analyst`)
브라우저에서 `http://<서버>/analyst`를 열고 분석가 Bearer 토큰을 연결하면 사용할 수 있습니다.
- **실시간 자동 새로고침 (3초 주기 + 탭 활성화 즉시 갱신)**: 새로고침 버튼을 누르지 않아도 3초마다 백그라운드에서 대기/완료 케이스 목록과 카운트, 각 케이스의 투표 현황(`현재 1/3`)을 자동 갱신합니다. 새 신고가 유입되면 상단 토스트 알림(`새 신고 N건이 접수되었습니다`)으로 즉시 알려줍니다.
- **받은 대화**: 신고자가 첨부한 대화를 케이스 상세에 순서대로 보여 줍니다(상대는 왼쪽, 신고자는 오른쪽). 링크는 누를 수 없는 글자로만 표시하고, 보관기간이 지나 원문이 파기되면 그렇다고 알려 줍니다.
- **안전한 렌더링**: 신고 요약·핸들·메시지 등 공격자가 입력할 수 있는 모든 텍스트는 `textContent`로만 렌더링하며, 인라인 스크립트와 외부 통신을 차단한 CSP를 적용합니다. 토큰은 탭 메모리에만 유지됩니다.

### 2. 다수결 쿼럼 투표 및 확정 규칙 (`src/quorum.rs`)
한 사람의 실수로 판정이 확정되는 것을 막기 위해 케이스는 `VERDICT_QUORUM`(3~9 홀수, 기본 `3`)명의 분석가 쿼럼에서 **과반이 같은 판정**을 내야 확정됩니다. 3 미만이나 짝수를 지정하면 서버가 기동하지 않으므로, 분석가 한 명의 판정만으로는 어떤 케이스도 닫히지 않습니다.
- **투표 저장**: 분석가별 투표는 `case_votes` 테이블에 `(case_id, round, analyst_id)` 단위로 저장됩니다. 케이스가 열려 있는 동안 같은 분석가가 다시 투표하면 본인의 투표가 갱신됩니다.
- **과반 확정 (`MAJORITY`)**: 같은 판정이 과반(`quorum ÷ 2 + 1`, 예: 3명 중 2명)에 이르는 즉시 케이스가 `CLOSED`로 닫히고 그 판정으로 확정됩니다. 2명이 일치하면 3번째 분석가를 기다리지 않습니다.
- **한 사람 = 한 표**: 투표는 사용자 ID당 1표인데, 그 ID가 실제 한 사람을 뜻하도록 두 가지를 더 막습니다. ① 회사 SSO(`OIDC_ISSUER`)가 설정된 서버에서는 **SSO 토큰만 투표**할 수 있습니다. 공유 시크릿(`JWT_SECRET`, HS256) 토큰은 시크릿을 아는 사람이 임의의 사용자 ID로 만들 수 있어 한 사람이 여러 분석가로 투표할 수 있기 때문에, 역할이 ADMIN이어도 투표는 `403`입니다(조회 등 다른 API는 그대로). SSO가 없는 개발·온프렘 테스트 구성에서는 공유 시크릿 토큰으로 투표합니다. ② **신고를 올린 본인은 그 케이스에 투표할 수 없습니다**(`403`). 거부된 투표는 기록되지 않습니다.
- **1인 1표, 변경 불가**: 한 라운드에서 분석가는 한 번만 투표할 수 있습니다. 이미 투표한 분석가가 다시 보내면(같은 판정이든 다른 판정이든) `409 CONFLICT`입니다. 화면은 저장 전에 한 번 더 확인합니다. 투표가 시작된 케이스의 신고는 닫힐 때까지 재평가(`POST /reports/:id/reassess`)도 `409`로 막아, 한 라운드의 분석가들이 같은 평가를 보고 판정하게 합니다.
- **비공개 투표**: 케이스가 열려 있는 동안에는 투표 수(`cast`)와 본인의 판정만 보입니다. 득표 현황(`votes.tally`)은 `null`이고 타임라인의 `VOTE` 이벤트에도 판정 내용이 없어, 뒤에 투표하는 분석가가 앞선 판정을 따라갈 수 없습니다. 확정 후에 득표 현황이 공개됩니다.
- **3방향 불일치 처리 (`NO_MAJORITY`)**: 쿼럼 인원이 **모두 투표했는데도** 세 판정(`정탐` 1 · `오탐` 1 · `판단 불가` 1)이 갈려 과반이 없으면 자동으로 **`UNDETERMINED` (`판단 불가`, `verdict_basis = 'NO_MAJORITY'`)** 로 확정됩니다.
- **신호별 피드백 병합**: 개별 신호에 대한 `CORRECT`/`WRONG` 피드백도 확정 시점에 규칙별 다수결로 합산하여 저장합니다(동률은 제외).
- **닫힌 케이스 잠금과 사유가 있는 분석가 재오픈**: 이미 `CLOSED`된 케이스에 추가 투표를 보내면 `409 CONFLICT`로 거부됩니다. 재검토가 필요하면 **분석가(`ANALYST`)** 가 **재검토 사유(5~1000자, 필수)** 를 적어 화면의 **재검토를 위해 다시 열기** 버튼(또는 `PATCH /api/v1/cases/:id` `{"status":"IN_REVIEW","reason":"..."}`)을 호출합니다. 사유가 없으면 `400`입니다. 다시 열면 `review_round`가 1 증가하며 `0/quorum`부터 새 투표 라운드가 시작되고, 사유는 타임라인(`REOPEN` 이벤트)·감사 로그·`case_rounds`(라운드별 판정·재오픈 기록, 마이그레이션 0013)에 남습니다. 이전 라운드 투표는 감사 이력으로 보존됩니다. 화면이 보낸 `round`가 현재 라운드와 다르면(다시 열리기 전 화면에서 보낸 투표) `409 CONFLICT`로 거부합니다.
- **확정 후 판정 비교**: 닫힌 케이스의 `GET /cases/:id`는 `votes.ballots`로 분석가별 판정·메모·신호 판단을 나란히 보여 줍니다(열려 있는 동안에는 `null`). 판정이 갈린 케이스에서 근거가 어디서 달랐는지 비교하는 용도입니다.

---

### 3. 쿼럼 측정값과 활용 (`GET /stats/labels`, `GET /labels/export`)
쿼럼 판정은 "누가 맞았나"가 아니라 **라벨을 얼마나 믿을 수 있나**를 알려 줍니다. `/stats/labels`의 `quorum`·`signal_agreement`가 이를 집계합니다(마이그레이션 0013 이후 닫힌 라운드 기준, 표본이 없으면 비율은 `null`).

| 값 | 의미 | 이렇게 씁니다 |
|---|---|---|
| `quorum.reopen.reopen_rate` | 닫힌 케이스 중 한 번이라도 다시 열린 비율 | 높으면 첫 판정이 성급합니다. 확인 절차(가이드)나 쿼럼 크기를 점검 |
| `quorum.reopen.verdict_change_rate` | 재검토가 끝난 라운드 중 판정이 바뀐 비율 | 재검토가 실제로 오류를 잡는지. 바뀐 케이스는 규칙이 헷갈리게 만든 사례이므로 말뭉치 테스트에 추가할 후보 |
| `quorum.no_majority.rate` | 투표로 닫힌 라운드 중 과반 없이 끝난 비율 | 분석가들도 갈리는 유형. 이 라벨(`UNDETERMINED`)은 "모른다"가 아니라 "의견 불일치"이므로 튜닝·학습에서 제외 |
| `quorum.agreement.unanimous_rate`, `mean_pairwise_agreement` | 만장일치 라운드 비율, 라운드별 분석가 쌍의 평균 일치도(3:0=1, 2:1=1/3, 1:1:1=0) | 라벨 품질의 상한. 낮으면 가중치보다 판정 기준(가이드)을 먼저 맞춰야 함 |
| `signal_agreement[].contested_rate` | 같은 라운드에서 같은 신호를 두 명 이상 판단했을 때 `맞음`/`틀림`이 갈린 비율(규칙별) | 갈리는 규칙은 의미가 모호한 규칙입니다. 설명문·가이드 표를 고치거나 규칙을 나눌 후보 |

`GET /labels/export`의 각 행에는 `label_confidence`가 붙습니다: `UNANIMOUS`(전원 일치) · `MAJORITY`(반대표가 있었음) · `NO_MAJORITY`(과반 없음) · `SINGLE`(1표 또는 쿼럼 도입 전 라벨), 그리고 `votes`/`votes_agreeing`, `re_reviewed`. 가중치 검토(`POST /rules/simulate`)와 이후의 학습 모델 검토는 `UNANIMOUS`를 기준 데이터로, `MAJORITY`를 낮은 가중으로 쓰고 `NO_MAJORITY`는 빼는 것을 권합니다. 가중치 조정은 `/stats/labels`의 `progress.ready_for_weight_tuning`(결정 라벨 100건)이 참이 된 뒤에 하세요. 그 전의 조정은 몇 건의 사례에 규칙을 맞추는 일이 됩니다.

---

## 알림 (`ALERT_WEBHOOK_URL`)

### 1. 초기 자동 평가 알림 (`kind = 'ASSESSMENT'`)
신고의 초기 평가(또는 재평가로 처음 기준 도달 시)가 `ALERT_MIN_LEVEL`(기본 `HIGH`) 이상이면 Slack/Mattermost 호환 JSON을 아웃박스(`alert_deliveries`)에 적재해 전송합니다.

| `ALERT_DETAIL` | 포함 내용 |
|---|---|
| `minimal` | 케이스·신고 ID, 위험 등급, 점수, 발동 규칙 코드 목록 |
| `reasons` (기본) | `minimal` + **자동 판별 소견**("분석가 최종 판정 대기"), **의심 공격 유형 요약**, 가중치 상위 5개 신호의 **고정 한국어 설명문**(`notify::rule_label`), 화상통화 관련 신호 시 **확인 절차(`checks`)** |
| `full` | `reasons` + 신호별 상세 설명문(계정 핸들·도메인 등 신고 원문 인용 포함 — 사내 전용 수신기에만 권장) |

### 2. 최종 판정 알림 (`kind = 'VERDICT'`)
투표 중에는 알림을 보내지 않으며, **과반이 모여(또는 전원 투표 후 과반 없음으로) 케이스가 확정되는 순간 딱 1건**의 최종 판정 알림(🔴 실제 공격 / 🟢 정상 접촉·오탐 / ⚪ 판단 불가)을 전송합니다.
- 알림에는 **득표 수**(`분석가 투표 2명: 정탐 2 · 오탐 0 · 판단 불가 0`, JSON `votes`)와 확정 근거(`verdict_basis`: `MAJORITY`/`NO_MAJORITY`)가 들어갑니다. 누가 어떻게 투표했는지는 넣지 않습니다.
- 분석가가 사유를 남기고 다시 열어 **재검토한 판정**은 제목이 `재검토(2차) 최종 판정`으로 바뀌고, `이전 판정 오탐 → 이번 판정 정탐 (변경)`처럼 이전 판정과의 차이를 함께 알립니다(JSON `round`, `previous_verdict`). 수신 측은 같은 케이스의 이전 알림을 이 알림으로 대체해 읽으면 됩니다.
- `ALERT_VERDICT=alerted`(기본): 초기 평가 알림이 나갔던 케이스만 최종 판정 알림 전송 (`all`: 모든 케이스, `off`: 비활성화).
- 최소 한 번(at-least-once) 전달을 보장하며, 동일한 `Idempotency-Key` 헤더와 `delivery_id`로 중복을 방지합니다.

---

## 탐지 규칙 (25개) 핵심 요약

상세한 규칙별 가중치와 분석가 확인 기준은 [분석가 확인 절차 (`docs/analyst-guide.md`)](docs/analyst-guide.md)를 참고하세요.

운영(TLS 프록시, 백업, 업그레이드, 키 교체, 모니터링)은 [운영 가이드 (`docs/operations.md`)](docs/operations.md)를, 릴리스 이미지는 `ghcr.io/leesean2/persona-guard:<버전>`, 변경 내역은 [`CHANGELOG.md`](CHANGELOG.md)를 참고하세요.

1. **계정 메타데이터 (`META_*`)**
   - `META_NEW_ACCOUNT`, `META_CLAIM_MISMATCH`(신생 계정의 임원·고위직 주장), `META_LOW_ACTIVITY_HIGH_CLAIM`, `META_FOLLOW_IMBALANCE`(팔로잉 편중). 계정 나이는 평가 시점이 아닌 **최초 접촉 시점(`first_contact_at`)** 기준으로 계산합니다.
2. **발신자 신원 및 도메인 사칭 (`META_SENDER_*`, `NET_BRAND_LOOKALIKE`, `NET_MEETING_LOOKALIKE`)**
   - `META_SENDER_DOMAIN_LOOKALIKE`(주장 회사 도메인을 흉내 낸 발신 메일), `META_SENDER_DOMAIN_MISMATCH`(무료 메일·무관 도메인).
   - `NET_BRAND_LOOKALIKE`: 보호 대상 사내 도메인(`protected_domains`) 모방 탐지.
   - `NET_MEETING_LOOKALIKE`: 별도 설정 없이 Zoom·Teams·Meet·Webex·Calendly 등 화상회의 플랫폼 위장 도메인 즉시 탐지.
3. **도메인 등록 기관(RDAP) 사실 확인 (`NET_DOMAIN_*`)**
   - `NET_DOMAIN_UNREGISTERED`(미등록 도메인), `NET_DOMAIN_NEW`(최초 접촉 180일 이내 등록된 발신·회사 도메인), `NET_LINK_DOMAIN_NEW`(최초 접촉 30일 이내 등록된 신규 링크 도메인).
   - SSRF 방지를 위해 공인 IP만 허용하며, 결과는 `domain_checks` 테이블에 캐시합니다.
4. **화상 통화 및 행동 요구 (`REQ_*`)**
   - `REQ_FILE_INSTALL`(파일 설치·실행 요구), `REQ_CODING_TEST_EXTERNAL`(외부 저장소 실행 과제), `REQ_CHANNEL_MOVE`(비공식 메신저 이동), `REQ_VIDEO_AVOID`(영상 통화 회피).
   - 딥페이크·실시간 통화 유도 대응: `REQ_REMOTE_CONTROL`(AnyDesk 등 원격 제어 요구), `REQ_ACTION_DURING_CALL`(화상통화 중 설치·원격 제어·링크 요구), `REQ_UNSCHEDULED_CALL`(예고 없는 급한 통화 요구).
5. **대화 흐름 시퀀스 및 캠페인 재사용 (`SEQ_*`, `IMG_HASH_REUSE`, `TEXT_TEMPLATE_REUSE`, `IOC_*`)**
   - `SEQ_GROOMING_TO_PAYLOAD`: 친밀감 형성 → 외부 채널 이동 → 악성 코드 실행/설치(`git clone`, `npm install`, VS Code `Workspace Trust` 등)로 이어지는 대화 체인 탐지.
   - `SEQ_DIRECT_PAYLOAD`: 채널 이동 없이 LinkedIn 등 채용 맥락 안에서 곧바로 과제 실행·설치를 유도하는 수법 탐지.
   - `IMG_HASH_REUSE` · `TEXT_TEMPLATE_REUSE`: 다른 신고 계정과 동일한 프로필 사진 해시 또는 유사한 섭외 메시지 템플릿(64비트 SimHash) 재사용 탐지 및 군집화(`/clusters`).
   - `IOC_DOMAIN_MATCH` · `IOC_HANDLE_MATCH`(일치 시 즉시 `CRITICAL` 100점) 및 `IOC_DOMAIN_LOOKALIKE`.

---

## 온프레미스 시뮬레이션 및 테스트

### 1. 온프레미스 통합 시뮬레이션 (`scripts/onprem-test.sh`)
외부 인터넷과 격리된 내부망에서 Mattermost, RDAP 중계(`rdap-relay`), 알림 중계(`relay`)를 함께 띄워 전체 흐름(탐지 → 초기 알림 → 3인 쿼럼 투표·불일치·재오픈 → 최종 판정 알림 → 장애 복구)을 검증합니다.
```bash
# Mattermost 단독 실행 및 E2E 시나리오 검증
./scripts/onprem-test.sh

# 실제 Slack 웹훅으로도 동시 전달하며 실행
RELAY_SLACK_URL=https://hooks.slack.com/services/... ./scripts/onprem-test.sh

# 종료 및 볼륨 정리
./scripts/onprem-test.sh down
```
- **분석가 콘솔**: `http://localhost:18080/analyst` (`.analyst-tokens` 파일에 생성된 `ANALYST1`, `ANALYST2`, `ANALYST3`, `ADMIN` 토큰 사용)
- **토큰 재발급**: 토큰이 만료되면 `bash scripts/onprem-token.sh`로 시나리오를 다시 돌리지 않고 새로 발급합니다. 분석가 토큰은 7일(인자로 시간 지정), **관리자 토큰은 1시간**(`ADMIN_HOURS`로 최대 24시간)입니다. 관리자 토큰은 규칙 가중치 변경·감사 로그 조회가 가능하고 파일로 디스크에 남으므로 짧게 둡니다.
- **시크릿 파일 위치 주의**: `.env`, `.env.onprem`(서명 키), `.analyst-tokens`는 git에서 제외되지만 폴더 동기화(OneDrive, Dropbox 등)에는 포함됩니다. 동기화되지 않는 폴더에서 실행하세요.
- **Mattermost**: `http://localhost:8065` (`persona-alerts` 채널에서 실시간 경보 확인)

### 2. 단위·통합 테스트 실행
로컬에 Rust 툴체인이 없거나 Windows 환경이어도 Docker를 통해 CI와 동일한 검사를 실행할 수 있습니다.
```bash
./scripts/dev.sh check     # cargo fmt --check + clippy + 단위/스모크 테스트 + PostgreSQL 통합 테스트
./scripts/dev.sh fmt-fix   # 코드 포맷 자동 정리
```
직접 `cargo`로 실행할 경우:
```bash
cargo test                 # 단위 테스트 + HTTP 스모크 + 말뭉치·무작위 생성 테스트 (DB·네트워크 불필요)
DATABASE_URL=postgres://user:pass@localhost:5432/postgres cargo test --features db-tests
PG_TEST_SEED=12345 cargo test   # 무작위 테스트를 같은 입력으로 재현 (실패 메시지에 시드가 출력됨)
                           # PostgreSQL 통합 테스트 (db_integration · alert_delivery · oidc_flow)
bash scripts/build-engine-wasm.sh && node --test extension/test/lib.test.js extension/test/sso.test.js extension/test/engine.test.js extension/test/rdap.test.js   # 브라우저 확장 단위 테스트 (Node 20+, 의존성 없음)
```
CI(`.github/workflows/ci.yml`)는 포맷·clippy·`cargo test --features db-tests`·확장 테스트·Docker 빌드를 실행하고, 의존성 감사(`cargo audit`)는 별도 워크플로(`audit.yml`)가 맡습니다.
