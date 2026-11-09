# persona-guard (Rust)

조직 구성원이 **신고한** 외부 접촉 계정(가짜 페르소나 의심)을 설명 가능한 규칙으로 평가하는 방어용 도구입니다.
최종 판단은 분석가가 하며, 신고와 연결되지 않은 임의의 계정을 조회하는 API는 의도적으로 없습니다.

## 스택
Axum 0.7 · sqlx 0.8(PostgreSQL, 런타임 쿼리) · tokio · jsonwebtoken(HS256)

## 구조
```
migrations/0001_init.sql   스키마 (enum, 인덱스, 보관기간 컬럼)
src/detection/             Rule trait + 규칙 25개 (metadata / sender / registration / request / ioc / brand / meeting / image / content / sequence), Engine
src/domaincheck.rs         발신·회사 도메인의 등록 여부·등록일을 RDAP로 조회하고 domain_checks에 캐시
src/scoring.rs             점수 합산·등급·권장 조치
src/domain.rs              enum, 입력 DTO, 검증, URL 추출
src/db.rs                  모든 SQL (enum은 text로 바인딩 후 SQL에서 캐스팅)
src/api/                   reports · cases · rules · stats
src/auth.rs                JWT 추출기 + 역할(MEMBER < ANALYST < ADMIN)
src/retention.rs           만료된 원문·스냅샷 자동 파기(1시간 주기)
tests/api_smoke.rs         DB 없이 도는 HTTP 테스트(인증·권한·입력 검증)
```

## 실행
```bash
export DATABASE_URL=postgres://user:pass@localhost:5432/persona_guard
export JWT_SECRET=<32자 이상>    # HS256 공유 비밀. 사내 SSO(OIDC_ISSUER)를 쓰면 생략 가능
export BIND_ADDR=127.0.0.1:8080   # 기본 0.0.0.0:8080
export RETENTION_DAYS=90          # 기본 90
export EVAL_WORKERS=2             # 이 프로세스의 평가 워커 수(기본 2, 0이면 큐에 넣기만 함)
export AUTO_PROVISION_USERS=true  # SSO 토큰으로 users 행 자동 생성(기본 true)
export USER_SYNC_TTL_SECS=60      # 동기화 결과를 기억하는 시간(기본 60, 계정 비활성화 반영 지연의 상한)
export DOMAIN_CHECKS=true         # 발신·회사 도메인을 등록 기관(RDAP)에 조회(기본 true, 외부 https 통신 필요)
export RDAP_BOOTSTRAP_URL=https://data.iana.org/rdap/dns.json   # 기본값. https만 허용
# export RDAP_RELAY_URL=http://rdap-relay:8080   # 인터넷이 없는 망: 등록일 조회를 이 내부 중계로만 보냄(아래 온프렘 참고)
cargo run --release
```
시작 시 마이그레이션을 적용하고 `RULE_SPECS`의 기본 규칙을 `detection_rules`에 시드합니다(이미 있으면 건드리지 않음).
인증 토큰은 두 가지를 받습니다(토큰의 `alg`로 경로가 정해지며, 그 밖의 알고리즘과 `none`은 거부).
- **HS256 공유 비밀**(`JWT_SECRET`): `{ "sub": <uuid>, "role": "MEMBER|ANALYST|ADMIN", "exp": <unix>, "email"?: …, "name"?: … }`. 가장 단순하지만 비밀을 SSO와 서버가 나눠 가져야 합니다.
- **사내 SSO(OIDC)**(`OIDC_ISSUER`): RS256/ES256 토큰을 SSO의 공개 키(JWKS)로 검증합니다. 아래 "사내 SSO 연동" 참고.

`JWT_SECRET`과 `OIDC_ISSUER` 중 하나는 반드시 있어야 하고, 둘 다 있으면 양쪽 토큰을 받습니다(전환 기간용). `JWT_SECRET`이 비어 있으면 HS256은 완전히 꺼집니다(빈 비밀로 서명한 위조 토큰도 거부).

## 사용자 자동 생성 (SSO)
`users` 행을 미리 만들 필요가 없습니다. 검증된 토큰으로 처음 요청이 오면 `sub`를 id로 하는 행을 만들고(감사 로그 `PROVISION_USER`), 이후에는 토큰을 따라갑니다.
- `email`/`name` 클레임은 선택입니다. 형식이 틀리면 무시합니다. 이메일이 없거나 **이미 다른 계정이 쓰는 주소**면 `<sub>@sso.invalid`를 넣어 로그인을 막지 않고(경고 로그), 이름이 없으면 이메일 앞부분 또는 `user-xxxxxxxx`를 씁니다.
- **역할은 토큰이 기준**입니다. 토큰의 역할이 저장된 값과 다르면 즉시 동기화합니다(`SYNC_ROLE`). 승격·강등이 TTL을 기다리지 않습니다.
- **계정 차단은 `users.is_active=false`로** 합니다. 유효한 토큰이어도 403이 되며, 반영은 최대 `USER_SYNC_TTL_SECS`(기본 60초) 안입니다. 사용자 행을 `DELETE`하지 마세요: 신고가 있으면 FK로 막히고, 없더라도 캐시 TTL 동안 그 사용자의 쓰기 요청이 500이 됩니다(재시작하면 풀림).
- 성공한 동기화는 메모리에 기억해서 요청마다 DB를 조회하지 않습니다. 인스턴스를 여러 개 띄우면 각자 기억하므로 TTL이 곧 최대 지연입니다.
- 케이스 담당자는 **한 번이라도 SSO로 접속한** 분석가·관리자만 지정할 수 있습니다(`users`에 행이 있어야 하므로).
- `AUTO_PROVISION_USERS=false`면 이전 방식(행을 직접 관리)으로 돌아가며, 이때는 `is_active`도 검사하지 않습니다.

## 사내 SSO 연동 (OIDC)
온프레미스처럼 자사 SSO(Keycloak, AD FS 등)를 쓰는 환경에서는 SSO가 비대칭 키로 서명한 토큰을 발급합니다. 서버는 SSO가 공개한 키(JWKS)로 서명을 검증하므로 **비밀을 공유하지 않습니다.**

| 환경 변수 | 설명 |
|---|---|
| `OIDC_ISSUER` | 토큰의 `iss`와 정확히 같은 값. https만 허용. 이 변수가 있어야 SSO가 켜집니다 |
| `OIDC_AUDIENCE` | 토큰의 `aud`에 있어야 하는 값(IdP에 등록한 이 앱의 클라이언트 ID). **필수** |
| `OIDC_JWKS_URL` | 공개 키 목록 주소. 비우면 `<issuer>/.well-known/openid-configuration`의 `jwks_uri`를 쓰고, 그 문서의 `issuer`가 `OIDC_ISSUER`와 다르면 거부 |
| `OIDC_ROLE_CLAIM` | 사용자의 그룹/역할이 든 클레임(기본 `roles`). `realm_access.roles`처럼 점으로 중첩 경로를 쓰고, URL 모양 클레임 이름도 그대로 씁니다. 배열이나 쉼표/공백으로 구분한 문자열 |
| `OIDC_ADMIN_ROLES`, `OIDC_ANALYST_ROLES` | 쉼표로 구분한 그룹 이름. 일치하면 ADMIN/ANALYST(ADMIN 우선), **그 밖은 모두 MEMBER**. 이름은 대소문자까지 정확히 비교 |
| `OIDC_LEEWAY_SECS` | `exp`/`nbf` 시계 오차 허용(기본 60, 최대 300) |
| `OIDC_CA_FILE` | SSO의 TLS 인증서를 발급한 사설 CA의 PEM 파일(공인 CA면 불필요) |

```bash
export OIDC_ISSUER=https://sso.corp.example/realms/main
export OIDC_AUDIENCE=persona-guard
export OIDC_ROLE_CLAIM=realm_access.roles          # Keycloak 기본. 다른 IdP는 해당 클레임 이름으로
export OIDC_ADMIN_ROLES=persona-guard-admins
export OIDC_ANALYST_ROLES=persona-guard-analysts
export OIDC_CA_FILE=/etc/persona-guard/corp-ca.pem
```
- **무엇을 검증하나**: 서명(RS256/ES256만), `iss`, `aud`, `exp`, `nbf`, `sub`. 하나라도 없거나 틀리면 401입니다.
  RSA 키는 2048비트 이상, EC는 P-256만 받고, 용도가 `sig`가 아니거나 `alg`가 다른 키는 쓰지 않습니다. 서명 검증은 이미 빌드에 있는 `ring`이 하며, 취약점 경고가 있는 `rsa` 크레이트는 쓰지 않습니다.
- **토큰이 가리키는 키는 믿지 않습니다.** 헤더의 `jku`·`jwk`·`x5u`는 무시하고, 관리자가 설정한 JWKS 주소만 씁니다. 키 종류와 알고리즘이 맞지 않으면(공개 키를 HMAC 비밀로 쓰는 공격 등) 거부합니다.
- **키 캐시**: 10분간 재사용하고, 모르는 `kid`(키 교체)가 오면 다시 가져오되 **30초에 한 번**만 합니다(임의의 `kid`로 IdP를 괴롭힐 수 없음). IdP가 죽어도 24시간 안에 가져온 키로는 계속 검증하지만, 모르는 키는 거부합니다(열어 주지 않음). 시작할 때 한 번 가져와 주소·CA 오류를 로그에 바로 남깁니다.
- **사용자 id**: `sub`가 UUID면 그대로, 아니면 발급자와 함께 해시한 안정적인 UUID를 씁니다. 같은 사람은 항상 같은 `users` 행이고, 발급자가 다르면 섞이지 않습니다. `email`/`name`(없으면 `preferred_username`)은 사용자 행을 채우는 데만 씁니다. **HS256에서 SSO로 옮기면 `sub`가 달라 사용자 행이 새로 생깁니다**(기존 신고는 이전 행에 남음).
- **역할은 토큰이 기준**: 위 그룹 이름으로 매핑하고, 바뀌면 다음 요청에 동기화됩니다. 그룹이 없으면 MEMBER이므로, IdP에 그룹을 만들어 분석가·관리자에게만 붙이세요.
- **한계**: 토큰 폐기(로그아웃, 계정 정지)는 토큰이 만료될 때까지 반영되지 않습니다. 즉시 차단은 `users.is_active=false`(최대 `USER_SYNC_TTL_SECS` 안에 반영)로 하고, 토큰 수명은 짧게(예: 10~15분) 발급하세요.
- **검증 범위**: 공개 규격(OIDC·JWKS)에 따라 구현했고, `openssl`이 독립적으로 서명한 RS256·ES256 토큰과 가짜 IdP 서버(발견, 키 교체, 재조회 제한, 장애)로 시험했습니다. **실제 사내 IdP로는 아직 시험하지 못했으므로**, 연결할 때 `iss`·`aud` 값과 역할 클레임 이름을 해당 IdP의 토큰 내용에서 먼저 확인하세요(JWT를 디코딩해 보면 됩니다).

## API (`/api/v1`)
| Method | Path | 권한 |
|---|---|---|
| POST | /reports | MEMBER+ (`?wait_ms=N`, 최대 10000. 응답에 `assessment_status`; 기본은 평가를 기다리지 않고 `PENDING`) |
| GET | /reports, /reports/:id | 본인 / ANALYST+ (비소유자는 404) |
| POST | /reports/:id/messages | 신고 소유자만 (그 외 404, 분석가 포함). 원문은 신고와 같은 보관기간 |
| POST | /reports/:id/reassess | ANALYST+ (새 assessment를 추가, 이전 판정은 보존) |
| POST | /assessments/preview | ANALYST+ (저장 안 함) |
| GET | /cases | ANALYST+ |
| GET | /cases/:id | ANALYST+ (타임라인 포함) |
| PATCH | /cases/:id | ANALYST+ (status: NEW/IN_REVIEW, assigned_to: 분석가 UUID 또는 null) |
| POST | /cases/:id/comments | ANALYST+ |
| POST | /cases/:id/verdict | ANALYST+ (케이스를 닫는 유일한 경로. 선택: `signal_feedback` = 규칙 코드별 `CORRECT`/`WRONG`) |
| POST | /cases/review-sample | ANALYST+ (`{"level":"LOW"|"MEDIUM","n":1~50}` 열린 케이스를 무작위로 뽑아 검토 표본으로 표시) |
| GET | /rules | ANALYST+ |
| PUT | /rules/:code | ADMIN (버전 증가) |
| POST | /rules/simulate | ANALYST+ (저장 없음. 규칙 변경안을 과거 신고에 재적용) |
| GET, POST | /iocs | ANALYST+ (`?type=`, 값은 정규화 후 upsert) |
| POST | /iocs/import | ADMIN (전부 성공하거나 전부 실패, 최대 1000건) |
| GET | /stats/summary | ANALYST+ |
| GET | /stats/top-signals | ANALYST+ (규칙별 발동 수와 정탐/오탐 수, 신호 피드백 `marked_correct`/`marked_wrong`) |
| GET | /stats/labels | ANALYST+ (판정 수집 현황: 판정별·등급별 건수, 표본의 공격 비율, 목표 대비 진행률) |
| GET | /labels/export | ADMIN (`after`, `limit` ≤ 1000. 판정 + 규칙 코드 데이터셋, 개인정보 없음) |
| GET | /audit-logs | ADMIN (`action`, `actor_id`, `before_id`, `limit`) |
| GET | /analyst | 없음 (정적 화면. 데이터는 API의 토큰·권한 검사 뒤에만 있음) |
| GET | /alerts | ADMIN (`status`, `limit`. webhook 전달 내역) |
| POST | /alerts/:id/retry | ADMIN (`FAILED` 알림을 같은 `delivery_id`로 재전송) |
| GET | /clusters, /clusters/:id | ANALYST+ (멤버·연결 근거. 신고된 계정만 포함) |

## 규칙 시뮬레이션 (`POST /rules/simulate`)
```json
{ "overrides": { "REQ_CHANNEL_MOVE": { "weight": 40 }, "REQ_CODING_TEST_EXTERNAL": { "is_active": false } },
  "limit": 200, "labeled_only": true }
```
최근 신고를 현재 규칙과 변경안 두 가지로 다시 평가해 비교합니다. 응답: 등급이 바뀐 건수와 전이(`LOW->HIGH`),
바뀐 신고 목록(최대 50건), 그리고 분석가 라벨(TRUE/FALSE_POSITIVE)이 있는 신고에 대한 **혼동행렬·정밀도·재현율**(HIGH 이상을 탐지로 간주).
- "before"는 저장된 옛 평가가 아니라 *지금 규칙을 다시 돌린 값*이라, 두 쪽의 차이는 변경안 때문입니다.
- 보관기간으로 스냅샷이 파기된 신고는 해당 규칙이 입력을 못 보므로 결과가 치우칩니다. `snapshot_missing`으로 몇 건인지 알려줍니다.
- 라벨이 적을 때의 정밀도·재현율은 표본이 작아 참고용입니다. 변경은 `PUT /rules/:code`(ADMIN)로 적용합니다.

## Phase 2 기능
- **템플릿 재사용 (`TEXT_TEMPLATE_REUSE`)**: 수신 메시지의 64비트 simhash(`src/text.rs`)만 `report_messages.simhash`에 저장하고,
  다른 계정의 수신 메시지와 Hamming 거리로 비교합니다. 기본 `max_distance`=8 (이름·회사·숫자만 바꾼 같은 스크립트는 약 4, 무관한 글은 약 30).
  도입·맺음말까지 고쳐 쓴 변형(약 14)은 기본값으로는 놓치며, 규칙 파라미터를 올리면 잡힙니다. 12단어 미만 메시지는 지문을 만들지 않습니다.
- **접촉 시퀀스 (`SEQ_GROOMING_TO_PAYLOAD`)**: 수신 메시지에서 친밀감 형성 → 채널 이동 → 파일/링크 요청의 순서 체인을 찾습니다.
  근거에는 단계명과 메시지 위치만 남고 원문은 들어가지 않습니다. 키워드 기반이라 한계가 있습니다.
  - **채널 이동 없는 직행 요청 (`SEQ_DIRECT_PAYLOAD`, 가중치 10)**: LinkedIn·InMail·가짜 회의 페이지 안에서 끝나는 미끼처럼, 채용 맥락(수신 메시지의 채용 단어 또는 신고자가 고른 `JOB_OFFER`/`CODING_TEST`/`INVESTMENT`)에서 다른 채널로 옮기지 않고 바로 실행·설치를 요청하면 발동합니다.
    채널 이동이 앞서면 발동하지 않습니다(`SEQ_GROOMING_TO_PAYLOAD`가 맡으며 같은 근거를 두 번 세지 않음). 정직한 과제 안내와 모양이 같아 단독으로는 알림 기준(HIGH)에 닿지 않게 낮게 두었습니다.
    처음 보는 문장으로 만든 검증(공격 6, 진짜 리크루터 6)에서 5/6 탐지·오탐 0이었습니다. 조직 자체 도메인은 `trusted_domains` 파라미터로 제외합니다.
  - **판정 조건 `min_stages`(기본 2)**: `2`는 **채널 이동 뒤 파일/링크 요청**이 있으면 발동하고, 친밀감 형성은 있으면 근거에 남기기만 합니다. `3`은 세 단계를 모두 요구하는 이전 방식입니다.
    진짜 채용 담당자도 칭찬으로 대화를 시작하므로 친밀감 단계는 구분력이 거의 없고, 이를 필수로 두면 사전에 없는 인사말("Congrats, you're shortlisted" 등)마다 공격을 놓쳤습니다.
    처음 보는 대화로 만든 검증 세트(공격 12, 진짜 외부 접촉 14)에서 `3`은 6/12 탐지·오탐 1, `2`는 11/12 탐지·오탐 2였습니다.
  - **기존 DB는 자동으로 바뀌지 않습니다**(시드는 이미 있는 규칙을 건드리지 않음). 이전 기본값 `{"min_stages":3}`이 저장되어 있으면, 먼저 영향을 확인한 뒤 적용하세요.
    ```bash
    POST /api/v1/rules/simulate   { "overrides": { "SEQ_GROOMING_TO_PAYLOAD": { "params": { "min_stages": 2 } } } }
    PUT  /api/v1/rules/SEQ_GROOMING_TO_PAYLOAD   { "params": { "min_stages": 2 } }
    ```
  - **텍스트만으로는 가를 수 없는 경우**: "저장소를 clone해서 실행하는 과제"는 진짜 회사도 냅니다. 검증 세트의 진짜처럼 보이는 과제 4건은 두 조건 모두에서 발동했습니다.
    이 규칙은 "이 사람이 가짜다"가 아니라 "이 대화가 낯선 코드를 내 PC에서 실행하라고 요구한다"는 신호이며(가중치 20, 단독으로는 LOW), 진위는 계정 신호(`META_*`, 군집, IOC, `NET_BRAND_LOOKALIKE`)와 분석가의 공식 채널 확인으로 판단합니다.
  - 매칭 전에 텍스트를 정규화합니다(`src/detection/normalize.rs`): 전각 문자, 제로폭 문자, 키릴·그리스 유사 문자, `t e l e g r a m`·`t.e.l.e.g.r.a.m` 형태를 풀어 줍니다.
  - ASCII 키워드는 단어 경계로 비교합니다(`install`은 `installation`에 반응하지 않음). `move to`·`switch to` 같은 일반 문구는 채널 이동으로 보지 않습니다.
  - 파일/링크 요청은 세 갈래로 판단합니다.
    - **강한 신호**: `git clone`, `npm install`, `.exe`/`.ps1`/`.zip`, 터미널 붙여넣기 유도 등. 단독으로 인정합니다.
      빌드 대상(`git pull`, `run make`, `make setup`·`install`·`build`·`run`·`dev`·`start`·`all`; "git pull request"·"make sure"는 제외), 매크로 문서(`.docm`·`.xlsm`·`.pptm`·`.dotm`, "enable content", "콘텐츠 사용"·"매크로 사용"),
      PowerShell 다운로드 실행(`iwr`·`iex`·`Invoke-WebRequest`), `wget`, 악용되는 Windows 도구(`msiexec`·`certutil`·`bitsadmin`·`mshta`·`rundll32`·`regsvr32`), 설치 패키지(`.pkg`·`.msix`·`.appx`)도 포함합니다.
      협업 앱(Figma·Miro·Slack·Notion·Canva·Loom)의 링크는 신뢰 목록에 있어 "데스크톱 앱 설치" 안내가 오탐이 되지 않습니다. 누구나 파일을 올릴 수 있는 Dropbox·Google Drive 등은 신뢰하지 않습니다.
      기기·OS 제조사 사이트(hp.com·dell.com·lenovo.com·apple.com·microsoft.com)도 신뢰 목록에 있어 "공식 사이트에서 드라이버 설치" 안내가 오탐이 되지 않습니다. 흉내 낸 도메인(`support-hp-drivers.example`, `support.hp.com.evil.example`)은 해당하지 않고, `.exe` 같은 강한 신호는 이 도메인에서도 인정합니다.
    - **IDE 신뢰 유도**: 저장소를 IDE에서 열고 신뢰하게 만드는 수법은 다운로드도 명령도 없이 코드를 실행시킵니다(VS Code는 신뢰한 폴더의 `.vscode/tasks.json` 작업을 `folderOpen` 시 자동 실행). `tasks.json`·`folderOpen`·"workspace trust"·"trust the project"·"작성자 신뢰" 또는 **IDE 이름(VS Code·IntelliJ·PyCharm·WebStorm·JetBrains)과 신뢰 단어(trust·신뢰)가 한 메시지에 함께** 있으면 인정합니다.
      알려진 한계: "I trust you'll enjoy ... VS Code" 같은 문장도 걸리고, Cursor(일반 단어라 제외)나 "Allow 버튼"으로 표현한 유도는 놓칩니다.
    - **코드 호스팅 링크**(`github.com`, `gitlab.com`, `bitbucket.org`, `codeberg.org`): 링크만으로는 인정하지 않고, 같은 메시지에 `clone`·`run`·`install`·`실행`·`받아` 같은 **행동 요청**이 있을 때만 인정합니다. 동료가 "설계 문서는 이 저장소에 있어요"라며 공유하는 링크가 오탐이 되지 않도록 하기 위함입니다.
    - **약한 신호**는 둘로 나뉩니다. *실행 계열*(`install`, `execute`, `run it`, `코딩 테스트`, `과제`, `설치` 등)은 같은 메시지에 신뢰 목록(`TRUSTED_HOSTS`) 밖의 링크나 단축 URL이 있으면 인정합니다.
      *내려받기 계열*(`download`, `다운로드`)은 더 엄격해서, 링크가 **목적지를 숨기거나 위장**해야 합니다: 단축 URL, IP 주소, 평문 `http://`, punycode(`xn--`), 저가 TLD(`.top`, `.xyz`, `.click` 등). 채용 담당자가 자기 회사 사이트 옆에 "PDF를 다운로드하세요"라고 쓰는 정상 대화가 오탐이 되지 않도록 하기 위함입니다.
      대신 일반 https 사이트에서 `download`만 요청하는 공격은 놓칩니다(`.zip`·`.exe` 등 파일 형식이나 `run it`이 같이 있으면 잡힙니다).
    - **조직 도메인 신뢰 (`trusted_domains`, 기본 빈 목록)**: 여기 넣은 도메인과 그 하위 도메인의 링크는 위 약한 신호 판단에서 신뢰합니다. 입사 확정 후 "vpn.<회사 도메인>에서 VPN 클라이언트를 설치하세요" 같은 사내 안내가 오탐이 되지 않도록 하기 위함입니다.
      보통 `NET_BRAND_LOOKALIKE`의 `protected_domains`와 같은 값을 넣습니다. 규칙마다 설정이 독립적이라 자동으로 공유되지는 않습니다. 흉내 낸 도메인(`acme-c0rp.com`, `acme-corp.com.evil.example`)은 신뢰하지 않고, 그런 링크는 `NET_BRAND_LOOKALIKE`가 잡습니다.
      강한 신호(`.exe`, `git clone`, `curl | bash` 등)와 코드 호스팅 링크 판단에는 영향을 주지 않습니다.
    - **신뢰 여부는 원문 호스트로 판단합니다.** 정규화는 키릴 문자를 라틴 문자로 바꾸므로, 이전에는 `lіnkedin.com`(키릴 `і`)이 진짜 `linkedin.com`으로 신뢰되어 "run it"·"download" 요청을 놓쳤습니다. 지금은 원문에서 읽은 호스트(punycode)로 판단하고, 전각 문자로 숨긴 링크는 정규화한 텍스트에서도 찾습니다.
  - 라벨링한 대화 말뭉치(`tests/sequence_corpus.rs`)로 회귀를 막습니다. 개선 전 정밀도 0.38·재현율 0.46 → 개선 후 1.00/1.00이지만, 말뭉치를 직접 작성했으므로 낙관적인 수치입니다.
    처음 보는 표현 12건으로 따로 확인했을 때는 공격 5/6 탐지, 정상 2/6 오탐이었습니다. 그 오탐 두 가지("회사 도메인 링크 + download", "동료가 공유한 github.com 저장소")는 위의 코드 호스팅·내려받기 규칙으로 줄였고, 말뭉치에 회귀 케이스로 들어 있습니다. 이후 처음 보는 대화로 두 차례 더 검증했고(위 판정 조건 참고), 각 검증 세트는 해당 변경 전에 작성해 결과를 보고 고치지 않았습니다.
    네 번째 검증 세트(공격 14, 진짜 외부 접촉 14)는 위 강한 신호 확장 전에 작성해 고정하고(체크섬), 확장 목록도 실행 전에 정했습니다: 공격 8/14 → 13/14, 오탐 3/14 → 1/14.
    남은 놓침은 "VS Code에서 폴더를 열고 Trust를 누르라"(작업 자동 실행 악용), 남은 오탐은 "HP 공식 사이트에서 프린터 드라이버 설치"였습니다. 같은 사람이 같은 세션에 작성했으므로 낙관적인 수치입니다.
    다섯 번째 검증 세트(공격 12, 진짜 외부 접촉 12)는 이 두 빈틈을 겨냥해 위 IDE 신뢰·제조사 사이트 규칙 전에 작성·고정했고, 규칙이 틀릴 것으로 예상한 사례도 일부러 넣었습니다: 공격 6/12 → 10/12, 오탐 5/12 → 3/12.
    남은 놓침(Cursor, "Allow" 버튼)과 남은 오탐("I trust ... VS Code", code.visualstudio.com에서 VS Code 설치, Logitech 드라이버)은 모두 미리 예상한 경우입니다.
- **군집 (`src/cluster.rs`)**: 같은 프로필 이미지 / 유사 템플릿 / 같은 회사를 주장하며 24시간 내 생성된 계정을 묶고,
  서로 이어지면 군집을 병합합니다. 신고·메시지 추가·재평가 때 갱신됩니다.
- 메시지를 추가해도 평가는 자동으로 다시 돌지 않습니다. 새 규칙 신호는 `POST /reports/:id/reassess` 후 반영됩니다.
- 메시지 원문이 보관기간 후 파기되면 그 simhash도 함께 사라집니다. 군집 멤버십과 연결 근거는 남습니다.

닫힌 케이스를 PATCH로 다시 열면 기존 verdict는 지워집니다(더 이상 케이스를 설명하지 않는 라벨이므로).
규칙 엔진이 쓰는 IOC 타입은 현재 DOMAIN과 HANDLE뿐이고, 나머지 타입은 저장만 됩니다.

## 비동기 평가 큐
`POST /reports`는 신고·케이스·평가 작업(`evaluation_jobs`)을 **한 트랜잭션**으로 저장하고 바로 201을 돌려줍니다. 평가는 프로세스 안의 워커가 처리합니다.
- 결과 확인: `GET /reports/:id`의 `assessment_status`(`PENDING|RUNNING|DONE|FAILED`)와 `assessment`, 또는 `POST /reports?wait_ms=N`으로 끝날 때까지 기다려 응답에 포함.
- 워커는 `FOR UPDATE SKIP LOCKED`로 작업을 가져가므로 인스턴스를 여러 개 띄우거나 `EVAL_WORKERS`를 늘려도 같은 신고를 두 번 평가하지 않습니다.
- 실패하면 5초부터 두 배씩(최대 300초) 늘려 재시도하고, `max_attempts`(5)를 넘으면 `FAILED`가 됩니다. 평가 결과와 `DONE` 표시는 한 트랜잭션이라 실패한 시도는 흔적을 남기지 않습니다.
- 워커가 죽어 5분 넘게 `RUNNING`인 작업은 다른 워커가 되찾습니다. `locked_at`이 리스 토큰이라, 느렸을 뿐인 원래 워커가 뒤늦게 끝나도 결과가 중복 저장되지 않습니다.
- 운영: `GET /stats/queue`(ANALYST+, 상태별 건수·가장 오래된 대기 시간), `GET /jobs?status=FAILED`(ADMIN, 오류 메시지 포함), `POST /jobs/:id/retry`(ADMIN).
- 경고·군집 갱신·알림은 평가가 저장된 **뒤에** 워커가 수행하며, 실패해도 작업을 실패시키지 않습니다. 평가 감사 로그(`ASSESS_REPORT`)의 actor는 `NULL`(시스템)입니다.
- 신고의 명시적 `urls`와 `snapshot_id`를 이제 저장합니다(이전에는 `reassess`가 `urls`를 잃었습니다).
- `reassess`와 `/assessments/preview`는 분석가가 결과를 바로 보는 용도라 동기로 유지합니다.

## 알림
`ALERT_WEBHOOK_URL`을 지정하면 HIGH 이상 신고의 평가가 끝났을 때 Slack 호환 JSON을 POST합니다.
알림 기준 등급은 `ALERT_MIN_LEVEL`(`LOW|MEDIUM|HIGH|CRITICAL`, 기본 `HIGH`)로 바꿀 수 있습니다. 판별 테스트처럼 낮은 등급도 받아 보고 싶을 때만 내리고, 운영에서는 기본값을 쓰세요.
알림이 얼마나 설명할지는 `ALERT_DETAIL`로 정합니다.

| 값 | 담는 내용 |
|---|---|
| `minimal` | id·등급·점수·규칙 코드만 |
| `reasons` (기본) | 위 내용 + 가중치가 큰 순서의 상위 5개 신호(고정 한국어 문구), 의심 공격 유형, "자동 판별 소견 — 분석가 최종 판정 대기". 메시지 본문에는 신호별 점수를 적지 않고(등급과 총점만), 가중치는 JSON `reasons[].weight`로만 제공합니다 |
| `full` | `reasons` + 각 신호의 설명문. 설명문에는 계정 핸들·주장한 직함·도메인처럼 **신고 내용이 인용**되므로 사내 수신기에만 쓰세요 |

- `minimal`·`reasons`에는 계정 핸들, 요약, 메시지 원문이 들어가지 않습니다. `reasons`의 문구는 규칙 코드마다 코드에 고정되어 있어(`notify::rule_label`) 신고 내용이 섞일 수 없고, 규칙을 추가하면 라벨이 없을 때 단위 테스트가 실패합니다.
- 자동 판별 소견은 규칙 점수에서 나온 **참고 의견**입니다. 최종 판단은 분석가가 합니다.
- `full` 페이로드는 `alert_deliveries.payload`에도 저장되며 전송 후 30일(실패 90일) 뒤 삭제됩니다.

### 최종 판정 알림
분석가가 `POST /cases/:id/verdict`로 케이스를 닫으면 결과를 같은 채널에 알립니다. 판정과 **같은 트랜잭션**에서 `alert_deliveries`(`kind = 'VERDICT'`, 마이그레이션 0010)에 적재하므로 판정이 저장되면 알림도 있고, 롤백되면 알림도 없습니다. 전달 워커·재시도·`Idempotency-Key`·보관 정리는 평가 알림과 같습니다. `GET /alerts?kind=VERDICT|ASSESSMENT`로 구분해 볼 수 있습니다.

| `ALERT_VERDICT` | 판정 알림을 보내는 케이스 |
|---|---|
| `alerted` (기본) | 평가 알림이 나갔던 케이스만: 초기 자동 평가가 `ALERT_MIN_LEVEL` 이상이었거나(재평가 끝에 처음 기준에 도달해 `ASSESSMENT` 알림이 나간 경우 포함) |
| `all` | 닫히는 모든 케이스 (LOW 포함) |
| `off` | 보내지 않음 |

- **중복 방지**: 이전 상태를 `FOR UPDATE`로 읽어, 이전에 닫혀 있지 않았거나 판정값이 바뀐 경우에만 보냅니다. 같은 판정을 연타하거나 재전송해도 한 번만 갑니다. 다시 열었다가 닫으면 새 종결로 보고 다시 알립니다.
- **내용**: 판정 문구는 코드에 고정(🔴 실제 공격 / 🟢 정상 접촉·오탐 / ⚪ 판단 불가), 케이스·신고 id, 초기 자동 평가의 등급·점수, 신호 피드백의 정탐/오탐 개수. 분석가 메모와 담당자는 `ALERT_DETAIL=full`일 때만 들어갑니다(메모에는 개인정보가 섞이기 쉽습니다). `minimal`은 본문 한 줄과 id·판정·초기 등급만 보냅니다.
- 현재 incoming webhook은 스레드 답글을 지원하지 않아 판정 알림은 **새 메시지**로 올라옵니다. 원 알림과는 메시지에 포함된 케이스 id로 검색해 이어 보세요(스레드로 붙이려면 Slack Web API와 봇 토큰이 필요해 "토큰 없이 URL만" 구조가 바뀝니다).

### 직접 채팅해 보며 알림 확인 (온프레미스 테스트)
`scripts/onprem-test.sh`는 인터넷이 없는 망에서 Mattermost를 수신기로 띄우고 시나리오(탐지 → 알림 → 판정 → 판정 알림, 수신기 장애 복구)를 자동 검증합니다. persona-guard는 채팅을 직접 읽지 않으므로, `scripts/onprem-mm-bridge.py`(테스트 전용)가 Town Square의 대화를 신고로 접수합니다. 대화가 끝나고 `BRIDGE_QUIET_SECS`(기본 6초)가 지나면 한 건의 신고로 접수되고 대화 내용이 첨부되어 재평가됩니다. 요청 유형은 한/영 키워드로 읽는 거친 근사이므로 탐지기로 쓰지 마세요.
- **분석가 화면**: `http://localhost:18080/analyst`. 스크립트가 만든 `.analyst-token`(8시간 유효, git 제외)을 붙여넣고 케이스를 골라 판정하면 `#persona-alerts`와 Slack에 최종 판정 알림이 옵니다. 시나리오 4가 같은 API 경로를 자동으로 검증합니다(화면 제공·CSP, 토큰 없는 접근 거부, 대기 목록·상세, 판정 후 알림 1건씩, 같은 판정 재저장은 알림 없음).
- Mattermost(`http://localhost:8065`)에 `admin`으로 로그인하면 `persona-alerts` 채널에서 알림을, 시크릿 창에서 `recruiter`로 로그인해 Town Square에서 대화를 입력할 수 있습니다(비밀번호는 `.env.onprem`의 `MM_ADMIN_PASSWORD`).
- 실제 Slack에도 받으려면 `RELAY_SLACK_URL=<Slack webhook> scripts/onprem-test.sh`: persona-guard는 인터넷 없이 relay에만 보내고, relay가 Mattermost와 Slack으로 전달합니다. relay는 재전송 키(Idempotency-Key)별로 이미 받은 수신처를 기억해 실패한 곳에만 다시 보내므로, 수신기 장애 중에도 Slack에는 한 번만 옵니다(relay가 재시작되면 한 번 중복될 수 있음).
- **등록일 조회 중계(`rdap-relay`)**: 앱은 인터넷 없이 `RDAP_RELAY_URL=http://rdap-relay:8080`에만 `GET /domain/<도메인>`을 묻고, 중계(`scripts/onprem-rdap-relay.py`)가 IANA 목록으로 실제 등록 기관을 찾아 https로 조회합니다. 중계는 IP 주소·localhost·비표준 포트·http 등록 기관과 **공인 주소가 아닌 곳으로 해석되는 호스트**를 거부하고(리다이렉트도 동일, 최대 3회), 응답은 200(등록)·404(미등록)·502(판단 불가)입니다. 앱은 설정된 이 한 호스트에만 요청하며 리다이렉트를 따르지 않습니다.
  시나리오 3이 검증합니다. **3a**: LinkedIn·GitHub·Zoom·Teams 링크는 조회하지 않고, `example.org`는 실제 등록 기관에서 1995년 등록일을, 무작위 `.com` 이름은 실제로 미등록(404)을 받아 알림이 없어야 합니다. **3b**: 등록 5일 된 가짜 Zoom 링크는 회의 사칭과 신규 도메인 신호가 함께 HIGH가 되어 알림이 갑니다. **3c**: 신규 도메인만 있으면 신호는 남지만 LOW로 알림이 없습니다.
  "며칠 전에 등록된 진짜 도메인"은 테스트 시점에 보장할 수 없어서, 가짜 링크는 **절대 등록될 수 없는 예약 TLD `.test`**(RFC 2606)에 두고 중계의 `FIXTURES`가 합성 등록일을 답합니다. `.test`가 아닌 도메인은 픽스처로 지정할 수 없으므로 실제 도메인의 답을 꾸밀 수 없고, 응답 헤더 `X-Rdap-Source`(registry/fixture)와 중계 로그에 출처가 남습니다.

알림은 **outbox 테이블(`alert_deliveries`, 마이그레이션 0004)** 을 거쳐 전달합니다. 이전에는 한 번 보내고 실패하면 로그만 남겨서, 수신 측 장애나 재시작 시점에 알림이 사라졌습니다.
- 알림 행은 평가 결과와 **같은 트랜잭션**에 들어갑니다. 평가가 저장되면 알림도 반드시 있고, 리스를 잃어 롤백된 평가는 알림도 남기지 않습니다.
- 전달 워커(`ALERT_WEBHOOK_URL`이 있을 때만 시작)가 `SKIP LOCKED`로 가져가 보냅니다. 네트워크 오류·타임아웃(5초)·408/425/429·5xx는 5초부터 두 배씩(최대 300초) 늘려 재시도하고,
  `max_attempts`(10회, 대기 합계 약 20분) 후 `FAILED`가 됩니다. 그보다 긴 장애 뒤에는 `POST /alerts/:id/retry`로 다시 보냅니다. 그 밖의 4xx와 3xx(리다이렉트는 따라가지 않음)는 설정 오류로 보고 즉시 `FAILED`입니다.
- **처음 알림 수준에 도달할 때만** 보냅니다. 같은 신고가 다시 평가되어도(등록 기관 답이 늦게 와서, 관리자가 작업을 재시도해서) 직전 평가가 이미 HIGH 이상이었으면 알림을 다시 쌓지 않습니다. LOW였다가 새 정보로 HIGH가 되면 알립니다.
- **최소 한 번(at-least-once) 전달**입니다. 수신 측이 받은 직후 서버가 죽으면 다시 보낼 수 있으므로, 같은 알림은 항상 같은 `Idempotency-Key` 헤더와 `delivery_id` 필드를 가집니다. 수신 측은 이것으로 중복을 거를 수 있습니다.
- 운영: `GET /alerts?status=FAILED`(ADMIN, 마지막 오류·HTTP 상태), `POST /alerts/:id/retry`(ADMIN, 같은 `delivery_id`로 재전송), `GET /stats/queue`의 `alerts_by_status`.
- webhook URL(경로에 비밀 토큰이 있는 Slack 형식)은 로그와 `last_error`에 남기지 않습니다.
- 정리: 보관기간 파기 작업(1시간 주기)이 전송된 알림(`DONE`)은 30일, 실패한 알림(`FAILED`)은 90일 뒤 삭제합니다. 대기·전송 중인 행은 건드리지 않습니다.

## 계정 메타데이터 규칙 (`META_*`)
- **계정 나이는 최초 접촉 시점(`first_contact_at`) 기준**으로 계산합니다. 가짜 계정은 접촉 직전에 만들어지므로, 평가 시점 기준으로 재면
  신고가 늦어지거나 재평가할수록 나이가 늘어 `META_NEW_ACCOUNT`·`META_CLAIM_MISMATCH`가 꺼지고 같은 신고의 결과도 시간에 따라 달라집니다.
  `first_contact_at`이 없거나 미래 시각이면 평가 시점을 쓰며, 근거(`evidence.age_basis`)에 `first_contact`/`evaluation`이 남습니다.
  기존 신고를 재평가하면 접촉 시점이 있는 신고는 점수가 바뀔 수 있습니다(대개 올라감).
- **직함(`META_CLAIM_MISMATCH`)**: 임원·관리직 영어/한국어 직함을 확장했습니다(`vice president`, `partner`, `본부장`, `부장` 등).
  `manager`/`매니저`는 약한 신호라 `assistant`·`junior`·`인턴` 같은 표지가 있으면 제외합니다. 키릴 유사 문자·제로폭 문자로 숨긴 직함도 읽습니다.
- **`META_FOLLOW_IMBALANCE` (새 규칙, 가중치 10)**: 팔로잉 500명 이상이면서 팔로워의 10배 이상인 계정. 2년 넘은 계정은 제외합니다
  (`min_following`·`ratio`·`max_age_days`는 `PUT /rules/:code`로 조정). 기존 DB에는 재시작 시 이 규칙만 추가되고, 이미 조정한 다른 규칙의 가중치는 바뀌지 않습니다.

## 발신자 신원 (`snapshot.sender_email_domain`, `snapshot.claimed_company_domain`)
대화 내용만으로는 진짜 채용 담당자와 가짜를 가를 수 없지만, **어느 도메인에서 연락했는지**는 가를 수 있는 경우가 많습니다. 신고의 `snapshot`에 두 값을 받습니다(둘 다 선택).
```json
"snapshot": { "claimed_company": "Acme", "sender_email_domain": "jane@acme-c0rp.com", "claimed_company_domain": "acme-corp.com" }
```
- `sender_email_domain`: 상대가 메일을 보낸 주소의 도메인. **도메인만 저장합니다.** 편의상 전체 주소를 보내도 `@` 앞부분은 입력 단계에서 버립니다.
  플랫폼이 `EMAIL`이면 핸들(주소)에서 자동으로 채웁니다. 이 경우 핸들 자체는 기존처럼 계정 식별자로 저장됩니다.
- `claimed_company_domain`: 상대가 주장하는 회사의 공식 도메인(서명·프로필에 적힌 것, 또는 신고자가 확인한 것). URL로 써도 됩니다.
- `claimed_company_domain_source`(선택): 그 도메인의 출처. `VERIFIED`(신고자가 회사 공식 사이트에서 직접 확인) 또는 `CONTACT`(상대가 밝힌 값). 상대가 밝힌 도메인은 공격자가 고른 값일 수 있어 그 자체로는 아무것도 증명하지 않습니다.
  **점수는 바꾸지 않고**, 신원 규칙(`META_SENDER_*`, `NET_DOMAIN_*`)의 근거(`claimed_company_domain_source`)와 설명에 표시만 합니다. 도메인 없이 출처만 보내면 400입니다(마이그레이션 0008). 해석 방법은 [분석가 확인 절차](docs/analyst-guide.md)에 있습니다.
- 둘 다 도메인 형식이 아니면 400입니다. 다른 프로필 정보처럼 스냅샷에 저장되어 **보관기간이 지나면 함께 파기**됩니다(마이그레이션 0005).

| 규칙 | 가중치 | 발동 조건 |
|---|---|---|
| `META_SENDER_DOMAIN_LOOKALIKE` | 35 | 발신 도메인이 주장하는 회사 도메인을 **흉내 냄**: `acme-c0rp.com`(혼동 문자), `acme-corp-careers.net`(단어 덧붙임), `acme-corp.com.evil.example`(하위 도메인 위장). 단독으로 MEDIUM |
| `META_SENDER_DOMAIN_MISMATCH` | 15 | 회사를 주장하지만 **무료 메일**(gmail·outlook·naver·daum 등, `FREE_MAIL`)이거나, 회사 도메인과 **무관한 도메인**이거나, 이름은 같고 **최상위 도메인만 다름**(`acme-corp.co.kr` ↔ `acme-corp.com`). 단독으로 LOW |

- 같은 등록 도메인(`careers.acme-corp.com` ↔ `acme-corp.com`)은 일치로 봅니다. 증거에는 두 도메인과 유형(`kind`)만 남습니다.
- **약한 신호로 둔 이유**: 진짜 헤드헌터도 자기 에이전시 도메인이나 개인 메일로 연락하고, 다국적 회사는 나라별 도메인을 씁니다. 최상위 도메인만 다른 경우를 강한 규칙에서 뺀 것도 같은 이유입니다.
- 채용 플랫폼(`linkedin.com`, `greenhouse.io`, `lever.co`, `workable.com`, `ashbyhq.com`)이 대신 보낸 메일은 불일치로 보지 않습니다. 거래하는 에이전시 등은 규칙 파라미터 `allow_domains`로, 무료 메일 서비스는 `free_mail_domains`로 더할 수 있습니다.
- 회사 이름만 있고 도메인이 없으면 무료 메일 여부만 판단합니다(그 외 도메인은 비교할 대상이 없음).
- **기존 도메인 규칙도 발신 도메인을 봅니다.** `IOC_DOMAIN_MATCH`·`IOC_DOMAIN_LOOKALIKE`·`NET_BRAND_LOOKALIKE`가 링크 호스트와 함께 발신 도메인을 검사하고, 설명에 "링크 도메인"/"발신 이메일 도메인"을, 근거에 `source`(`LINK`/`SENDER_EMAIL`)를 남깁니다.
  예를 들어 `hr@acme-c0rp.com`이 우리 회사(`protected_domains`)를 사칭하면 링크가 없어도 잡힙니다.
- 상대가 우리 회사를 주장하면서 우리 도메인을 흉내 낸 주소로 연락하면 `META_SENDER_DOMAIN_LOOKALIKE`와 `NET_BRAND_LOOKALIKE`가 함께 발동해 HIGH가 됩니다. 같은 사실을 두 번 세는 셈이지만, 자기 조직 사칭은 가장 위험한 경우라 의도적으로 그대로 둡니다.

### 등록 기관 확인 (`NET_DOMAIN_UNREGISTERED`, `NET_DOMAIN_NEW`, `NET_LINK_DOMAIN_NEW`)
`claimed_company_domain`은 상대의 말이라 그대로 믿을 수 없습니다. 공격자가 "우리 회사 도메인은 `acme-c0rp.com`입니다"라고 하고 그 도메인으로 메일을 보내면 위 규칙들은 일관된 신원으로 봅니다.
공격자가 고를 수 없는 사실, 즉 **그 도메인이 실제로 등록되어 있는지, 언제 등록됐는지**를 도메인 등록 기관에 직접 확인합니다.

| 규칙 | 가중치 | 발동 조건 |
|---|---|---|
| `NET_DOMAIN_UNREGISTERED` | 30 | 발신 또는 주장하는 회사 도메인이 등록 기관에 **존재하지 않음**. 지어낸 회사 도메인(신고자의 오타일 수도 있어 분석가가 확인) |
| `NET_DOMAIN_NEW` | 30 | **최초 접촉 기준 `max_age_days`(기본 180)일 이내에 등록**된 도메인. 접촉 이후에 등록된 경우도 포함. 사칭용 도메인은 대개 접촉 직전에 등록하고, 실제 회사 도메인은 보통 수년 이상 됩니다 |
| `NET_LINK_DOMAIN_NEW` | 20 | 신고의 **링크**(요약, `urls`, 대화 메시지)가 최초 접촉 기준 `max_age_days`(기본 30)일 이내에 등록된 도메인으로 연결됨. 가짜 회의 페이지, 과제 저장소, "평가 포털"은 대개 며칠 된 도메인입니다. 단독으로는 LOW에 머물고(정상 신규 사이트도 있으므로), 회의 사칭·설치 요구 같은 다른 신호와 더해집니다 |

- **조회 방식 (RDAP)**: IANA의 부트스트랩 목록(`RDAP_BOOTSTRAP_URL`)에서 TLD별 공식 등록 기관 서버를 찾아 `domain/<등록 도메인>`을 조회합니다. 200은 등록(등록일 포함), 404는 미등록, 그 밖의 응답·네트워크 오류·RDAP 미지원 TLD는 **판단 불가(UNKNOWN)이며 신호를 내지 않습니다.**
  DNS 조회만으로는 "도메인이 없음"과 "조회 실패"를 확실히 구분할 수 없어 RDAP를 씁니다. 하위 도메인은 등록 도메인으로 바꿔 묻습니다(`careers.acme.co.kr` → `acme.co.kr`, IDN은 punycode).
- **언제 조회하나**: 큐 평가, `reassess`, `/assessments/preview`에서만 조회하고 결과를 `domain_checks` 테이블에 저장합니다(마이그레이션 0006). 규칙은 저장된 결과만 읽으므로 재평가 결과가 재현되고, **`/rules/simulate`는 네트워크를 쓰지 않습니다.**
- **캐시**: 등록 확인 30일, 미등록 1일, 판단 불가 1시간 재사용합니다. 등록 기관 장애로 다시 묻지 못해도 **이전에 얻은 결과는 지우지 않습니다**(장애 때문에 신규 도메인이 안전해 보이면 안 되므로). 1년 동안 쓰이지 않은 결과는 정리 작업이 지웁니다.
- 네트워크 오류는 한 번 재시도합니다. 그래도 실패해 판단 불가로 평가된 신고는 **자동으로 다시 평가됩니다.** 15분마다 판단 불가 도메인(1시간 지난 것)을 다시 조회하고, 답이 나오면 그 도메인을 발신·회사 도메인으로 쓰거나 링크로 포함한 신고(보관기간 안)를 평가 큐에 한 번 넣습니다. 이전 평가는 그대로 남고 새 평가가 추가됩니다. 인스턴스가 여러 개여도 도메인마다 한 곳만 조회합니다. IDN(한글 등) 도메인은 자동 대상이 아니며 `POST /reports/:id/reassess`로 다시 평가합니다.
- **운영 지표**: `GET /stats/queue`의 `domain_checks`에 조회 켜짐 여부, 상태별 건수, 최근 24시간 실패 수와 상위 실패 사유, 갱신이 밀린 결과 수(`stale_answers`)가 나옵니다. 조회가 조용히 멈추면(외부 통신 차단, 등록 기관 장애) 두 규칙도 조용히 꺼지므로, `failed_last_24h`·`stale_answers`가 늘면 확인하세요. 이전 결과를 유지한 실패도 기록됩니다(마이그레이션 0007).
- 무료 메일(gmail 등)과 채용 플랫폼 도메인은 조회하지 않습니다(수많은 사람이 쓰는 도메인이라 등록일이 아무것도 말해주지 않음).
- **링크 도메인 중 조회하지 않는 것**: 잘 알려진·신뢰 플랫폼(GitHub, Zoom, LinkedIn 등), URL 단축기(`bit.ly`, `lnkd.in` 등, 목적지가 따로 있음), 누구나 하위 도메인을 받는 무료 호스팅(`*.github.io`, `*.vercel.app`, `*.pages.dev` 등, 등록 도메인은 플랫폼 것이라 오래됨), IP 주소, 발신·회사 도메인(이미 `NET_DOMAIN_NEW`가 판단). 신고 하나당 링크 도메인은 최대 10개만 조회합니다.
  무료 호스팅 위의 공격 페이지와 단축 URL은 이 규칙이 아니라 회의 사칭·대화 흐름 규칙이 잡습니다. 링크 도메인이 등록 기관에 없다는 답(죽은 링크·오타)은 신호로 쓰지 않습니다.
- **외부로 나가는 정보**: 등록 도메인 이름만 해당 TLD의 등록 기관으로 보냅니다(신고 내용, 주소, 핸들은 보내지 않음). 요청은 https만, 리다이렉트 3회, 연결 5초·전체 10초, 응답 1MB로 제한하고, 요청 URL에는 검증된 도메인 문자만 들어갑니다. 외부 통신이 막힌 환경이면 `DOMAIN_CHECKS=false`로 끕니다(두 규칙은 그때 발동하지 않음).
- **내부망 요청 방지(SSRF)**: 등록 기관 주소는 IANA 목록에서 오지만 서버는 조직 내부망에 있으므로, 목록 오염·악성 리다이렉트·내부 IP로 해석되는 DNS가 조회를 내부 서비스(예: 클라우드 메타데이터 `169.254.169.254`) 요청으로 바꾸지 못하게 두 겹으로 막습니다.
  ① 등록 기관 주소와 **모든 리다이렉트 대상**은 https, 도메인 이름(IP 주소·`localhost` 불가), 계정 정보 없음, 기본 포트여야 합니다. 실제 IANA 목록 592개 중 590개가 통과하고, http 전용인 `.kg`·`.mg` 두 곳은 판단 불가로 남습니다.
  ② DNS 결과에서 **공인 주소가 아닌 것은 모두 버립니다**(사설·루프백·링크로컬·CGNAT·문서용·예약 대역, IPv4 매핑·NAT64 주소 포함). 공인 주소가 없으면 연결하지 않고 `refused: registry host resolves to no public address`로 기록합니다.
- **한계**: 등록일을 공개하지 않는 등록 기관이 있고(그 경우 `NET_DOMAIN_NEW`는 판단하지 않음), 오래전에 등록한 도메인을 사거나 탈취한 공격은 막지 못합니다. 신생 스타트업의 진짜 도메인도 신규일 수 있어 단독으로는 MEDIUM에 머물고 판단은 분석가가 합니다.
  실제 등록 기관 조회는 수동 점검(`cargo test real_registries -- --ignored`)으로 확인했습니다: `google.com`(1997-09-15), `naver.com`, `example.org`, `naver.co.kr`(한국 `.kr` 포함)은 등록일이 조회되고, 존재하지 않는 `.com` 도메인은 미등록으로 나옵니다.

## IOC 도메인 규칙
- **`IOC_DOMAIN_MATCH`(치명)**: 신고의 링크 호스트 또는 발신 이메일 도메인이 IOC 도메인과 같거나 그 하위 도메인이면 발동합니다. 호스트 끝의 점(`evil.example.`, `evil.example%2e`)은
  같은 서버를 가리키므로 제거한 뒤 비교합니다(이전에는 점 하나로 이 규칙을 피할 수 있었습니다).
- **`IOC_DOMAIN_LOOKALIKE`(가중치 35, 치명 아님)**: IOC와 *일치하지는 않지만 흉내 낸* 도메인입니다. 퍼지 매칭이라 단독으로는 MEDIUM에 머물고, 판단은 분석가가 합니다.
  근거(`evidence.matches[]`)에 호스트·대응 IOC·유형이 남습니다.

  | 유형(`kind`) | 예 (IOC가 `microsoft.com` / `verifyid.example`) |
  |---|---|
  | `CONFUSABLE` 혼동 문자 | `micros0ft.com`, `rnicrosoft.com`, 키릴 `е`를 쓴 IDN(punycode를 풀어서 비교) |
  | `EDIT_DISTANCE` 한두 글자 차이 | `mircosoft.com`(철자 교환), `microsof.com` |
  | `TLD_SWAP` 최상위 도메인만 변경 | `secure-login.net` ↔ `secure-login.com` |
  | `EMBEDDED_LABEL` 단어 덧붙임 | `verifyid-login.net` |
  | `EMBEDDED_SUBDOMAIN` IOC를 앞에 붙임 | `verifyid.example.attacker.net` |

  오탐 방지: 이름이 6자 미만이면 편집 거리 비교를 하지 않고(`min_len`), 이름이 같은 TLD 변경과 단어 덧붙임은 5자 이상만 봅니다.
  GitHub·Microsoft·LinkedIn 등 잘 알려진 사이트와 채용/화상회의 도메인(`TRUSTED_HOSTS`)은 비교에서 제외합니다
  (IOC가 그 사이트의 오타 도메인일 때 진짜 사이트를 가짜로 보지 않기 위해). 규칙 파라미터 `allow_domains`로 더 추가할 수 있습니다.
- 한계: 공개 접미사 목록(PSL) 대신 `co.kr`·`com.au` 형태만 아는 간이 분리를 씁니다. **IOC에 등록된 도메인의 모방만** 봅니다. 회사 도메인 사칭은 아래 `NET_BRAND_LOOKALIKE`가 담당합니다.

## 보호 대상 도메인 사칭 (`NET_BRAND_LOOKALIKE`)
IOC가 "알려진 악성" 도메인이라면, 이 규칙은 **지켜야 할 정상 도메인**(회사 채용 사이트, SSO, 파트너 등)을 흉내 낸 링크를 찾습니다. 판정 방식과 유형은 `IOC_DOMAIN_LOOKALIKE`와 같고(가중치 35, 치명 아님, 근거에 `host`·`protected`·`kind`), 진짜 도메인과 그 하위 도메인은 탐지하지 않습니다.

목록은 규칙 파라미터 `protected_domains`로 관리합니다. **기본값은 빈 목록이라 설정하기 전에는 아무것도 탐지하지 않습니다.**
```bash
# 1) 적용 전에 과거 신고 기준으로 영향 미리보기 (ANALYST+, 저장 안 함)
POST /api/v1/rules/simulate
{ "overrides": { "NET_BRAND_LOOKALIKE": { "params": { "protected_domains": ["acme-corp.com", "acme.co.kr"] } } } }
# 2) 적용 (ADMIN, 규칙 버전 증가·감사 로그 UPDATE_RULE)
PUT /api/v1/rules/NET_BRAND_LOOKALIKE
{ "params": { "protected_domains": ["acme-corp.com", "acme.co.kr"], "max_distance": 1, "min_len": 6, "allow_domains": [] } }
# 3) 같은 도메인을 접촉 시퀀스 규칙의 신뢰 목록에도 넣기 (사내 링크 오탐 방지)
PUT /api/v1/rules/SEQ_GROOMING_TO_PAYLOAD
{ "params": { "min_stages": 2, "trusted_domains": ["acme-corp.com", "acme.co.kr"] } }
```
- 별도 테이블 대신 규칙 파라미터를 쓴 이유: 재배포 없이 바꿀 수 있고, **적용 전에 시뮬레이션**할 수 있으며, 목록이 엔진 버전 지문에 포함되어 각 평가가 어떤 목록으로 계산됐는지 추적됩니다.
- `PUT`은 `params`를 **통째로 교체**합니다. 도메인 하나를 더할 때도 전체 목록과 다른 파라미터를 함께 보내세요. 동시에 고치면 나중 요청이 이깁니다.
- 도메인 목록 파라미터(`protected_domains`, `allow_domains`, `trusted_domains`, 모든 규칙 공통)는 저장·시뮬레이션 때 검증합니다. 점이 없는 값(`acmecom`), 공백, 문자열이 아닌 값, 200개 초과는 400입니다. `https://Acme.com/`처럼 URL로 써도 됩니다.
- 수백 개 이상이 되거나 항목별 담당자·만료일이 필요해지면 IOC처럼 별도 테이블로 옮기는 것이 맞습니다.

## 회의 플랫폼 사칭 (`NET_MEETING_LOOKALIKE`)
가짜 면접에서는 Zoom·Teams·Meet처럼 꾸민 회의 페이지로 보내 "플러그인 설치", "카메라 드라이버 수정", "명령어 붙여넣기"를 시킵니다. 이런 플랫폼 이름은 짧아서 `IOC_DOMAIN_LOOKALIKE`·`NET_BRAND_LOOKALIKE`의 유사 판정이 일부러 보지 않고(`zoom`과 비슷한 정상 이름이 너무 많음), 브랜드 규칙은 설정 전에는 꺼져 있습니다. 이 규칙은 플랫폼 목록(Zoom, Microsoft Teams, Google Meet, Webex, Skype, GoTo Meeting, Whereby, Jitsi, Calendly)을 내장해 **설정 없이** 동작합니다(가중치 35, 치명 아님). 링크 호스트와 발신 이메일 도메인을 봅니다.
- 잡는 형태(`kind`): 진짜 회의 도메인을 앞에 붙인 형태 `EMBEDDED_DOMAIN`(`zoom.us.join-call.top`), 비슷한 문자로 바꾼 이름 `CONFUSABLE`(`z00m-meeting.com`, Cyrillic `о`), 이름에 플랫폼 단어를 넣은 형태 `NAME_WORD`(`zoom-us.online`, `us05web-zoom.us`), 회의 관련 이름의 하위 도메인 `SUBDOMAIN_WORD`(`zoom.meeting-join.top`).
- `teams`·`meet`처럼 흔한 단어는 회의 단어(meeting, join, live, app, download 등)나 회사 이름(`microsoft`, `google`)이 함께 있어야 셉니다. `dream-teams.co`, `zoom.acme-corp.com`(회사 자체 하위 도메인), `zoominfo.com`, `teamsnap.com`, `meetup.com`은 탐지하지 않습니다.
- 처음 보는 도메인으로 만든 검증(가짜 12, 무관 10)에서 10/12 탐지·오탐 2였습니다. 놓친 것은 글자를 하나 더 넣은 철자(`zooom-us.com`, 짧은 이름이라 편집 거리는 쓰지 않음)와 목록에 없는 합성어(`skypecall`), 오탐은 카메라 용어 `zoom-lens-review.com`과 `the-teams-app.com`입니다. 반복되는 정상 도메인은 `allow_domains`로 제외합니다.
- 지어낸 회의 브랜드("BlockMeet 방에 들어오세요")는 사칭이 아니므로 이 규칙이 아니라 대화 규칙(`SEQ_DIRECT_PAYLOAD`)이 "회의 페이지에서 설치 요청"으로 잡습니다. 관리자가 `NET_BRAND_LOOKALIKE`의 `protected_domains`에 `zoom.us` 등을 넣으면 같은 링크가 두 규칙에서 함께 발동하니, 회의 플랫폼은 넣지 마세요.

## 화상 통화 정황 (`REQ_REMOTE_CONTROL`, `REQ_ACTION_DURING_CALL`, `REQ_UNSCHEDULED_CALL`)
진짜 Zoom·Teams 회의라도 참가자는 실시간으로 생성한 얼굴일 수 있습니다. 영상만 보고 진위를 가리는 탐지는 압축·화질 저하에 약하고 생성 기술이 빨리 따라오므로, 이 도구는 **얼굴이 아니라 통화에서 요구된 것**을 기록하고 점수를 매깁니다. 영상 자체는 분석하지 않습니다.
- 요청 유형 4개 추가(마이그레이션 `0011_call_context.sql`): `REMOTE_CONTROL`(원격 제어 허용·원격 접속 도구 설치), `SCREEN_SHARE`(화면 공유), `DURING_CALL`(이 신고의 요청들이 화상 통화 중 또는 직후에 나옴), `UNSCHEDULED_CALL`(예고 없이·급하게 통화를 요구).
- `REQ_REMOTE_CONTROL`(25): 원격 제어 요청. 상대에게 키보드를 넘기는 것은 코드를 실행하는 것만큼 위험해서 `REQ_FILE_INSTALL`과 같은 가중치입니다.
- `REQ_ACTION_DURING_CALL`(15): `DURING_CALL`과 함께 설치(`FILE_INSTALL`)·원격 제어·링크(`LINK_CLICK`) 요청이 있으면 발동하고, 요청 자체의 규칙에 더해집니다. 화면 공유는 라이브 코딩 면접에서 흔하므로 점수 없이 근거(`screen_shared`)에만 남깁니다.
- `REQ_UNSCHEDULED_CALL`(10): 확인할 시간을 주지 않는 압박.
- 대화 규칙도 원격 접속 도구(AnyDesk, TeamViewer, RustDesk, Quick Assist, 원격 제어 등)를 실행 요청으로 봅니다. 도구 이름만 나오면 세지 않고, "설치", "ID 보내 주세요" 같은 동작 단어가 같은 메시지에 있어야 합니다.
- 예: 진짜 Zoom에서 면접관이 도구 설치와 원격 제어를 요구하면(`JOB_OFFER`, `DURING_CALL`, `REMOTE_CONTROL`, `FILE_INSTALL`) 25+25+15=65점 HIGH로 알림이 갑니다.
- **대처는 절차로 합니다.** 신고자에게 주는 권장 행동에 "통화에서 받은 요구는 통화 안에서 승인하지 말고 회사 공식 연락처로 따로 확인", 원격 제어를 허용했다면 연결 종료·네트워크 분리, 가짜 회의 링크라면 공식 앱에서 회의 ID로 재접속이 추가됩니다. 손으로 얼굴 가리기 같은 즉석 확인은 마찰 수단으로만 안내하고, 자연스럽게 보여도 증거가 아니라고 명시합니다.
- 분석가 알림(`ALERT_DETAIL`이 `reasons`/`full`)에는 통화 관련 신호가 있을 때 `• 확인 절차:` 줄과 `checks` 필드가 붙습니다(영상이 아닌 공식 연락처로 신원 확인, 원격 제어 허용 여부와 기기 격리, 가짜 회의 페이지에서 한 일). `minimal`은 한 줄 그대로입니다.

## 판정 수집 (규칙 조정과 이후 모델의 근거)
규칙 가중치는 분석가 판정으로 조정합니다(`POST /rules/simulate`의 정밀도·재현율). 판정이 쓸모 있게 쌓이도록 세 가지를 둡니다. 절차는 [분석가 확인 절차](docs/analyst-guide.md) 4절에 있습니다.
- **신호 단위 피드백**: 판정은 "사람이 가짜였는가"라서, 진짜 회사의 위험한 과제는 `FALSE_POSITIVE`로 닫히고 요청을 정확히 짚은 규칙까지 오탐으로 집계됩니다. 판정과 함께 발동한 신호마다 `CORRECT`(신호의 주장이 맞음)/`WRONG`을 남기면 규칙별로 따로 집계됩니다(`/stats/top-signals`).
  판정한 시점의 최신 평가에서 발동한 규칙만 표시할 수 있고(아니면 판정째 400), 다시 판정하면 피드백도 새로 바뀌며, 케이스를 다시 열면 판정과 함께 지워집니다(마이그레이션 0009).
- **검토 표본**: 분석가는 HIGH부터 보므로 LOW 케이스에는 판정이 거의 남지 않고, 그러면 **규칙이 놓친 공격을 잴 수 없습니다.** `POST /cases/review-sample`이 열린 LOW/MEDIUM 케이스를 무작위로 뽑아 표시하고(같은 케이스는 다시 뽑지 않음), 이 표본의 판정으로 `/stats/labels`가 등급별 **표본 공격 비율**을 계산합니다. LOW 표본에서 공격이 나오면 그것이 미탐입니다.
- **진행률과 내보내기**: `/stats/labels`는 결정적 판정(TP+FP) 수를 가중치 조정 기준(100건)과 모델 재검토 기준(300건)에 견줘 보여줍니다. `/labels/export`(ADMIN)는 판정과 **판정 당시의 평가**(판정 직전의 최신 평가)의 규칙 코드·등급·점수·엔진 버전·신호 피드백·표본 여부만 내보냅니다. 핸들·메시지·도메인·근거·판정 메모(자유 입력)는 넣지 않고, 내보낼 때마다 감사 로그(`EXPORT_LABELS`)가 남습니다.

## 규칙 추가
1. `src/detection/`에 `Rule`을 구현한 구조체 추가
2. `all_rules()`와 `RULE_SPECS`에 등록 (둘의 코드가 일치하는지는 테스트가 검증)
3. 재시작하면 DB에 시드되고, 이후 가중치·임계값은 `PUT /rules/:code`로 조정

## 개발 환경
Rust 툴체인이 없어도, 또는 Windows에서 빌드가 안 되어도 **Docker만 있으면** CI와 같은 검사를 로컬에서 돌릴 수 있습니다(Linux·macOS·Windows Git Bash/WSL).
```bash
./scripts/dev.sh check     # 포맷 + clippy + 테스트 + DB 통합 테스트 (CI가 하는 것 전부)
./scripts/dev.sh fmt-fix   # 포맷을 고쳐서 작업 파일에 반영 (유일하게 파일을 수정하는 명령)
make check                 # 같은 명령의 별칭 (fmt, fmt-fix, lint, test, db-test, check)
```
- 소스를 컨테이너 안으로 복사해서 돌리므로 작업 폴더에 `target/` 같은 빌드 산출물이 생기지 않습니다. 컴파일 결과는 Docker 볼륨(`pg-target`)에 남아 다음 실행이 빨라집니다.
- `db-test`는 일회용 PostgreSQL을 띄우고 끝나면 정리합니다.
- Windows에서 호스트에 직접 `cargo`를 쓰려면 MSVC 툴체인을 권장합니다(`rustup default stable-msvc`, Visual Studio Build Tools 필요). GNU 툴체인은 MinGW `dlltool` 오류(`Invalid bfd target`)로 빌드에 실패하는 환경이 있습니다.
- 줄바꿈은 `.gitattributes`가 LF로 고정합니다. `core.autocrlf=true`인 Windows에서도 `LF will be replaced by CRLF` 경고가 나오지 않습니다.

## 테스트
```bash
cargo test    # 단위 112 + HTTP 스모크 7 + 시퀀스 말뭉치 1 (DB·네트워크 불필요)
cargo test real_registries -- --ignored --nocapture   # 실제 IANA·등록 기관 조회 수동 점검 (인터넷 필요)

# 실제 PostgreSQL이 필요한 통합 테스트 43개 포함 (db_integration 19 + alert_delivery 16 + oidc_flow 8, oidc_flow는 DB 없이 가짜 SSO 서버로 도는 시험) (테스트마다 새 DB를 만들어 격리)
# RDAP는 테스트 안에 띄운 가짜 등록 기관으로 검증합니다(인터넷 불필요)
DATABASE_URL=postgres://user:pass@localhost:5432/postgres cargo test --features db-tests
```
통합 테스트(`tests/db_integration.rs`)가 검증하는 것: 신고→큐→평가→감사 로그, 워커 6개 동시 실행 시 중복 평가 없음(`SKIP LOCKED`),
실패 시 백오프→`FAILED`→관리자 재시도, 죽은 워커의 오래된 `RUNNING` 작업 회수(살아있는 리스는 건드리지 않음),
보관기간 파기(평가 이력은 유지), 프로필 이미지 공유 계정의 군집화, SSO 역할 동기화·`is_active` 차단, IOC 일치 시 CRITICAL.

## Docker
```bash
export POSTGRES_PASSWORD=<비밀번호> JWT_SECRET=<32자 이상>
docker compose up --build        # app: 127.0.0.1:8080, db는 호스트에 공개하지 않음
```
### 상태 확인과 종료
- `GET /health` — 생존(liveness): 프로세스가 응답하면 200. DB와 무관하므로 DB가 잠깐 끊겼다고 정상 프로세스가 재시작되지 않습니다. 쿠버네티스 liveness probe용.
- `GET /ready` — 준비(readiness): 2초 안에 DB 질의가 성공하면 200, 아니면 503(본문은 `not ready`뿐, 원인은 노출하지 않음). 로드밸런서·readiness probe, 그리고 이미지의 `HEALTHCHECK`가 사용합니다.
- **정상 종료**: `SIGTERM`(`docker stop`, 쿠버네티스)과 Ctrl+C를 받으면 새 요청을 받지 않고, 처리 중인 요청을 마치고, 평가·알림 워커는 **하던 작업 하나를 끝낸 뒤** 멈춥니다(최대 25초).
  이전에는 `SIGTERM`을 무시해서 `docker stop`이 약 11초 걸린 뒤 강제 종료(코드 137)됐고, 평가 중이던 작업은 5분 뒤에야 다른 워커가 이어받았습니다. 지금은 약 1초에 종료 코드 0입니다.
  compose는 `stop_grace_period: 30s`로 이 시간을 보장합니다. 쿠버네티스라면 `terminationGracePeriodSeconds`를 30 이상으로 두세요.

### CI와 의존성 관리
- `ci.yml`: PostgreSQL 서비스를 띄우고 포맷 검사(`cargo fmt --check`), clippy(`-D warnings`), 전체 테스트를 실행합니다. 하나라도 실패하면 CI가 실패하므로 커밋 전에 `cargo fmt`를 돌리세요.
  이어서 이미지를 빌드하고 **정상 종료 스모크 테스트**를 합니다(컨테이너를 띄워 `/ready` 확인 → `docker stop` → 8초 안에 종료 코드 0이어야 통과).
- `audit.yml`: `cargo audit`로 `Cargo.lock`을 RustSec 취약점 DB와 대조합니다. 의존성이 바뀔 때, 그리고 **매주 월요일**(새 취약점은 커밋 없이도 공개되므로) 실행합니다. 취약점이 있으면 실패하고, 관리 중단·yanked 크레이트는 경고만 합니다.
- `dependabot.yml`: cargo·GitHub Actions·Docker 베이스 이미지를 매주 점검합니다. 마이너/패치는 묶어서 PR 하나로, 메이저는 따로 올라옵니다.
- 포맷만 바꾼 커밋은 `.git-blame-ignore-revs`에 있어 `git blame`에서 건너뜁니다(로컬: `git config blame.ignoreRevsFile .git-blame-ignore-revs`).

## 아직 없는 것 (설계의 Phase 2~)
이미지 역검색·AI 생성 판별(외부 API 연동 필요), 임베딩 기반 의미 유사도,
규칙 관리 UI, ML 점수 보정.
