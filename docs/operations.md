# 운영 가이드

persona-guard를 실제로 운영할 때 필요한 설치, TLS, 백업, 업그레이드, 키 교체, 모니터링을 정리했습니다. 영어판: [operations.en.md](operations.en.md). 설정 항목은 [README](../README.ko.md)에 있습니다.

## 0. 도입 전 확인 (법·운영)

persona-guard를 설치해 쓰는 조직이 개인정보처리자이며, 아래 판단과 책임은 조직에 있습니다. 법률 자문이 아니므로 변호사·CPO와 함께 확인하세요. 누가 무엇을 맡는지는 [책임 구분표](responsibilities.md)에 있습니다. 서버를 실제 구성원에게 열기 전에 모두 체크하세요.

- [ ] **처리 근거 기록:** [정당한 이익 검토 기록](legitimate-interest-record.md)을 작성하고 CPO 승인을 받았다. 신고자·분석가(구성원) 정보의 근거는 사내 임직원 개인정보 문서에 적었다.
- [ ] **처리방침 공개:** [처리방침 초안](privacy-policy.md)을 고쳐 **외부에서 누구나 볼 수 있는** 페이지(공식 홈페이지, 채용 안내 등)에 게시했다.
- [ ] **위탁·국외 이전:** 클라우드, 관리형 DB, 알림 웹훅(Slack·Teams 등)을 쓰면 위탁 계약을 맺고, 처리방침에 위탁과 국외 이전을 적었다.
- [ ] **보존 기간:** `RETENTION_DAYS`를 조직 기준으로 정했다. 백업 보존 기간도 그보다 길지 않게 맞췄다.
- [ ] **로그 보관:** 접근 기록·감사 로그 보관 기간을 정했다(최소 1년, 5만 명 이상이거나 고유식별정보·민감정보를 처리하면 2년). 프록시·APM이 요청 본문을 남기지 않는다(2절, 6절).
- [ ] **접근 권한:** 분석가 역할을 받을 사람을 정하고, SSO(`OIDC_ISSUER`)를 연결했다.
- [ ] **알림 범위:** `ALERT_DETAIL=full`은 보안 담당·분석가 전용 채널에서만 쓴다. 전사 공지는 수법·도메인 패턴만 비식별로 공유한다.
- [ ] **화면 읽기:** 대상 사이트 약관과 법률 검토를 거쳐 허용할지 정했다. 허용하지 않으면 정책 `allowScreenReading: false`로 끈다([확장 배포 가이드](extension-deployment.md)).
- [ ] **정보주체 요구 창구:** 열람·삭제·처리정지 요구와 수집 출처 통지(제20조)를 받을 담당자와 기한을 정했다. 신고자를 보호하기 위해 제한할 때의 기준도 정했다.
- [ ] **잘못 들어온 정보:** 자동으로 가리지 못한 민감정보·계좌번호 등을 발견하면 지우고 기록하는 담당자를 정했다.
- [ ] **구성원 안내:** 신고자·분석가에게 사실만 적기, 필요한 만큼만 넣기, 점수는 참고용이라는 점을 안내했다([분석가 가이드](analyst-guide.md)).

기능이 바뀌는 업그레이드 때마다(CHANGELOG의 "Upgrading" 항목) 이 목록과 검토 기록을 다시 확인하세요.

## 1. 릴리스 이미지로 설치

릴리스마다 `ghcr.io/leesean2/persona-guard:<버전>`(과 `latest`)이 올라갑니다. 저장소의 `docker-compose.yml`로 실행합니다.

```bash
export POSTGRES_PASSWORD='<긴 무작위 값>'          # JWT_SECRET(32자 이상) 또는 OIDC_ISSUER/OIDC_AUDIENCE도 필요
export PERSONA_GUARD_IMAGE=ghcr.io/leesean2/persona-guard:0.4.0
docker compose pull app
docker compose up -d --no-build
```

이미지는 linux/amd64입니다. 태그를 만들기 전에 저장소 변수 `RELEASE_ARM64=true`를 지정하면 linux/arm64도 함께 올라갑니다(`.github/workflows/release.yml` 참고). 운영에서는 정확한 버전을 고정하세요(`latest`는 움직입니다). 변수는 compose 파일 옆 `.env`(git 제외, 권한 600)나 비밀 관리 도구에 두세요.

## 2. TLS와 리버스 프록시

앱은 평문 HTTP이고 compose에서 `127.0.0.1:8080`에만 열립니다. 앞에 TLS를 끝내는 프록시를 두고 그것만 외부에 노출하세요. Caddy(인증서 자동):

```
persona-guard.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

nginx:

```nginx
server {
  listen 443 ssl http2;
  server_name persona-guard.example.com;
  ssl_certificate     /etc/ssl/persona-guard.pem;
  ssl_certificate_key /etc/ssl/persona-guard.key;
  client_max_body_size 3m;               # 신고 본문은 2 MiB까지
  location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_read_timeout 15s;              # 신고는 평가를 최대 10초 기다립니다
  }
}
```

확장과 화면은 https가 필요합니다(localhost 제외). 호출 제한은 사용자별이라 클라이언트 IP 헤더는 필요 없습니다.

**요청 본문을 기록하지 마세요.** 신고와 빠른 확인 요청의 본문에는 상대의 프로필 정보와 대화 원문이 들어 있습니다. persona-guard는 요청 본문을 로그에 남기지 않지만, 앞단의 리버스 프록시·로드밸런서·WAF·APM(오류 모니터링)이 본문을 기록하면 저장하지 않는다는 설계가 무의미해집니다. 접근 로그는 시각·경로·상태 코드까지만 남기고(nginx의 `$request_body`나 Caddy의 `log` 본문 기록을 쓰지 않음), APM의 요청 본문 수집 옵션은 끄세요. 보관 기간(`RETENTION_DAYS`, 기본 90일)은 신고 원문 기준이며 사건 조사 목적에 필요한 최소 기간(예: 30~90일)으로 정하세요.

## 3. 백업과 복원

모든 상태는 PostgreSQL에 있습니다. 매일 백업하고, 복원을 한 번은 시험하세요.

```bash
# 백업(압축된 custom 형식)
docker compose exec -T db pg_dump -U persona -Fc persona_guard > persona-guard-$(date +%F).dump

# 새 데이터베이스로 복원
docker compose exec -T db createdb -U persona persona_guard_restore
docker compose exec -T db pg_restore -U persona -d persona_guard_restore --no-owner < persona-guard-2026-01-01.dump
```

실제 복원은 `app`을 멈추고 `persona_guard`를 지웠다 다시 만든 뒤 `pg_restore`하고 `app`을 시작합니다. 덤프에는 신고 대화와 사용자 ID가 들어 있으니 암호화하고 보존 정책(`RETENTION_DAYS`, 기본 90일, 오래된 데이터는 자동 삭제)에 맞게 보관하세요. 백업은 그 시점의 내용을 그대로 유지합니다.

## 4. 업그레이드

1. [CHANGELOG.md](../CHANGELOG.md)를 읽고 백업합니다.
2. 새 `docker-compose.yml`도 함께 받고(PostgreSQL 버전이 적혀 있습니다), 새 `PERSONA_GUARD_IMAGE` 태그를 지정한 뒤 `docker compose pull && docker compose up -d --no-build`.
3. 앱이 시작할 때 데이터베이스 마이그레이션을 직접 적용하고, SIGTERM에는 진행 중인 작업을 마무리합니다(최대 25초, compose는 30초 대기).
4. `/ready`와 시험 신고 한 건으로 확인합니다.

0.1.x에서 0.2.0으로 올릴 때: 앱이 `profile_enrichments` 테이블을 삭제하고(마이그레이션 0015), 첫 시간당 실행부터 `RETENTION_DAYS`가 지난 신고를 가명화합니다(마이그레이션 0016, `src/retention.rs`). 둘 다 되돌릴 수 없으니 먼저 백업하고 복원이 되는지 확인하세요. `LINKEDIN_ENRICH*` 변수는 무시되므로 지워도 됩니다.

되돌리기: 이전 태그로 바꿉니다. 마이그레이션은 자동으로 되돌려지지 않으므로, 스키마가 바뀐 릴리스에서 돌아가야 하면 백업을 복원하세요.

## 5. 비밀 값 교체

- **`JWT_SECRET`**(HS256 신고자·분석가 토큰): 바꾸고 재시작합니다. 옛 비밀로 서명한 토큰은 즉시 무효가 되므로 토큰을 다시 발급하세요(SSO로 옮기면 토큰은 IdP가 발급하고 이 값은 비워도 됩니다).
- **SSO**: 서버가 IdP의 서명 키를 가져오므로 IdP 키 교체는 여기서 할 일이 없습니다. `OIDC_AUDIENCE`나 클라이언트 ID를 바꾸면 서버와 확장 정책을 함께 바꿔야 합니다.
- **`POSTGRES_PASSWORD`**: PostgreSQL(`ALTER USER`)과 변수를 함께 바꾸고 둘 다 재시작합니다.

## 6. 모니터링

- `GET /ready`는 데이터베이스가 응답할 때만 200입니다. 준비 상태와 가동 확인에 쓰세요. `GET /health`는 프로세스가 떠 있다는 뜻만 담습니다(생존 확인).
- `GET /metrics`(Prometheus 텍스트 형식)는 `METRICS_TOKEN`(16자 이상)을 지정했을 때만 존재하고 `Authorization: Bearer <토큰>`이 필요합니다. 건수만 담습니다: 상태별 평가 작업과 알림 전달, 가장 오래 기다린 작업의 대기 시간, 상태별 케이스, 저장된 신고 수. 수집 설정:
  ```yaml
  - job_name: persona-guard
    metrics_path: /metrics
    authorization: { credentials_file: /etc/prometheus/persona-guard.token }
    static_configs: [{ targets: ['persona-guard.example.com'] }]
    scheme: https
  ```
  알림 예: `persona_guard_alert_deliveries{status="FAILED"} > 0`, `persona_guard_evaluation_oldest_pending_seconds > 300`, `persona_guard_evaluation_jobs{status="FAILED"} > 0`.
- 로그는 표준 출력(`RUST_LOG=info`)입니다. `docker compose logs -f app`.
- 이미지에는 셸과 curl이 없습니다. 서버 준비 상태는 `docker compose exec app persona-guard healthcheck`로 확인하고, 그 밖의 점검은 `docker debug`나 보조 컨테이너를 쓰세요.
- 알림을 걸 대상: `/ready` 실패, 알림 웹훅 실패(로그에 남고 outbox에서 재시도), 평가 없이 쌓이는 신고(밀리면 `EVAL_WORKERS`를 늘리세요).
- 디스크: PostgreSQL 볼륨 `pgdata`. 보존 기간이 크기를 제한합니다.

## 7. 점검표

- 프록시만 외부에 노출하고 데이터베이스 포트는 열지 않습니다.
- `POSTGRES_PASSWORD`와 `JWT_SECRET`은 강하고 서로 다르게, 사람은 SSO로 로그인합니다.
- 가능하면 분석가 콘솔 접근을 네트워크에서 제한합니다.
- 백업하고, 복원을 한 번 시험합니다.
- PostgreSQL은 최신 마이너 버전(16.16, 17.12, 18.7 이상)을 씁니다. 그 이전 버전에는 데이터베이스 로그인만으로 서버에서 코드를 실행할 수 있는 취약점이 있습니다(CVE-2026-116331, 2026-11-12 수정). `docker compose exec db postgres --version`으로 확인하고, `docker compose pull db && docker compose up -d --no-build`로 올립니다.
- 이미지를 최신으로 유지합니다. 릴리스를 구독하고 [SECURITY.md](../SECURITY.md)를 읽어 두세요.
