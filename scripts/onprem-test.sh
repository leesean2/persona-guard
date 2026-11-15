#!/usr/bin/env bash
# End-to-end alert test on a simulated on-prem network (see docker-compose.onprem-test.yml).
#
#   scripts/onprem-test.sh         build + start + run the checks, leave the stack running
#   scripts/onprem-test.sh down    remove the stack and its volumes
#
# To see the alerts in your real Slack as well, give the DMZ relay the Slack webhook (the app itself
# stays without internet and posts to the relay, which forwards to Mattermost and Slack):
#   RELAY_SLACK_URL=https://hooks.slack.com/services/... scripts/onprem-test.sh
# The URL is remembered in .env.onprem (git-ignored), so later runs keep sending to Slack without it;
# RELAY_SLACK_URL=off scripts/onprem-test.sh forgets it, and `down` removes the file with it.
# To try it by hand, chat in Mattermost (see the last lines of the output): the bridge turns what
# is said in #town-square into reports, so detection and alerts run on real chat.
#
# What it proves: with no route to the internet, a HIGH-risk report makes persona-guard post an
# alert to an in-network Slack-compatible receiver (Mattermost), an outage of that receiver is
# survived by the outbox (retry + delivery after it comes back), and domain registration dates are
# looked up through the RDAP relay: genuine platform links stay quiet, a look-alike meeting link
# on a days-old domain alerts (scenario 3; fake domains use the reserved .test TLD as fixtures).
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1   # Git Bash must not rewrite /paths passed to docker

ENV_FILE=.env.onprem
dc() { docker compose --env-file "$ENV_FILE" -f docker-compose.onprem-test.yml --profile relay --profile bridge "$@"; }
mmctl() { dc exec -T mattermost mmctl --local "$@"; }
say() { printf '\n== %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'PASS: %s\n' "$*"; }

if [ "${1:-}" = "down" ]; then
  [ -f "$ENV_FILE" ] || touch "$ENV_FILE"
  dc down -v --remove-orphans
  rm -f "$ENV_FILE"
  exit 0
fi

rand() { openssl rand -hex "$1"; }

# The Slack webhook is given once (RELAY_SLACK_URL=https://hooks.slack.com/... scripts/onprem-test.sh)
# and remembered in the git-ignored env file, so a later run without it does not silently send to
# Mattermost only. RELAY_SLACK_URL=off forgets it. Read before the env file overwrites it.
SLACK_FROM_SHELL="${RELAY_SLACK_URL:-}"

# ---- secrets (generated once; .env.onprem is git-ignored) --------------------------------------
if [ ! -f "$ENV_FILE" ]; then
  # owner-only, like the token files below: it holds JWT_SECRET and the passwords
  (umask 077; : > "$ENV_FILE")
  {
    echo "POSTGRES_PASSWORD=$(rand 12)"
    echo "MM_DB_PASSWORD=$(rand 12)"
    echo "JWT_SECRET=$(rand 24)"
    echo "MM_ADMIN_PASSWORD=Aa1!$(rand 10)"
  } > "$ENV_FILE"
fi
# shellcheck disable=SC1090
set -a; . "./$ENV_FILE"; set +a
if [ "$SLACK_FROM_SHELL" = "off" ]; then
  sed -i '/^RELAY_SLACK_URL=/d' "$ENV_FILE"
  unset RELAY_SLACK_URL
elif [ -n "$SLACK_FROM_SHELL" ]; then
  case "$SLACK_FROM_SHELL" in
    https://hooks.slack.com/*) ;;
    *) fail "RELAY_SLACK_URL은 https://hooks.slack.com/ 으로 시작해야 함 (끄려면 RELAY_SLACK_URL=off)" ;;
  esac
  sed -i '/^RELAY_SLACK_URL=/d' "$ENV_FILE"
  printf 'RELAY_SLACK_URL=%s\n' "$SLACK_FROM_SHELL" >> "$ENV_FILE"
  export RELAY_SLACK_URL="$SLACK_FROM_SHELL"
fi

# ---- 1. Mattermost first: the webhook URL does not exist until it is up ------------------------
say "Mattermost 시작"
dc up -d mm-db mattermost mm-ui
for i in $(seq 1 90); do
  mmctl system version >/dev/null 2>&1 && break
  [ "$i" = 90 ] && fail "Mattermost가 90초 안에 준비되지 않음"
  sleep 2
done

say "팀·채널·webhook 준비"
mmctl user create --email admin@onprem.test --username admin --password "$MM_ADMIN_PASSWORD" --system-admin >/dev/null 2>&1 || true
mmctl team create --name onprem --display-name "OnPrem" --email admin@onprem.test >/dev/null 2>&1 || true
mmctl team users add onprem admin >/dev/null 2>&1 || true
mmctl channel create --team onprem --name persona-alerts --display-name "persona-alerts" >/dev/null 2>&1 || true
# Without this admin never sees #persona-alerts in the sidebar (the channel exists, nobody joined it).
mmctl channel users add onprem:persona-alerts admin >/dev/null 2>&1 || true
# A second account to play the contact: log in as it in a private window and chat in #town-square.
mmctl user create --email recruiter@onprem.test --username recruiter --password "$MM_ADMIN_PASSWORD" >/dev/null 2>&1 || true
mmctl team users add onprem recruiter >/dev/null 2>&1 || true

HOOK_ID=$(mmctl webhook list onprem --json 2>/dev/null | grep -o '"id": *"[a-z0-9]\{26\}"' | head -1 | grep -o '[a-z0-9]\{26\}' || true)
if [ -z "$HOOK_ID" ]; then
  HOOK_ID=$(mmctl webhook create-incoming --channel onprem:persona-alerts --user admin \
    --display-name persona-guard --json 2>/dev/null | grep -o '"id": *"[a-z0-9]\{26\}"' | head -1 | grep -o '[a-z0-9]\{26\}')
fi
[ -n "$HOOK_ID" ] || fail "incoming webhook을 만들지 못함"
sed -i '/^ALERT_WEBHOOK_URL=/d' "$ENV_FILE"
if [ -n "${RELAY_SLACK_URL:-}" ]; then
  # persona-guard posts to the relay only; the relay forwards to Mattermost and to Slack.
  export RELAY_MM_URL="http://mattermost:8065/hooks/$HOOK_ID"
  echo "ALERT_WEBHOOK_URL=http://relay:8080/hook" >> "$ENV_FILE"
  set -a; . "./$ENV_FILE"; set +a
  dc up -d --force-recreate relay  # pick up edits to scripts/onprem-relay.py
  pass "webhook 준비 (app → relay → Mattermost + 실제 Slack; app 자체는 인터넷 없음)"
else
  echo "ALERT_WEBHOOK_URL=http://mattermost:8065/hooks/$HOOK_ID" >> "$ENV_FILE"
  set -a; . "./$ENV_FILE"; set +a
  pass "webhook 준비 (수신기: 사내 Mattermost만)"
  echo "※ Slack 전달 꺼짐: 한 번 RELAY_SLACK_URL=https://hooks.slack.com/... 로 실행하면 이후 실행에서도 기억합니다."
fi

# ---- 2. persona-guard ---------------------------------------------------------------------------
say "persona-guard 빌드·시작 (처음에는 Rust 빌드로 수 분 걸림)"
# Recreate the relay so edits to scripts/onprem-rdap-relay.py take effect.
dc up -d --force-recreate rdap-relay >/dev/null
# Builds the app image. Every base image is public, so no registry login is needed; but Docker
# Desktop's credential helper is still asked first, and when it is broken (seen from Git Bash:
# "error getting credentials - err: exit status 1, out: ``") the build fails before it starts.
# Then build again with a throw-away Docker config that has no credential helper (anonymous
# pulls), pointed at the same engine and the same CLI plugins. Your own ~/.docker is not changed.
build_app() {
  local log; log=$(mktemp)
  if dc build app 2>&1 | tee "$log"; then rm -f "$log"; return 0; fi
  if ! grep -q "error getting credentials" "$log"; then rm -f "$log"; return 1; fi
  rm -f "$log"
  say "Docker 자격 증명 도우미 오류 → 자격 증명 없이 다시 빌드 (공개 이미지만 받으므로 로그인 불필요)"
  local host orig nocreds
  host=$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null || true)
  orig="${DOCKER_CONFIG:-$HOME/.docker}"
  nocreds="$PWD/.docker-nocreds"
  mkdir -p "$nocreds"
  winpath() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi; }
  printf '{"cliPluginsExtraDirs":["%s"]}\n' "$(winpath "$orig/cli-plugins")" > "$nocreds/config.json"
  (
    export DOCKER_CONFIG; DOCKER_CONFIG=$(winpath "$nocreds")
    if [ -n "$host" ]; then export DOCKER_HOST="$host"; fi
    dc build app
  )
}
if [ -n "${SKIP_BUILD:-}" ]; then
  # Reuse the image from the last run (no registry access at all). Only valid if the code is unchanged.
  dc up -d db app
else
  build_app || fail "app 이미지 빌드 실패 (위 로그 확인)"
  dc up -d db app
fi
for i in $(seq 1 60); do
  dc exec -T app curl -fsS http://127.0.0.1:8080/ready >/dev/null 2>&1 && break
  [ "$i" = 60 ] && { dc logs --tail 40 app; fail "app이 준비되지 않음"; }
  sleep 2
done

say "망 격리 확인"
if dc exec -T app curl -sS -m 5 -o /dev/null https://hooks.slack.com 2>/dev/null; then
  fail "app이 인터넷에 접근할 수 있음 (격리 실패)"
fi
pass "app → hooks.slack.com 차단됨"
dc exec -T app curl -fsS -m 5 -o /dev/null -X POST -H 'Content-Type: application/json' \
  -d '{"text":"onprem-test: 연결 확인"}' "$ALERT_WEBHOOK_URL" || fail "app → Mattermost 연결 실패"
pass "app → 사내 Mattermost 연결됨"
if dc exec -T app curl -sS -m 5 -o /dev/null https://data.iana.org/rdap/dns.json 2>/dev/null; then
  fail "app이 등록 기관(data.iana.org)에 직접 접근할 수 있음 (격리 실패)"
fi
pass "app → data.iana.org(등록 기관) 직접 접근 차단됨"
dc exec -T app curl -fsS -m 5 -o /dev/null http://rdap-relay:8080/health || fail "app → rdap-relay 연결 실패"
pass "app → rdap-relay 연결됨 (등록일 조회는 이 중계로만)"

# ---- helpers ------------------------------------------------------------------------------------
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
jwt() { # jwt <uuid> <role>
  local h p s
  h=$(printf '{"alg":"HS256","typ":"JWT"}' | b64url)
  p=$(printf '{"sub":"%s","role":"%s","exp":%s,"email":"%s@onprem.test","name":"%s"}' "$1" "$2" "$(( $(date +%s) + ${3:-3600} ))" "$2" "$2" | b64url)
  s=$(printf '%s.%s' "$h" "$p" | openssl dgst -binary -sha256 -hmac "$JWT_SECRET" | b64url)
  printf '%s.%s.%s' "$h" "$p" "$s"
}
MEMBER=$(jwt 11111111-1111-4111-8111-111111111111 MEMBER)
ADMIN=$(jwt 22222222-2222-4222-8222-222222222222 ADMIN)
# NET_LINK_DOMAIN_NEW as shipped (src/detection/mod.rs). Scenario 3d loosens it for a moment to
# make genuine old domains alert, and this puts it back: on every exit, and once up front in case
# an earlier run was interrupted while it was loosened (rule settings live in the database volume).
LINK_RULE_DEFAULT='{"weight":20,"is_critical":false,"is_active":true,"params":{"max_age_days":30}}'
restore_link_rule() {
  api "$ADMIN" PUT /rules/NET_LINK_DOMAIN_NEW "$LINK_RULE_DEFAULT" >/dev/null 2>&1 || true
}
trap restore_link_rule EXIT
restore_link_rule
api() { # api <token> <method> <path> [json]
  local t=$1 m=$2 p=$3; shift 3
  dc exec -T app curl -sS -m 20 -X "$m" "http://127.0.0.1:8080/api/v1$p" \
    -H "Authorization: Bearer $t" -H 'Content-Type: application/json' ${1:+-d "$1"}
}
alerts_in_channel() { mmctl post list onprem:persona-alerts --number 50 2>/dev/null || true; }
dbq() { dc exec -T db psql -U persona -d persona_guard -tAc "$1" | tr -d '\r'; }

# A recruiter-style lure: brand-new account, channel move, install/run request.
ATTACK() {
  cat <<EOF
{"platform":"LINKEDIN","handle":"$1","channel":"TELEGRAM",
 "first_contact_at":"$(date -u -d '-1 day' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u +%Y-%m-%dT%H:%M:%SZ)",
 "summary":"채용 담당자라며 텔레그램으로 옮기자고 한 뒤 코딩 테스트 저장소를 받아 실행하라고 함. git clone https://bit.ly/3xyzAbc 후 npm install",
 "request_types":["JOB_OFFER","CODING_TEST","CHANNEL_MOVE","FILE_INSTALL","LINK_CLICK"],
 "attachments_received":true,
 "urls":["https://bit.ly/3xyzAbc","http://acme-c0rp.top/test.zip"],
 "snapshot":{"account_created_at":"$(date -u -d '-3 days' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u +%Y-%m-%dT%H:%M:%SZ)",
   "followers_count":3,"following_count":900,"post_count":0,
   "claimed_company":"Acme","claimed_title":"Vice President of Engineering",
   "sender_email_domain":"acme-c0rp.top","claimed_company_domain":"acme-corp.com"}}
EOF
}

wait_assessed() { # wait_assessed <report_id> → prints the assessment json
  local out
  for _ in $(seq 1 30); do
    # Read as an admin: the reporter (MEMBER) only gets rule codes and labels, while the checks
    # below also read explanations and evidence.
    out=$(api "$ADMIN" GET "/reports/$1")
    echo "$out" | grep -q '"assessment_status": *"DONE"' && { echo "$out"; return 0; }
    sleep 1
  done
  echo "$out"; return 1
}
# Mattermost keeps its posts between runs, so a fixed phrase ("persona-guard", "최종 판정") is
# already in the channel from an earlier run and a check on it passes without this run's alert.
# Every check therefore matches this run's case id, which is new each time.
channel_count() { alerts_in_channel | grep -c -- "$1" || true; }
wait_channel_has() { # wait_channel_has <pattern> <seconds>
  for _ in $(seq 1 "$2"); do
    [ "$(channel_count "$1")" -gt 0 ] && return 0
    sleep 1
  done
  return 1
}
case_of() { grep -o '"case": *{[^}]*"id": *"[0-9a-f-]\{36\}"' | head -1 | grep -o '[0-9a-f-]\{36\}' || true; }

# ---- 3. detection → alert ----------------------------------------------------------------------
say "시나리오 1: HIGH 위험 신고 → Mattermost(#persona-alerts) 알림"
RESP=$(api "$MEMBER" POST "/reports?wait_ms=10000" "$(ATTACK lure-account-01)")
REPORT_ID=$(echo "$RESP" | grep -o '"report_id": *"[0-9a-f-]\{36\}"' | head -1 | grep -o '[0-9a-f-]\{36\}')
[ -n "$REPORT_ID" ] || { echo "$RESP"; fail "신고 생성 실패"; }
DETAIL=$(wait_assessed "$REPORT_ID") || { echo "$DETAIL"; fail "평가가 끝나지 않음"; }
LEVEL=$(echo "$DETAIL" | grep -o '"level": *"[A-Z]*"' | head -1 | grep -o '[A-Z]\{3,8\}' | tail -1)
echo "평가 등급: ${LEVEL:-?}"
case "$LEVEL" in
  HIGH|CRITICAL) pass "탐지: $LEVEL" ;;
  *) echo "$DETAIL"; fail "HIGH 이상으로 탐지되지 않음 — 위 응답을 보고 ATTACK 페이로드를 조정" ;;
esac
CASE_ID=$(echo "$DETAIL" | case_of)
[ -n "$CASE_ID" ] || { echo "$DETAIL"; fail "응답에 case.id가 없음"; }
wait_channel_has "위험 신고 접수.*케이스 $CASE_ID" 30 || fail "30초 안에 #persona-alerts에 이번 케이스($CASE_ID) 알림이 오지 않음"
pass "#persona-alerts에 이번 케이스 알림 도착"
alerts_in_channel | grep -A7 -- "케이스 $CASE_ID" | head -8

say "전달 기록(outbox) 확인"
api "$ADMIN" GET "/alerts?limit=5" | grep -q '"status": *"DONE"' && pass "alert_deliveries = DONE" || fail "outbox가 DONE이 아님"

# ---- 3b. final verdict by 3-analyst quorum → second alert ---------------------------------------
say "시나리오 1b: 분석가 3명 쿼럼 투표(VERDICT_QUORUM=3, 같은 판정 2표로 확정, 1인 1표) → 확정 순간에만 최종 판정 알림"
# Ids 7777…/8888… belong to the chat bridge (scripts/onprem-mm-bridge.py); keep these distinct.
ANALYST1=$(jwt 33333333-3333-4333-8333-333333333333 ANALYST 604800)
ANALYST2=$(jwt 44444444-4444-4444-8444-444444444444 ANALYST 604800)
ANALYST3=$(jwt 55555555-5555-4555-8555-555555555555 ANALYST 604800)
ANALYST="$ANALYST1"
BEFORE=$(channel_count "최종 판정.*케이스 $CASE_ID")
# 1st analyst votes TRUE_POSITIVE (1/3). A vote is final: voting again is refused, not counted.
V1=$(api "$ANALYST1" POST "/cases/$CASE_ID/verdict" '{"verdict":"TRUE_POSITIVE","note":"테스트 메모 — 채널에 나오면 안 됨","signal_feedback":{"REQ_FILE_INSTALL":"CORRECT"}}')
echo "$V1" | grep -q '"status": *"IN_REVIEW"' || { echo "$V1"; fail "1b: 1/3 투표인데 케이스가 닫힘"; }
echo "$V1" | grep -q '"alert_queued": *false' || { echo "$V1"; fail "1b: 투표 중에 알림이 예약됨"; }
echo "$V1" | grep -q '"cast": *1' && echo "$V1" | grep -q '"remaining": *2' && echo "$V1" | grep -q '"my_verdict": *"TRUE_POSITIVE"' \
  || { echo "$V1"; fail "1b: 첫 투표의 투표 현황(1/3)이 맞지 않음"; }
echo "$V1" | grep -q '"tally": *null' || { echo "$V1"; fail "1b: 투표 중에 득표 현황(tally)이 노출됨"; }
V1B=$(api "$ANALYST1" POST "/cases/$CASE_ID/verdict" '{"verdict":"FALSE_POSITIVE"}')
echo "$V1B" | grep -q '"CONFLICT"' || { echo "$V1B"; fail "1b: 같은 분석가의 재투표가 거부되지 않음 (투표는 1인 1회)"; }
pass "분석가 1 투표 (현재 1/3, 내 판정: TRUE_POSITIVE, 득표 현황 비공개), 재투표는 거부(409)"
# 2nd analyst disagrees (1 TP : 1 FP -> 2/3, remaining 1): still open, no alert
V2=$(api "$ANALYST2" POST "/cases/$CASE_ID/verdict" '{"verdict":"FALSE_POSITIVE","signal_feedback":{"REQ_FILE_INSTALL":"CORRECT"}}')
echo "$V2" | grep -q '"status": *"IN_REVIEW"' && echo "$V2" | grep -q '"cast": *2' && echo "$V2" | grep -q '"remaining": *1' \
  || { echo "$V2"; fail "1b: 2/3 (1:1) 상태에서 아직 열려 있어야 함"; }
sleep 3
[ "$(channel_count "최종 판정.*케이스 $CASE_ID")" = "$BEFORE" ] && pass "투표 중(1/3, 2/3)에는 최종 판정 알림 없음" || fail "투표 중에 최종 판정 알림이 나감"
# Blind voting: analyst 3 sees that 2 voted, not how (no tally, no verdict in the timeline)
OPEN_VIEW=$(api "$ANALYST3" GET "/cases/$CASE_ID")
echo "$OPEN_VIEW" | grep -q '"tally": *null' && ! echo "$OPEN_VIEW" | grep -q 'TRUE_POSITIVE\|FALSE_POSITIVE' \
  || { echo "$OPEN_VIEW"; fail "1b: 투표 중인 케이스에서 다른 분석가의 판정이 보임"; }
pass "투표 중에는 다른 분석가의 판정이 보이지 않음 (투표 수만 공개)"
# 3rd analyst votes TRUE_POSITIVE -> quorum full with a 2:1 majority, case closes and queues 1 alert
V3=$(api "$ANALYST3" POST "/cases/$CASE_ID/verdict" '{"verdict":"TRUE_POSITIVE","signal_feedback":{"REQ_FILE_INSTALL":"CORRECT"}}')
echo "$V3" | grep -q '"status": *"CLOSED"' && echo "$V3" | grep -q '"verdict": *"TRUE_POSITIVE"' && echo "$V3" | grep -q '"verdict_basis": *"MAJORITY"' \
  || { echo "$V3"; fail "1b: 2:1 과반에서 CLOSED/TRUE_POSITIVE로 확정되지 않음"; }
wait_channel_has "최종 판정.*케이스 $CASE_ID" 30 || fail "30초 안에 #persona-alerts에 이번 케이스($CASE_ID)의 판정 알림이 오지 않음"
pass "분석가 3 투표로 2:1 과반 확정 → #persona-alerts에 최종 판정 알림 1건 도착"
alerts_in_channel | grep -q "테스트 메모" && fail "분석가 메모가 reasons 모드에서 채널에 노출됨"
pass "분석가 메모는 채널에 없음 (ALERT_DETAIL=full에서만 포함)"
# Option B: closed case refuses further verdicts (409 CONFLICT) and sends no duplicate alert
AFTER=$(channel_count "최종 판정.*케이스 $CASE_ID")
CLOSED_TRY=$(api "$ANALYST2" POST "/cases/$CASE_ID/verdict" '{"verdict":"FALSE_POSITIVE"}')
echo "$CLOSED_TRY" | grep -q '"CONFLICT"' || { echo "$CLOSED_TRY"; fail "1b: 이미 닫힌 케이스가 판정을 거부(CONFLICT)하지 않음"; }
sleep 4
[ "$(channel_count "최종 판정.*케이스 $CASE_ID")" = "$AFTER" ] && pass "이미 닫힌 케이스는 판정을 거부(409 CONFLICT)하고 알림도 다시 보내지 않음" || fail "닫힌 케이스에 중복 알림이 감"
api "$ADMIN" GET "/alerts?kind=VERDICT&limit=5" | grep -q '"kind": *"VERDICT"' && pass "GET /alerts?kind=VERDICT" || fail "kind 필터 실패"

# ---- 4. receiver outage → retry → delivery -----------------------------------------------------
say "시나리오 2: 수신기 장애 중 신고 → 복구 후 자동 전달"
# A NEW report (account lure-account-02, a different case), filed while Mattermost is down. Its
# "위험 신고 접수" alert lands after the verdict alert above; it is not a repeat of case $CASE_ID.
dc stop mattermost mm-ui >/dev/null
RESP=$(api "$MEMBER" POST "/reports?wait_ms=10000" "$(ATTACK lure-account-02)")
REPORT2=$(echo "$RESP" | grep -o '"report_id": *"[0-9a-f-]\{36\}"' | head -1 | grep -o '[0-9a-f-]\{36\}')
[ -n "$REPORT2" ] || { echo "$RESP"; fail "장애 중 신고 생성 실패"; }
DETAIL2=$(wait_assessed "$REPORT2") || fail "장애 중에도 평가는 끝나야 함"
CASE2=$(echo "$DETAIL2" | case_of)
[ -n "$CASE2" ] || { echo "$DETAIL2"; fail "장애 중 신고의 case.id가 없음"; }
sleep 8
api "$ADMIN" GET "/alerts?limit=5" | grep -q '"status": *"\(PENDING\|SENDING\)"' \
  && pass "수신기 다운 → 알림은 대기(재시도) 상태, 평가는 영향 없음" \
  || echo "(대기 상태를 보지 못함 — 응답 확인 필요)"
dc start mattermost mm-ui >/dev/null
for i in $(seq 1 90); do mmctl system version >/dev/null 2>&1 && break; sleep 2; done
# The alert for CASE2 cannot be in the channel yet (Mattermost was down when it was filed), so
# seeing it now proves the retry delivered it.
wait_channel_has "위험 신고 접수.*케이스 $CASE2" 60 && pass "복구 후 지연된 알림이 도착 (케이스 $CASE2)" \
  || fail "복구 후 60초 안에 이번 케이스($CASE2) 알림이 도착하지 않음"

# ---- 5. link domain age (RDAP relay) ------------------------------------------------------------
say "시나리오 3: 링크 도메인 등록일 (app → rdap-relay → 실제 등록 기관)"
# A recruiter whose own profile is unremarkable, so what decides is the links.
LINKS() { # LINKS <handle> <summary> <urls json array>
  cat <<EOF
{"platform":"LINKEDIN","handle":"$1","channel":"LINKEDIN",
 "first_contact_at":"$(date -u -d '-1 day' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u +%Y-%m-%dT%H:%M:%SZ)",
 "summary":"$2","request_types":["JOB_OFFER","LINK_CLICK"],"attachments_received":false,
 "urls":$3,
 "snapshot":{"account_created_at":"2019-03-01T00:00:00Z","followers_count":850,"following_count":400,
   "post_count":120,"claimed_company":"Acme","claimed_title":"Technical Recruiter"}}
EOF
}
file_links() { # file_links <handle> <summary> <urls> → prints the assessed report json
  local resp rid
  resp=$(api "$MEMBER" POST "/reports?wait_ms=15000" "$(LINKS "$1" "$2" "$3")")
  rid=$(echo "$resp" | grep -o '"report_id": *"[0-9a-f-]\{36\}"' | head -1 | grep -o '[0-9a-f-]\{36\}')
  [ -n "$rid" ] || { echo "$resp" >&2; fail "신고 생성 실패 ($1)"; }
  wait_assessed "$rid" || { echo "평가가 끝나지 않음 ($1)" >&2; return 1; }
}
level_of() { grep -o '"level": *"[A-Z]*"' | head -1 | grep -o '[A-Z]\{3,8\}' | tail -1; }
has_rule() { grep -q "\"rule\": *\"$1\""; }
# one line for the reader: level, score and every rule that fired, from the assessed report json
summ() {
  if command -v jq >/dev/null 2>&1; then
    jq -r '([..|objects|select(has("rule"))|.rule]|unique) as $r
      | "  평가 결과: 등급 \([..|.level?|strings]|first) · 점수 \([..|.score?|numbers]|first) · 발동한 규칙 \(if ($r|length)==0 then "없음" else ($r|join(", ")) end)"'
  else
    # Git Bash on Windows has no jq. This line is for the reader only, so a grep version will do.
    local j level score rules
    j=$(cat)
    level=$(printf '%s' "$j" | grep -o '"level": *"[A-Z]*"' | head -1 | grep -o '[A-Z]\{3,8\}' | tail -1 || true)
    score=$(printf '%s' "$j" | grep -o '"score": *[0-9.]*' | head -1 | grep -o '[0-9.]*$' || true)
    rules=$(printf '%s' "$j" | grep -o '"rule": *"[A-Z_]*"' | grep -o '[A-Z_]\{3,\}' | sort -u | paste -sd, - | sed 's/,/, /g' || true)
    printf '  평가 결과: 등급 %s · 점수 %s · 발동한 규칙 %s\n' "${level:-?}" "${score:-?}" "${rules:-없음}"
  fi
}
NX="pg-onprem-nx-$(date +%s)-$RANDOM.com" # a .com name nobody has registered

# 3a. genuine platforms, an old real site, a nonexistent real .com name
D=$(file_links trusted-recruiter-01 "LinkedIn 채용 공고, GitHub 과제, Zoom·Teams 면접 링크를 보냄" \
  "[\"https://www.linkedin.com/jobs/view/1234567890\",\"https://github.com/acme-hiring/take-home\",\"https://us05web.zoom.us/j/81234567890\",\"https://teams.microsoft.com/l/meetup-join/abc\",\"https://example.org/careers\",\"https://$NX/apply\"]") \
  || fail "3a 평가 실패"
L=$(echo "$D" | level_of)
echo "$D" | has_rule NET_LINK_DOMAIN_NEW && { echo "$D"; fail "3a: 신뢰 플랫폼·오래된 도메인에 신규 도메인 신호"; }
case "$L" in LOW|MEDIUM) pass "3a 신뢰 플랫폼 링크: $L, 신규 도메인 신호 없음" ;; *) echo "$D"; fail "3a 등급이 $L" ;; esac
C=$(echo "$D" | case_of)
REG=$(dbq "SELECT status || ' ' || COALESCE(to_char(registered_at,'YYYY-MM-DD'),'-') FROM domain_checks WHERE domain='example.org'")
echo "등록 기관 응답 example.org: ${REG:-없음}"
case "$REG" in REGISTERED\ 199*) pass "실제 등록 기관 조회: example.org 등록일 ${REG#REGISTERED }" ;;
  *) echo "relay 로그:"; dc logs --tail 20 rdap-relay; fail "example.org 등록일을 실제 등록 기관에서 받지 못함 ($REG)" ;; esac
REG=$(dbq "SELECT status FROM domain_checks WHERE domain='$NX'")
[ "$REG" = NOT_FOUND ] && pass "실제 등록 기관 조회: 존재하지 않는 $NX → NOT_FOUND" \
  || fail "$NX 의 등록 기관 응답이 NOT_FOUND가 아님 (${REG:-없음})"
ASKED=$(dbq "SELECT string_agg(domain, ',') FROM domain_checks WHERE domain IN ('github.com','zoom.us','linkedin.com','microsoft.com')")
[ -z "$ASKED" ] && pass "신뢰 플랫폼(github.com, zoom.us, linkedin.com, microsoft.com)은 조회하지 않음" \
  || fail "신뢰 플랫폼을 등록 기관에 조회함: $ASKED"

# 3b. a look-alike meeting link on a 5-day-old domain (fixture on the reserved .test TLD)
D=$(file_links fake-meeting-01 "커피챗 후 Zoom 업데이트가 필요하다며 회의 링크를 보냄" \
  '["https://zoom-us-join.test/j/88123456"]') || fail "3b 평가 실패"
L=$(echo "$D" | level_of)
echo "$D" | has_rule NET_LINK_DOMAIN_NEW || { echo "$D"; fail "3b: 신규 도메인 신호 없음"; }
echo "$D" | has_rule NET_MEETING_LOOKALIKE || { echo "$D"; fail "3b: 회의 사칭 신호 없음"; }
case "$L" in HIGH|CRITICAL) pass "3b 가짜 회의 링크(등록 5일): $L" ;; *) echo "$D"; fail "3b 등급이 $L (HIGH 이상이어야 함)" ;; esac
CASE3=$(echo "$D" | case_of)
[ -n "$CASE3" ] || { echo "$D"; fail "3b 응답에 case.id가 없음"; }
wait_channel_has "위험 신고 접수.*케이스 $CASE3" 30 || fail "30초 안에 3b 알림($CASE3)이 오지 않음"
alerts_in_channel | grep -A8 -- "케이스 $CASE3" | grep -q "등록된 지 얼마 안 된 도메인으로 연결되는 링크" \
  && pass "#persona-alerts에 3b 알림 도착, 신호 목록에 '신규 도메인 링크' 포함 (케이스 $CASE3)" \
  || { alerts_in_channel | grep -A8 -- "케이스 $CASE3"; fail "3b 알림에 신규 도메인 링크 신호가 없음"; }

# 3c. a new domain and nothing else: noted, but no alert (genuine new sites exist)
D=$(file_links new-site-only-01 "채용 페이지 링크를 보냄" '["https://hr-portal-acme.test/start"]') || fail "3c 평가 실패"
L=$(echo "$D" | level_of)
echo "$D" | has_rule NET_LINK_DOMAIN_NEW || { echo "$D"; fail "3c: 신규 도메인 신호 없음"; }
[ "$L" = LOW ] && pass "3c 신규 도메인 단독(등록 3일): LOW — 신호는 남고 알림은 없음" || { echo "$D"; fail "3c 등급이 $L"; }
for c in "$C" "$(echo "$D" | case_of)"; do
  [ -z "$c" ] && continue
  sleep 3
  [ "$(channel_count "케이스 $c")" = 0 ] || fail "알림이 가면 안 되는 케이스($c)에 알림이 감"
done
pass "3a·3c는 알림 없음"
# 3d. genuine, long-registered domains, looked up at the real registries. To see a real answer go
#     all the way to an alert, the rule is loosened for a moment (age limit 100 years, weight 60:
#     HIGH on its own), then restored, and the same links are filed again: no alert.
GENUINE='["https://www.wikipedia.org/","https://www.python.org/jobs/","https://stackoverflow.com/jobs","https://www.kisa.or.kr/"]'
say "시나리오 3d: 실제 정상 도메인 — 임시로 알림 켜기 → 확인 → 원래 설정으로 복구 → 알림 없음"
api "$ADMIN" PUT /rules/NET_LINK_DOMAIN_NEW \
  '{"weight":60,"params":{"max_age_days":36500}}' | grep -q '"code"' \
  || fail "규칙 임시 변경 실패"
echo "임시 설정: NET_LINK_DOMAIN_NEW 기준 36500일(100년), 가중치 60 — 오래된 정상 도메인도 HIGH가 됨"
D=$(file_links genuine-sites-01 "위키백과, 파이썬, 스택오버플로, KISA 링크를 보냄 (정상 사이트)" "$GENUINE") \
  || fail "3d 평가 실패"
echo "실제 등록 기관이 답한 등록일:"
for d in wikipedia.org python.org stackoverflow.com kisa.or.kr; do
  printf '  %-18s %s\n' "$d" "$(dbq "SELECT status || '  등록일 ' || COALESCE(to_char(registered_at,'YYYY-MM-DD'),'(공개 안 함)') FROM domain_checks WHERE domain='$d'")"
done
echo "$D" | has_rule NET_LINK_DOMAIN_NEW || { echo "$D"; fail "3d(임시 설정): 정상 도메인에 신호가 없음 — 등록일을 받지 못함"; }
L=$(echo "$D" | level_of)
case "$L" in HIGH|CRITICAL) ;; *) echo "$D"; fail "3d(임시 설정) 등급이 $L" ;; esac
CASE4=$(echo "$D" | case_of)
[ -n "$CASE4" ] || { echo "$D"; fail "3d 응답에 case.id가 없음"; }
wait_channel_has "위험 신고 접수.*케이스 $CASE4" 30 || fail "30초 안에 3d 알림($CASE4)이 오지 않음"
pass "3d(임시 설정): 실제 정상 도메인으로 알림 도착 — $L (케이스 $CASE4)"
echo "$D" | grep -o '"explanation": *"링크 도메인[^"]*"' | head -1 | sed 's/^/  근거: /' || true

restore_link_rule
api "$ADMIN" GET /rules | grep -o '"code": *"NET_LINK_DOMAIN_NEW"[^}]*' | grep -q '"max_age_days": *30$' \
  || fail "규칙이 원래 설정(30일)으로 복구되지 않음"
pass "규칙 원래 설정으로 복구: 기준 30일, 가중치 20"
D=$(file_links genuine-sites-02 "위키백과, 파이썬, 스택오버플로, KISA 링크를 보냄 (정상 사이트)" "$GENUINE") \
  || fail "3d 복구 후 평가 실패"
L=$(echo "$D" | level_of)
echo "$D" | has_rule NET_LINK_DOMAIN_NEW && { echo "$D"; fail "3d(복구 후): 정상 도메인에 신규 도메인 신호"; }
C5=$(echo "$D" | case_of)
if [ -n "$C5" ]; then sleep 5; [ "$(channel_count "케이스 $C5")" = 0 ] || fail "3d(복구 후): 정상 도메인에 알림이 감"; fi
pass "3d(복구 후): 같은 정상 도메인 → $L, 신호 없음, 알림 없음"
echo "$D" | summ
# 3e. genuine services that are young (a few years): the shipped rule (30 days) must stay quiet on
#     them, and the real registration dates show how much margin there is. A genuine site that is
#     really under 30 days old WOULD be noted (a known false positive, which is why the rule is LOW
#     alone) - none can be produced on demand, so this shows the margin instead.
say "시나리오 3e: 비교적 최근에 생긴 실제 정상 서비스 — 원래 설정(30일)에서 신호가 없는지, 여유가 얼마인지"
YOUNG='["https://bsky.app/","https://lovable.dev/","https://linear.app/careers"]'
D=$(file_links genuine-young-01 "비교적 최근에 생긴 실제 서비스 링크를 보냄 (정상 사이트)" "$YOUNG") \
  || fail "3e 평가 실패"
KNOWN=0; TOOYOUNG=0
echo "실제 등록 기관이 답한 등록일과 기준(30일)까지의 여유:"
for d in bsky.app lovable.dev linear.app; do
  row=$(dbq "SELECT status || '|' || COALESCE(to_char(registered_at,'YYYY-MM-DD'),'-') || '|' || COALESCE(floor(extract(epoch FROM (now()-registered_at))/86400)::int::text,'-') FROM domain_checks WHERE domain='$d'")
  st=${row%%|*}; rest=${row#*|}; dt=${rest%%|*}; age=${rest##*|}
  if [ "$st" = "REGISTERED" ] && [ "$age" != "-" ]; then
    KNOWN=$((KNOWN+1)); [ "$age" -lt 30 ] && TOOYOUNG=$((TOOYOUNG+1))
    printf '  %-14s 등록일 %s (%s일 전) — 기준까지 여유 %s일\n' "$d" "$dt" "$age" "$((age-30))"
  else
    printf '  %-14s 등록 기관이 날짜를 주지 않음 (%s) — 이 도메인은 판단에 쓰이지 않음\n' "$d" "${st:-조회 기록 없음}"
  fi
done
echo "$D" | summ
[ "$KNOWN" -ge 2 ] || { echo "$D"; fail "3e: 등록일을 받은 도메인이 $KNOWN개뿐이라 검증할 수 없음"; }
if [ "$TOOYOUNG" -eq 0 ]; then
  echo "$D" | has_rule NET_LINK_DOMAIN_NEW && { echo "$D"; fail "3e: 30일이 넘은 정상 서비스에 신규 도메인 신호"; }
  pass "3e: 등록일을 받은 정상 서비스 ${KNOWN}곳 모두 30일을 넘어 신호 없음"
else
  echo "$D" | has_rule NET_LINK_DOMAIN_NEW || { echo "$D"; fail "3e: 30일 미만 도메인인데 신호가 없음"; }
  pass "3e: 30일 미만 정상 도메인이 있어 신호가 나옴 (알려진 오탐 유형, 단독으로는 LOW)"
fi
echo "relay 로그 (이번 실행):"; dc logs --no-log-prefix --tail 16 rdap-relay | sed 's/^/  /'

# ---- 6. analyst screen: judge in /analyst's own API path → verdict alert in both channels -------------
say "시나리오 4: 분석가 화면(/analyst)에서 판정 → Mattermost·Slack에 최종 판정 알림"
# analyst-ui is a separate forwarder container (not started by `up -d db app` above): start it, and
# check the way a browser on this machine reaches the screen.
dc up -d analyst-ui >/dev/null
# The shell discards the page, not curl: with MSYS_NO_PATHCONV=1 (top of this file) Git Bash hands
# a Windows curl.exe the literal path /dev/null, which it cannot write ("curl: (23)").
for _ in $(seq 1 20); do curl -fsS -m 3 http://127.0.0.1:18080/analyst >/dev/null 2>&1 && break; sleep 1; done
curl -fsS -m 5 http://127.0.0.1:18080/analyst >/dev/null || { dc ps analyst-ui; dc logs --tail 20 analyst-ui; fail "4: 이 PC에서 http://localhost:18080/analyst 에 접속할 수 없음"; }
pass "4: 이 PC의 http://localhost:18080/analyst 로 화면에 접속됨"
PAGE=$(dc exec -T app curl -sSi -m 10 http://127.0.0.1:8080/analyst | tr -d '\r')
echo "$PAGE" | head -1 | grep -q " 200" || { echo "$PAGE" | head -5; fail "4: /analyst 화면이 열리지 않음"; }
echo "$PAGE" | grep -qi "^content-security-policy: default-src 'none'" || fail "4: 화면에 엄격한 CSP 헤더가 없음"
echo "$PAGE" | grep -qi "unsafe-inline" && fail "4: CSP에 unsafe-inline이 있음"
dc exec -T app curl -sS -m 10 http://127.0.0.1:8080/analyst/app.js | grep -q "투표 현황" || fail "4: 화면 스크립트에 투표 현황 표시가 없음"
pass "4: /analyst 화면 제공 (투표 현황 표시 포함, CSP: 인라인 스크립트·외부 요청 금지)"
dc exec -T app curl -sS -m 10 -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/api/v1/cases | grep -q 401 \
  || fail "4: 토큰 없이 케이스 목록이 열림"
api "$MEMBER" GET /cases | grep -q '"error"\|forbidden\|Forbidden' || fail "4: 일반 구성원이 케이스 목록을 볼 수 있음"
pass "4: 데이터는 API의 토큰·권한 검사 뒤에만 있음 (토큰 없음 401, 구성원 거부)"

RESP=$(api "$MEMBER" POST "/reports?wait_ms=10000" "$(ATTACK lure-account-04)")
REPORT5=$(echo "$RESP" | grep -o '"report_id": *"[0-9a-f-]\{36\}"' | head -1 | grep -o '[0-9a-f-]\{36\}')
[ -n "$REPORT5" ] || { echo "$RESP"; fail "4: 신고 생성 실패"; }
DETAIL5=$(wait_assessed "$REPORT5") || fail "4: 평가가 끝나지 않음"
CASE5=$(echo "$DETAIL5" | case_of)
[ -n "$CASE5" ] || { echo "$DETAIL5"; fail "4: case.id가 없음"; }
wait_channel_has "위험 신고 접수.*케이스 $CASE5" 30 || fail "4: 접수 알림($CASE5)이 오지 않음"
# What the screen does when the analyst opens the queue and the case:
api "$ANALYST1" GET "/cases" | grep -q "$CASE5" || fail "4: 분석가 대기 목록에 이번 케이스가 없음"
api "$ANALYST1" GET "/reports/$REPORT5" | grep -q '"signals"' || fail "4: 케이스 상세(신호)를 볼 수 없음"
pass "4: 분석가 대기 목록과 케이스 상세(신호·근거)에 이번 케이스가 보임 ($CASE5)"
# The reporter sees the rules that fired (codes and fixed labels), never explanations or evidence:
# those quote threat intel (a look-alike's evidence names the IOC domain it resembles).
OWN=$(api "$MEMBER" GET "/reports/$REPORT5")
echo "$OWN" | grep -q '"rule"' && ! echo "$OWN" | grep -q '"evidence"\|"explanation"' \
  || { echo "$OWN"; fail "4: 신고자에게 신호 근거(evidence)·설명문이 보이거나 규칙 목록이 없음"; }
pass "4: 신고자에게는 발동 규칙과 고정 문구만 보이고 근거·설명문은 보이지 않음"
# 3-way split on the non-alerted LOW case $C -> UNDETERMINED (NO_MAJORITY), then admin reopens it:
if [ -n "${C:-}" ]; then
  api "$ANALYST1" POST "/cases/$C/verdict" '{"verdict":"TRUE_POSITIVE"}' | grep -q '"status": *"IN_REVIEW"' || fail "4: 3방향 불일치 1표 실패"
  api "$ANALYST2" POST "/cases/$C/verdict" '{"verdict":"FALSE_POSITIVE"}' | grep -q '"status": *"IN_REVIEW"' || fail "4: 3방향 불일치 2표 실패"
  SPLIT=$(api "$ANALYST3" POST "/cases/$C/verdict" '{"verdict":"UNDETERMINED"}')
  echo "$SPLIT" | grep -q '"verdict": *"UNDETERMINED"' && echo "$SPLIT" | grep -q '"verdict_basis": *"NO_MAJORITY"' \
    || { echo "$SPLIT"; fail "4: 3방향 불일치가 UNDETERMINED(NO_MAJORITY)로 확정되지 않음"; }
  api "$ANALYST1" PATCH "/cases/$C" '{"status":"IN_REVIEW","reason":"온프렘 테스트: 재검토"}' | grep -q '"FORBIDDEN"' || fail "4: 일반 분석가가 닫힌 케이스를 다시 열 수 있음"
  api "$ADMIN" PATCH "/cases/$C" '{"status":"IN_REVIEW"}' | grep -q '"BAD_REQUEST"' || fail "4: 사유 없이 닫힌 케이스를 다시 열 수 있음"
  api "$ADMIN" PATCH "/cases/$C" '{"status":"IN_REVIEW","reason":"온프렘 테스트: 3방향 불일치 재검토"}' | grep -q '"status": *"IN_REVIEW"' || fail "4: 관리자가 사유를 적어도 닫힌 케이스를 다시 열지 못함"
  api "$ANALYST1" GET "/cases/$C" | grep -q '"round": *2' || fail "4: 다시 연 케이스의 투표 라운드가 2로 증가하지 않음"
  pass "4: 3방향 불일치 → UNDETERMINED(NO_MAJORITY) 확정, 사유 없는 재오픈 거부, 관리자 재검토 오픈 시 라운드 2로 초기화 확인"
fi
# 2 analysts agree on FALSE_POSITIVE for $CASE5: a majority of 3, so the 2nd vote closes the case.
OUT1=$(api "$ANALYST1" POST "/cases/$CASE5/verdict" '{"verdict":"FALSE_POSITIVE","note":"화면 테스트 메모 — 채널에 나오면 안 됨","signal_feedback":{"REQ_FILE_INSTALL":"WRONG"}}')
echo "$OUT1" | grep -q '"status": *"IN_REVIEW"' && echo "$OUT1" | grep -q '"alert_queued": *false' \
  || { echo "$OUT1"; fail "4: 1/3 투표인데 이미 닫히거나 알림이 예약됨"; }
OUT2=$(api "$ANALYST2" POST "/cases/$CASE5/verdict" '{"verdict":"FALSE_POSITIVE","signal_feedback":{"REQ_FILE_INSTALL":"WRONG"}}')
echo "$OUT2" | grep -q '"status": *"CLOSED"' && echo "$OUT2" | grep -q '"alert_queued": *true' \
  || { echo "$OUT2"; fail "4: 2/3 과반 도달 후 판정 응답이 알림 대기열 등록을 알리지 않음"; }
wait_channel_has "최종 판정.*케이스 $CASE5" 30 || fail "4: 30초 안에 최종 판정 알림($CASE5)이 오지 않음"
alerts_in_channel | grep -q "화면 테스트 메모" && fail "4: 분석가 메모가 채널에 노출됨"
pass "4: 분석가 2명 과반 합의 후 #persona-alerts에 최종 판정 알림 도착 (오탐, 케이스 $CASE5)"
OUT3=$(api "$ANALYST3" POST "/cases/$CASE5/verdict" '{"verdict":"FALSE_POSITIVE"}')
echo "$OUT3" | grep -q '"CONFLICT"' || { echo "$OUT3"; fail "4: 닫힌 케이스가 추가 투표를 거부하지 않음"; }
pass "4: 확정되어 닫힌 케이스는 추가 판정을 거부(409 CONFLICT)하고 알림도 다시 가지 않음"
# The measurements the votes above produce (reopen rate, agreement, rounds without a majority)
api "$ANALYST1" GET "/stats/labels" | grep -q '"mean_pairwise_agreement"' || fail "4: /stats/labels에 쿼럼 측정값(quorum)이 없음"
pass "4: /stats/labels에 재오픈 비율·분석가 일치도·과반 없음 비율이 집계됨"
# Tokens for trying the screen by hand (7 days, git-ignored file; the secret never goes to the log).
# Expired? scripts/onprem-token.sh issues new ones without running the scenario again.
(
  umask 077
  printf '%s\n' "$ANALYST1" > .analyst-token
  {
    printf '# VERDICT_QUORUM=3 (같은 판정 2표로 확정, 1인 1표). 시크릿 창마다 다른 분석가 토큰으로 로그인해 투표 현황(현재 1/3)을 확인하세요.\n'
    printf 'ANALYST1=%s\n' "$ANALYST1"
    printf 'ANALYST2=%s\n' "$ANALYST2"
    printf 'ANALYST3=%s\n' "$ANALYST3"
    printf 'ADMIN=%s\n' "$ADMIN"
  } > .analyst-tokens
)

say "채팅 → 탐지 브리지 시작"
# Recreate it: a bridge left running from an earlier run kept polling while scenario 2 stopped
# Mattermost, and its "poll failed" lines from that outage would be shown here as if new.
dc up -d --force-recreate bridge >/dev/null
BRIDGE_OK=
for _ in $(seq 1 30); do
  LOGS=$(dc logs --no-log-prefix bridge 2>/dev/null || true)
  if echo "$LOGS" | grep -q "bridge up"; then
    sleep 4  # a few poll cycles
    LOGS=$(dc logs --no-log-prefix bridge 2>/dev/null || true)
    echo "$LOGS" | grep -q "poll failed" || BRIDGE_OK=1
    break
  fi
  sleep 1
done
echo "$LOGS" | tail -3
[ -n "$BRIDGE_OK" ] && pass "브리지가 Mattermost를 정상 폴링 중" || fail "브리지 시작 후에도 폴링 실패 (위 로그 확인)"

say "이번 실행에서 #persona-alerts(와 Slack)에 와야 하는 알림 — 순서대로 7건"
echo "  1) 위험 신고 접수   케이스 $CASE_ID  (시나리오 1, lure-account-01)"
echo "  2) 최종 판정        케이스 $CASE_ID  (시나리오 1b, 같은 케이스)"
echo "  3) 위험 신고 접수   케이스 $CASE2  (시나리오 2, lure-account-02 — 장애 중 접수된 별도 신고)"
echo "  4) 위험 신고 접수   케이스 $CASE3  (시나리오 3b, fake-meeting-01 — 등록 5일 된 가짜 Zoom 링크)"
echo "  5) 위험 신고 접수   케이스 $CASE4  (시나리오 3d, genuine-sites-01 — 임시 설정에서 실제 정상 도메인)"
echo "  6) 위험 신고 접수   케이스 $CASE5  (시나리오 4, lure-account-04)"
echo "  7) 최종 판정        케이스 $CASE5  (시나리오 4, 분석가 화면 경로로 오탐 판정, 같은 케이스)"
echo "  3)은 1)의 반복이 아니라 다른 케이스입니다. 같은 케이스 id가 두 번 보이면 중복입니다."
echo "  시나리오 3a(신뢰 플랫폼 링크), 3c(신규 도메인 단독), 3d 복구 후(genuine-sites-02)는 알림이 오지 않는 것이 정상입니다."
for pat in "위험 신고 접수.*케이스 $CASE_ID" "최종 판정.*케이스 $CASE_ID" "위험 신고 접수.*케이스 $CASE2" "위험 신고 접수.*케이스 $CASE3" "위험 신고 접수.*케이스 $CASE4" "위험 신고 접수.*케이스 $CASE5" "최종 판정.*케이스 $CASE5"; do
  n=$(channel_count "$pat")
  [ "$n" = 1 ] || fail "Mattermost에 '$pat' 알림이 ${n}건 (1건이어야 함)"
done
pass "Mattermost: 일곱 알림이 각각 정확히 1건 (Slack은 같은 내용이 오는지 눈으로 확인)"

say "완료 — 직접 확인하는 방법"
cat <<EOM
1) 브라우저 http://localhost:8065  (팀 onprem)
   - admin / recruiter 모두 비밀번호는 .env.onprem의 MM_ADMIN_PASSWORD
   - 알림은 admin으로 로그인해 왼쪽 CHANNELS의 persona-alerts 에서 확인
     (안 보이면 + → Browse channels). 위 시나리오의 알림이 이미 쌓여 있음
2) 시크릿 창에서 recruiter로 로그인해 Town Square에 대화를 입력 (몇 줄 나눠서):
     안녕하세요, 프로필을 보고 연락드렸습니다. 좋은 기회가 있어 채용 제안드립니다.
     자세한 이야기는 텔레그램으로 옮겨서 하시죠.
     코딩 테스트 과제입니다. git clone https://github.com/acme/task 후 npm install 하고 실행해 주세요.
   마지막 입력 후 약 6초 뒤 브리지가 신고로 접수하고, persona-alerts(와 Slack)에 알림이 옵니다.
3) 분석가 화면에서 직접 판정 → 최종 판정 알림 (Mattermost·Slack):
   - 브라우저 http://localhost:18080/analyst
   - 분석가 토큰: 이 폴더의 .analyst-token 파일 내용을 붙여넣고 [연결] (7일 유효, git 제외 파일. 만료되면 scripts/onprem-token.sh)
   - 왼쪽 목록에서 케이스 선택 → 신호 확인 → 판정(정탐/오탐/판단 불가) 고르고 [판정 저장]을 두 번 누르면
     저장되고, 알림 대상 케이스면 곧 #persona-alerts와 Slack에 "최종 판정" 알림이 옵니다.
   (시나리오 1b·4는 같은 API를 자동으로 호출해 이를 검증합니다.)
   브리지 로그: docker compose --env-file .env.onprem -f docker-compose.onprem-test.yml --profile bridge logs -f bridge
EOM
