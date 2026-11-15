#!/usr/bin/env bash
# Re-issues the hand-test tokens of scripts/onprem-test.sh without running the whole scenario.
#
#   scripts/onprem-token.sh            # analysts valid 7 days, admin 1 hour
#   scripts/onprem-token.sh 24         # analysts valid 24 hours, admin 1 hour
#   ADMIN_HOURS=4 scripts/onprem-token.sh   # admin valid 4 hours (at most 24)
#
# The admin token is short-lived on purpose: it can reopen cases, change rule weights and read
# the audit log, and the token file sits on disk. Re-run this script when it expires.
#
# It signs with the JWT_SECRET already stored in the git-ignored .env.onprem (the running stack
# keeps verifying with it), so existing tokens are replaced by fresh ones for the same users.
# Writes .analyst-token (analyst 1) and .analyst-tokens (analysts 1-3 and the admin); the secret
# and the tokens are never printed.
set -euo pipefail
cd "$(dirname "$0")/.."

ENV_FILE=.env.onprem
[ -f "$ENV_FILE" ] || { echo "$ENV_FILE 가 없습니다. 먼저 scripts/onprem-test.sh 를 한 번 실행하세요." >&2; exit 1; }
JWT_SECRET=$(sed -n 's/^JWT_SECRET=//p' "$ENV_FILE" | head -1)
[ -n "$JWT_SECRET" ] || { echo "$ENV_FILE 에 JWT_SECRET 이 없습니다." >&2; exit 1; }

HOURS="${1:-168}"
case "$HOURS" in '' | *[!0-9]*) echo "사용법: $0 [유효 시간(시간 단위, 기본 168=7일)]" >&2; exit 1 ;; esac
TTL=$((HOURS * 3600))
ADMIN_HOURS="${ADMIN_HOURS:-1}"
case "$ADMIN_HOURS" in '' | *[!0-9]*) echo "ADMIN_HOURS 는 1~24 사이의 숫자여야 합니다." >&2; exit 1 ;; esac
[ "$ADMIN_HOURS" -ge 1 ] && [ "$ADMIN_HOURS" -le 24 ] || { echo "ADMIN_HOURS 는 1~24 사이의 숫자여야 합니다." >&2; exit 1; }

b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
jwt() { # jwt <uuid> <role> [ttl seconds]
  local h p s
  h=$(printf '{"alg":"HS256","typ":"JWT"}' | b64url)
  p=$(printf '{"sub":"%s","role":"%s","exp":%s,"email":"%s@onprem.test","name":"%s"}' "$1" "$2" "$(($(date +%s) + ${3:-$TTL}))" "$2" "$2" | b64url)
  s=$(printf '%s.%s' "$h" "$p" | openssl dgst -binary -sha256 -hmac "$JWT_SECRET" | b64url)
  printf '%s.%s.%s' "$h" "$p" "$s"
}

# Same user ids as scripts/onprem-test.sh, so the votes of earlier runs still belong to them.
ANALYST1=$(jwt 33333333-3333-4333-8333-333333333333 ANALYST)
ANALYST2=$(jwt 44444444-4444-4444-8444-444444444444 ANALYST)
ANALYST3=$(jwt 55555555-5555-4555-8555-555555555555 ANALYST)
ADMIN=$(jwt 22222222-2222-4222-8222-222222222222 ADMIN $((ADMIN_HOURS * 3600)))
(
  umask 077
  printf '%s\n' "$ANALYST1" > .analyst-token
  {
    printf '# VERDICT_QUORUM=3 (같은 판정 2표로 확정, 1인 1표). 시크릿 창마다 다른 분석가 토큰으로 로그인하세요. 분석가 %s시간, 관리자 %s시간 유효.\n' "$HOURS" "$ADMIN_HOURS"
    printf 'ANALYST1=%s\n' "$ANALYST1"
    printf 'ANALYST2=%s\n' "$ANALYST2"
    printf 'ANALYST3=%s\n' "$ANALYST3"
    printf 'ADMIN=%s\n' "$ADMIN"
  } > .analyst-tokens
)
echo "새 토큰을 발급했습니다 (분석가 ${HOURS}시간, 관리자 ${ADMIN_HOURS}시간 유효): .analyst-token, .analyst-tokens"
