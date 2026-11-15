"""Mattermost chat -> persona-guard report bridge (TEST HARNESS for docker-compose.onprem-test.yml).

persona-guard does not read chats; reporters (a browser extension, an analyst) file reports. To let
you *chat* in Mattermost and watch the detection and the alerts, this bridge plays the reporter:

  1. polls one channel (MM_CHANNEL, default town-square) of the in-network Mattermost,
  2. groups each sender's messages into a conversation; after QUIET_SECS without a new message it
  3. files one report for it (POST /reports), attaches the messages as INBOUND text
     (POST /reports/:id/messages), and re-evaluates it (POST /reports/:id/reassess), so the
     sequence rule (rapport -> move to another messenger -> run a file/link) sees the whole chat.

The request types are read from keywords (Korean and English) and the account age from the
Mattermost user's creation time. It is a crude stand-in for a real reporter, good enough to try
the pipeline: chat -> detection -> alert (Mattermost / Slack) -> verdict alert. Never use it as a
detector. Message text is not logged. No dependencies beyond the standard library.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

MM_URL = os.environ.get("MM_URL", "http://mattermost:8065").rstrip("/")
MM_USER = os.environ.get("MM_USER", "admin")
MM_PASSWORD = os.environ["MM_PASSWORD"]
MM_TEAM = os.environ.get("MM_TEAM", "onprem")
MM_CHANNEL = os.environ.get("MM_CHANNEL", "town-square")
PG_URL = os.environ.get("PG_URL", "http://app:8080/api/v1").rstrip("/")
JWT_SECRET = os.environ["JWT_SECRET"].encode()
QUIET_SECS = float(os.environ.get("QUIET_SECS", "6"))
POLL_SECS = float(os.environ.get("POLL_SECS", "2"))

# Request types read from the text. Matched on lowercase text.
KEYWORDS = {
    "JOB_OFFER": ["채용", "리크루터", "이직", "포지션", "스카우트", "recruiter", "job offer", "hiring", "opportunity"],
    "CODING_TEST": ["코딩 테스트", "코딩테스트", "과제", "coding test", "take-home", "git clone", "github.com"],
    "FILE_INSTALL": ["npm install", "pip install", "설치", "실행해", "실행하", "다운로드", "install", ".exe", ".zip", ".msi", "압축"],
    "CHANNEL_MOVE": ["텔레그램", "telegram", "whatsapp", "왓츠앱", "디스코드", "discord", "카카오톡", "위챗", "wechat", "메신저"],
    "INVESTMENT": ["투자", "코인", "수익", "investment", "crypto"],
    # Call context: what was asked on a call matters, not how real the face looked.
    "REMOTE_CONTROL": ["원격 제어", "원격제어", "원격 지원", "anydesk", "teamviewer", "rustdesk",
                       "remote control", "remote desktop", "quick assist"],
    "SCREEN_SHARE": ["화면 공유", "화면공유", "share your screen", "screen share", "screen sharing"],
    "DURING_CALL": ["통화 중", "통화중", "화상", "줌 ", "zoom", "google meet", "on the call",
                    "during the call", "during the interview", "in the meeting"],
    "UNSCHEDULED_CALL": ["지금 바로 통화", "지금 통화", "급하게 통화", "call me now", "jump on a call",
                         "quick call now", "urgent call"],
}
URL_RE = re.compile(r"https?://[^\s<>\")]+")


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


BRIDGE_REPORTER = "77777777-7777-4777-8777-777777777777"
BRIDGE_REASSESSOR = "88888888-8888-4888-8888-888888888888"


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def jwt(sub, role):
    h = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    p = b64(json.dumps({"sub": sub, "role": role, "exp": int(time.time()) + 3600,
                        "email": f"{role.lower()}@bridge.test", "name": f"mm-bridge-{role.lower()}"}).encode())
    return f"{h}.{p}." + b64(hmac.new(JWT_SECRET, f"{h}.{p}".encode(), hashlib.sha256).digest())


def http(method, url, body=None, headers=None, timeout=15, max_body=10 << 20):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read(max_body + 1)
            if len(raw) > max_body:
                raise RuntimeError(f"response from {url} exceeded limit")
            return r.status, (json.loads(raw) if raw else None), r.headers
    except urllib.error.HTTPError as e:
        raw = e.read(max_body)
        try:
            return e.code, json.loads(raw), e.headers
        except Exception:
            return e.code, None, e.headers


class Mattermost:
    def __init__(self):
        self.token = None
        self.channel_id = None
        self.users = {}

    def login(self):
        st, _, h = http("POST", f"{MM_URL}/api/v4/users/login", {"login_id": MM_USER, "password": MM_PASSWORD})
        if st != 200:
            raise RuntimeError(f"mattermost login failed ({st})")
        self.token = h["Token"]

    def get(self, path):
        for attempt in (0, 1):
            if not self.token:
                self.login()
            st, body, _ = http("GET", f"{MM_URL}/api/v4{path}", headers={"Authorization": f"Bearer {self.token}"})
            if st == 401 and attempt == 0:
                self.token = None
                continue
            if st != 200:
                raise RuntimeError(f"GET {path} -> {st}")
            return body

    def channel(self):
        if not self.channel_id:
            self.channel_id = self.get(f"/teams/name/{MM_TEAM}/channels/name/{MM_CHANNEL}")["id"]
        return self.channel_id

    def user(self, user_id):
        if user_id not in self.users:
            u = self.get(f"/users/{user_id}")
            self.users[user_id] = {"username": u["username"], "create_at": u.get("create_at", 0)}
        return self.users[user_id]


def iso(ms):
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def request_types(text):
    low = text.lower()
    found = [t for t, words in KEYWORDS.items() if any(w in low for w in words)]
    if URL_RE.search(text):
        found.append("LINK_CLICK")
    return found


def file_report(handle, create_at, messages):
    """messages: [(text, sent_ms, has_file)]. Returns (report_id, case_id?)."""
    text = "\n".join(m[0] for m in messages)
    # The bridge's own users, distinct from everyone in scripts/onprem-test.sh / onprem-token.sh
    # (MEMBER 1111…, ADMIN 2222…, ANALYST1-3 3333…/4444…/5555…). Sharing an analyst's id made that
    # analyst the reporter of every chat report, so they could not vote on any of them, and the
    # user's stored role flipped between MEMBER and ANALYST with each token.
    member = {"Authorization": f"Bearer {jwt(BRIDGE_REPORTER, 'MEMBER')}"}
    analyst = {"Authorization": f"Bearer {jwt(BRIDGE_REASSESSOR, 'ANALYST')}"}
    report = {
        "platform": "OTHER", "handle": handle[:300], "channel": "OTHER",
        "first_contact_at": iso(messages[0][1]),
        "summary": "Mattermost 채팅 대화 (브리지가 자동 접수)",
        "request_types": request_types(text),
        "attachments_received": any(m[2] for m in messages),
        "urls": [u[:2048] for u in URL_RE.findall(text)[:20]],
        "snapshot": {"account_created_at": iso(create_at) if create_at else None},
    }
    st, body, _ = http("POST", f"{PG_URL}/reports", report, member)
    if st not in (200, 201):
        raise RuntimeError(f"POST /reports -> {st}")
    rid = body["report_id"]
    for t, ms, _ in messages:
        st, _, _ = http("POST", f"{PG_URL}/reports/{rid}/messages",
                        {"direction": "INBOUND", "body": t[:9000], "sent_at": iso(ms)}, member)
        if st not in (200, 201):
            raise RuntimeError(f"POST messages -> {st}")
    # The first evaluation ran on the report alone; run it again with the conversation attached.
    st, _, _ = http("POST", f"{PG_URL}/reports/{rid}/reassess", None, analyst)
    if st >= 300:
        raise RuntimeError(f"reassess -> {st}")
    return rid, report["request_types"]


def main():
    mm = Mattermost()
    seen = set()
    started = int(time.time() * 1000)
    since = started
    pending = {}  # username -> {"create_at", "messages": [...], "last": monotonic}
    log(f"bridge up: {MM_TEAM}/{MM_CHANNEL} -> {PG_URL} (quiet {QUIET_SECS}s)")
    while True:
        try:
            data = mm.get(f"/channels/{mm.channel()}/posts?since={since}")
            posts = sorted(data.get("posts", {}).values(), key=lambda p: p["create_at"])
            for p in posts:
                if p["id"] in seen or p["create_at"] < started:
                    continue
                seen.add(p["id"])
                since = max(since, p["create_at"] - 1000)
                props = p.get("props") or {}
                if p.get("type") or props.get("from_webhook") or props.get("from_bot") or not (p.get("message") or "").strip():
                    continue  # system messages, webhook/bot posts (including our own alerts)
                u = mm.user(p["user_id"])
                conv = pending.setdefault(u["username"], {"create_at": u["create_at"], "messages": [], "last": 0.0})
                conv["messages"].append((p["message"], p["create_at"], bool(p.get("file_ids"))))
                conv["last"] = time.monotonic()
                log(f"chat from {u['username']} ({len(conv['messages'])} message(s) buffered)")
        except Exception as e:  # keep polling through Mattermost restarts
            log("poll failed:", e)
        now = time.monotonic()
        for handle in [h for h, c in pending.items() if now - c["last"] >= QUIET_SECS]:
            conv = pending.pop(handle)
            try:
                rid, types = file_report(handle, conv["create_at"], conv["messages"])
                log(f"filed report {rid} for {handle}: {len(conv['messages'])} message(s), request types {types or '-'}")
            except Exception as e:
                log(f"filing for {handle} failed: {e}")
        time.sleep(POLL_SECS)


if __name__ == "__main__":
    main()
