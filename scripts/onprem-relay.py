"""Alert relay for the on-prem test (docker-compose.onprem-test.yml, profile `relay`).

persona-guard sits on a network with no internet. It posts the alert here, and the relay (which
also sits on the `edge` network) forwards the same body to every configured target:

    MM_URL     the in-network Mattermost incoming webhook
    SLACK_URL  the public Slack incoming webhook (optional)

It answers 200 only if every target accepted, so persona-guard's outbox retries otherwise. A retry
carries the same Idempotency-Key, and the relay remembers which targets already accepted that key,
so only the failed ones are sent again: Slack does not get a second copy while Mattermost is down.
The memory is in-process and bounded (MAX_KEYS); after a relay restart a retry may duplicate once.

URLs carry secrets and are never logged; only target names and HTTP statuses are.
"""
import json
import os
import threading
from collections import OrderedDict
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TARGETS = {
    name: url
    for name, url in (("mattermost", os.environ.get("MM_URL", "")), ("slack", os.environ.get("SLACK_URL", "")))
    if url
}


MAX_KEYS = 2000
_delivered = OrderedDict()  # Idempotency-Key -> set of target names that returned 2xx
_lock = threading.Lock()


def send(url, body, key):
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Idempotency-Key"] = key
    req = urllib.request.Request(url, data=body, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=4) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return 0  # unreachable / timeout


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        key = self.headers.get("Idempotency-Key")
        with _lock:
            done = set(_delivered.get(key, ())) if key else set()
        results = {}
        for name, url in TARGETS.items():
            if name in done:
                results[name] = "already"  # accepted on an earlier attempt; do not post twice
                continue
            results[name] = send(url, body, key)
            if key and 200 <= results[name] < 300:
                with _lock:
                    _delivered.setdefault(key, set()).add(name)
                    _delivered.move_to_end(key)
                    while len(_delivered) > MAX_KEYS:
                        _delivered.popitem(last=False)
        ok = bool(results) and all(v == "already" or 200 <= v < 300 for v in results.values())
        print("forwarded", results, flush=True)
        self.send_response(200 if ok else 502)
        self.end_headers()
        self.wfile.write(json.dumps(results).encode())

    def log_message(self, *args):
        pass


print("relay targets:", sorted(TARGETS), flush=True)
ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
