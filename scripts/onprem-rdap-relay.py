"""RDAP lookup relay for the on-prem test (docker-compose.onprem-test.yml, service `rdap-relay`).

persona-guard sits on a network with no internet, so it cannot ask domain registries when a domain
was registered. It asks this relay instead (RDAP_RELAY_URL=http://rdap-relay:8080), which also sits
on the `edge` network:

    GET /domain/<registered domain>   ->  200 RDAP domain object | 404 no such domain | 502 undecided
    GET /health                       ->  200

What the relay does, so the app does not have to:

* finds the registry from IANA's bootstrap file (https only, cached for a day);
* asks only https registries on the default port, by host name, never an IP literal;
* refuses a registry host that resolves to any non-public address (private, loopback, link-local
  such as the 169.254.169.254 metadata endpoint, ...), and checks every redirect the same way
  (at most 3). The address is checked just before connecting, so DNS rebinding between the check
  and the connection is possible in principle; acceptable for a test harness, not a substitute for
  an egress firewall in production;
* retries a failed registry request once; answers 502 with an `X-Rdap-Error` reason otherwise.

Only the domain name in the path leaves the network; nothing else from a report reaches the relay.

Test fixtures (FIXTURES="zoom-us-join.test=5,hr-portal-acme.test=3"): domains on `.test`, a TLD
reserved by RFC 2606 that can never be registered, answered with a synthetic registration date
N days ago, because no real domain can be relied on to be "registered 5 days ago" when the test
runs. Fixtures on any other TLD are refused at start, so a real domain can never be faked.
Every answer says where it came from (`X-Rdap-Source: registry | fixture`) and is logged.
"""
import ipaddress
import json
import os
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BOOTSTRAP_URL = os.environ.get("BOOTSTRAP_URL", "https://data.iana.org/rdap/dns.json")
TIMEOUT = 10
MAX_BODY = 1 << 20
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")


def parse_fixtures(raw):
    out = {}
    for item in filter(None, (x.strip() for x in raw.split(","))):
        domain, _, days = item.partition("=")
        domain = domain.strip().lower()
        if not DOMAIN_RE.match(domain) or not domain.endswith(".test"):
            raise SystemExit(f"fixture {domain!r} refused: only domains under the reserved .test TLD")
        out[domain] = int(days)
    return out


FIXTURES = parse_fixtures(os.environ.get("FIXTURES", ""))


class Refused(Exception):
    pass


def check_url(url):
    """https, a host name (no IP literal, no localhost), default port, no credentials, and every
    address the name resolves to must be public."""
    u = urllib.parse.urlsplit(url)
    host = (u.hostname or "").rstrip(".")
    if u.scheme != "https" or u.port not in (None, 443) or u.username or u.password:
        raise Refused("registry url refused")
    try:
        ipaddress.ip_address(host)
        raise Refused("registry url is an ip literal")
    except ValueError:
        pass
    if "." not in host or host == "localhost" or host.endswith(".localhost"):
        raise Refused("registry host refused")
    try:
        addrs = {a[4][0] for a in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)}
    except socket.gaierror:
        raise Refused("registry host does not resolve")
    for a in addrs:
        ip = ipaddress.ip_address(a.split("%")[0])
        if getattr(ip, "ipv4_mapped", None):
            ip = ip.ipv4_mapped
        if not ip.is_global or ip.is_multicast:
            raise Refused("registry host resolves to a non-public address")


class CheckedRedirects(urllib.request.HTTPRedirectHandler):
    max_redirections = 3

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = urllib.request.build_opener(CheckedRedirects)


def fetch(url):
    """(status, body bytes). Network errors raise; HTTP error statuses are returned."""
    check_url(url)
    req = urllib.request.Request(url, headers={
        "Accept": "application/rdap+json, application/json",
        "User-Agent": "persona-guard onprem rdap relay",
    })
    try:
        with OPENER.open(req, timeout=TIMEOUT) as r:
            body = r.read(MAX_BODY + 1)
            if len(body) > MAX_BODY:
                raise Refused("response too large")
            return r.status, body
    except urllib.error.HTTPError as e:
        return e.code, b""


def fetch_retry(url):
    try:
        return fetch(url)
    except Refused:
        raise
    except Exception:
        time.sleep(0.3)
        return fetch(url)


_bootstrap = {"at": 0.0, "services": None}


def registry_for(domain):
    if _bootstrap["services"] is None or time.time() - _bootstrap["at"] > 86400:
        status, body = fetch_retry(BOOTSTRAP_URL)
        if status != 200:
            raise Refused(f"bootstrap http {status}")
        _bootstrap["services"] = json.loads(body)["services"]
        _bootstrap["at"] = time.time()
    tld = domain.rsplit(".", 1)[-1]
    for tlds, urls in _bootstrap["services"]:
        if tld in (t.lower() for t in tlds):
            for u in urls:
                if u.startswith("https://"):
                    return u if u.endswith("/") else u + "/"
    raise Refused(f"no https RDAP service for .{tld}")


def fixture_object(domain, days):
    at = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return json.dumps({
        "objectClassName": "domain", "ldhName": domain,
        "events": [{"eventAction": "registration", "eventDate": at}],
        "remarks": [{"title": "persona-guard onprem test fixture",
                     "description": [f"synthetic answer: registered {days} days ago"]}],
    }).encode()


class Handler(BaseHTTPRequestHandler):
    def reply(self, code, body=b"", source="registry", error=None):
        self.send_response(code)
        self.send_header("Content-Type", "application/rdap+json")
        self.send_header("X-Rdap-Source", source)
        if error:
            self.send_header("X-Rdap-Error", error)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            return self.reply(200, b"{}", source="relay")
        m = re.fullmatch(r"/domain/([^/?#]+)", self.path)
        domain = m.group(1).lower() if m else ""
        if not DOMAIN_RE.match(domain):
            return self.reply(400, source="relay", error="not a domain name")
        if domain in FIXTURES:
            print(f"lookup {domain} -> 200 (fixture: registered {FIXTURES[domain]} days ago)", flush=True)
            return self.reply(200, fixture_object(domain, FIXTURES[domain]), source="fixture")
        if domain.endswith(".test"):
            print(f"lookup {domain} -> 404 (reserved .test, no fixture)", flush=True)
            return self.reply(404, source="fixture")
        try:
            base = registry_for(domain)
            status, body = fetch_retry(base + "domain/" + domain)
        except Refused as e:
            print(f"lookup {domain} -> 502 ({e})", flush=True)
            return self.reply(502, source="relay", error=str(e))
        except Exception as e:  # timeout, connection reset, bad json in bootstrap
            print(f"lookup {domain} -> 502 ({type(e).__name__})", flush=True)
            return self.reply(502, source="relay", error=type(e).__name__)
        if status in (200, 404):
            print(f"lookup {domain} -> {status} (registry {urllib.parse.urlsplit(base).hostname})", flush=True)
            return self.reply(status, body if status == 200 else b"")
        print(f"lookup {domain} -> 502 (registry http {status})", flush=True)
        return self.reply(502, source="relay", error=f"registry http {status}")

    def log_message(self, *args):
        pass


print(f"rdap relay up; fixtures: {sorted(FIXTURES) or '-'}", flush=True)
ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
