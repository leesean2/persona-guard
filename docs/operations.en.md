# Operations guide

How to run persona-guard in production: install, TLS, backups, upgrades, key rotation and monitoring. Korean: [operations.md](operations.md). Settings are listed in the [README](../README.md).

## 0. Before you adopt it (legal and operational)

The organization that installs persona-guard is the controller of the personal data in it; the decisions below are its own. This is not legal advice: go through it with your lawyer and data protection officer. Who does what is in the [responsibilities table](responsibilities.en.md). Tick everything before you open the server to real people.

- [ ] **Legal basis on record:** the [legitimate-interest record](legitimate-interest-record.md) (Korean template) is filled in and approved by your DPO. The basis for reporters' and analysts' data is in your employee privacy documents.
- [ ] **Privacy policy published:** the [privacy policy draft](privacy-policy.en.md) is adapted and published on a page **anyone outside can reach** (your website, a careers page), not only the intranet.
- [ ] **Processors and transfers:** if you use a cloud host, a managed database or a chat webhook (Slack, Teams), you have a processing agreement, and the policy names the processors and any transfer abroad.
- [ ] **Retention:** `RETENTION_DAYS` is set to your own period, and backups are not kept longer than that.
- [ ] **Logs:** you chose how long access and audit logs are kept (at least 1 year in Korea; 2 years for 50,000+ people or for unique identifiers or sensitive data). The proxy and APM do not log request bodies (sections 2 and 6).
- [ ] **Access:** you decided who gets the analyst role and connected SSO (`OIDC_ISSUER`).
- [ ] **Alerts:** `ALERT_DETAIL=full` goes only to a security or analyst channel; company-wide warnings describe the scheme and domain patterns without naming anyone.
- [ ] **Screen reading:** you decided, after reviewing the sites' terms with counsel, whether to allow it; if not, turn it off with the `allowScreenReading: false` policy ([extension deployment](extension-deployment.en.md)).
- [ ] **Data subject requests:** someone owns access, erasure and objection requests and source notices (PIPA art. 20), with deadlines, and knows when to withhold details to protect the reporter.
- [ ] **Data that should not be there:** someone erases, and records, sensitive data or account numbers the automatic masking did not catch.
- [ ] **People are told:** reporters and analysts know to write only facts, include only what is needed, and treat scores as advice ([analyst guide](analyst-guide.en.md)).

Check this list and the record again whenever an upgrade changes what is processed (the "Upgrading" notes in the CHANGELOG).

## 1. Install from a release image

Releases publish `ghcr.io/leesean2/persona-guard:<version>` (and `latest`). With the repository's `docker-compose.yml`:

```bash
export POSTGRES_PASSWORD='<long random>'          # also JWT_SECRET (32+ chars) or OIDC_ISSUER/OIDC_AUDIENCE
export PERSONA_GUARD_IMAGE=ghcr.io/leesean2/persona-guard:0.3.1
docker compose pull app
docker compose up -d --no-build
```

The image is linux/amd64; the owner can add linux/arm64 by setting the repository variable `RELEASE_ARM64=true` before tagging (see `.github/workflows/release.yml`). Pin an exact version in production; `latest` moves. Put the variables in a `.env` file next to the compose file (keep it out of git, mode 600) or in your secret manager.

## 2. TLS and a reverse proxy

The app speaks plain HTTP and listens on `127.0.0.1:8080` in the compose file. Put a TLS-terminating proxy in front and expose only that. Caddy (automatic certificates):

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
  client_max_body_size 3m;               # a report body is limited to 2 MiB
  location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_read_timeout 15s;              # a report may wait up to 10 s for its evaluation
  }
}
```

The extension and the screens need https (except localhost). Rate limits are per user, so no client-IP header is required.

**Do not log request bodies.** Report and quick-check bodies carry the contact's profile details and the conversation. persona-guard does not log request bodies, but if a reverse proxy, load balancer, WAF or APM (error monitoring) in front of it records them, "not stored" no longer holds. Keep access logs to time, path and status code (no `$request_body` in nginx, no body logging in Caddy), and turn off request-body capture in your APM. Retention (`RETENTION_DAYS`, default 90) applies to report text; set it to the shortest period an investigation needs (for example 30 to 90 days).

## 3. Backups and restore

All state is in PostgreSQL. Back it up daily and test a restore.

```bash
# backup (custom format, compressed)
docker compose exec -T db pg_dump -U persona -Fc persona_guard > persona-guard-$(date +%F).dump

# restore into a fresh database
docker compose exec -T db createdb -U persona persona_guard_restore
docker compose exec -T db pg_restore -U persona -d persona_guard_restore --no-owner < persona-guard-2026-01-01.dump
```

To restore for real: stop `app`, drop and recreate `persona_guard`, `pg_restore` into it, start `app`. Dumps contain reported conversations and user ids: encrypt them and keep them within your retention policy (`RETENTION_DAYS`, default 90, removes old data automatically; a backup keeps what was in it).

## 4. Upgrades

1. Read [CHANGELOG.md](../CHANGELOG.md) and take a backup.
2. Take the new `docker-compose.yml` too (it names the PostgreSQL version), set the new `PERSONA_GUARD_IMAGE` tag, then `docker compose pull && docker compose up -d --no-build`.
3. The app applies database migrations itself on start and drains in-flight work on SIGTERM (up to 25 s; compose waits 30 s).
4. Check `/ready` (database reachable) and a test report.

Upgrading from 0.1.x to 0.2.0: the app drops the `profile_enrichments` table (migration 0015) and, from its first hourly run, pseudonymizes reports older than `RETENTION_DAYS` (migration 0016, `src/retention.rs`). Neither can be undone, so take the backup first and check it restores. The `LINKEDIN_ENRICH*` variables are ignored and can be removed.

Rollback: put the previous tag back. A migration is not undone automatically, so restore the backup if a release changed the schema and you must go back.

## 5. Rotating secrets

- **`JWT_SECRET`** (HS256 reporter/analyst tokens): change it and restart. Every token signed with the old secret stops working immediately, so reissue tokens (or move to SSO, where tokens come from your IdP and this secret can be unset).
- **SSO**: the server fetches your IdP's signing keys, so IdP key rotation needs no change here. Changing `OIDC_AUDIENCE` or the client id needs the server and the extension policy changed together.
- **`POSTGRES_PASSWORD`**: change it in PostgreSQL (`ALTER USER`) and in the variable, then restart both.

## 6. Monitoring

- `GET /ready` returns 200 only when the database answers: use it for readiness and uptime checks. `GET /health` only says the process is up (liveness).
- `GET /metrics` (Prometheus text format) exists only when `METRICS_TOKEN` is set (16+ characters) and needs `Authorization: Bearer <token>`. It carries counts only: evaluation jobs and alert deliveries by status, the age of the oldest waiting job, cases by status, stored reports. Scrape config:
  ```yaml
  - job_name: persona-guard
    metrics_path: /metrics
    authorization: { credentials_file: /etc/prometheus/persona-guard.token }
    static_configs: [{ targets: ['persona-guard.example.com'] }]
    scheme: https
  ```
  Useful alerts: `persona_guard_alert_deliveries{status="FAILED"} > 0`, `persona_guard_evaluation_oldest_pending_seconds > 300`, `persona_guard_evaluation_jobs{status="FAILED"} > 0`.
- Logs go to stdout (`RUST_LOG=info`); `docker compose logs -f app`.
- The image has no shell and no curl. `docker compose exec app persona-guard healthcheck` says whether the server is ready; for more, use `docker debug` or a sidecar container.
- Alert on: `/ready` failing, the alert webhook failing (the log says so and retries from an outbox), a growing number of reports without an assessment (raise `EVAL_WORKERS` if evaluations queue up).
- Disk: PostgreSQL volume `pgdata`. Retention keeps it bounded.

## 7. Hardening checklist

- Only the proxy is exposed; the database port is not published.
- Strong, unique `POSTGRES_PASSWORD` and `JWT_SECRET`; SSO for people.
- Restrict who can reach the analyst console at the network level if you can.
- Back up, and test the restore once.
- Run a current PostgreSQL minor release: 16.16, 17.12, 18.7 or later. Earlier ones have flaws that let a database login run code on the server (CVE-2026-116331, fixed on 2026-11-12). `docker compose exec db postgres --version` shows yours; `docker compose pull db && docker compose up -d --no-build` updates it.
- Keep the image current: subscribe to releases and read [SECURITY.md](../SECURITY.md).
