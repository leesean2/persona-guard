-- Public LinkedIn profile facts fetched for a *reported* profile url (src/enrich.rs), off unless
-- LINKEDIN_ENRICH=true.
--
-- One row per report, read by evaluation like the snapshot: rules never call the network, so a
-- re-assessment or a rule simulation sees the same facts. The reporter's own snapshot always wins;
-- these only fill fields the reporter left empty. Rows follow the report's retention period and
-- are purged with the snapshot (src/retention.rs).
CREATE TABLE profile_enrichments (
  report_id        UUID PRIMARY KEY REFERENCES reports(id) ON DELETE CASCADE,
  -- Which service answered, e.g. 'monid:/free/linkedin/enrich'.
  source           TEXT NOT NULL,
  -- FOUND = profile facts below; NOT_FOUND = the service has no such public profile.
  status           TEXT NOT NULL CHECK (status IN ('FOUND', 'NOT_FOUND')),
  -- The canonical url that was sent (https://www.linkedin.com/in/<slug>/), nothing else is sent.
  profile_url      TEXT NOT NULL,
  fetched_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  headline         TEXT,
  current_title    TEXT,
  current_company  TEXT,
  location         TEXT,
  about            TEXT,
  followers_count  INT,
  retention_until  TIMESTAMPTZ
);
CREATE INDEX idx_profile_enrichments_retention ON profile_enrichments(retention_until);
-- The daily call budget (LINKEDIN_ENRICH_DAILY_LIMIT) counts today's rows.
CREATE INDEX idx_profile_enrichments_fetched ON profile_enrichments(fetched_at);
