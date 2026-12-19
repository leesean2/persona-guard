-- After a report's retention period its raw text is deleted (messages, snapshots). The rest of
-- what identified the reported person is pseudonymized by src/retention.rs: the reporter's free
-- text, the rule explanations that quote the person's handle or links, and, once every report
-- about an account is past retention, the handle and profile url themselves.
-- `anonymized_at` marks a report that was already treated, so the job runs once per report.
ALTER TABLE reports ADD COLUMN anonymized_at TIMESTAMPTZ;
CREATE INDEX idx_reports_pending_anonymization ON reports(retention_until) WHERE anonymized_at IS NULL;
