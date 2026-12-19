-- The LinkedIn profile enrichment (third-party profile API) was removed: its data came from a
-- data broker, which the legal review judged hard to justify. Rows held profile facts about
-- reported people, so they are dropped with the feature.
DROP TABLE IF EXISTS profile_enrichments;
