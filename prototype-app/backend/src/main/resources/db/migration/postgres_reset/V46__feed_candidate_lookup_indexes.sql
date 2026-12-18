-- migration-guard: platform-only
-- Canonical-key pagination and eligibility checks must not scan the complete archive per EPSS page.
CREATE INDEX IF NOT EXISTS intelligence_staged_observation_canonical_idx
    ON platform.intelligence_staged_records(canonical_id,sync_run_id)
    WHERE kind='OBSERVATION';
CREATE INDEX IF NOT EXISTS intelligence_cve_identifiers_canonical_idx
    ON platform.intelligence_identifiers(canonical_id,identifier)
    WHERE identifier ~ '^CVE-[0-9]{4}-[0-9]{4,}$';
