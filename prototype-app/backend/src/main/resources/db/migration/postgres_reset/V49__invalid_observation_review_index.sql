-- migration-guard: platform-only
CREATE INDEX IF NOT EXISTS intelligence_staged_invalid_observation_idx
    ON platform.intelligence_staged_records(sync_run_id,canonical_id)
    WHERE kind='OBSERVATION' AND validation<>'VALID' AND canonical_id IS NOT NULL;
