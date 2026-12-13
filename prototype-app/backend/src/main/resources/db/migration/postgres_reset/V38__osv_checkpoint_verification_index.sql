-- migration-guard: platform-only
CREATE INDEX IF NOT EXISTS intelligence_staged_osv_checkpoint_idx
    ON platform.intelligence_staged_records(sync_run_id,external_id) WHERE kind='OSV';
