-- migration-guard: tenant-only
-- Ownership Release 3 B5: campaign exceptions get a closed status set and an optional expiry. The guard runs first and
-- stops the migration when test data holds an unknown status; delete and reseed that data, never edit this file.
DO $$ BEGIN IF EXISTS (SELECT 1 FROM ${tenantSchema}.campaign_exceptions WHERE status NOT IN ('PENDING_DECISION','APPROVED','REJECTED','EXPIRED')) THEN RAISE EXCEPTION 'campaign_exceptions has unknown status values; run the B5 data check'; END IF; END $$;

ALTER TABLE ${tenantSchema}.campaign_exceptions
    ADD CONSTRAINT campaign_exceptions_status_check CHECK (status IN ('PENDING_DECISION','APPROVED','REJECTED','EXPIRED')),
    ADD COLUMN expires_at timestamptz NULL;
CREATE INDEX campaign_exceptions_expiry_idx ON ${tenantSchema}.campaign_exceptions (expires_at) WHERE status = 'APPROVED' AND expires_at IS NOT NULL;
