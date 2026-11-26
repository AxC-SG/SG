-- migration-guard: tenant-only
-- Ownership Release 3 B1: type every SUPPRESSED finding (decision D2). A false positive is a SUPPRESSED finding whose
-- exception_type is FALSE_POSITIVE; there is no new status. Existing rows stay NULL, which reads as DEFERRED, so there is
-- no backfill. finding_events records the type a SUPPRESSED event applied.

ALTER TABLE ${tenantSchema}.findings ADD COLUMN exception_type varchar(24);
ALTER TABLE ${tenantSchema}.findings ADD CONSTRAINT findings_exception_type_check
    CHECK (exception_type IN ('DEFERRED', 'FALSE_POSITIVE', 'ACCEPTED_RISK'));
ALTER TABLE ${tenantSchema}.findings ADD CONSTRAINT findings_exception_type_status_check
    CHECK (exception_type IS NULL OR status = 'SUPPRESSED');

ALTER TABLE ${tenantSchema}.finding_events ADD COLUMN exception_type varchar(24);
