-- migration-guard: tenant-only
ALTER TABLE ${tenantSchema}.bom_evaluation_jobs
 ADD COLUMN findings_created integer NOT NULL DEFAULT 0,
 ADD COLUMN findings_updated integer NOT NULL DEFAULT 0;
