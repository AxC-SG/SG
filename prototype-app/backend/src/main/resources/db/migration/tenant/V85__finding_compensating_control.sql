-- migration-guard: tenant-only
-- Ownership Release 3 B3: the compensating control of a directly accepted risk is kept on the finding (null for other types).
ALTER TABLE ${tenantSchema}.findings ADD COLUMN compensating_control text;
