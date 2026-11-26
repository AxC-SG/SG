-- migration-guard: tenant-only
-- Ownership cleanup (plan 15.5): the free-text findings.owner_group label and its projection copy have no reader or
-- writer left; ownership is the canonical effective assignment. Forward-only and irreversible; tenant data is
-- disposable test data. The projection index on (owner_group, status) is dropped explicitly before its column.
DROP INDEX IF EXISTS ${tenantSchema}.idx_finding_list_projection_owner_status;
ALTER TABLE ${tenantSchema}.finding_list_projection DROP COLUMN IF EXISTS owner_group;
ALTER TABLE ${tenantSchema}.findings DROP COLUMN IF EXISTS owner_group;
