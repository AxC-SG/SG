-- migration-guard: tenant-only
-- A durable item targets an asset; applications and software-bearing assets retain different identities.
ALTER TABLE ${tenantSchema}.finding_automation_items RENAME COLUMN application_id TO asset_id;
ALTER TABLE ${tenantSchema}.finding_automation_items ADD COLUMN inventory_scope varchar(32) NOT NULL DEFAULT 'SBOM_APPLICATIONS'
 CHECK(inventory_scope IN ('SOFTWARE_ASSETS','SBOM_APPLICATIONS'));
