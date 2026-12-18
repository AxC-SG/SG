-- migration-guard: tenant-only
-- One application/package workflow record; version/CVE decisions remain individual exposures.
ALTER TABLE ${tenantSchema}.findings ADD COLUMN package_identity_key varchar(1400);
CREATE UNIQUE INDEX uq_application_component_finding ON ${tenantSchema}.findings(tenant_id,asset_id,package_identity_key) WHERE package_identity_key IS NOT NULL;
CREATE TABLE ${tenantSchema}.finding_exposures (
 id uuid PRIMARY KEY,
 tenant_id uuid NOT NULL REFERENCES platform.tenants(id),
 finding_id uuid NOT NULL REFERENCES ${tenantSchema}.findings(id) ON DELETE CASCADE,
 component_id uuid NOT NULL REFERENCES ${tenantSchema}.inventory_components(id) ON DELETE CASCADE,
 vulnerability_id uuid NOT NULL REFERENCES platform.vulnerabilities(id),
 state varchar(40) NOT NULL CHECK (state IN ('AFFECTED','CLEARED','UNKNOWN')),
 severity varchar(40), risk_score double precision NOT NULL DEFAULT 0,
 confidence_score double precision NOT NULL DEFAULT 0, risk_reasons text, evidence text,
 first_observed_at timestamptz NOT NULL, last_observed_at timestamptz NOT NULL, last_evaluated_at timestamptz,
 UNIQUE(tenant_id,finding_id,component_id,vulnerability_id)
);
CREATE INDEX idx_finding_exposure_component ON ${tenantSchema}.finding_exposures(tenant_id,component_id);
CREATE INDEX idx_finding_exposure_vulnerability ON ${tenantSchema}.finding_exposures(tenant_id,vulnerability_id);
ALTER TABLE ${tenantSchema}.finding_exposures ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.finding_exposures FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.finding_exposures USING (tenant_id = current_setting('app.current_tenant_id', true)::uuid) WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true)::uuid);
DROP INDEX ${tenantSchema}.uk_findings_component_vulnerability;
CREATE UNIQUE INDEX uk_findings_component_vulnerability ON ${tenantSchema}.findings(component_id,vulnerability_id)
 WHERE finding_kind='VULNERABILITY' AND package_identity_key IS NULL AND intelligence_merged_into_id IS NULL;
