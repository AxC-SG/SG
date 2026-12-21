-- migration-guard: tenant-only
-- CBOM PQC readiness (plan B5, B6): the tenant's PQC policy profile selection with tighten-only overrides, its
-- statements about in-house crypto libraries, and the migration deadline stamped on each CBOM finding.

CREATE TABLE ${tenantSchema}.cbom_policy_selection (
    tenant_id uuid PRIMARY KEY DEFAULT '${tenantId}'::uuid REFERENCES platform.tenants(id),
    profile_id text NOT NULL,
    profile_version integer NOT NULL,
    overrides jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(overrides) = 'object'),
    -- Readiness confidence treats CBOM evidence older than this as stale.
    max_evidence_age_days integer NOT NULL DEFAULT 90 CHECK (max_evidence_age_days BETWEEN 7 AND 730),
    updated_by varchar(255),
    updated_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE ${tenantSchema}.cbom_policy_selection ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.cbom_policy_selection FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.cbom_policy_selection
    USING (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid);

CREATE TABLE ${tenantSchema}.crypto_library_overrides (
    tenant_id uuid NOT NULL DEFAULT '${tenantId}'::uuid REFERENCES platform.tenants(id),
    purl_name varchar(200) NOT NULL CHECK (purl_name = lower(purl_name)),
    status varchar(20) NOT NULL CHECK (status IN ('PQC_READY', 'UPGRADE_NEEDED', 'NOT_CRYPTO')),
    note varchar(500),
    updated_by varchar(255),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, purl_name)
);
ALTER TABLE ${tenantSchema}.crypto_library_overrides ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.crypto_library_overrides FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.crypto_library_overrides
    USING (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE ${tenantSchema}.cbom_risk_findings
    ADD COLUMN due_date date,
    ADD COLUMN profile_id varchar(64),
    ADD COLUMN recommended_replacement varchar(300);

CREATE INDEX idx_cbom_risk_findings_due_date ON ${tenantSchema}.cbom_risk_findings (tenant_id, due_date)
    WHERE due_date IS NOT NULL AND status = 'OPEN';
