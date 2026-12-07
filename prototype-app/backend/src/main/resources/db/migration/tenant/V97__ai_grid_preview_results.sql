-- migration-guard: tenant-only
-- Latest result per resource for a previewed rule version. Kept apart from assessments so it can never reach findings,
-- coverage or readiness.
CREATE TABLE ${tenantSchema}.ai_grid_preview_results (
    tenant_id uuid NOT NULL DEFAULT '${tenantId}'::uuid REFERENCES platform.tenants(id),
    preview_id uuid NOT NULL,
    artifact_id uuid NOT NULL,
    policy_id varchar(128) NOT NULL,
    policy_version varchar(32) NOT NULL,
    run_id uuid NOT NULL,
    applicability varchar(32) NOT NULL,
    evidence_readiness varchar(32) NOT NULL,
    decision varchar(32) NOT NULL,
    reason_code varchar(128) NOT NULL,
    missing_evidence_json jsonb NOT NULL DEFAULT '[]'::jsonb,
    input_facts_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    evaluated_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, preview_id, artifact_id)
);

ALTER TABLE ${tenantSchema}.ai_grid_preview_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.ai_grid_preview_results FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.ai_grid_preview_results
    USING (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid);
