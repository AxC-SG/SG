-- migration-guard: tenant-only
-- CBOM PQC readiness (plan B4, B8): one readiness row per application, written only by
-- CbomApplicationReadinessService; the data lifetime of each asset; and the daily readiness snapshot for the trend.

CREATE TABLE ${tenantSchema}.cbom_application_readiness (
    tenant_id uuid NOT NULL DEFAULT '${tenantId}'::uuid REFERENCES platform.tenants(id),
    asset_id uuid NOT NULL REFERENCES ${tenantSchema}.assets(id) ON DELETE CASCADE,
    state varchar(24) NOT NULL
        CHECK (state IN ('NO_CRYPTO_EVIDENCE', 'QUANTUM_VULNERABLE', 'IN_TRANSITION', 'PQC_READY')),
    no_evidence_reason varchar(40) CHECK (no_evidence_reason IN ('NO_CBOM', 'CRYPTO_LIBRARIES_WITHOUT_CBOM')),
    -- {"KEY_ESTABLISHMENT":{"QUANTUM_VULNERABLE":3,"HYBRID":1},...}
    function_counts jsonb NOT NULL DEFAULT '{}'::jsonb,
    vulnerable_key_establishment integer NOT NULL DEFAULT 0,
    vulnerable_signature integer NOT NULL DEFAULT 0,
    weak_algorithms integer NOT NULL DEFAULT 0,
    hndl_exposed boolean NOT NULL DEFAULT false,
    confidence smallint NOT NULL DEFAULT 0 CHECK (confidence BETWEEN 0 AND 100),
    completeness smallint NOT NULL DEFAULT 0 CHECK (completeness BETWEEN 0 AND 100),
    freshness_days integer,
    coverage smallint NOT NULL DEFAULT 0 CHECK (coverage BETWEEN 0 AND 100),
    next_deadline date,
    blocker_count integer NOT NULL DEFAULT 0,
    blockers jsonb NOT NULL DEFAULT '[]'::jsonb,
    library_status varchar(16) NOT NULL DEFAULT 'NONE' CHECK (library_status IN ('OK', 'UPGRADE_NEEDED', 'UNKNOWN', 'NONE')),
    libraries jsonb NOT NULL DEFAULT '[]'::jsonb,
    source_bom_ids uuid[] NOT NULL DEFAULT '{}',
    newest_cbom_at timestamptz,
    profile_id varchar(64),
    profile_version integer,
    computed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, asset_id)
);
CREATE INDEX idx_cbom_readiness_state ON ${tenantSchema}.cbom_application_readiness (tenant_id, state);
CREATE INDEX idx_cbom_readiness_deadline ON ${tenantSchema}.cbom_application_readiness (tenant_id, next_deadline)
    WHERE next_deadline IS NOT NULL;
CREATE INDEX idx_cbom_readiness_hndl ON ${tenantSchema}.cbom_application_readiness (tenant_id, hndl_exposed)
    WHERE hndl_exposed;
CREATE INDEX idx_cbom_readiness_computed ON ${tenantSchema}.cbom_application_readiness (tenant_id, computed_at);
ALTER TABLE ${tenantSchema}.cbom_application_readiness ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.cbom_application_readiness FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.cbom_application_readiness
    USING (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid);

-- How long the data an application protects must stay secret; drives harvest-now-decrypt-later exposure.
ALTER TABLE ${tenantSchema}.assets
    ADD COLUMN data_secrecy_years smallint CHECK (data_secrecy_years BETWEEN 0 AND 100);

CREATE TABLE ${tenantSchema}.cbom_readiness_snapshots (
    tenant_id uuid NOT NULL DEFAULT '${tenantId}'::uuid REFERENCES platform.tenants(id),
    snapshot_date date NOT NULL,
    department text NOT NULL DEFAULT '',
    state varchar(24) NOT NULL,
    applications integer NOT NULL CHECK (applications >= 0),
    hndl_exposed integer NOT NULL DEFAULT 0 CHECK (hndl_exposed >= 0),
    PRIMARY KEY (tenant_id, snapshot_date, department, state)
);
ALTER TABLE ${tenantSchema}.cbom_readiness_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.cbom_readiness_snapshots FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.cbom_readiness_snapshots
    USING (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid);
