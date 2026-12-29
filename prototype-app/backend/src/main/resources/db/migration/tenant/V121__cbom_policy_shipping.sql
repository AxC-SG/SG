-- migration-guard: tenant-only
SELECT set_config('app.current_tenant_id', '${tenantId}', true);

-- One rule package for every tenant: the highest released version runs. Pinning, rollout stages and deprecation notices
-- are gone; the selection history and the tenant's parameters and rule switches stay.
ALTER TABLE ${tenantSchema}.cbom_rule_configurations
    DROP COLUMN version_policy,
    DROP COLUMN pinned_version,
    DROP COLUMN effective_version,
    DROP COLUMN pin_state,
    DROP COLUMN deprecation_notice_at,
    DROP COLUMN upgrade_required_at;
ALTER TABLE ${tenantSchema}.cbom_rule_selection_history ALTER COLUMN version_policy DROP NOT NULL;
DROP TABLE ${tenantSchema}.cbom_rule_availability;

-- What this tenant's CBOMs were last checked with. The refresh job compares it with what is live now.
CREATE TABLE ${tenantSchema}.cbom_policy_state (
    tenant_id uuid PRIMARY KEY DEFAULT '${tenantId}'::uuid REFERENCES platform.tenants(id),
    package_version varchar(40) NOT NULL,
    package_digest varchar(128) NOT NULL,
    paused_rules text NOT NULL DEFAULT '',
    -- Every profile's version, for example 'CNSA-2.0@1,CUSTOM@1'.
    profile_versions text NOT NULL,
    library_version integer NOT NULL DEFAULT 1,
    claimed_until timestamptz,
    updated_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE ${tenantSchema}.cbom_policy_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.cbom_policy_state FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.cbom_policy_state
    USING (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid);

-- What each result was checked with, so it can be explained after the live versions change. Results from before these
-- columns have none; they used version 1 of the profiles and of the library catalog.
ALTER TABLE ${tenantSchema}.cbom_assessment_runs
    ADD COLUMN profile_id varchar(64),
    ADD COLUMN profile_version integer,
    ADD COLUMN library_catalog_version integer,
    ADD COLUMN policy_inputs jsonb;
DROP INDEX ${tenantSchema}.uk_cbom_assessment_reproducible;
CREATE UNIQUE INDEX uk_cbom_assessment_reproducible
    ON ${tenantSchema}.cbom_assessment_runs(bom_id, rule_package_digest, evaluator_version, COALESCE(cbom_extractor_version, 0),
        COALESCE(profile_id, ''), COALESCE(profile_version, 1))
    WHERE status IN ('QUEUED','RUNNING','SUCCEEDED');
ALTER TABLE ${tenantSchema}.cbom_application_readiness
    ADD COLUMN rule_package_version varchar(40),
    ADD COLUMN library_catalog_version integer,
    ADD COLUMN policy_inputs jsonb;
