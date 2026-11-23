-- migration-guard: tenant-only
-- Ownership Release 3 B2: one exception policy for every finding kind. A row overrides the built-in default for one
-- (finding kind, severity); CRYPTO keeps its defaults in cbom_tenant_settings. Suppression requests now carry the
-- exception type they will apply on approval.

CREATE TABLE ${tenantSchema}.finding_exception_policy (
    tenant_id uuid NOT NULL DEFAULT '${tenantId}'::uuid REFERENCES platform.tenants(id),
    finding_kind varchar(24) NOT NULL,
    severity varchar(16) NOT NULL,
    max_days integer NOT NULL,
    request_required boolean NOT NULL DEFAULT false,
    distinct_approver boolean NOT NULL DEFAULT false,
    updated_by varchar(255) NOT NULL DEFAULT 'system',
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT finding_exception_policy_pk PRIMARY KEY (tenant_id, finding_kind, severity),
    CONSTRAINT finding_exception_policy_severity_check
        CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')),
    CONSTRAINT finding_exception_policy_max_days_check CHECK (max_days BETWEEN 1 AND 365)
);

ALTER TABLE ${tenantSchema}.finding_exception_policy ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.finding_exception_policy FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.finding_exception_policy
    USING (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE ${tenantSchema}.finding_suppression_requests
    ADD COLUMN exception_type varchar(24) NOT NULL DEFAULT 'DEFERRED';
ALTER TABLE ${tenantSchema}.finding_suppression_requests ADD CONSTRAINT finding_suppression_requests_exception_type_check
    CHECK (exception_type IN ('DEFERRED', 'FALSE_POSITIVE', 'ACCEPTED_RISK'));
