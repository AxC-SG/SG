-- migration-guard: tenant-only
CREATE TABLE ${tenantSchema}.finding_automation_policies (
 id uuid PRIMARY KEY, tenant_id uuid NOT NULL REFERENCES platform.tenants(id),
 deleted_at timestamptz, name varchar(200) NOT NULL, enabled boolean NOT NULL, revision integer NOT NULL DEFAULT 1,
 config jsonb NOT NULL, next_run_at timestamptz, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE ${tenantSchema}.finding_automation_runs (
 id uuid PRIMARY KEY, tenant_id uuid NOT NULL REFERENCES platform.tenants(id),
 policy_id uuid NOT NULL REFERENCES ${tenantSchema}.finding_automation_policies(id), policy_revision integer NOT NULL,
 snapshot jsonb NOT NULL, trigger varchar(40) NOT NULL, status varchar(20) NOT NULL DEFAULT 'QUEUED'
 CHECK(status IN ('QUEUED','RUNNING','SUCCEEDED','FAILED','CANCELLED')),
 request_key uuid, initialized boolean NOT NULL DEFAULT false, attempts integer NOT NULL DEFAULT 0,
 claim_token uuid, lease_until timestamptz, next_attempt_at timestamptz NOT NULL DEFAULT now(),
 error_code varchar(100), created_at timestamptz NOT NULL DEFAULT now(), started_at timestamptz, completed_at timestamptz,
 UNIQUE(tenant_id,policy_id,request_key)
);
CREATE UNIQUE INDEX uq_finding_automation_queued ON ${tenantSchema}.finding_automation_runs(tenant_id,policy_id) WHERE status='QUEUED';
CREATE INDEX idx_finding_automation_work ON ${tenantSchema}.finding_automation_runs(tenant_id,status,next_attempt_at);
CREATE TABLE ${tenantSchema}.finding_automation_items (
 id uuid PRIMARY KEY, tenant_id uuid NOT NULL REFERENCES platform.tenants(id),
 run_id uuid NOT NULL REFERENCES ${tenantSchema}.finding_automation_runs(id) ON DELETE CASCADE,
 application_id uuid NOT NULL REFERENCES ${tenantSchema}.assets(id), package_identity varchar(1400) NOT NULL,
 status varchar(20) NOT NULL DEFAULT 'PENDING' CHECK(status IN ('PENDING','DONE','SKIPPED')),
 finding_id uuid REFERENCES ${tenantSchema}.findings(id), action varchar(20), reason varchar(100),
 investigation jsonb, investigated integer NOT NULL DEFAULT 0, completed_at timestamptz,
 UNIQUE(tenant_id,run_id,application_id,package_identity)
);
CREATE TABLE ${tenantSchema}.finding_automation_requests (
 tenant_id uuid NOT NULL REFERENCES platform.tenants(id), policy_id uuid NOT NULL REFERENCES ${tenantSchema}.finding_automation_policies(id),
 request_key uuid NOT NULL, run_id uuid NOT NULL REFERENCES ${tenantSchema}.finding_automation_runs(id),
 PRIMARY KEY(tenant_id,policy_id,request_key)
);
DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['finding_automation_policies','finding_automation_runs','finding_automation_items','finding_automation_requests'] LOOP
 EXECUTE format('ALTER TABLE ${tenantSchema}.%I ENABLE ROW LEVEL SECURITY',t);
 EXECUTE format('ALTER TABLE ${tenantSchema}.%I FORCE ROW LEVEL SECURITY',t);
 EXECUTE format('CREATE POLICY tenant_isolation ON ${tenantSchema}.%I USING (tenant_id = current_setting(''app.current_tenant_id'', true)::uuid) WITH CHECK (tenant_id = current_setting(''app.current_tenant_id'', true)::uuid)',t);
 END LOOP;
END $$;
