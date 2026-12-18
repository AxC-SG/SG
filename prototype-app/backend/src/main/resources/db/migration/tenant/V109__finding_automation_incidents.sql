-- migration-guard: tenant-only
CREATE TABLE ${tenantSchema}.finding_automation_incidents (
 id uuid PRIMARY KEY, tenant_id uuid NOT NULL REFERENCES platform.tenants(id),
 item_id uuid NOT NULL REFERENCES ${tenantSchema}.finding_automation_items(id),
 run_id uuid NOT NULL REFERENCES ${tenantSchema}.finding_automation_runs(id),
 finding_id uuid NOT NULL REFERENCES ${tenantSchema}.findings(id),
 action varchar(20) NOT NULL CHECK(action IN ('CREATED','REOPENED')),
 status varchar(20) NOT NULL DEFAULT 'QUEUED' CHECK(status IN ('QUEUED','SENDING','SUCCEEDED','FAILED','UNCERTAIN','SKIPPED')),
 reconcile_only boolean NOT NULL DEFAULT false, attempts integer NOT NULL DEFAULT 0,
 next_attempt_at timestamptz NOT NULL DEFAULT now(),claim_token uuid,lease_until timestamptz,
 external_key varchar(100),error_code varchar(100),
 created_at timestamptz NOT NULL DEFAULT now(),updated_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(tenant_id,item_id)
);
CREATE INDEX idx_finding_automation_incident_work ON ${tenantSchema}.finding_automation_incidents(tenant_id,status,next_attempt_at);
ALTER TABLE ${tenantSchema}.finding_automation_incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.finding_automation_incidents FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.finding_automation_incidents USING (tenant_id=current_setting('app.current_tenant_id',true)::uuid) WITH CHECK(tenant_id=current_setting('app.current_tenant_id',true)::uuid);
