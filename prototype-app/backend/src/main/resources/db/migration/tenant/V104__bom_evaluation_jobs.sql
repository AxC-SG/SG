-- migration-guard: tenant-only
-- Evaluation work and checkpoints are tenant data; source documents remain immutable evidence.
CREATE TABLE ${tenantSchema}.bom_evaluation_jobs (
 id uuid PRIMARY KEY, tenant_id uuid NOT NULL REFERENCES platform.tenants(id), bom_id uuid NOT NULL,
 context_fingerprint text NOT NULL,
 scope_component_id uuid,
 mode varchar(20) NOT NULL CHECK(mode IN ('ALL','UNRESOLVED','CHANGED')),
 status varchar(20) NOT NULL CHECK(status IN ('QUEUED','RUNNING','SUCCEEDED','FAILED','CANCELLED')),
 phase varchar(24) NOT NULL DEFAULT 'QUEUED', failure_code varchar(60),
 requested_by varchar(255) NOT NULL, trigger_kind varchar(20) NOT NULL,
 total integer NOT NULL DEFAULT 0, processed integer NOT NULL DEFAULT 0,
 warnings integer NOT NULL DEFAULT 0, attempts integer NOT NULL DEFAULT 0,
 created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
 started_at timestamptz, completed_at timestamptz, next_attempt_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(tenant_id,id)
);
CREATE UNIQUE INDEX bom_evaluation_active_bom ON ${tenantSchema}.bom_evaluation_jobs(tenant_id,bom_id)
 WHERE status IN ('QUEUED','RUNNING');
CREATE INDEX bom_evaluation_pending ON ${tenantSchema}.bom_evaluation_jobs(next_attempt_at,created_at)
 WHERE status IN ('QUEUED','RUNNING');
CREATE TABLE ${tenantSchema}.bom_evaluation_items (
 tenant_id uuid NOT NULL, job_id uuid NOT NULL, unit_kind varchar(20) NOT NULL,
 unit_id uuid NOT NULL, input_fingerprint text NOT NULL,
 status varchar(20) NOT NULL DEFAULT 'PENDING' CHECK(status IN ('PENDING','DONE','SKIPPED')),
 outcome varchar(32), evaluated_at timestamptz,
 PRIMARY KEY(job_id,unit_kind,unit_id),
 FOREIGN KEY(tenant_id,job_id) REFERENCES ${tenantSchema}.bom_evaluation_jobs(tenant_id,id)
);
CREATE INDEX bom_evaluation_item_pending ON ${tenantSchema}.bom_evaluation_items(job_id,unit_kind,unit_id) WHERE status='PENDING';
CREATE TABLE ${tenantSchema}.bom_evaluation_events (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, tenant_id uuid NOT NULL, job_id uuid NOT NULL,
 level varchar(10) NOT NULL CHECK(level IN ('INFO','SUCCESS','WARNING','ERROR')),
 code varchar(60) NOT NULL, message text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
 FOREIGN KEY(tenant_id,job_id) REFERENCES ${tenantSchema}.bom_evaluation_jobs(tenant_id,id)
);
CREATE INDEX bom_evaluation_events_job ON ${tenantSchema}.bom_evaluation_events(job_id,id);
CREATE TABLE ${tenantSchema}.bom_evaluation_schedules (
 tenant_id uuid NOT NULL REFERENCES platform.tenants(id), bom_id uuid NOT NULL,
 enabled boolean NOT NULL DEFAULT false, interval_hours integer NOT NULL CHECK(interval_hours BETWEEN 1 AND 8760),
 mode varchar(20) NOT NULL CHECK(mode IN ('ALL','UNRESOLVED','CHANGED')),
 next_run_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(tenant_id,bom_id)
);
ALTER TABLE ${tenantSchema}.bom_evaluation_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.bom_evaluation_jobs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.bom_evaluation_jobs
 USING (tenant_id = nullif(current_setting('app.current_tenant_id',true),'')::uuid)
 WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id',true),'')::uuid);
ALTER TABLE ${tenantSchema}.bom_evaluation_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.bom_evaluation_items FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.bom_evaluation_items
 USING (tenant_id = nullif(current_setting('app.current_tenant_id',true),'')::uuid)
 WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id',true),'')::uuid);
ALTER TABLE ${tenantSchema}.bom_evaluation_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.bom_evaluation_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.bom_evaluation_events
 USING (tenant_id = nullif(current_setting('app.current_tenant_id',true),'')::uuid)
 WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id',true),'')::uuid);
ALTER TABLE ${tenantSchema}.bom_evaluation_schedules ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.bom_evaluation_schedules FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.bom_evaluation_schedules
 USING (tenant_id = nullif(current_setting('app.current_tenant_id',true),'')::uuid)
 WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id',true),'')::uuid);
