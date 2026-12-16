-- Apply with search_path set to the target tenant schema. No inventory data is modified.
create table if not exists package_lookup_policies (
 tenant_id uuid primary key, enabled boolean not null default false,
 public_purl_prefixes jsonb not null default '[]', revision bigint not null default 1,
 scan_after uuid, next_scan_at timestamptz not null default now(),
 updated_at timestamptz not null default now(), actor text not null default 'bootstrap'
);
create table if not exists component_package_mappings (
 tenant_id uuid not null, component_id uuid not null,
 package_id uuid not null references platform.package_identities(id), original_purl text not null,
 policy_revision bigint not null, created_at timestamptz not null default now(),
 primary key(tenant_id,component_id)
);
create index if not exists component_package_subscribers on component_package_mappings(package_id,tenant_id);
create index if not exists component_package_delivery on component_package_mappings(tenant_id,package_id,component_id);
create table if not exists package_assessments (
 tenant_id uuid not null, component_id uuid not null,
 snapshot_id uuid references platform.package_evidence_snapshots(id), policy_revision bigint not null,
 evaluator_version text not null, evidence jsonb not null, assessed_at timestamptz not null default now(),
 primary key(tenant_id,component_id)
);
alter table package_lookup_policies enable row level security;
alter table package_lookup_policies force row level security;
alter table component_package_mappings enable row level security;
alter table component_package_mappings force row level security;
alter table package_assessments enable row level security;
alter table package_assessments force row level security;
drop policy if exists package_policy_tenant on package_lookup_policies;
create policy package_policy_tenant on package_lookup_policies using (tenant_id=nullif(current_setting('app.current_tenant_id',true),'')::uuid) with check (tenant_id=nullif(current_setting('app.current_tenant_id',true),'')::uuid);
drop policy if exists package_mapping_tenant on component_package_mappings;
create policy package_mapping_tenant on component_package_mappings using (tenant_id=nullif(current_setting('app.current_tenant_id',true),'')::uuid) with check (tenant_id=nullif(current_setting('app.current_tenant_id',true),'')::uuid);
drop policy if exists package_assessment_tenant on package_assessments;
create policy package_assessment_tenant on package_assessments using (tenant_id=nullif(current_setting('app.current_tenant_id',true),'')::uuid) with check (tenant_id=nullif(current_setting('app.current_tenant_id',true),'')::uuid);
create table if not exists package_lookup_policy_history (
 tenant_id uuid not null, revision bigint not null, enabled boolean not null,
 public_purl_prefixes jsonb not null, actor text not null, created_at timestamptz not null default now(),
 primary key(tenant_id,revision)
);
alter table package_lookup_policy_history enable row level security;
alter table package_lookup_policy_history force row level security;
drop policy if exists package_policy_history_tenant on package_lookup_policy_history;
create policy package_policy_history_tenant on package_lookup_policy_history using (tenant_id=nullif(current_setting('app.current_tenant_id',true),'')::uuid) with check (tenant_id=nullif(current_setting('app.current_tenant_id',true),'')::uuid);
create table if not exists package_refresh_jobs (
 id uuid primary key, tenant_id uuid not null, kind text not null, target_id uuid not null,
 state text not null default 'QUEUED' check(state in ('QUEUED','SUBMITTING','SUBMITTED','CANCELLED')),
 lease_id uuid, lease_until timestamptz, actor text not null, created_at timestamptz not null default now(), updated_at timestamptz not null default now()
);
create unique index if not exists package_refresh_active_scope on package_refresh_jobs(tenant_id,kind,target_id) where state in ('QUEUED','SUBMITTING');
create table if not exists package_refresh_items (
 tenant_id uuid not null, job_id uuid not null references package_refresh_jobs(id) on delete cascade,
 component_id uuid not null, state text not null default 'PENDING' check(state in ('PENDING','SUBMITTED','SKIPPED','FAILED')),
 primary key(job_id,component_id)
);
create index if not exists package_refresh_tenant_items on package_refresh_items(tenant_id,job_id,state,component_id);
alter table package_refresh_jobs enable row level security;
alter table package_refresh_jobs force row level security;
alter table package_refresh_items enable row level security;
alter table package_refresh_items force row level security;
drop policy if exists package_refresh_jobs_tenant on package_refresh_jobs;
create policy package_refresh_jobs_tenant on package_refresh_jobs using (tenant_id=nullif(current_setting('app.current_tenant_id',true),'')::uuid) with check (tenant_id=nullif(current_setting('app.current_tenant_id',true),'')::uuid);
drop policy if exists package_refresh_items_tenant on package_refresh_items;
create policy package_refresh_items_tenant on package_refresh_items using (tenant_id=nullif(current_setting('app.current_tenant_id',true),'')::uuid) with check (tenant_id=nullif(current_setting('app.current_tenant_id',true),'')::uuid);
create table if not exists package_assessment_history (
 id uuid primary key, tenant_id uuid not null, component_id uuid not null,
 snapshot_id uuid not null references platform.package_evidence_snapshots(id),
 input_digest text not null, policy_revision bigint not null, vulnerability_generation bigint not null,
 evaluator_version text not null, evidence jsonb not null, assessed_at timestamptz not null default now(),
 unique(tenant_id,component_id,input_digest)
);
create index if not exists package_assessment_subject_history on package_assessment_history(tenant_id,component_id,assessed_at desc);
alter table package_assessment_history enable row level security;
alter table package_assessment_history force row level security;
drop policy if exists package_assessment_history_tenant on package_assessment_history;
create policy package_assessment_history_tenant on package_assessment_history using (tenant_id=nullif(current_setting('app.current_tenant_id',true),'')::uuid) with check (tenant_id=nullif(current_setting('app.current_tenant_id',true),'')::uuid);

-- Local automatic eligibility is opt-in; policy revisions fence existing demand.
alter table package_lookup_policies add column if not exists automatic_public boolean not null default false;
alter table package_lookup_policies add column if not exists excluded_purl_prefixes jsonb not null default '[]';
alter table package_lookup_policy_history add column if not exists automatic_public boolean not null default false;
alter table package_lookup_policy_history add column if not exists excluded_purl_prefixes jsonb not null default '[]';
