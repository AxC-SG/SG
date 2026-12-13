-- Fresh-instance definitions, installed explicitly by the schema owner.
create table if not exists platform.package_identities (
 id uuid primary key, system text not null, name text not null, version text not null,
 unique(system,name,version)
);
create table if not exists platform.package_evidence_snapshots (
 id uuid primary key, package_id uuid not null references platform.package_identities(id),
 digest text not null, payload jsonb not null, fetched_at timestamptz not null default now(),
 unique(package_id,digest)
);
create table if not exists platform.package_publications (
 package_id uuid primary key references platform.package_identities(id),
 snapshot_id uuid references platform.package_evidence_snapshots(id),
 published_at timestamptz, checked_at timestamptz, withdrawn boolean not null default false
);
create table if not exists platform.package_fetch_jobs (
 package_id uuid primary key references platform.package_identities(id),
 state text not null default 'PENDING' check(state in ('PENDING','FETCHING','COMPLETED','FAILED','NOT_FOUND','CANCELLED')),
 attempts integer not null default 0, available_at timestamptz not null default now(),
 lease_id uuid, lease_until timestamptz, error_code text, updated_at timestamptz not null default now()
);
create index if not exists package_fetch_due on platform.package_fetch_jobs(available_at,updated_at) where state in ('PENDING','FETCHING');
create table if not exists platform.package_publication_outbox (
 id bigserial primary key, package_id uuid not null references platform.package_identities(id),
 snapshot_id uuid references platform.package_evidence_snapshots(id), kind text not null,
 created_at timestamptz not null default now()
);
create table if not exists platform.package_intelligence_settings (
 singleton boolean primary key default true check(singleton), enabled boolean not null default false,
 graph_enabled boolean not null default false, next_fetch_at timestamptz not null default now(), consecutive_failures integer not null default 0, updated_at timestamptz not null default now(), actor text not null default 'bootstrap'
);
insert into platform.package_intelligence_settings(singleton) values(true) on conflict do nothing;
create table if not exists platform.package_project_evidence (
 project_key text primary key, payload jsonb, checked_at timestamptz,
 lease_id uuid, lease_until timestamptz
);
create table if not exists platform.package_intelligence_audit (
 id bigserial primary key, action text not null, actor text not null,
 package_id uuid, details jsonb not null default '{}', created_at timestamptz not null default now()
);
create table if not exists platform.package_advisory_staging (
 snapshot_id uuid primary key references platform.package_evidence_snapshots(id),
 run_id uuid not null, staged_at timestamptz not null default now()
);
create index if not exists package_advisory_staging_run on platform.package_advisory_staging(run_id);
-- Restricted operational routing; never returned by package catalogue APIs.
create table if not exists platform.package_tenant_admission (
 tenant_id uuid primary key, last_dispatched_at timestamptz not null default 'epoch'
);
create table if not exists platform.package_demand_subscriptions (
 package_id uuid not null references platform.package_identities(id), tenant_id uuid not null,
 created_at timestamptz not null default now(), primary key(package_id,tenant_id)
);
create index if not exists package_subscriber_admission on platform.package_demand_subscriptions(tenant_id,package_id);
-- Restricted per-tenant delivery checkpoint. Public catalogue APIs never expose it.
create table if not exists platform.package_tenant_publication_cursors (
 tenant_id uuid primary key, last_outbox_id bigint not null default 0,
 active_outbox_id bigint, active_package_id uuid, after_component uuid,
 lease_id uuid, lease_until timestamptz
);
create index if not exists package_outbox_package_cursor on platform.package_publication_outbox(package_id,id);
