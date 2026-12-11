-- migration-guard: tenant-only
-- Asset dedup phases 3-7 on top of the V98 linking layer: medium-key rules, tenant exclusion lists, per-reader switches,
-- the duplicate-ratio baseline, AI artifact grouping, and one case for Azure AI resource IDs.
-- Writers: AssetLinkingService (linking tables), AiArtifactGroupService (AI artifact groups),
-- AiSecurityObservationService (AI artifacts).

-- Phase 3: rule H4 looks up BIOS UUIDs.
CREATE INDEX asset_identity_observation_bios_idx ON ${tenantSchema}.asset_identity_observation (bios_uuid)
    WHERE bios_uuid IS NOT NULL;

-- Audit of exclusion-list and reader-switch changes joins the link history.
ALTER TABLE ${tenantSchema}.asset_link_event DROP CONSTRAINT asset_link_event_type_check;
ALTER TABLE ${tenantSchema}.asset_link_event ADD CONSTRAINT asset_link_event_type_check CHECK (event_type IN
    ('LINKED', 'UNLINKED', 'MERGED', 'SPLIT', 'MANUAL_LINK', 'MANUAL_UNLINK', 'REVIEW_RESOLVED', 'CREATED', 'RETIRED',
     'EXCLUSION_ADDED', 'EXCLUSION_REMOVED', 'READER_CHANGED'));

-- Tenant additions to the platform exclusion lists (§9.2, decision D-6). Additive only: platform entries live in code
-- and cannot be removed by a tenant.
CREATE TABLE ${tenantSchema}.asset_identity_exclusion (
    tenant_id uuid NOT NULL DEFAULT '${tenantId}'::uuid REFERENCES platform.tenants(id),
    id uuid NOT NULL,
    kind varchar(16) NOT NULL,
    value varchar(255) NOT NULL,
    reason varchar(500),
    created_by varchar(255) NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (id),
    CONSTRAINT asset_identity_exclusion_kind_check CHECK (kind IN ('SERIAL', 'BIOS_UUID', 'MAC', 'HOSTNAME', 'IP')),
    CONSTRAINT asset_identity_exclusion_value_check CHECK (value <> ''),
    CONSTRAINT asset_identity_exclusion_unique UNIQUE (tenant_id, kind, value)
);

-- Phase 4: each reader moves to canonical assets on its own, per tenant (§10.3). No row means the per-source view.
CREATE TABLE ${tenantSchema}.canonical_reader_setting (
    tenant_id uuid NOT NULL DEFAULT '${tenantId}'::uuid REFERENCES platform.tenants(id),
    reader varchar(32) NOT NULL,
    enabled boolean NOT NULL,
    updated_by varchar(255) NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, reader),
    CONSTRAINT canonical_reader_setting_reader_check CHECK (reader IN
        ('INVENTORY_HOSTS', 'ASSET_COUNTS', 'FINDINGS_GROUPING', 'SLA', 'OWNERSHIP', 'TICKETS', 'CAMPAIGNS'))
);

-- The last evaluation's totals, the baseline for the duplicate-ratio change alert (§12.3).
CREATE TABLE ${tenantSchema}.asset_linking_stats (
    tenant_id uuid NOT NULL DEFAULT '${tenantId}'::uuid REFERENCES platform.tenants(id),
    source_assets integer NOT NULL,
    canonical_assets integer NOT NULL,
    duplicate_ratio numeric(6, 4) NOT NULL,
    evaluated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id)
);

-- Phase 7 (§17.4): deterministic groups of AI artifacts and declared resources. A group's ID never changes because
-- its key never changes; per-artifact rows stay for posture checks and provenance.
CREATE TABLE ${tenantSchema}.ai_artifact_group (
    tenant_id uuid NOT NULL DEFAULT '${tenantId}'::uuid REFERENCES platform.tenants(id),
    id uuid NOT NULL,
    group_kind varchar(24) NOT NULL,
    group_key varchar(1024) NOT NULL,
    display_name varchar(512) NOT NULL,
    attributes_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (id),
    CONSTRAINT ai_artifact_group_kind_check CHECK (group_kind IN ('MCP_ENDPOINT', 'DECLARED_RESOURCE', 'MODEL')),
    CONSTRAINT ai_artifact_group_key_unique UNIQUE (tenant_id, group_kind, group_key)
);

CREATE TABLE ${tenantSchema}.ai_artifact_group_member (
    tenant_id uuid NOT NULL DEFAULT '${tenantId}'::uuid REFERENCES platform.tenants(id),
    group_id uuid NOT NULL REFERENCES ${tenantSchema}.ai_artifact_group(id) ON DELETE CASCADE,
    member_kind varchar(24) NOT NULL,
    member_id uuid NOT NULL,
    member_role varchar(16) NOT NULL DEFAULT 'MEMBER',
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (group_id, member_kind, member_id, member_role),
    CONSTRAINT ai_artifact_group_member_kind_check CHECK (member_kind IN ('ARTIFACT', 'DECLARED_RESOURCE')),
    CONSTRAINT ai_artifact_group_member_role_check CHECK (member_role IN ('MEMBER', 'USED_BY'))
);
CREATE INDEX ai_artifact_group_member_member_idx ON ${tenantSchema}.ai_artifact_group_member (member_kind, member_id);

-- A0 (§17.2): Azure resource IDs are case-insensitive, so they are stored lowercase from now on. A row whose lowercase
-- form already exists is left alone; the next complete discovery scope deactivates it.
UPDATE ${tenantSchema}.ai_security_artifacts a
   SET provider_resource_id = lower(a.provider_resource_id)
 WHERE a.provider = 'AZURE'
   AND a.provider_resource_id <> lower(a.provider_resource_id)
   AND NOT EXISTS (
       SELECT 1 FROM ${tenantSchema}.ai_security_artifacts other
        WHERE other.tenant_id = a.tenant_id AND other.provider = a.provider
          AND other.id <> a.id AND lower(other.provider_resource_id) = lower(a.provider_resource_id));

ALTER TABLE ${tenantSchema}.asset_identity_exclusion ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.asset_identity_exclusion FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.asset_identity_exclusion
    USING (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE ${tenantSchema}.canonical_reader_setting ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.canonical_reader_setting FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.canonical_reader_setting
    USING (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE ${tenantSchema}.asset_linking_stats ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.asset_linking_stats FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.asset_linking_stats
    USING (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE ${tenantSchema}.ai_artifact_group ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.ai_artifact_group FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.ai_artifact_group
    USING (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE ${tenantSchema}.ai_artifact_group_member ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.ai_artifact_group_member FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.ai_artifact_group_member
    USING (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid);
