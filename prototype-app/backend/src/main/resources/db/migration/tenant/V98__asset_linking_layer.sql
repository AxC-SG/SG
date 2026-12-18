-- migration-guard: tenant-only
-- Asset linking layer (asset dedup requirements §10.1). Source assets stay as evidence; a canonical asset groups the
-- source assets that describe the same real-world host. Writers: AssetIdentityObservationService (observations) and
-- AssetLinkingService (everything else).

-- Latest identity signals per source asset.
CREATE TABLE ${tenantSchema}.asset_identity_observation (
    tenant_id uuid NOT NULL DEFAULT '${tenantId}'::uuid REFERENCES platform.tenants(id),
    asset_id uuid NOT NULL REFERENCES ${tenantSchema}.assets(id) ON DELETE CASCADE,
    source_system varchar(64) NOT NULL,
    connector_instance_id varchar(255),
    cloud_provider varchar(32),
    cloud_instance_id varchar(255),
    cmdb_object_id varchar(255),
    serial_number varchar(255),
    bios_uuid varchar(64),
    fqdn varchar(255),
    short_hostname varchar(255),
    hostname_sourced_from_dns boolean NOT NULL DEFAULT false,
    mac_addresses text[] NOT NULL DEFAULT '{}',
    private_ips inet[] NOT NULL DEFAULT '{}',
    public_ips inet[] NOT NULL DEFAULT '{}',
    observed_at timestamptz NOT NULL DEFAULT now(),
    observation_hash varchar(64) NOT NULL,
    PRIMARY KEY (asset_id),
    CONSTRAINT asset_identity_observation_arrays_capped CHECK (
        coalesce(array_length(mac_addresses, 1), 0) <= 30
        AND coalesce(array_length(private_ips, 1), 0) <= 30
        AND coalesce(array_length(public_ips, 1), 0) <= 30)
);
CREATE INDEX asset_identity_observation_instance_idx ON ${tenantSchema}.asset_identity_observation (cloud_provider, cloud_instance_id)
    WHERE cloud_instance_id IS NOT NULL;
CREATE INDEX asset_identity_observation_object_idx ON ${tenantSchema}.asset_identity_observation (cmdb_object_id)
    WHERE cmdb_object_id IS NOT NULL;
CREATE INDEX asset_identity_observation_serial_idx ON ${tenantSchema}.asset_identity_observation (serial_number)
    WHERE serial_number IS NOT NULL;

-- One row per real-world entity. An ID never changes; a merged-away row is kept for redirects and audit.
CREATE TABLE ${tenantSchema}.canonical_asset (
    tenant_id uuid NOT NULL DEFAULT '${tenantId}'::uuid REFERENCES platform.tenants(id),
    id uuid NOT NULL,
    asset_type varchar(32) NOT NULL,
    display_name varchar(255) NOT NULL,
    status varchar(16) NOT NULL DEFAULT 'ACTIVE',
    merged_into_id uuid REFERENCES ${tenantSchema}.canonical_asset(id),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (id),
    CONSTRAINT canonical_asset_status_check CHECK (status IN ('ACTIVE', 'MERGED_INTO', 'RETIRED')),
    CONSTRAINT canonical_asset_merge_target_check CHECK ((status = 'MERGED_INTO') = (merged_into_id IS NOT NULL))
);
CREATE INDEX canonical_asset_status_idx ON ${tenantSchema}.canonical_asset (status, asset_type);

-- Source asset -> canonical asset. Every linked-type source asset has exactly one row.
CREATE TABLE ${tenantSchema}.canonical_asset_member (
    tenant_id uuid NOT NULL DEFAULT '${tenantId}'::uuid REFERENCES platform.tenants(id),
    asset_id uuid NOT NULL REFERENCES ${tenantSchema}.assets(id) ON DELETE CASCADE,
    canonical_asset_id uuid NOT NULL REFERENCES ${tenantSchema}.canonical_asset(id),
    linked_by varchar(16) NOT NULL,
    linked_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (asset_id),
    CONSTRAINT canonical_asset_member_linked_by_check CHECK (linked_by IN ('RULE', 'MANUAL'))
);
CREATE INDEX canonical_asset_member_canonical_idx ON ${tenantSchema}.canonical_asset_member (canonical_asset_id);

-- Why two members are linked. Rule edges are rebuilt by each evaluation; pinned (MANUAL) edges are human decisions.
CREATE TABLE ${tenantSchema}.asset_link_edge (
    tenant_id uuid NOT NULL DEFAULT '${tenantId}'::uuid REFERENCES platform.tenants(id),
    id uuid NOT NULL,
    left_asset_id uuid NOT NULL REFERENCES ${tenantSchema}.assets(id) ON DELETE CASCADE,
    right_asset_id uuid NOT NULL REFERENCES ${tenantSchema}.assets(id) ON DELETE CASCADE,
    rule varchar(16) NOT NULL,
    matched_values jsonb NOT NULL DEFAULT '{}'::jsonb,
    pinned boolean NOT NULL DEFAULT false,
    actor varchar(255),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (id),
    CONSTRAINT asset_link_edge_ordered CHECK (left_asset_id < right_asset_id),
    CONSTRAINT asset_link_edge_pinned_rule CHECK (pinned = (rule = 'MANUAL')),
    CONSTRAINT asset_link_edge_unique UNIQUE (left_asset_id, right_asset_id, rule)
);
CREATE INDEX asset_link_edge_right_idx ON ${tenantSchema}.asset_link_edge (right_asset_id);

-- Manual "never link these two" pairs, respected by every rule.
CREATE TABLE ${tenantSchema}.asset_link_block (
    tenant_id uuid NOT NULL DEFAULT '${tenantId}'::uuid REFERENCES platform.tenants(id),
    left_asset_id uuid NOT NULL REFERENCES ${tenantSchema}.assets(id) ON DELETE CASCADE,
    right_asset_id uuid NOT NULL REFERENCES ${tenantSchema}.assets(id) ON DELETE CASCADE,
    reason varchar(500),
    actor varchar(255) NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (left_asset_id, right_asset_id),
    CONSTRAINT asset_link_block_ordered CHECK (left_asset_id < right_asset_id)
);
CREATE INDEX asset_link_block_right_idx ON ${tenantSchema}.asset_link_block (right_asset_id);

-- Groups that rules could not link automatically (conflicts, oversize keys, two members from one source).
CREATE TABLE ${tenantSchema}.asset_link_review_item (
    tenant_id uuid NOT NULL DEFAULT '${tenantId}'::uuid REFERENCES platform.tenants(id),
    id uuid NOT NULL,
    kind varchar(16) NOT NULL,
    item_key varchar(128) NOT NULL,
    asset_ids uuid[] NOT NULL,
    evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
    status varchar(16) NOT NULL DEFAULT 'OPEN',
    resolution varchar(16),
    resolved_by varchar(255),
    resolved_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (id),
    CONSTRAINT asset_link_review_item_kind_check CHECK (kind IN ('CONFLICT', 'SUGGESTION', 'OVERSIZE', 'SAME_SOURCE')),
    CONSTRAINT asset_link_review_item_status_check CHECK (status IN ('OPEN', 'RESOLVED', 'OBSOLETE')),
    CONSTRAINT asset_link_review_item_resolution_check CHECK (resolution IS NULL OR resolution IN ('LINK', 'KEEP_SEPARATE'))
);
CREATE UNIQUE INDEX asset_link_review_item_open_key ON ${tenantSchema}.asset_link_review_item (item_key) WHERE status = 'OPEN';
CREATE INDEX asset_link_review_item_status_idx ON ${tenantSchema}.asset_link_review_item (status, last_seen_at DESC);

-- Append-only audit of every link change. IDs only; no foreign keys so history outlives the rows it names.
CREATE TABLE ${tenantSchema}.asset_link_event (
    tenant_id uuid NOT NULL DEFAULT '${tenantId}'::uuid REFERENCES platform.tenants(id),
    id uuid NOT NULL,
    event_type varchar(24) NOT NULL,
    canonical_asset_id uuid,
    asset_id uuid,
    payload jsonb NOT NULL DEFAULT '{}'::jsonb,
    actor varchar(255) NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (id),
    CONSTRAINT asset_link_event_type_check CHECK (event_type IN
        ('LINKED', 'UNLINKED', 'MERGED', 'SPLIT', 'MANUAL_LINK', 'MANUAL_UNLINK', 'REVIEW_RESOLVED', 'CREATED', 'RETIRED'))
);
CREATE INDEX asset_link_event_canonical_idx ON ${tenantSchema}.asset_link_event (canonical_asset_id, occurred_at DESC);
CREATE INDEX asset_link_event_asset_idx ON ${tenantSchema}.asset_link_event (asset_id, occurred_at DESC);

CREATE FUNCTION ${tenantSchema}.asset_link_event_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'asset_link_event is append-only' USING ERRCODE = 'insufficient_privilege';
END;
$$;
CREATE TRIGGER asset_link_event_append_only BEFORE UPDATE OR DELETE ON ${tenantSchema}.asset_link_event
    FOR EACH ROW EXECUTE FUNCTION ${tenantSchema}.asset_link_event_append_only();

-- Per-tenant pause of automatic linking (§9.4). No row means not paused.
CREATE TABLE ${tenantSchema}.asset_linking_setting (
    tenant_id uuid NOT NULL DEFAULT '${tenantId}'::uuid REFERENCES platform.tenants(id),
    auto_link_paused boolean NOT NULL DEFAULT false,
    updated_by varchar(255) NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id)
);

ALTER TABLE ${tenantSchema}.asset_identity_observation ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.asset_identity_observation FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.asset_identity_observation
    USING (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE ${tenantSchema}.canonical_asset ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.canonical_asset FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.canonical_asset
    USING (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE ${tenantSchema}.canonical_asset_member ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.canonical_asset_member FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.canonical_asset_member
    USING (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE ${tenantSchema}.asset_link_edge ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.asset_link_edge FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.asset_link_edge
    USING (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE ${tenantSchema}.asset_link_block ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.asset_link_block FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.asset_link_block
    USING (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE ${tenantSchema}.asset_link_review_item ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.asset_link_review_item FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.asset_link_review_item
    USING (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE ${tenantSchema}.asset_link_event ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.asset_link_event FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.asset_link_event
    USING (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE ${tenantSchema}.asset_linking_setting ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${tenantSchema}.asset_linking_setting FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ${tenantSchema}.asset_linking_setting
    USING (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.current_tenant_id', true), '')::uuid);
