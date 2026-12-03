-- migration-guard: platform-only
-- A preview runs one exact rule version beside the live one, for named test tenants. Distribution is never changed.
CREATE TABLE platform.ai_grid_policy_previews (
    id uuid PRIMARY KEY,
    policy_id varchar(128) NOT NULL,
    policy_version varchar(32) NOT NULL,
    package_digest varchar(64) NOT NULL,
    target_tenant_ids_json jsonb NOT NULL,
    parameters_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    note text NOT NULL,
    started_by varchar(255) NOT NULL,
    started_at timestamptz NOT NULL DEFAULT now(),
    ended_by varchar(255),
    ended_at timestamptz,
    CONSTRAINT ai_grid_policy_previews_version_fk FOREIGN KEY (policy_id, policy_version)
        REFERENCES platform.ai_grid_policy_versions (policy_id, version),
    CONSTRAINT ai_grid_policy_previews_targets_check
        CHECK (jsonb_typeof(target_tenant_ids_json) = 'array' AND jsonb_array_length(target_tenant_ids_json) > 0)
);
CREATE UNIQUE INDEX ai_grid_policy_previews_one_active ON platform.ai_grid_policy_previews (policy_id)
    WHERE ended_at IS NULL;
