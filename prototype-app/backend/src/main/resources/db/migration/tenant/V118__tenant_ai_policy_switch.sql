-- migration-guard: tenant-only
-- A tenant has one choice per AI policy: on (the default) or off. DISABLED means a tenant admin turned the policy off;
-- every other stored value was a platform default and becomes ENABLED. platform_policy_version is the version this
-- tenant's resources were last checked with; clearing it makes the rollout job check every tenant once.

UPDATE ai_grid_policy_selections
   SET selection = CASE WHEN selection = 'DISABLED' AND configuration_source = 'TENANT_OVERRIDE'
                        THEN 'DISABLED' ELSE 'ENABLED' END,
       platform_policy_version = NULL;
ALTER TABLE ai_grid_policy_selections DROP CONSTRAINT ai_grid_policy_selections_selection_check;
ALTER TABLE ai_grid_policy_selections ADD CONSTRAINT ai_grid_policy_selections_selection_check
    CHECK (selection IN ('ENABLED', 'DISABLED'));
ALTER TABLE ai_grid_policy_selections
    DROP COLUMN platform_default_selection,
    DROP COLUMN configuration_source;

-- Set while a finding is deferred only because its policy is off or paused, so turning the policy on again restores
-- exactly those findings and never one that a person deferred.
ALTER TABLE findings ADD COLUMN suppressed_by_policy_id varchar(128);
CREATE INDEX idx_findings_suppressed_by_policy ON findings (tenant_id, suppressed_by_policy_id)
    WHERE suppressed_by_policy_id IS NOT NULL;

DROP TABLE ai_grid_preview_results;
