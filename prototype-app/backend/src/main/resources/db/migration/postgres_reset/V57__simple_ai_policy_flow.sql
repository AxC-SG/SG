-- migration-guard: platform-only
-- One simple flow for AI policies. The catalog in the repository decides which version is live; a live policy runs for
-- every tenant unless the tenant turned it off. The approval, certification, preview, rollout and deprecation tables,
-- triggers and functions that used to sit between a package and a tenant are removed.
--
-- platform.ai_grid_policy_versions keeps every version. lifecycle is now one of
--   DRAFT       known, not live
--   PUBLISHED   the one live version of the policy
--   SUPERSEDED  was live, replaced by a newer version
--   RETIRED     withdrawn; its findings are closed
-- platform.ai_grid_policy_distribution keeps one row per policy: whether the platform paused it for every tenant.

DROP TRIGGER IF EXISTS trg_ai_grid_approved_package_publication ON platform.ai_grid_policy_versions;
DROP TRIGGER IF EXISTS trg_ai_grid_phase_1_preview_digest_change ON platform.ai_grid_policy_versions;
DROP TRIGGER IF EXISTS trg_ai_grid_approved_package_immutable ON platform.ai_grid_policy_versions;
DROP TRIGGER IF EXISTS trg_ai_grid_distribution_approval ON platform.ai_grid_policy_distribution;

-- A policy that raised no findings before (not available, or switched off or preview-only by default) starts paused.
ALTER TABLE platform.ai_grid_policy_distribution ADD COLUMN paused boolean NOT NULL DEFAULT false;
UPDATE platform.ai_grid_policy_distribution
   SET paused = NOT available OR default_selection IN ('DISABLED', 'PREVIEW')
             OR rollout_stage IN ('PAUSED', 'RETIRED');

ALTER TABLE platform.ai_grid_policy_versions DROP CONSTRAINT ai_grid_policy_versions_lifecycle_check;
ALTER TABLE platform.ai_grid_policy_versions DROP CONSTRAINT ai_grid_policy_active_digest_check;
-- The pinned version is the one tenants ran. Another published version steps back first (one live version per policy).
UPDATE platform.ai_grid_policy_versions v
   SET lifecycle = 'SUPERSEDED'
  FROM platform.ai_grid_policy_distribution d
 WHERE d.policy_id = v.policy_id AND d.pinned_version IS NOT NULL
   AND v.version <> d.pinned_version AND v.lifecycle IN ('PUBLISHED', 'CANARY');
UPDATE platform.ai_grid_policy_versions v
   SET lifecycle = 'PUBLISHED', published_at = coalesce(v.published_at, now())
  FROM platform.ai_grid_policy_distribution d
 WHERE d.policy_id = v.policy_id AND v.version = d.pinned_version
   AND v.lifecycle IN ('VALIDATED', 'APPROVED', 'CANARY');
UPDATE platform.ai_grid_policy_versions SET lifecycle = 'DRAFT' WHERE lifecycle IN ('VALIDATED', 'APPROVED', 'CANARY');
UPDATE platform.ai_grid_policy_versions SET lifecycle = 'RETIRED' WHERE lifecycle = 'DEPRECATED';
ALTER TABLE platform.ai_grid_policy_versions ADD CONSTRAINT ai_grid_policy_versions_lifecycle_check
    CHECK (lifecycle IN ('DRAFT', 'PUBLISHED', 'SUPERSEDED', 'RETIRED'));
ALTER TABLE platform.ai_grid_policy_versions ADD CONSTRAINT ai_grid_policy_live_digest_check
    CHECK (lifecycle <> 'PUBLISHED' OR package_digest IS NOT NULL);

-- What the catalog file says about the version: draft (still being tested), released or retired.
ALTER TABLE platform.ai_grid_policy_versions ADD COLUMN catalog_status varchar(16) NOT NULL DEFAULT 'DRAFT'
    CONSTRAINT ai_grid_policy_catalog_status_check CHECK (catalog_status IN ('DRAFT', 'RELEASED', 'RETIRED'));

ALTER TABLE platform.ai_grid_policy_distribution
    DROP COLUMN available,
    DROP COLUMN default_selection,
    DROP COLUMN rollout_stage,
    DROP COLUMN canary_tenant_ids_json,
    DROP COLUMN pinned_version,
    DROP COLUMN approved_package_digest,
    DROP COLUMN release_decision_id;

ALTER TABLE platform.ai_grid_policy_versions
    DROP COLUMN default_selection,
    DROP COLUMN approved_by,
    DROP COLUMN approved_at,
    DROP COLUMN governance_status,
    DROP COLUMN governance_notes,
    DROP COLUMN tenant_configurable;

DROP TABLE platform.ai_grid_policy_previews;
DROP TABLE platform.ai_grid_policy_rollout_tasks;
DROP TABLE platform.ai_grid_policy_rollouts;
DROP TABLE platform.ai_grid_policy_deprecation_tasks;
DROP TABLE platform.ai_grid_policy_deprecations;
DROP TABLE platform.ai_grid_policy_inactivation_tasks;
DROP TABLE platform.ai_grid_policy_replacements;
DROP TABLE platform.ai_grid_policy_dev_deployments;
DROP TABLE platform.ai_grid_policy_candidates;
DROP TABLE platform.ai_grid_policy_release_bindings;
DROP TABLE platform.ai_grid_policy_release_decisions;
DROP TABLE platform.ai_grid_correlation_precision_reviews;
DROP TABLE platform.ai_grid_precision_adjudications;
DROP TABLE platform.ai_grid_precision_labels;
DROP TABLE platform.ai_grid_precision_samples;
DROP TABLE platform.ai_grid_precision_reviews;
DROP TABLE platform.ai_grid_answer_key_results;
DROP TABLE platform.ai_grid_answer_key_cases;
DROP TABLE platform.ai_grid_answer_key_runs;
DROP TABLE platform.ai_grid_answer_key_environments;
DROP TABLE platform.ai_grid_phase_1_preview_gate_evidence;
DROP TABLE platform.ai_grid_phase_1_preview_release;
DROP TABLE platform.ai_grid_phase_1_release_gate_evidence;
DROP TABLE platform.ai_grid_release_manifest_items;
DROP TABLE platform.ai_grid_release_gate_evidence;
DROP TABLE platform.ai_grid_release_decisions;

DROP FUNCTION platform.require_ai_grid_approved_package();
DROP FUNCTION platform.require_ai_grid_distribution_approval();
DROP FUNCTION platform.require_ai_grid_rollout_approval();
DROP FUNCTION platform.pause_ai_grid_revoked_distribution();
DROP FUNCTION platform.invalidate_ai_grid_phase_1_preview_on_digest_change();
DROP FUNCTION platform.ai_grid_policy_release_decisions_immutable();
DROP FUNCTION platform.reject_ai_grid_release_manifest_mutation();
DROP FUNCTION platform.ai_grid_approved_decision_matches(varchar, varchar, varchar, uuid);
DROP FUNCTION platform.ai_grid_policy_visible_to_tenant(boolean, varchar, jsonb, uuid);
DROP FUNCTION platform.prevent_ai_grid_approved_package_mutation();

-- A stored version never changes. Only its lifecycle, publication time and catalog status move.
CREATE FUNCTION platform.prevent_ai_grid_policy_version_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.package_digest IS NOT NULL AND
       to_jsonb(OLD) - 'lifecycle' - 'published_at' - 'catalog_status'
       IS DISTINCT FROM to_jsonb(NEW) - 'lifecycle' - 'published_at' - 'catalog_status' THEN
        RAISE EXCEPTION 'AI Grid policy % version % is stored and cannot change; add a new version', OLD.policy_id, OLD.version;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER trg_ai_grid_policy_version_immutable BEFORE UPDATE ON platform.ai_grid_policy_versions
    FOR EACH ROW EXECUTE FUNCTION platform.prevent_ai_grid_policy_version_change();
