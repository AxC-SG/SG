-- migration-guard: tenant-only
-- AI-context risk (AI vulnerability scope plan, Phase 3). Risk (findings.risk_score) is set for every finding kind by the
-- tenant's Findings Score configuration through one write path (FindingRiskService), which stores the matched rules
-- with it. Tenant V99 is the asset linking phases 3-7 migration on main; this file follows it.

ALTER TABLE ${tenantSchema}.findings
    -- Matched rules: [{option, operator, value, actual, points, floor}], strongest first.
    ADD COLUMN risk_reasons jsonb NOT NULL DEFAULT '[]'::jsonb,
    -- risk_policies.findings_score_version the stored Risk was computed with.
    ADD COLUMN risk_config_version integer,
    ADD COLUMN risk_scored_at timestamp with time zone,
    -- Earliest time an AI Grid fact used by the stored Risk stops counting; the risk sweep rescores after it.
    ADD COLUMN risk_context_valid_until timestamp with time zone,
    -- Start of the remediation clock; null means first_observed_at. A recurrence that restarts the clock sets it.
    ADD COLUMN sla_started_at timestamp with time zone,
    -- A person set the due date; rescoring keeps it.
    ADD COLUMN due_at_manual boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT findings_risk_reasons_array_check CHECK (jsonb_typeof(risk_reasons) = 'array');

UPDATE ${tenantSchema}.findings f
   SET due_at_manual = true
 WHERE EXISTS (SELECT 1 FROM ${tenantSchema}.finding_events e
                WHERE e.finding_id = f.id AND e.event_type = 'DUE_DATE_UPDATED');

CREATE INDEX findings_risk_context_valid_until_idx
    ON ${tenantSchema}.findings (risk_context_valid_until)
 WHERE risk_context_valid_until IS NOT NULL;

ALTER TABLE ${tenantSchema}.finding_list_projection
    ADD COLUMN risk_reasons jsonb NOT NULL DEFAULT '[]'::jsonb;

-- Points model: every tenant returns to the recommended configuration (no active customers; plan decision 5).
-- A null configuration reads as the recommended one. The version moves so stored Risk is recomputed.
ALTER TABLE ${tenantSchema}.risk_policies
    ADD COLUMN findings_score_version integer NOT NULL DEFAULT 1;

UPDATE ${tenantSchema}.risk_policies
   SET findings_score_config = NULL,
       findings_score_version = findings_score_version + 1;

-- Rescoring triggers (Phase 3 §8). Each queues RISK_RESCORE for the open findings whose Risk inputs changed; the
-- finding_delta_queue worker rescores them through FindingRiskService and writes only when something changes. Every
-- trigger fires only when a column that feeds Risk actually changes, so routine ingestion updates queue nothing.

-- Lookups used by the triggers and by FindingRiskContext.
CREATE INDEX IF NOT EXISTS ai_bom_declared_resources_linked_artifact_idx
    ON ${tenantSchema}.ai_bom_declared_resources (linked_artifact_id) WHERE linked_artifact_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ai_grid_snapshot_manifests_scope_artifact_idx
    ON ${tenantSchema}.ai_grid_snapshot_manifests (scope_key, artifact_id);
CREATE INDEX IF NOT EXISTS ai_grid_exposure_associations_artifact_idx
    ON ${tenantSchema}.ai_grid_exposure_associations (artifact_id) WHERE artifact_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ai_grid_exposure_paths_root_cause_idx
    ON ${tenantSchema}.ai_grid_exposure_paths (root_cause_artifact_id);
CREATE INDEX IF NOT EXISTS ai_grid_exposure_paths_finding_idx
    ON ${tenantSchema}.ai_grid_exposure_paths (finding_id) WHERE finding_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ai_grid_system_memberships_artifact_idx
    ON ${tenantSchema}.ai_grid_system_memberships (artifact_id);

-- Queues the given findings that are still open or suppressed. Coalesces with a pending entry for the same finding.
CREATE FUNCTION ${tenantSchema}.enqueue_risk_rescore(finding_ids uuid[], tag text)
RETURNS void LANGUAGE sql SET search_path = pg_catalog AS $$
    INSERT INTO ${tenantSchema}.finding_delta_queue (event_type, tenant_id, component_id, source_tag, dedupe_key)
    SELECT 'RISK_RESCORE', f.tenant_id, f.id, tag, 'risk:' || f.tenant_id || ':' || f.id
      FROM ${tenantSchema}.findings f
     WHERE f.id = ANY (finding_ids) AND f.status IN ('OPEN', 'SUPPRESSED')
    ON CONFLICT (dedupe_key) WHERE status = 'PENDING' DO NOTHING;
$$;

-- Findings whose AI context comes from any of the artifacts (the three links of FindingRiskContext, plus every
-- finding whose artifacts lie on an exposure path through them).
CREATE FUNCTION ${tenantSchema}.risk_findings_for_artifacts(artifacts uuid[])
RETURNS uuid[] LANGUAGE sql STABLE SET search_path = pg_catalog AS $$
    SELECT coalesce(array_agg(DISTINCT x.finding_id), '{}'::uuid[]) FROM (
        SELECT fs.finding_id FROM ${tenantSchema}.finding_subjects fs
         WHERE fs.subject_type = 'ARTIFACT' AND fs.subject_id = ANY (artifacts)
        UNION
        SELECT fs.finding_id FROM ${tenantSchema}.finding_subjects fs
          JOIN ${tenantSchema}.ai_grid_systems s ON s.id = fs.subject_id
          JOIN ${tenantSchema}.ai_grid_system_revisions r ON r.system_id = s.id AND r.revision = s.current_revision
          JOIN ${tenantSchema}.ai_grid_system_memberships m ON m.system_revision_id = r.id
         WHERE fs.subject_role = 'PRIMARY' AND fs.subject_type IN ('SYSTEM', 'AI_SYSTEM')
           AND m.artifact_id = ANY (artifacts)
        UNION
        SELECT p.finding_id FROM ${tenantSchema}.ai_grid_exposure_paths p
         WHERE p.finding_id IS NOT NULL AND p.root_cause_artifact_id = ANY (artifacts)
        UNION
        SELECT p.finding_id FROM ${tenantSchema}.ai_grid_exposure_associations a
          JOIN ${tenantSchema}.ai_grid_exposure_paths p ON p.id = a.exposure_path_id
         WHERE p.finding_id IS NOT NULL AND a.artifact_id = ANY (artifacts)
        UNION
        SELECT fs.finding_id FROM ${tenantSchema}.finding_subjects fs
          JOIN ${tenantSchema}.ai_grid_exposure_paths p ON p.id = fs.subject_id
         WHERE fs.subject_type = 'EXPOSURE_PATH' AND (p.root_cause_artifact_id = ANY (artifacts) OR EXISTS (
               SELECT 1 FROM ${tenantSchema}.ai_grid_exposure_associations a
                WHERE a.exposure_path_id = p.id AND a.artifact_id = ANY (artifacts)))
        UNION
        SELECT l.finding_id FROM ${tenantSchema}.ai_bom_resource_vulnerability_links l
          JOIN ${tenantSchema}.ai_bom_declared_resources r ON r.id = l.declared_resource_id
         WHERE r.linked_artifact_id = ANY (artifacts)
    ) x;
$$;

-- Asset attributes that rules can test (criticality, environment, type, state, cloud provider and region).
CREATE FUNCTION ${tenantSchema}.risk_rescore_on_asset()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    PERFORM ${tenantSchema}.enqueue_risk_rescore(ARRAY(
        SELECT f.id FROM ${tenantSchema}.findings f WHERE f.asset_id = NEW.id), 'asset-changed');
    RETURN NULL;
END $$;
CREATE TRIGGER risk_rescore_on_asset
    AFTER UPDATE OF business_criticality, environment, type, state, cloud_provider, cloud_region
    ON ${tenantSchema}.assets FOR EACH ROW
    WHEN (ROW(OLD.business_criticality, OLD.environment, OLD.type, OLD.state, OLD.cloud_provider, OLD.cloud_region)
          IS DISTINCT FROM ROW(NEW.business_criticality, NEW.environment, NEW.type, NEW.state, NEW.cloud_provider,
                               NEW.cloud_region))
    EXECUTE FUNCTION ${tenantSchema}.risk_rescore_on_asset();

-- A finding's own owner link or severity override.
CREATE FUNCTION ${tenantSchema}.risk_rescore_on_finding()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    PERFORM ${tenantSchema}.enqueue_risk_rescore(ARRAY[NEW.id], 'finding-changed');
    RETURN NULL;
END $$;
CREATE TRIGGER risk_rescore_on_finding
    AFTER UPDATE OF ownership_subject_id, severity_override ON ${tenantSchema}.findings FOR EACH ROW
    WHEN (OLD.ownership_subject_id IS DISTINCT FROM NEW.ownership_subject_id
          OR OLD.severity_override IS DISTINCT FROM NEW.severity_override)
    EXECUTE FUNCTION ${tenantSchema}.risk_rescore_on_finding();

-- The effective owner of a subject changed (the cache follows every assignment change).
CREATE FUNCTION ${tenantSchema}.risk_rescore_on_owner()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    PERFORM ${tenantSchema}.enqueue_risk_rescore(ARRAY(
        SELECT f.id FROM ${tenantSchema}.findings f WHERE f.ownership_subject_id = NEW.subject_id), 'owner-changed');
    RETURN NULL;
END $$;
CREATE TRIGGER risk_rescore_on_owner
    AFTER UPDATE ON ${tenantSchema}.ownership_effective_cache FOR EACH ROW
    WHEN (NEW.role = 'TECHNICAL_OWNER' AND (OLD.owner_team_id IS DISTINCT FROM NEW.owner_team_id
          OR OLD.ownership_status IS DISTINCT FROM NEW.ownership_status))
    EXECUTE FUNCTION ${tenantSchema}.risk_rescore_on_owner();

-- A team rename changes the owner name rules test.
CREATE FUNCTION ${tenantSchema}.risk_rescore_on_team()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    PERFORM ${tenantSchema}.enqueue_risk_rescore(ARRAY(
        SELECT f.id FROM ${tenantSchema}.findings f
          JOIN ${tenantSchema}.ownership_effective_cache c ON c.subject_id = f.ownership_subject_id
         WHERE c.owner_team_id = NEW.id AND c.role = 'TECHNICAL_OWNER'), 'team-renamed');
    RETURN NULL;
END $$;
CREATE TRIGGER risk_rescore_on_team
    AFTER UPDATE OF name ON ${tenantSchema}.team FOR EACH ROW
    WHEN (OLD.name IS DISTINCT FROM NEW.name)
    EXECUTE FUNCTION ${tenantSchema}.risk_rescore_on_team();

-- An AI-BOM link added, retired or moved.
CREATE FUNCTION ${tenantSchema}.risk_rescore_on_ai_bom_link()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    PERFORM ${tenantSchema}.enqueue_risk_rescore(
        CASE WHEN TG_OP = 'UPDATE' THEN ARRAY[OLD.finding_id, NEW.finding_id] ELSE ARRAY[NEW.finding_id] END,
        'ai-bom-link');
    RETURN NULL;
END $$;
CREATE TRIGGER risk_rescore_on_ai_bom_link_insert
    AFTER INSERT ON ${tenantSchema}.ai_bom_resource_vulnerability_links FOR EACH ROW
    EXECUTE FUNCTION ${tenantSchema}.risk_rescore_on_ai_bom_link();
CREATE TRIGGER risk_rescore_on_ai_bom_link_update
    AFTER UPDATE OF status, finding_id ON ${tenantSchema}.ai_bom_resource_vulnerability_links FOR EACH ROW
    WHEN (OLD.status IS DISTINCT FROM NEW.status OR OLD.finding_id IS DISTINCT FROM NEW.finding_id)
    EXECUTE FUNCTION ${tenantSchema}.risk_rescore_on_ai_bom_link();

-- A declared AI-BOM resource linked to (or unlinked from) a deployed artifact.
CREATE FUNCTION ${tenantSchema}.risk_rescore_on_ai_bom_resource()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    PERFORM ${tenantSchema}.enqueue_risk_rescore(ARRAY(
        SELECT l.finding_id FROM ${tenantSchema}.ai_bom_resource_vulnerability_links l
         WHERE l.declared_resource_id = NEW.id), 'ai-bom-resource');
    RETURN NULL;
END $$;
CREATE TRIGGER risk_rescore_on_ai_bom_resource
    AFTER UPDATE OF deployment_state, linked_artifact_id ON ${tenantSchema}.ai_bom_declared_resources FOR EACH ROW
    WHEN (OLD.deployment_state IS DISTINCT FROM NEW.deployment_state
          OR OLD.linked_artifact_id IS DISTINCT FROM NEW.linked_artifact_id)
    EXECUTE FUNCTION ${tenantSchema}.risk_rescore_on_ai_bom_resource();

-- Outside evidence (reachability, data, identity) about an artifact.
CREATE FUNCTION ${tenantSchema}.risk_rescore_on_host_fact()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    PERFORM ${tenantSchema}.enqueue_risk_rescore(
        ${tenantSchema}.risk_findings_for_artifacts(ARRAY[NEW.artifact_id]), 'ai-grid-host-fact');
    RETURN NULL;
END $$;
CREATE TRIGGER risk_rescore_on_host_fact
    AFTER INSERT OR UPDATE ON ${tenantSchema}.ai_grid_host_context_facts FOR EACH ROW
    EXECUTE FUNCTION ${tenantSchema}.risk_rescore_on_host_fact();

-- A discovery scope completed: its snapshot becomes the current configuration evidence for its artifacts (and the
-- artifacts it no longer lists lose theirs). One trigger call per scope, not per fact.
CREATE FUNCTION ${tenantSchema}.risk_rescore_on_scope()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    PERFORM ${tenantSchema}.enqueue_risk_rescore(${tenantSchema}.risk_findings_for_artifacts(ARRAY(
        SELECT DISTINCT m.artifact_id FROM ${tenantSchema}.ai_grid_snapshot_manifests m
         WHERE m.scope_key = NEW.scope_key)), 'ai-grid-scope');
    RETURN NULL;
END $$;
CREATE TRIGGER risk_rescore_on_scope_insert
    AFTER INSERT ON ${tenantSchema}.ai_security_snapshot_scopes FOR EACH ROW
    WHEN (NEW.status = 'COMPLETE')
    EXECUTE FUNCTION ${tenantSchema}.risk_rescore_on_scope();
CREATE TRIGGER risk_rescore_on_scope_update
    AFTER UPDATE OF status ON ${tenantSchema}.ai_security_snapshot_scopes FOR EACH ROW
    WHEN (OLD.status IS DISTINCT FROM NEW.status AND NEW.status = 'COMPLETE')
    EXECUTE FUNCTION ${tenantSchema}.risk_rescore_on_scope();

-- An exposure path validated, demoted, closed, re-rated or attached to a finding.
CREATE FUNCTION ${tenantSchema}.risk_rescore_on_exposure_path()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    PERFORM ${tenantSchema}.enqueue_risk_rescore(${tenantSchema}.risk_findings_for_artifacts(ARRAY(
        SELECT NEW.root_cause_artifact_id
        UNION SELECT a.artifact_id FROM ${tenantSchema}.ai_grid_exposure_associations a
               WHERE a.exposure_path_id = NEW.id AND a.artifact_id IS NOT NULL))
        || CASE WHEN TG_OP = 'UPDATE' THEN ARRAY[OLD.finding_id, NEW.finding_id] ELSE ARRAY[NEW.finding_id] END,
        'ai-grid-exposure');
    RETURN NULL;
END $$;
CREATE TRIGGER risk_rescore_on_exposure_path_insert
    AFTER INSERT ON ${tenantSchema}.ai_grid_exposure_paths FOR EACH ROW
    EXECUTE FUNCTION ${tenantSchema}.risk_rescore_on_exposure_path();
CREATE TRIGGER risk_rescore_on_exposure_path_update
    AFTER UPDATE OF state, status, severity, finding_id, root_cause_artifact_id
    ON ${tenantSchema}.ai_grid_exposure_paths FOR EACH ROW
    WHEN (ROW(OLD.state, OLD.status, OLD.severity, OLD.finding_id, OLD.root_cause_artifact_id)
          IS DISTINCT FROM ROW(NEW.state, NEW.status, NEW.severity, NEW.finding_id, NEW.root_cause_artifact_id))
    EXECUTE FUNCTION ${tenantSchema}.risk_rescore_on_exposure_path();

-- An artifact joined an exposure path after the path row was written.
CREATE FUNCTION ${tenantSchema}.risk_rescore_on_exposure_association()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    PERFORM ${tenantSchema}.enqueue_risk_rescore(
        ${tenantSchema}.risk_findings_for_artifacts(ARRAY[NEW.artifact_id])
        || ARRAY(SELECT p.finding_id FROM ${tenantSchema}.ai_grid_exposure_paths p WHERE p.id = NEW.exposure_path_id),
        'ai-grid-exposure');
    RETURN NULL;
END $$;
CREATE TRIGGER risk_rescore_on_exposure_association
    AFTER INSERT ON ${tenantSchema}.ai_grid_exposure_associations FOR EACH ROW
    WHEN (NEW.artifact_id IS NOT NULL)
    EXECUTE FUNCTION ${tenantSchema}.risk_rescore_on_exposure_association();

-- A system's membership moved to a new revision, or the system was retired.
CREATE FUNCTION ${tenantSchema}.risk_rescore_on_system()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    PERFORM ${tenantSchema}.enqueue_risk_rescore(ARRAY(
        SELECT fs.finding_id FROM ${tenantSchema}.finding_subjects fs
         WHERE fs.subject_id = NEW.id AND fs.subject_type IN ('SYSTEM', 'AI_SYSTEM')), 'ai-grid-system');
    RETURN NULL;
END $$;
CREATE TRIGGER risk_rescore_on_system
    AFTER UPDATE OF current_revision, status ON ${tenantSchema}.ai_grid_systems FOR EACH ROW
    WHEN (OLD.current_revision IS DISTINCT FROM NEW.current_revision OR OLD.status IS DISTINCT FROM NEW.status)
    EXECUTE FUNCTION ${tenantSchema}.risk_rescore_on_system();
