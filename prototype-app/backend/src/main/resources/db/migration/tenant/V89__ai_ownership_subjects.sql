-- migration-guard: tenant-only
-- Ownership Release 3 E1: AI artifacts and AI Grid systems link to their ownership subject. Additive only: a nullable
-- column with a tenant-inclusive FK and a partial index that serves the populate step ("rows without a subject").
-- AI_ARTIFACT and AI_SYSTEM subject types already exist (V22); no backfill here, the maintenance job registers subjects
-- once the AI_GRID domain leaves LEGACY.
ALTER TABLE ${tenantSchema}.ai_security_artifacts
    ADD COLUMN ownership_subject_id uuid,
    ADD CONSTRAINT ai_security_artifacts_ownership_subject_fk FOREIGN KEY (tenant_id, ownership_subject_id)
        REFERENCES ${tenantSchema}.ownership_subject (tenant_id, id);
CREATE INDEX ai_security_artifacts_unlinked_idx ON ${tenantSchema}.ai_security_artifacts (id)
    WHERE ownership_subject_id IS NULL;

ALTER TABLE ${tenantSchema}.ai_grid_systems
    ADD COLUMN ownership_subject_id uuid,
    ADD CONSTRAINT ai_grid_systems_ownership_subject_fk FOREIGN KEY (tenant_id, ownership_subject_id)
        REFERENCES ${tenantSchema}.ownership_subject (tenant_id, id);
CREATE INDEX ai_grid_systems_unlinked_idx ON ${tenantSchema}.ai_grid_systems (id)
    WHERE ownership_subject_id IS NULL;
