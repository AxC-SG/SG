-- migration-guard: tenant-only
-- Ownership cleanup (plan 15.5): AI Grid owners are canonical effective assignments, so the AI artifact owner columns
-- and the AI Grid owner history have no writer left. Forward-only and irreversible; tenant data is disposable test data.
-- The AI Grid coverage tables keep owner_name: it is filled from the canonical owner when coverage is materialized.
DROP TABLE IF EXISTS ${tenantSchema}.ai_grid_owner_history;
ALTER TABLE ${tenantSchema}.ai_security_artifacts
    DROP CONSTRAINT IF EXISTS ai_security_artifacts_owner_confidence_check,
    DROP CONSTRAINT IF EXISTS ai_security_artifacts_owner_state_check,
    DROP COLUMN IF EXISTS owner_name,
    DROP COLUMN IF EXISTS owner_state,
    DROP COLUMN IF EXISTS owner_source,
    DROP COLUMN IF EXISTS owner_confidence,
    DROP COLUMN IF EXISTS owner_confidence_method,
    DROP COLUMN IF EXISTS owner_confidence_method_version,
    DROP COLUMN IF EXISTS owner_updated_at;
