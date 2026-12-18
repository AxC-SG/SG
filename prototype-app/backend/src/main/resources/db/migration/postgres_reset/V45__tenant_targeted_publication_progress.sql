-- migration-guard: platform-only
-- The tenant publication worker must store these fields even when targeted routing is disabled.
ALTER TABLE platform.tenant_intelligence_processing
    ADD COLUMN IF NOT EXISTS targeted_revision bigint,
    ADD COLUMN IF NOT EXISTS targeted_generation bigint,
    ADD COLUMN IF NOT EXISTS ranking_rollups_complete boolean NOT NULL DEFAULT false;
