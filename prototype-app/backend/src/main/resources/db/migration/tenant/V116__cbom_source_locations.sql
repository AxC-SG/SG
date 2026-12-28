-- migration-guard: tenant-only
-- Add optional declared source evidence; existing assets and history remain untouched.
ALTER TABLE ${tenantSchema}.cbom_components
    ADD COLUMN source_locations jsonb NOT NULL DEFAULT '[]'::jsonb
    CHECK (jsonb_typeof(source_locations) = 'array');
