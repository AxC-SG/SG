-- migration-guard: tenant-only
-- CBOM component properties the CycloneDX 1.6/1.7 spec declares but V110 did not store: an algorithm's execution
-- environment, implementation platform and certification levels; a key or token's declared identifier; a certificate's
-- serial number. Written only by CbomIngestionService; all optional, so no backfill (re-ingesting a CBOM fills them).

ALTER TABLE ${tenantSchema}.cbom_components
    ADD COLUMN execution_environment text,
    ADD COLUMN implementation_platform text,
    ADD COLUMN certification_levels text[] NOT NULL DEFAULT '{}',
    ADD COLUMN material_id text,
    ADD COLUMN serial_number text;
