-- migration-guard: tenant-only
-- A protocol's IKEv2 transforms, and which version of the CBOM reader produced a document's stored rows. TLS groups and
-- signature schemes are kept inside the existing cbom_components.cipher_suites. Rows written before this migration keep
-- a null reader version: details the older reader discarded can only come back from the original file.
ALTER TABLE ${tenantSchema}.cbom_components
    ADD COLUMN ikev2_transform_types jsonb;

ALTER TABLE ${tenantSchema}.bom_ingestion_records
    ADD COLUMN cbom_extractor_version integer,
    ADD COLUMN cbom_extracted_at timestamptz;

-- One successful run per document, rule package, evaluator and reader version: a re-read document is assessed again.
ALTER TABLE ${tenantSchema}.cbom_assessment_runs
    ADD COLUMN cbom_extractor_version integer;
DROP INDEX ${tenantSchema}.uk_cbom_assessment_reproducible;
CREATE UNIQUE INDEX uk_cbom_assessment_reproducible
    ON ${tenantSchema}.cbom_assessment_runs(bom_id, rule_package_digest, evaluator_version, COALESCE(cbom_extractor_version, 0))
    WHERE status IN ('QUEUED','RUNNING','SUCCEEDED');
