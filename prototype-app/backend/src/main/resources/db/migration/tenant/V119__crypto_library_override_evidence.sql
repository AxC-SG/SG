-- migration-guard: tenant-only
-- What backs a tenant's PQC_READY library override. All optional: existing overrides keep their claims unchanged, and one
-- without complete evidence is reported as the tenant's assertion instead of a verified capability.
ALTER TABLE ${tenantSchema}.crypto_library_overrides
    ADD COLUMN evidence_url varchar(500),
    ADD COLUMN evidence_scope varchar(500),
    ADD COLUMN evidence_reviewed_at date,
    ADD COLUMN evidence_condition varchar(500),
    ADD COLUMN evidence_condition_status varchar(20)
        CHECK (evidence_condition_status IN ('MET', 'NOT_MET', 'UNKNOWN', 'NOT_APPLICABLE'));
