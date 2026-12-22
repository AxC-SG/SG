-- A tenant's own minimum versions for an in-house fork or a catalog library it ships differently.
-- All optional: an override without versions keeps the plain PQC_READY / UPGRADE_NEEDED / NOT_CRYPTO verdict.
ALTER TABLE ${tenantSchema}.crypto_library_overrides
    ADD COLUMN ml_kem_min_version varchar(64),
    ADD COLUMN ml_dsa_min_version varchar(64),
    ADD COLUMN slh_dsa_min_version varchar(64),
    ADD COLUMN hybrid_tls_min_version varchar(64);
