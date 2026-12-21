-- migration-guard: tenant-only
-- CBOM parsing on CycloneDX spec field names, and classification by algorithm identity.
-- Adds the spec fields the parser now reads, the derived class columns the classifier fills,
-- a reference from a certificate or key material to the algorithm it uses, and the optional rules
-- a tenant disabled. signature_algorithm is dropped: a certificate's signature algorithm is the
-- component its signatureAlgorithmRef names.
-- No customers exist yet, so rows of the removed UNKNOWN asset type are deleted; their findings
-- cascade with them.

DELETE FROM ${tenantSchema}.cbom_components WHERE asset_type = 'UNKNOWN';

ALTER TABLE ${tenantSchema}.cbom_components
    ADD COLUMN oid text,
    ADD COLUMN mode text,
    ADD COLUMN crypto_functions text[] NOT NULL DEFAULT '{}',
    ADD COLUMN classical_security_level integer,
    ADD COLUMN nist_quantum_security_level integer,
    ADD COLUMN algorithm_family text,
    ADD COLUMN certificate_format text,
    ADD COLUMN cipher_suites jsonb,
    ADD COLUMN library_purl text,
    ADD COLUMN library_version text,
    ADD COLUMN algorithm_ref_id uuid REFERENCES ${tenantSchema}.cbom_components(id) ON DELETE SET NULL,
    ADD COLUMN crypto_function_class character varying(32)
        CHECK (crypto_function_class IN ('KEY_ESTABLISHMENT', 'SIGNATURE', 'ENCRYPTION', 'HASH_MAC', 'OTHER')),
    ADD COLUMN quantum_class character varying(32)
        CHECK (quantum_class IN ('CLASSICALLY_WEAK', 'QUANTUM_VULNERABLE', 'HYBRID', 'PQC', 'QUANTUM_SAFE_SYMMETRIC', 'UNKNOWN')),
    DROP COLUMN serial_number,
    DROP COLUMN key_usage,
    DROP COLUMN signature_algorithm;

CREATE INDEX idx_cbom_components_algorithm_ref ON ${tenantSchema}.cbom_components (tenant_id, algorithm_ref_id)
    WHERE algorithm_ref_id IS NOT NULL;

CREATE INDEX idx_cbom_components_quantum_class ON ${tenantSchema}.cbom_components (tenant_id, quantum_class)
    WHERE active;

-- Rule package 2.0.0 renames and retires rules; there are no customers, so old findings go.
DELETE FROM ${tenantSchema}.cbom_risk_findings WHERE rule_id IN ('CBOM-WEAK-ALGO', 'CBOM-RSA-SMALL-KEY', 'CBOM-WEAK-CRYPTO');

ALTER TABLE ${tenantSchema}.cbom_rule_configurations
    ADD COLUMN disabled_rule_ids text[] NOT NULL DEFAULT '{}';

-- Package 1.0.0 is no longer shipped: tenants that recorded or pinned it follow the latest package.
UPDATE ${tenantSchema}.cbom_rule_configurations
   SET version_policy = 'FOLLOW_LATEST', pinned_version = NULL, effective_version = NULL, pin_state = 'CURRENT',
       deprecation_notice_at = NULL, upgrade_required_at = NULL
 WHERE pinned_version = '1.0.0' OR effective_version = '1.0.0';
