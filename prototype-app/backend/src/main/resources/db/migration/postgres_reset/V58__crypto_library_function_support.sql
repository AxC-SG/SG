-- migration-guard: platform-only
-- Public package reference data only. Never copy tenant inventory or overrides into this catalog.
-- Key exchange and signature support are recorded separately, with the build condition they depend on. UNKNOWN means
-- that nobody has checked; a missing first version is never read as "no support".
SET LOCAL lock_timeout = '5s';

ALTER TABLE platform.crypto_library_catalog
    ADD COLUMN key_establishment_support varchar(16) NOT NULL DEFAULT 'UNKNOWN'
        CHECK (key_establishment_support IN ('SUPPORTED', 'UNSUPPORTED', 'UNKNOWN', 'NOT_APPLICABLE')),
    ADD COLUMN signature_support varchar(16) NOT NULL DEFAULT 'UNKNOWN'
        CHECK (signature_support IN ('SUPPORTED', 'UNSUPPORTED', 'UNKNOWN', 'NOT_APPLICABLE')),
    ADD COLUMN parameter_sets text,
    ADD COLUMN build_condition text,
    ADD COLUMN build_condition_status varchar(16) NOT NULL DEFAULT 'NOT_APPLICABLE'
        CHECK (build_condition_status IN ('MET', 'NOT_MET', 'UNKNOWN', 'NOT_APPLICABLE')),
    ADD COLUMN build_condition_evidence text;

-- A recorded first version is support. A reviewed provider without post-quantum support has neither function.
UPDATE platform.crypto_library_catalog SET
    key_establishment_support = CASE
        WHEN ml_kem_min_version IS NOT NULL OR hybrid_tls_min_version IS NOT NULL THEN 'SUPPORTED'
        WHEN NOT pqc_supported AND assessment_scope = 'PUBLIC_KEY_PROVIDER' THEN 'UNSUPPORTED' ELSE 'UNKNOWN' END,
    signature_support = CASE
        WHEN ml_dsa_min_version IS NOT NULL OR slh_dsa_min_version IS NOT NULL THEN 'SUPPORTED'
        WHEN NOT pqc_supported AND assessment_scope = 'PUBLIC_KEY_PROVIDER' THEN 'UNSUPPORTED' ELSE 'UNKNOWN' END;

UPDATE platform.crypto_library_catalog SET parameter_sets = 'SLH-DSA-SHA2-128s' WHERE library_key = 'boringssl';

UPDATE platform.crypto_library_catalog SET ml_dsa_min_version = '1.0.23', slh_dsa_min_version = '1.0.23',
    signature_support = 'SUPPORTED', parameter_sets = 'ML-KEM-768, ML-DSA-44, SLH-DSA-SHA2-128s', reviewed_at = DATE '2026-12-29',
    note = 'ML-KEM-768 and the X-Wing hybrid KEM from 1.0.22; ML-DSA-44 and SLH-DSA-SHA2-128s from 1.0.23. No TLS.',
    catalog_version = catalog_version + 1
 WHERE library_key = 'libsodium' AND ml_dsa_min_version IS NULL AND slh_dsa_min_version IS NULL;

UPDATE platform.crypto_library_catalog SET signature_support = 'UNSUPPORTED' WHERE library_key = 'apache-mina-sshd-core';

UPDATE platform.crypto_library_catalog c SET build_condition = v.condition, build_condition_status = v.status, build_condition_evidence = v.evidence
  FROM (VALUES
    ('apache-mina-sshd-core', 'Bouncy Castle must be present', 'UNKNOWN', NULL),
    ('oqs-provider', 'The linked liboqs must provide the algorithm', 'UNKNOWN', NULL),
    ('netty-tcnative-boringssl-static', 'The Netty version or its configured groups must enable X25519MLKEM768', 'UNKNOWN', NULL),
    ('dotnet', 'OpenSSL 3.5 or later on Linux, or a current Windows 11', 'UNKNOWN', NULL),
    ('rustls', 'The crypto provider must include ML-KEM: aws-lc-rs does, ring does not', 'UNKNOWN', NULL),
    ('wolfssl', 'The build must enable ML-KEM or ML-DSA; ML-KEM is on by default from 5.9.0', 'UNKNOWN', NULL),
    ('pyca-cryptography', 'Built with OpenSSL 3.5 or later', 'MET',
     'The published wheels include OpenSSL 3.5 or later (project changelog). A build from source against an older OpenSSL does not meet this.')
  ) AS v(library_key, condition, status, evidence)
 WHERE c.library_key = v.library_key;

ALTER TABLE platform.crypto_library_catalog
    ADD CONSTRAINT crypto_library_catalog_versions_are_support CHECK (
        (key_establishment_support = 'SUPPORTED' OR (ml_kem_min_version IS NULL AND hybrid_tls_min_version IS NULL))
        AND (signature_support = 'SUPPORTED' OR (ml_dsa_min_version IS NULL AND slh_dsa_min_version IS NULL))),
    ADD CONSTRAINT crypto_library_catalog_condition_status CHECK (
        (build_condition IS NULL) = (build_condition_status = 'NOT_APPLICABLE')
        AND (build_condition_status <> 'MET' OR build_condition_evidence IS NOT NULL));
