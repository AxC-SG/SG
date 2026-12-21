-- migration-guard: platform-only
-- CBOM PQC readiness (plan B5, B6): platform reference data that every tenant reads and none writes.
-- crypto_library_catalog: the first release of each common cryptographic library with ML-KEM, ML-DSA, SLH-DSA and
-- hybrid TLS key exchange (X25519MLKEM768). pqc_policy_profiles: published migration timelines per function.
-- Neither table has a tenant column: a tenant's SBOM data is never written here, and its own statements about
-- in-house forks live in the tenant table crypto_library_overrides.
SET LOCAL lock_timeout = '5s';

CREATE TABLE platform.crypto_library_catalog (
    library_key text PRIMARY KEY CHECK (library_key ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
    display_name text NOT NULL,
    purl_type text,
    purl_name text,
    cpe_vendor text,
    cpe_product text,
    version_scheme varchar(16) NOT NULL CHECK (version_scheme IN ('SEMVER', 'NONE')),
    ml_kem_min_version text,
    ml_dsa_min_version text,
    slh_dsa_min_version text,
    hybrid_tls_min_version text,
    pqc_supported boolean NOT NULL,
    source_url text NOT NULL CHECK (source_url LIKE 'https://%'),
    reviewed_at date NOT NULL,
    catalog_version integer NOT NULL DEFAULT 1 CHECK (catalog_version >= 1),
    note text,
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT crypto_library_catalog_purl_pair CHECK ((purl_type IS NULL) = (purl_name IS NULL)),
    CONSTRAINT crypto_library_catalog_match_key CHECK (purl_name IS NOT NULL OR cpe_product IS NOT NULL),
    CONSTRAINT crypto_library_catalog_unsupported_has_no_versions CHECK (pqc_supported OR (ml_kem_min_version IS NULL
        AND ml_dsa_min_version IS NULL AND slh_dsa_min_version IS NULL AND hybrid_tls_min_version IS NULL))
);
CREATE UNIQUE INDEX crypto_library_catalog_purl_idx ON platform.crypto_library_catalog (purl_type, purl_name)
    WHERE purl_name IS NOT NULL;

-- Reviewed 2026-12-20 against each project's release notes and changelog. The version is the first release with the
-- final FIPS algorithm (earlier draft Kyber or IPD versions do not count).
INSERT INTO platform.crypto_library_catalog (library_key, display_name, purl_type, purl_name, cpe_vendor, cpe_product,
    version_scheme, ml_kem_min_version, ml_dsa_min_version, slh_dsa_min_version, hybrid_tls_min_version, pqc_supported,
    source_url, reviewed_at, note) VALUES
 ('openssl', 'OpenSSL', 'generic', 'openssl', 'openssl', 'openssl', 'SEMVER', '3.5.0', '3.5.0', '3.5.0', '3.5.0', true,
  'https://openssl-library.org/news/openssl-3.5-notes/', '2026-12-20', 'X25519MLKEM768 is the default key share from 3.5.0.'),
 ('boringssl', 'BoringSSL', 'github', 'google/boringssl', 'google', 'boringssl', 'SEMVER', '0.20240913.0', '0.20240913.0',
  '0.20240913.0', '0.20240913.0', true, 'https://github.com/google/boringssl', '2026-12-20',
  'Date-tagged since 0.20240913.0; vendored copies are often unversioned. SLH-DSA is SHA2-128s only.'),
 ('aws-lc', 'AWS-LC', 'github', 'aws/aws-lc', NULL, 'aws-lc', 'SEMVER', '1.35.0', '1.40.0', NULL, '1.35.1', true,
  'https://github.com/aws/aws-lc/releases', '2026-12-20', 'No SLH-DSA release yet. X25519MLKEM768 is the default key share from 1.68.0.'),
 ('aws-lc-rs', 'aws-lc-rs', 'cargo', 'aws-lc-rs', 'amazon', 'aws-lc-rs', 'SEMVER', '1.12.0', '1.18.0', NULL, NULL, true,
  'https://github.com/aws/aws-lc-rs/releases', '2026-12-20', 'Stable APIs: ML-KEM from 1.12.0, ML-DSA from 1.18.0.'),
 ('bouncy-castle-java', 'Bouncy Castle (Java)', 'maven', 'org.bouncycastle/bcprov-jdk18on', 'bouncycastle', 'bc-java', 'SEMVER',
  '1.79', '1.79', '1.79', NULL, true, 'https://www.bouncycastle.org/download/bouncy-castle-java/', '2026-12-20',
  'Hybrid TLS is in bctls-jdk18on from 1.81.'),
 ('bouncy-castle-java-tls', 'Bouncy Castle TLS (Java)', 'maven', 'org.bouncycastle/bctls-jdk18on', 'bouncycastle', 'bctls',
  'SEMVER', NULL, NULL, NULL, '1.81', true, 'https://www.bouncycastle.org/download/bouncy-castle-java/', '2026-12-20', NULL),
 ('bouncy-castle-dotnet', 'Bouncy Castle (.NET)', 'nuget', 'bouncycastle.cryptography', 'bouncycastle',
  'legion-of-the-bouncy-castle-c#-cryptography-api', 'SEMVER', '2.5.0', '2.5.0', '2.5.0', '2.7.0', true,
  'https://github.com/bcgit/bc-csharp/blob/master/crypto/Release.html', '2026-12-20', NULL),
 ('go', 'Go standard library', 'golang', 'stdlib', 'golang', 'go', 'SEMVER', '1.24', '1.27', NULL, '1.24', true,
  'https://go.dev/doc/go1.24', '2026-12-20', 'X25519MLKEM768 on by default from 1.24; ML-DSA in crypto/x509 and TLS from 1.27.'),
 ('openjdk', 'OpenJDK (Java SE)', 'generic', 'openjdk', 'oracle', 'openjdk', 'SEMVER', '24', '24', NULL, '27', true,
  'https://openjdk.org/jeps/496', '2026-12-20', 'ML-KEM (JEP 496) and ML-DSA (JEP 497) from JDK 24; hybrid TLS (JEP 527) from JDK 27.'),
 ('liboqs', 'liboqs (Open Quantum Safe)', 'github', 'open-quantum-safe/liboqs', 'openquantumsafe', 'liboqs', 'SEMVER',
  '0.11.0', '0.12.0', '0.15.0', NULL, true, 'https://github.com/open-quantum-safe/liboqs/releases', '2026-12-20',
  'Hybrid TLS comes from oqs-provider, not liboqs.'),
 ('wolfssl', 'wolfSSL', 'github', 'wolfssl/wolfssl', 'wolfssl', 'wolfssl', 'SEMVER', '5.7.4', '5.7.4', '5.9.0', '5.8.0', true,
  'https://github.com/wolfSSL/wolfssl/blob/master/ChangeLog.md', '2026-12-20', 'ML-KEM is on by default from 5.9.0.'),
 ('rustls', 'rustls', 'cargo', 'rustls', 'rustls_project', 'rustls', 'SEMVER', NULL, NULL, NULL, '0.23.22', true,
  'https://github.com/rustls/rustls/releases', '2026-12-20', 'X25519MLKEM768 preferred by default from 0.23.27; ML-KEM comes from its crypto provider.'),
 ('libsodium', 'libsodium', 'github', 'jedisct1/libsodium', NULL, 'libsodium', 'SEMVER', '1.0.22', NULL, NULL, NULL, true,
  'https://github.com/jedisct1/libsodium/blob/master/ChangeLog', '2026-12-20', 'ML-KEM-768 and the X-Wing hybrid KEM only; no post-quantum signatures and no TLS.'),
 ('dotnet', '.NET', 'nuget', 'microsoft.netcore.app', 'microsoft', '.net', 'SEMVER', '10.0.0', '10.0.0', '10.0.0', NULL, true,
  'https://devblogs.microsoft.com/dotnet/post-quantum-cryptography-in-dotnet/', '2026-12-20',
  'Needs OpenSSL 3.5+ on Linux or a current Windows 11; SLH-DSA is experimental. Hybrid TLS depends on the OS TLS stack.');

CREATE TABLE platform.pqc_policy_profiles (
    profile_id text PRIMARY KEY,
    name text NOT NULL,
    profile_version integer NOT NULL CHECK (profile_version >= 1),
    citation_url text,
    description text,
    -- {"KEY_ESTABLISHMENT":{"deprecateAfter":"YYYY-MM-DD","disallowAfter":"YYYY-MM-DD"},"SIGNATURE":{…}}
    deadlines jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(deadlines) = 'object'),
    minimum_classical_bits integer NOT NULL CHECK (minimum_classical_bits BETWEEN 1024 AND 16384),
    hndl_secrecy_years integer NOT NULL CHECK (hndl_secrecy_years >= 0),
    custom boolean NOT NULL DEFAULT false
);

-- NIST IR 8547 (final, 27 October 2026), Tables 2 and 4: every quantum-vulnerable signature and key-establishment
-- scheme is deprecated after 2030 and disallowed after 2035. CNSA 2.0 (NSA, September 2022 advisory and FAQ):
-- support and prefer by 2025, exclusively by 2033 for web, cloud and operating systems and by 2030 for software and
-- firmware signing; RSA keys of at least 3072 bits under CNSA 1.0. The HNDL secrecy thresholds are ScoutGrid defaults.
INSERT INTO platform.pqc_policy_profiles (profile_id, name, profile_version, citation_url, description, deadlines,
    minimum_classical_bits, hndl_secrecy_years, custom) VALUES
 ('NIST-IR-8547', 'NIST IR 8547', 1, 'https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf',
  'NIST transition to post-quantum cryptography standards: quantum-vulnerable algorithms deprecated after 2030 and disallowed after 2035.',
  '{"KEY_ESTABLISHMENT":{"deprecateAfter":"2030-12-31","disallowAfter":"2035-12-31"},"SIGNATURE":{"deprecateAfter":"2030-12-31","disallowAfter":"2035-12-31"}}',
  2048, 10, false),
 ('CNSA-2.0', 'NSA CNSA 2.0', 1, 'https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF',
  'Commercial National Security Algorithm Suite 2.0: ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384; quantum-resistant by 2033 (signing by 2030).',
  '{"KEY_ESTABLISHMENT":{"deprecateAfter":"2025-12-31","disallowAfter":"2033-12-31"},"SIGNATURE":{"deprecateAfter":"2025-12-31","disallowAfter":"2030-12-31"}}',
  3072, 5, false),
 ('CUSTOM', 'Custom', 1, NULL, 'No published timeline: set your own deadlines.', '{}', 2048, 10, true);
