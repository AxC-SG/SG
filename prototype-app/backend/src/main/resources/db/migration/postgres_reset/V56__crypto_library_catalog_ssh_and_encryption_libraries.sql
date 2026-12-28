-- migration-guard: platform-only
-- Public package reference identities only. Never copy tenant inventory or overrides into this catalog.
SET LOCAL lock_timeout = '5s';

INSERT INTO platform.crypto_library_catalog (library_key, display_name, purl_type, purl_name, version_scheme,
    ml_kem_min_version, pqc_supported, source_url, reviewed_at, note, assessment_scope) VALUES
 ('apache-mina-sshd-core', 'Apache MINA SSHD', 'maven', 'org.apache.sshd/sshd-core', 'SEMVER', '2.15.0', true, 'https://github.com/apache/mina-sshd/blob/master/docs/changes/2.15.0.md', DATE '2026-12-26', 'ML-KEM only as hybrid SSH key exchange, and only when Bouncy Castle is present. SSH host and user keys stay classical.', 'PUBLIC_KEY_PROVIDER'),
 ('jcraft-jsch', 'JSch (JCraft)', 'maven', 'com.jcraft/jsch', 'SEMVER', NULL, false, 'https://repo1.maven.org/maven2/com/jcraft/jsch/', DATE '2026-12-26', 'Last released in 2018 (0.1.55), before the final standards. The maintained fork com.github.mwiede:jsch has hybrid ML-KEM key exchange from 0.2.22.', 'PUBLIC_KEY_PROVIDER'),
 ('apache-mina-sshd-common', 'Apache MINA SSHD common', 'maven', 'org.apache.sshd/sshd-common', 'SEMVER', NULL, false, 'https://github.com/apache/mina-sshd', DATE '2026-12-26', 'Shared SSH code such as keys and ciphers; the key exchange is set up in sshd-core, so assess that version.', 'CONTEXT_REQUIRED'),
 ('jasypt', 'Jasypt', 'maven', 'org.jasypt/jasypt', 'SEMVER', NULL, false, 'https://github.com/jasypt/jasypt', DATE '2026-12-26', 'Password-based encryption and digests; the configured algorithm decides. The default, PBEWithMD5AndDES, is weak.', 'CONTEXT_REQUIRED'),
 ('sonatype-plexus-cipher', 'Plexus Cipher (Sonatype)', 'maven', 'org.sonatype.plexus/plexus-cipher', 'SEMVER', NULL, false, 'https://github.com/sonatype/plexus-cipher', DATE '2026-12-26', 'Password-based AES encryption, used by Maven for stored passwords; no public-key use.', 'CONTEXT_REQUIRED')
ON CONFLICT DO NOTHING;
