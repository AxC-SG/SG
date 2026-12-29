-- migration-guard: platform-only
-- Crypto rules the platform paused for every tenant. The row stays after a resume, so its change time tells each tenant
-- that something changed even when a rule was paused and resumed between two refreshes. The audit log keeps the history.
CREATE TABLE platform.cbom_rule_pauses (
    rule_id varchar(100) PRIMARY KEY,
    paused boolean NOT NULL,
    reason varchar(500) NOT NULL,
    changed_by varchar(255) NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- The staged rollout of rule packages is gone: the highest released version runs for every tenant.
DROP TABLE platform.cbom_rule_rollout_leases;

-- The PQC profiles and the crypto library catalog are versioned files of the release (resources/cbom-policy).
DROP TABLE platform.crypto_library_catalog;
DROP TABLE platform.pqc_policy_profiles;
