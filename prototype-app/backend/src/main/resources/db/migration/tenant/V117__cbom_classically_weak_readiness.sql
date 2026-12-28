-- migration-guard: tenant-only
-- Extend the readiness vocabulary without rewriting current rows or historical snapshots.
ALTER TABLE ${tenantSchema}.cbom_application_readiness
    DROP CONSTRAINT cbom_application_readiness_state_check;
ALTER TABLE ${tenantSchema}.cbom_application_readiness
    ADD CONSTRAINT cbom_application_readiness_state_check
    CHECK (state IN ('NO_CRYPTO_EVIDENCE', 'QUANTUM_VULNERABLE', 'CLASSICALLY_WEAK', 'IN_TRANSITION', 'INSUFFICIENT_EVIDENCE', 'PQC_READY'));
