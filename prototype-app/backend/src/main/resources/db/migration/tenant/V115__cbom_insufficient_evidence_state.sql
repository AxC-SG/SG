-- migration-guard: tenant-only
-- Preserve readiness rows and history while allowing an explicit evidence-gap state.
ALTER TABLE ${tenantSchema}.cbom_application_readiness
    DROP CONSTRAINT cbom_application_readiness_state_check;
ALTER TABLE ${tenantSchema}.cbom_application_readiness
    ADD CONSTRAINT cbom_application_readiness_state_check
    CHECK (state IN ('NO_CRYPTO_EVIDENCE', 'QUANTUM_VULNERABLE', 'IN_TRANSITION', 'INSUFFICIENT_EVIDENCE', 'PQC_READY'));
