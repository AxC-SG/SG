-- migration-guard: tenant-only
-- Ownership Release 3 B2 fix: a FALSE_POSITIVE exception has no expiry, so a request may carry none. The policy service
-- still requires a finite expiry for DEFERRED and ACCEPTED_RISK.
ALTER TABLE ${tenantSchema}.finding_suppression_requests ALTER COLUMN proposed_suppressed_until DROP NOT NULL;
