-- migration-guard: tenant-only
-- Ownership Release 3 B7 fix: a compensating control is required only for ACCEPTED_RISK (release 3 plan, Part 4), so a
-- DEFERRED or FALSE_POSITIVE request may carry none. The policy service still rejects an ACCEPTED_RISK without one.
ALTER TABLE ${tenantSchema}.finding_suppression_requests ALTER COLUMN compensating_control DROP NOT NULL;
