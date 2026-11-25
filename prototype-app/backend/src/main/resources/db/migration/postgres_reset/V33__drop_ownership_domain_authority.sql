-- migration-guard: platform-only
-- Ownership has one model: every reader uses the canonical effective assignment, so the per-tenant, per-domain
-- LEGACY/DARK/CANONICAL switch has no reader or writer left. Forward-only; tenant data is disposable test data.
DROP TABLE IF EXISTS platform.ownership_domain_authority;
