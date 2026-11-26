-- migration-guard: tenant-only
-- Ownership cleanup (plan 15.5): the legacy ownership-rule engine, controller, UI and AI Grid rule reader are removed,
-- so the table has no reader or writer left. Forward-only and irreversible; tenant data is disposable test data.
DROP TABLE IF EXISTS ${tenantSchema}.ownership_rules;
