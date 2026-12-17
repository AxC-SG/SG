-- migration-guard: platform-only
-- Preserve provider text and package coordinates without truncating evidence.
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '2min';
ALTER TABLE platform.vulnerability_intel_observations ALTER COLUMN title TYPE text;
ALTER TABLE platform.vulnerability_intel_summary ALTER COLUMN title TYPE text;
ALTER TABLE platform.osv_advisories ALTER COLUMN ecosystem TYPE text;
ALTER TABLE platform.vulnerability_targets ALTER COLUMN package_name TYPE text;
