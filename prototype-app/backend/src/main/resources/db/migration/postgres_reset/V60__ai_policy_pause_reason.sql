-- migration-guard: platform-only
-- Why a platform owner last paused or resumed an AI policy, shown beside updated_by and updated_at. Null when a release
-- or a migration set the value instead of a person. The audit log keeps the history.
ALTER TABLE platform.ai_grid_policy_distribution ADD COLUMN change_reason varchar(500);
