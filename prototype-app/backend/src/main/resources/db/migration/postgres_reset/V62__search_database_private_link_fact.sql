-- migration-guard: platform-only
-- Whether an Azure AI Search service reads a database over its public address. AGCF-SVC-015 2.0.0 reads it, so a service
-- that indexes no database no longer fails for having no private link.
INSERT INTO platform.ai_grid_fact_definitions
    (fact_key, version, value_type, claim_semantics, allowed_evidence_classes_json, allowed_workflow_uses_json, default_max_age_seconds)
VALUES
('search.database_source_without_private_link', '1.0.0', 'BOOLEAN', 'Whether an enabled indexer of an Azure AI Search service reads Azure SQL, Cosmos DB or MySQL while the service has no approved shared private link to that kind of database.', '["CONFIGURATION"]', '["POSTURE_FINDING"]', 86400);
