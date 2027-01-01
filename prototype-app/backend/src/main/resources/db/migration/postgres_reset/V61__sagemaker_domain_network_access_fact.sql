-- migration-guard: platform-only
-- How a SageMaker domain reaches the network. AGCF-SVC-009 2.0.0 reads it: a domain can name a VPC and still send its
-- traffic through a network AWS manages.
INSERT INTO platform.ai_grid_fact_definitions
    (fact_key, version, value_type, claim_semantics, allowed_evidence_classes_json, allowed_workflow_uses_json, default_max_age_seconds)
VALUES
('network.app_access_type_configured', '1.0.0', 'STRING', 'How the apps of a SageMaker domain reach the network: PublicInternetOnly (through a network AWS manages, the AWS default) or VpcOnly (only through the VPC of the domain).', '["CONFIGURATION"]', '["POSTURE_FINDING"]', 86400);
