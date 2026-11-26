-- AI ownership benchmark seed (Release 3 F7, MVP §13: AI systems/artifacts 250,000 expected, 750,000 qualification).
-- Runs against a DISPOSABLE database prepared by run_ai_benchmark.sh (real platform + tenant chains through V89).
-- psql variables: background (see below) and subjects = AI_SYSTEM + AI_ARTIFACT ownership subjects. Topology, the shape AiSubjectAdapter builds:
--   AI_SYSTEM (1/25 of subjects) <- top-level artifact (40% of artifacts) <- contained artifact / version (60%), so
--   a contained artifact inherits over 2 hops. Ownership: 95% of systems have an AI_GRID claim to one of 200 teams,
--   1% of systems are CONFLICT, 4% have no claim (their artifacts are UNOWNED), 2% of artifacts carry a direct MANUAL
--   claim. A further subjects/50 artifacts are unlinked (no subject yet). Names and IDs are synthetic.
\set ON_ERROR_STOP on
SET search_path = bench, platform, public;
SELECT set_config('app.current_tenant_id', '00000000-0000-0000-0000-0000000000be', false);
\set systems (:subjects / 25)
\set artifacts (:subjects - :subjects / 25)
\set toplevel (:artifacts * 2 / 5)
\set unlinked (:subjects / 50)

INSERT INTO team (id, name, name_key, created_by, updated_by)
SELECT md5('team' || i)::uuid, 'Team ' || i, 'team ' || i, 'bench', 'bench' FROM generate_series(1, 200) i;

INSERT INTO ownership_subject (id, subject_type, source_object_id)
SELECT md5('sys-s' || i)::uuid, 'AI_SYSTEM', 'system-' || i FROM generate_series(1, :systems) i;
INSERT INTO ownership_subject (id, subject_type, source_object_id)
SELECT md5('art-s' || i)::uuid, 'AI_ARTIFACT', md5('art' || i)::uuid::text FROM generate_series(1, :artifacts) i;

-- artifacts: top-level agents/knowledge bases/MCP servers/models, then their versions and contained resources
INSERT INTO ai_security_artifacts (id, provider, provider_resource_id, artifact_type, native_kind, name, account_id, region,
                                   active, first_observed_at, last_observed_at, owner_name, ownership_subject_id)
SELECT md5('art' || i)::uuid,
       CASE WHEN i % 3 = 0 THEN 'AZURE' ELSE 'AWS' END,
       'res-' || i,
       CASE WHEN i <= :toplevel THEN (ARRAY['AI_AGENT','KNOWLEDGE_BASE','MCP_SERVER','MODEL'])[1 + i % 4]
            ELSE (ARRAY['AI_AGENT_VERSION','DATA_SOURCE','ACTION_GROUP','AI_AGENT_VERSION','GUARDRAIL'])[1 + i % 5] END,
       CASE WHEN i <= :toplevel THEN (ARRAY['AWS_BEDROCK_AGENT','AWS_BEDROCK_KNOWLEDGE_BASE','MCP_SERVER','AWS_BEDROCK_MODEL'])[1 + i % 4]
            ELSE (ARRAY['AWS_BEDROCK_AGENT_VERSION','AWS_BEDROCK_DATA_SOURCE','AWS_BEDROCK_ACTION_GROUP','AZURE_FOUNDRY_AGENT_VERSION','AWS_BEDROCK_GUARDRAIL'])[1 + i % 5] END,
       'artifact ' || i, 'acct-' || (i % 500), (ARRAY['us-east-1','eu-west-1','us-west-2'])[1 + i % 3],
       i % 10 <> 0, now() - interval '90 days', now() - (i % 10000) * interval '1 minute',
       'Team ' || (1 + i % 200), md5('art-s' || i)::uuid
  FROM generate_series(1, :artifacts) i;
INSERT INTO ai_security_artifacts (id, provider, provider_resource_id, artifact_type, native_kind, name, account_id, region,
                                   active, first_observed_at, last_observed_at)
SELECT md5('art' || i)::uuid, 'AWS', 'res-' || i, 'AI_AGENT', 'AWS_BEDROCK_AGENT', 'artifact ' || i, 'acct-' || (i % 500),
       'us-east-1', true, now() - interval '1 day', now() - (i % 10000) * interval '1 minute'
  FROM generate_series(:artifacts + 1, :artifacts + :unlinked) i;

INSERT INTO ai_grid_systems (id, stable_key, name, root_artifact_id, ownership_subject_id)
SELECT md5('sys' || i)::uuid, 'system-' || i, 'System ' || i, md5('art' || i)::uuid, md5('sys-s' || i)::uuid
  FROM generate_series(1, :systems) i;

INSERT INTO ownership_subject_edge (id, child_subject_id, parent_subject_id, created_by)
SELECT md5('e-art' || i)::uuid, md5('art-s' || i)::uuid,
       CASE WHEN i <= :toplevel THEN md5('sys-s' || (1 + i % :systems))::uuid ELSE md5('art-s' || (1 + i % :toplevel))::uuid END,
       'ai-subject-adapter'
  FROM generate_series(1, :artifacts) i;

-- system claims (AI_GRID) and assignments: OWNED, CONFLICT (i % 100 = 0) or none (i % 25 = 1)
INSERT INTO ownership_claim (id, subject_id, team_id, source_kind, priority_class, source_ref, idempotency_key, producer_version,
                             observed_at, stale_after, actor)
SELECT md5('claim-sys' || i)::uuid, md5('sys-s' || i)::uuid, md5('team' || (1 + i % 200))::uuid, 'AI_GRID', 'AI_GRID',
       'ai:' || i, 'k-sys-' || i, 'bench', now(), now() + interval '2 days', 'bench'
  FROM generate_series(1, :systems) i WHERE i % 25 <> 1;
INSERT INTO ownership_assignment (id, subject_id, status, team_id, winning_claim_id, winning_priority, winning_source_kind, reason,
                                  resolver_version, input_watermark, resolved_at)
SELECT md5('asg-sys' || i)::uuid, md5('sys-s' || i)::uuid, 'OWNED', md5('team' || (1 + i % 200))::uuid, md5('claim-sys' || i)::uuid, 4,
       'AI_GRID', 'SINGLE_TEAM_AT_PRIORITY', 1, repeat('0', 64), now()
  FROM generate_series(1, :systems) i WHERE i % 25 <> 1 AND i % 100 <> 0;
INSERT INTO ownership_assignment (id, subject_id, status, conflict_team_ids, winning_priority, winning_source_kind, reason,
                                  resolver_version, input_watermark, resolved_at)
SELECT md5('asg-sys' || i)::uuid, md5('sys-s' || i)::uuid, 'CONFLICT', ARRAY[md5('team1')::uuid, md5('team2')::uuid], 4, 'AI_GRID',
       'CONFLICTING_TEAMS_AT_PRIORITY', 1, repeat('0', 64), now()
  FROM generate_series(1, :systems) i WHERE i % 100 = 0;

-- direct manual claims on 2% of artifacts
INSERT INTO ownership_claim (id, subject_id, team_id, source_kind, priority_class, source_ref, idempotency_key, producer_version,
                             observed_at, reason, actor)
SELECT md5('claim-art' || i)::uuid, md5('art-s' || i)::uuid, md5('team' || (1 + (i * 7) % 200))::uuid, 'MANUAL', 'MANUAL',
       'manual:' || i, 'k-art-' || i, 'bench', now(), 'bench', 'bench'
  FROM generate_series(1, :artifacts) i WHERE i % 50 = 0;
INSERT INTO ownership_assignment (id, subject_id, status, team_id, winning_claim_id, winning_priority, winning_source_kind, reason,
                                  resolver_version, input_watermark, resolved_at)
SELECT md5('asg-art' || i)::uuid, md5('art-s' || i)::uuid, 'OWNED', md5('team' || (1 + (i * 7) % 200))::uuid, md5('claim-art' || i)::uuid, 1,
       'MANUAL', 'SINGLE_TEAM_AT_PRIORITY', 1, repeat('0', 64), now()
  FROM generate_series(1, :artifacts) i WHERE i % 50 = 0;

-- effective cache, built the way OwnershipEffectiveCacheService builds a row: from the live walk
-- Statistics first: without them the walk plans each recursive step as a scan.
ANALYZE;
INSERT INTO ownership_effective_cache (subject_id, ownership_status, owner_team_id, origin_subject_id, assignment_id,
                                       origin_assignment_version, inheritance_path, inheritance_depth, refreshed_at)
SELECT e.subject_id, e.ownership_status, CASE WHEN e.ownership_status = 'OWNED' THEN e.owner_team_id END,
       e.ownership_origin_subject_id, e.ownership_assignment_id, a.version, e.inheritance_path, e.inheritance_depth, now()
  FROM ownership_effective_assignment e LEFT JOIN ownership_assignment a ON a.id = e.ownership_assignment_id;
-- Background: the rest of the tenant's ownership subjects (default 5,000,000, the expected tenant's BOM occurrences),
-- each inheriting over 2 hops from one of 2,000 owned background applications, with its cache row, so the subject
-- and cache tables and their indexes have tenant size. Cache rows are inserted directly (not walked; FK triggers off
-- for this load): only their size matters, the benchmarked rows above are walked.
INSERT INTO ownership_subject (id, subject_type, source_object_id)
SELECT md5('bgapp' || i)::uuid, 'APPLICATION', 'bgapp-' || i FROM generate_series(1, 2000) i;
INSERT INTO ownership_claim (id, subject_id, team_id, source_kind, priority_class, source_ref, idempotency_key, producer_version,
                             observed_at, stale_after, actor)
SELECT md5('claim-bgapp' || i)::uuid, md5('bgapp' || i)::uuid, md5('team' || (1 + i % 200))::uuid, 'SERVICENOW', 'SERVICENOW',
       'sn-bg:' || i, 'k-bgapp-' || i, 'bench', now(), now() + interval '2 days', 'bench' FROM generate_series(1, 2000) i;
INSERT INTO ownership_assignment (id, subject_id, status, team_id, winning_claim_id, winning_priority, winning_source_kind, reason,
                                  resolver_version, input_watermark, resolved_at)
SELECT md5('asg-bgapp' || i)::uuid, md5('bgapp' || i)::uuid, 'OWNED', md5('team' || (1 + i % 200))::uuid, md5('claim-bgapp' || i)::uuid, 2,
       'SERVICENOW', 'SINGLE_TEAM_AT_PRIORITY', 1, repeat('0', 64), now() FROM generate_series(1, 2000) i;
SET session_replication_role = replica;
INSERT INTO ownership_subject (id, subject_type, source_object_id)
SELECT md5('bg' || i)::uuid, 'COMPONENT_OCCURRENCE', 'bg-' || i FROM generate_series(1, :background) i;
INSERT INTO ownership_effective_cache (subject_id, ownership_status, owner_team_id, origin_subject_id, assignment_id,
                                       origin_assignment_version, inheritance_path, inheritance_depth, refreshed_at)
SELECT md5('bg' || i)::uuid, 'OWNED', md5('team' || (1 + (1 + i % 2000) % 200))::uuid, md5('bgapp' || (1 + i % 2000))::uuid,
       md5('asg-bgapp' || (1 + i % 2000))::uuid, 0, ARRAY[md5('bg' || i)::uuid, md5('bghost' || (1 + i % 50000))::uuid,
       md5('bgapp' || (1 + i % 2000))::uuid], 2, now()
  FROM generate_series(1, :background) i;
SET session_replication_role = origin;
VACUUM ANALYZE;

SELECT 'ai artifacts' AS what, count(*) FROM ai_security_artifacts
UNION ALL SELECT 'ai systems', count(*) FROM ai_grid_systems
UNION ALL SELECT 'ownership subjects', count(*) FROM ownership_subject
UNION ALL SELECT 'edges', count(*) FROM ownership_subject_edge
UNION ALL SELECT 'claims', count(*) FROM ownership_claim
UNION ALL SELECT 'assignments', count(*) FROM ownership_assignment
UNION ALL SELECT 'cache rows', count(*) FROM ownership_effective_cache;
SELECT s.subject_type, c.ownership_status, count(*) FROM ownership_effective_cache c JOIN ownership_subject s ON s.id = c.subject_id
 WHERE s.subject_type IN ('AI_SYSTEM', 'AI_ARTIFACT') GROUP BY 1, 2 ORDER BY 1, 2;
