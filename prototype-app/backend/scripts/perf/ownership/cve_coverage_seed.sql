-- CVE ownership coverage benchmark seed (Release 3 F7, MVP §13: affected occurrences in one CVE investigation, 100,000
-- expected and 300,000 qualification). Runs against a DISPOSABLE database prepared by run_cve_coverage_benchmark.sh
-- (real platform + tenant chains). psql variables: background (see below) and occurrences = affected component occurrences of the benchmark CVE.
-- Topology (the CORE shape): finding -> COMPONENT_OCCURRENCE subject -> HOST subject -> APPLICATION subject.
--   hosts = occurrences / 10 (one HOST asset each), applications = occurrences / 100, owned by 200 teams.
--   Applications: ServiceNow claim OWNED, 2% CONFLICT, ~3% without a claim (UNOWNED); 10% of hosts have a direct
--   MANUAL claim. One VULNERABILITY finding per occurrence for the CVE: 70% OPEN, 15% RESOLVED, 10% SUPPRESSED
--   (FALSE_POSITIVE / ACCEPTED_RISK / DEFERRED), 5% AUTO_CLOSED; 3% have no ownership subject yet (UNOWNED).
--   Background: two further findings per occurrence on 20 other CVEs, so the CVE is 1/3 of the findings table.
--   Effective cache built from the live walk, then 0.5% of occurrence rows invalidated and 0.2% removed (REFRESHING).
\set ON_ERROR_STOP on
SET search_path = bench, platform, public;
SELECT set_config('app.current_tenant_id', '00000000-0000-0000-0000-0000000000be', false);
\set hosts (:occurrences / 10)
\set apps (:occurrences / 100)

INSERT INTO team (id, name, name_key, created_by, updated_by)
SELECT md5('team' || i)::uuid, 'Team ' || i, 'team ' || i, 'bench', 'bench' FROM generate_series(1, 200) i;

INSERT INTO platform.vulnerabilities (id, external_id, source, title, severity, in_kev, created_at, updated_at)
SELECT md5('vuln' || i)::uuid, CASE WHEN i = 0 THEN 'CVE-2026-0001' ELSE 'CVE-2026-1' || lpad(i::text, 3, '0') END, 'NVD',
       'benchmark CVE ' || i, 'HIGH', false, now(), now()
  FROM generate_series(0, 20) i;

INSERT INTO ownership_subject (id, subject_type, source_object_id)
SELECT md5('app' || i)::uuid, 'APPLICATION', 'app-' || i FROM generate_series(1, :apps) i;
INSERT INTO ownership_subject (id, subject_type, source_object_id)
SELECT md5('host' || i)::uuid, 'HOST', 'host-' || i FROM generate_series(1, :hosts) i;
INSERT INTO ownership_subject (id, subject_type, source_object_id)
SELECT md5('occ' || i)::uuid, 'COMPONENT_OCCURRENCE', 'occ-' || i FROM generate_series(1, :occurrences) i;
INSERT INTO ownership_subject_edge (id, child_subject_id, parent_subject_id, created_by)
SELECT md5('e-host' || i)::uuid, md5('host' || i)::uuid, md5('app' || (1 + i % :apps))::uuid, 'bench' FROM generate_series(1, :hosts) i;
INSERT INTO ownership_subject_edge (id, child_subject_id, parent_subject_id, created_by)
SELECT md5('e-occ' || i)::uuid, md5('occ' || i)::uuid, md5('host' || (1 + i % :hosts))::uuid, 'bench' FROM generate_series(1, :occurrences) i;

-- applications: ServiceNow OWNED, CONFLICT (i % 50 = 0) or no claim (i % 33 = 0)
INSERT INTO ownership_claim (id, subject_id, team_id, source_kind, priority_class, source_ref, idempotency_key, producer_version,
                             observed_at, stale_after, actor)
SELECT md5('claim-app' || i)::uuid, md5('app' || i)::uuid, md5('team' || (1 + i % 200))::uuid, 'SERVICENOW', 'SERVICENOW',
       'sn:' || i, 'k-app-' || i, 'bench', now(), now() + interval '2 days', 'bench'
  FROM generate_series(1, :apps) i WHERE i % 33 <> 0;
INSERT INTO ownership_assignment (id, subject_id, status, team_id, winning_claim_id, winning_priority, winning_source_kind, reason,
                                  resolver_version, input_watermark, resolved_at)
SELECT md5('asg-app' || i)::uuid, md5('app' || i)::uuid, 'OWNED', md5('team' || (1 + i % 200))::uuid, md5('claim-app' || i)::uuid, 2,
       'SERVICENOW', 'SINGLE_TEAM_AT_PRIORITY', 1, repeat('0', 64), now()
  FROM generate_series(1, :apps) i WHERE i % 33 <> 0 AND i % 50 <> 0;
INSERT INTO ownership_assignment (id, subject_id, status, conflict_team_ids, winning_priority, winning_source_kind, reason,
                                  resolver_version, input_watermark, resolved_at)
SELECT md5('asg-app' || i)::uuid, md5('app' || i)::uuid, 'CONFLICT', ARRAY[md5('team1')::uuid, md5('team2')::uuid], 2, 'SERVICENOW',
       'CONFLICTING_TEAMS_AT_PRIORITY', 1, repeat('0', 64), now()
  FROM generate_series(1, :apps) i WHERE i % 50 = 0 AND i % 33 <> 0;
-- hosts: 10% direct manual
INSERT INTO ownership_claim (id, subject_id, team_id, source_kind, priority_class, source_ref, idempotency_key, producer_version,
                             observed_at, reason, actor)
SELECT md5('claim-host' || i)::uuid, md5('host' || i)::uuid, md5('team' || (1 + (i * 7) % 200))::uuid, 'MANUAL', 'MANUAL',
       'manual:' || i, 'k-host-' || i, 'bench', now(), 'bench', 'bench'
  FROM generate_series(1, :hosts) i WHERE i % 10 = 0;
INSERT INTO ownership_assignment (id, subject_id, status, team_id, winning_claim_id, winning_priority, winning_source_kind, reason,
                                  resolver_version, input_watermark, resolved_at)
SELECT md5('asg-host' || i)::uuid, md5('host' || i)::uuid, 'OWNED', md5('team' || (1 + (i * 7) % 200))::uuid, md5('claim-host' || i)::uuid, 1,
       'MANUAL', 'SINGLE_TEAM_AT_PRIORITY', 1, repeat('0', 64), now()
  FROM generate_series(1, :hosts) i WHERE i % 10 = 0;

-- inventory: one HOST asset per host subject, one component row per occurrence subject
INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type, owner_team, ownership_subject_id)
SELECT md5('asset' || i)::uuid, 'MEDIUM', now(), 'host-' || i, 'host-' || i, 'ACTIVE', 'HOST', 'Team ' || (1 + i % 200),
       md5('host' || i)::uuid
  FROM generate_series(1, :hosts) i;
INSERT INTO sbom_uploads (id, format, original_filename, status, uploaded_at)
VALUES (md5('upload')::uuid, 'CYCLONEDX', 'bench.json', 'SUCCESS', now());
-- The component triggers only schedule correlation/rollup work; the benchmark measures reads, so they are off for the load.
ALTER TABLE inventory_components DISABLE TRIGGER USER;
INSERT INTO inventory_components (id, component_status, ecosystem, ingested_at, last_observed_at, package_name, purl, asset_id,
                                  sbom_upload_id, ownership_subject_id)
SELECT md5('comp' || i)::uuid, 'ACTIVE', 'maven', now(), now(), 'pkg-' || (i % 50), 'pkg:maven/bench/pkg-' || (i % 50) || '@1.' || i,
       md5('asset' || (1 + i % :hosts))::uuid, md5('upload')::uuid, md5('occ' || i)::uuid
  FROM generate_series(1, :occurrences) i;
ALTER TABLE inventory_components ENABLE TRIGGER USER;

-- findings for the benchmark CVE (vuln0), then the background CVEs
INSERT INTO findings (id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, status, closed_reason,
                      exception_type, finding_kind, vulnerability_id, asset_id, component_id, owner_group, ownership_subject_id)
SELECT md5('f0-' || i)::uuid, now(), now(), 'AUTOMATIC', 'F-0-' || i, 'CPE', 7.5,
       CASE WHEN i % 100 < 70 THEN 'OPEN' WHEN i % 100 < 85 THEN 'RESOLVED' WHEN i % 100 < 95 THEN 'SUPPRESSED' ELSE 'AUTO_CLOSED' END,
       CASE WHEN i % 100 < 70 THEN NULL WHEN i % 100 < 85 THEN 'MANUAL_FIXED' WHEN i % 100 < 95 THEN NULL ELSE 'AUTO_NOT_OBSERVED' END,
       CASE WHEN i % 100 >= 85 AND i % 100 < 95 THEN (ARRAY['FALSE_POSITIVE','ACCEPTED_RISK','DEFERRED'])[1 + i % 3] END,
       'VULNERABILITY', md5('vuln0')::uuid, md5('asset' || (1 + i % :hosts))::uuid, md5('comp' || i)::uuid, 'Team ' || (1 + i % 200),
       CASE WHEN i % 33 = 7 THEN NULL ELSE md5('occ' || i)::uuid END
  FROM generate_series(1, :occurrences) i;
INSERT INTO findings (id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, status, closed_reason,
                      finding_kind, vulnerability_id, asset_id, component_id, owner_group, ownership_subject_id)
SELECT md5('fb-' || k || '-' || i)::uuid, now(), now(), 'AUTOMATIC', 'F-' || k || '-' || i, 'CPE', 5.0,
       CASE WHEN i % 4 = 0 THEN 'RESOLVED' ELSE 'OPEN' END, CASE WHEN i % 4 = 0 THEN 'MANUAL_FIXED' END,
       'VULNERABILITY', md5('vuln' || (1 + (i + k * 7) % 20))::uuid, md5('asset' || (1 + i % :hosts))::uuid, md5('comp' || i)::uuid,
       'Team ' || (1 + i % 200), md5('occ' || i)::uuid
  FROM generate_series(1, :occurrences) i, generate_series(1, 2) k;

-- Statistics first: without them the walk plans each recursive step as a scan.
ANALYZE;
INSERT INTO ownership_effective_cache (subject_id, ownership_status, owner_team_id, origin_subject_id, assignment_id,
                                       origin_assignment_version, inheritance_path, inheritance_depth, refreshed_at)
SELECT e.subject_id, e.ownership_status, CASE WHEN e.ownership_status = 'OWNED' THEN e.owner_team_id END,
       e.ownership_origin_subject_id, e.ownership_assignment_id, a.version, e.inheritance_path, e.inheritance_depth, now()
  FROM ownership_effective_assignment e LEFT JOIN ownership_assignment a ON a.id = e.ownership_assignment_id;
UPDATE ownership_effective_cache SET invalidated_at = now()
 WHERE subject_id IN (SELECT md5('occ' || i)::uuid FROM generate_series(1, :occurrences) i WHERE i % 200 = 3);
DELETE FROM ownership_effective_cache
 WHERE subject_id IN (SELECT md5('occ' || i)::uuid FROM generate_series(1, :occurrences) i WHERE i % 500 = 11);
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

SELECT 'findings (all CVEs)' AS what, count(*) FROM findings
UNION ALL SELECT 'findings of CVE-2026-0001', count(*) FROM findings WHERE vulnerability_id = md5('vuln0')::uuid
UNION ALL SELECT 'occurrences', count(*) FROM inventory_components
UNION ALL SELECT 'host assets', count(*) FROM assets
UNION ALL SELECT 'ownership subjects', count(*) FROM ownership_subject
UNION ALL SELECT 'assignments', count(*) FROM ownership_assignment
UNION ALL SELECT 'cache rows', count(*) FROM ownership_effective_cache
UNION ALL SELECT 'cache rows invalidated', count(*) FROM ownership_effective_cache WHERE invalidated_at IS NOT NULL;
SELECT CASE WHEN f.ownership_subject_id IS NULL THEN 'UNLINKED' ELSE COALESCE(c.ownership_status, 'NO CACHE ROW') END AS status,
       count(*), count(DISTINCT c.owner_team_id) AS teams
  FROM findings f LEFT JOIN ownership_effective_cache c ON c.subject_id = f.ownership_subject_id
 WHERE f.vulnerability_id = md5('vuln0')::uuid GROUP BY 1 ORDER BY 1;
