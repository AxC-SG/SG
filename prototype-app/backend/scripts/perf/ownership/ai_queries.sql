-- AI ownership benchmark queries (Release 3 F7, MVP §13). Each statement is defined once (with %1$L for the per-sample
-- literal) and used for both the EXPLAIN (ANALYZE, BUFFERS) print and the timed samples, so the two cannot drift.
-- Budgets: AI inventory owner filter p95 < 750 ms at the expected size; single-subject resolution p95 < 250 ms.
-- The statements repeat, with bind values inlined as typed literals (what a custom plan sees):
--   A1/A1n/A2  AiSecurityApiService.artifactSummaries (GET /api/ai-security/artifact-summaries, page 0, size 50) with
--              the predicate of OwnershipReadAdapter.aiFilterPredicate (live walk; the AI filter never reads the cache)
--   A1c/A1nc/A2c/A2oc  the same list with the effective cache on: OwnershipReadAdapter.aiCachedFilterPredicate (team IN
--              the cache's team index; status alone as a per-row scalar probe, UNOWNED also matching unlinked rows)
--   A3/A3c     OwnershipReadAdapter.coverage(Consumer.AI) with the effective cache off (default) and on (LATERAL probe);
--              A3c-old is the earlier plain LEFT JOIN form, kept for comparison
--   A4         the single-subject read (ownership_effective_assignment by subject; the explanation/detail path)
--   A5         OwnershipReadAdapter.forAiArtifacts for one 50-row list page (the envelope every list row carries)
\set ON_ERROR_STOP on
SET search_path = bench, platform, public;
SELECT set_config('app.current_tenant_id', '00000000-0000-0000-0000-0000000000be', false);
SET ROLE ownership_bench_reader;

CREATE TEMP TABLE q (ord int, name text, budget_ms int, arg text, sql text);

-- baseFilter of artifactSummaries with no other filter set: artifactType and nativeKind are null, so the version
-- exclusion applies; ownerFilterSql appends the AI owner predicate (alias "a").
\set base_filter ' where (NULL::varchar is null or (false = true and a.artifact_type = ''OTHER_AI_ARTIFACT'') or (false = false and a.artifact_type = NULL::varchar)) and (NULL::varchar is null or a.native_kind = any(string_to_array(NULL::varchar, '',''))) and (NULL::varchar is null or not (a.native_kind = any(string_to_array(NULL::varchar, '','')))) and (NULL::varchar is null or not (a.artifact_type = any(string_to_array(NULL::varchar, '','')))) and (NULL::varchar is null or a.provider = NULL::varchar) and (NULL::varchar is null or a.account_id = NULL::varchar) and (NULL::varchar is null or exists (select 1 from findings f join finding_subjects fs on fs.finding_id = f.id and fs.subject_type = ''ARTIFACT'' and fs.subject_role in (''PRIMARY'',''ROOT_CAUSE'') where fs.subject_id = a.id and f.status = ''OPEN'' and f.finding_kind in (''AI_POSTURE'', ''AI_EXPOSURE'') and coalesce(f.severity_override, case when f.risk_score >= 9 then ''CRITICAL'' when f.risk_score >= 7 then ''HIGH'' when f.risk_score >= 4 then ''MEDIUM'' else ''LOW'' end) = NULL::varchar)) and (NULL::varchar is null or position(lower(NULL::varchar) in lower(a.name)) > 0) and not (a.artifact_type = ''AI_AGENT_VERSION'' or a.native_kind in (''AWS_AGENTCORE_RUNTIME_VERSION'',''AWS_BEDROCK_AGENT_VERSION'',''AZURE_CLASSIC_FOUNDRY_AGENT_VERSIONS'',''AZURE_FOUNDRY_AGENT_VERSION'',''AZURE_FOUNDRY_AGENT_VERSIONS'',''MICROSOFT_COPILOT_VERSION''))'
\set team_pred ' and (CAST(%1$L::uuid AS uuid) IS NULL OR (SELECT e.owner_team_id FROM ownership_effective_assignment e WHERE e.subject_id = a.ownership_subject_id) = %1$L::uuid) AND (CAST(NULL::varchar AS text) IS NULL OR COALESCE((SELECT e.ownership_status FROM ownership_effective_assignment e WHERE e.subject_id = a.ownership_subject_id), ''UNOWNED'') = NULL::varchar) '
\set status_pred ' and (CAST(NULL::uuid AS uuid) IS NULL OR (SELECT e.owner_team_id FROM ownership_effective_assignment e WHERE e.subject_id = a.ownership_subject_id) = NULL::uuid) AND (CAST(%1$L::varchar AS text) IS NULL OR COALESCE((SELECT e.ownership_status FROM ownership_effective_assignment e WHERE e.subject_id = a.ownership_subject_id), ''UNOWNED'') = %1$L::varchar) '
\set team_pred_c ' and a.ownership_subject_id IN (SELECT c.subject_id FROM ownership_effective_cache c WHERE c.role = ''TECHNICAL_OWNER'' AND c.owner_team_id = %1$L::uuid) '
\set unowned_pred_c ' and (a.ownership_subject_id IS NULL OR (SELECT c.ownership_status FROM ownership_effective_cache c WHERE c.subject_id = a.ownership_subject_id AND c.role = ''TECHNICAL_OWNER'') = ''UNOWNED''::varchar) '
\set owned_pred_c ' and (SELECT c.ownership_status FROM ownership_effective_cache c WHERE c.subject_id = a.ownership_subject_id AND c.role = ''TECHNICAL_OWNER'') = ''OWNED''::varchar '
\set page_head 'with roster_page as (select a.* from ai_security_artifacts a '
\set page_tail ' order by a.active desc, a.last_observed_at desc, a.id limit 50 offset 0) select a.id, a.name, a.native_kind, a.provider, a.account_id, a.region, coalesce(cf.total, 0) as critical_findings, coalesce(hf.total, 0) as high_findings, coalesce(tf.total, 0) as total_findings, coalesce(pt.total, 0) as policies_total, coalesce(pf.total, 0) as policies_failed from roster_page a left join lateral (select count(*) as total from findings f join finding_subjects fs on fs.finding_id = f.id and fs.subject_type = ''ARTIFACT'' and fs.subject_role in (''PRIMARY'',''ROOT_CAUSE'') where fs.subject_id = a.id and f.status = ''OPEN'' and f.finding_kind in (''AI_POSTURE'', ''AI_EXPOSURE'') and coalesce(f.severity_override, case when f.risk_score >= 9 then ''CRITICAL'' when f.risk_score >= 7 then ''HIGH'' when f.risk_score >= 4 then ''MEDIUM'' else ''LOW'' end) = ''CRITICAL'') cf on true left join lateral (select count(*) as total from findings f join finding_subjects fs on fs.finding_id = f.id and fs.subject_type = ''ARTIFACT'' and fs.subject_role in (''PRIMARY'',''ROOT_CAUSE'') where fs.subject_id = a.id and f.status = ''OPEN'' and f.finding_kind in (''AI_POSTURE'', ''AI_EXPOSURE'') and coalesce(f.severity_override, case when f.risk_score >= 9 then ''CRITICAL'' when f.risk_score >= 7 then ''HIGH'' when f.risk_score >= 4 then ''MEDIUM'' else ''LOW'' end) = ''HIGH'') hf on true left join lateral (select count(*) as total from findings f join finding_subjects fs on fs.finding_id = f.id and fs.subject_type = ''ARTIFACT'' and fs.subject_role in (''PRIMARY'',''ROOT_CAUSE'') where fs.subject_id = a.id and f.status = ''OPEN'' and f.finding_kind in (''AI_POSTURE'', ''AI_EXPOSURE'')) tf on true left join lateral (select count(*) as total from ai_grid_current_expected_candidates c where c.artifact_id = a.id) pt on true left join lateral (select count(*) as total from ai_grid_current_expected_candidates c where c.artifact_id = a.id and c.decision = ''FAIL'') pf on true order by a.active desc, a.last_observed_at desc, a.id'

INSERT INTO q VALUES
 (2, 'A1c AI inventory owner-team filter, list page (cache on)', 750, 'team', :'page_head' || :'base_filter' || :'team_pred_c' || :'page_tail'),
 (4, 'A1nc AI inventory owner-team filter, total count (cache on)', 750, 'team', 'select count(*) from ai_security_artifacts a ' || :'base_filter' || :'team_pred_c'),
 (6, 'A2c AI inventory status filter UNOWNED, list page (cache on)', 750, 'none', :'page_head' || :'base_filter' || :'unowned_pred_c' || :'page_tail'),
 (7, 'A2oc AI inventory status filter OWNED, list page (cache on)', 750, 'none', :'page_head' || :'base_filter' || :'owned_pred_c' || :'page_tail'),
 (10, 'A3c AI coverage counts (cache on, LATERAL probe)', 1000, 'none',
  'SELECT count(*) FILTER (WHERE c.ownership_status = ''OWNED'') AS owned, count(*) FILTER (WHERE c.ownership_status = ''UNOWNED'') AS unowned, count(*) FILTER (WHERE c.ownership_status = ''CONFLICT'') AS conflict, count(*) FILTER (WHERE x.ownership_subject_id IS NULL) AS unlinked, count(*) FILTER (WHERE x.ownership_subject_id IS NOT NULL AND (c.subject_id IS NULL OR c.invalidated_at IS NOT NULL)) AS refreshing FROM ai_security_artifacts x LEFT JOIN LATERAL (SELECT c.subject_id, c.ownership_status, c.invalidated_at FROM ownership_effective_cache c WHERE c.subject_id = x.ownership_subject_id AND c.role = ''TECHNICAL_OWNER'' LIMIT 1) c ON true WHERE true'),
 (1, 'A1 AI inventory owner-team filter, list page (live walk)', 750, 'team', :'page_head' || :'base_filter' || :'team_pred' || :'page_tail'),
 (3, 'A1n AI inventory owner-team filter, total count (live walk)', 750, 'team', 'select count(*) from ai_security_artifacts a ' || :'base_filter' || :'team_pred'),
 (5, 'A2 AI inventory status filter (UNOWNED or CONFLICT), list page (live walk)', 750, 'status', :'page_head' || :'base_filter' || :'status_pred' || :'page_tail'),
 (8, 'A3 AI coverage counts (cache off)', 1000, 'none',
  'SELECT count(*) FILTER (WHERE e.ownership_status = ''OWNED'') AS owned, count(*) FILTER (WHERE x.ownership_subject_id IS NOT NULL AND (e.ownership_status = ''UNOWNED'' OR e.ownership_status IS NULL)) AS unowned, count(*) FILTER (WHERE e.ownership_status = ''CONFLICT'') AS conflict, count(*) FILTER (WHERE x.ownership_subject_id IS NULL) AS unlinked, 0 AS refreshing FROM ai_security_artifacts x LEFT JOIN ownership_effective_assignment e ON e.subject_id = x.ownership_subject_id WHERE true'),
 (9, 'A3c-old AI coverage counts (cache on, plain LEFT JOIN)', 1000, 'none',
  'SELECT count(*) FILTER (WHERE c.ownership_status = ''OWNED'') AS owned, count(*) FILTER (WHERE c.ownership_status = ''UNOWNED'') AS unowned, count(*) FILTER (WHERE c.ownership_status = ''CONFLICT'') AS conflict, count(*) FILTER (WHERE x.ownership_subject_id IS NULL) AS unlinked, count(*) FILTER (WHERE x.ownership_subject_id IS NOT NULL AND (c.subject_id IS NULL OR c.invalidated_at IS NOT NULL)) AS refreshing FROM ai_security_artifacts x LEFT JOIN ownership_effective_cache c ON c.subject_id = x.ownership_subject_id AND c.role = ''TECHNICAL_OWNER'' WHERE true'),
 (11, 'A4 single-subject resolution (contained artifact, 2 hops)', 250, 'subject',
  'SELECT * FROM ownership_effective_assignment WHERE subject_id = %1$L::uuid'),
 (12, 'A5 list-page envelopes (forAiArtifacts, 50 ids)', 250, 'ids',
  'SELECT a.id, NULL, a.ownership_subject_id, e.owner_team_id, t.name, e.ownership_status, e.ownership_origin_subject_id, e.ownership_assignment_id, e.ownership_source_kind, e.ownership_resolved_at, e.ownership_stale, e.inheritance_depth, a.owner_name FROM ai_security_artifacts a LEFT JOIN ownership_effective_assignment e ON e.subject_id = a.ownership_subject_id LEFT JOIN team t ON t.id = e.owner_team_id WHERE a.id = ANY (%1$L::uuid[])');

SELECT set_config('bench.artifacts', (SELECT count(*) FROM ownership_subject WHERE subject_type = 'AI_ARTIFACT')::text, false) AS artifact_subjects;
-- One fresh literal per sample: a random team, status, contained artifact subject or page of artifact IDs.
CREATE FUNCTION pg_temp.arg(kind text) RETURNS text LANGUAGE sql VOLATILE AS $$
  SELECT CASE kind
    WHEN 'team' THEN md5('team' || (1 + floor(random() * 200))::int)::uuid::text
    WHEN 'status' THEN (ARRAY['UNOWNED','CONFLICT'])[1 + floor(random() * 2)::int]
    WHEN 'subject' THEN md5('art-s' || (current_setting('bench.artifacts')::int - floor(random() * 1000)::int))::uuid::text
    WHEN 'ids' THEN (SELECT '{' || string_agg(md5('art' || (s + g))::uuid::text, ',') || '}'
                       FROM (SELECT (floor(random() * 100000))::int AS s) r, generate_series(1, 50) g)
    ELSE NULL END
$$;
CREATE FUNCTION pg_temp.explain(stmt text) RETURNS SETOF text LANGUAGE plpgsql AS $$
BEGIN RETURN QUERY EXECUTE 'EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) ' || stmt; END $$;

\pset footer off
\pset format unaligned
\pset tuples_only on
SELECT '== ' || name || E'\n' || (SELECT string_agg(line, E'\n') FROM pg_temp.explain(format(sql, pg_temp.arg(arg))) line) FROM q ORDER BY ord;
\pset tuples_only off
\pset format aligned

DO $$
DECLARE
    r record;
    rec record;
    n bigint := 0;
    started timestamptz;
    samples double precision[];
    runs int := current_setting('bench.runs')::int;
    stmt text;
    p50 double precision; p95 double precision; worst double precision;
BEGIN
    FOR r IN SELECT * FROM q ORDER BY ord LOOP
        samples := '{}';
        FOR i IN 1..runs LOOP
            stmt := format(r.sql, pg_temp.arg(r.arg));
            started := clock_timestamp();
            -- Fetch every row as the JDBC reader would; a count(*) wrapper lets the planner drop an inner aggregate.
            FOR rec IN EXECUTE stmt LOOP n := n + 1; END LOOP;
            samples := samples || extract(epoch FROM clock_timestamp() - started) * 1000;
        END LOOP;
        SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY s), percentile_cont(0.95) WITHIN GROUP (ORDER BY s), max(s)
          INTO p50, p95, worst FROM unnest(samples) s;
        RAISE NOTICE '% : p50 % ms, p95 % ms, max % ms (budget % ms) %', r.name, round(p50::numeric, 1), round(p95::numeric, 1),
                     round(worst::numeric, 1), r.budget_ms, CASE WHEN p95 < r.budget_ms THEN 'PASS' ELSE 'MISS' END;
    END LOOP;
END $$;
