-- CVE ownership coverage benchmark queries (Release 3 F7, MVP §13: "CVE ownership coverage summary p95 under 1 second
-- cached/projected"). CveOwnershipCoverageService.coverage (GET /api/cve-detail/{cveId}/ownership-coverage) runs, in
-- one read-only transaction: the known-CVE check, OwnershipReadAdapter.cveCoverage (one statement, rendered verbatim
-- into cve_coverage_cached.sql / cve_coverage_live.sql by render_coverage_sql.sh) and the team-name lookup. Each is timed
-- alone and C4 times the three in sequence (the service's database time). The CVE external ID is bound as a literal.
\set ON_ERROR_STOP on
SET search_path = bench, platform, public;
SELECT set_config('app.current_tenant_id', '00000000-0000-0000-0000-0000000000be', false);
SET ROLE ownership_bench_reader;

\set cached_sql `sed '/^-- Rendered/d' "$BENCH_HERE/cve_coverage_cached.sql"`
\set live_sql `sed '/^-- Rendered/d' "$BENCH_HERE/cve_coverage_live.sql"`
\set known_sql 'SELECT count(*) FROM vulnerabilities WHERE external_id = %1$L'
\set names_sql 'SELECT id, name FROM team WHERE id = ANY (%2$L::uuid[])'

CREATE TEMP TABLE q (ord int, name text, budget_ms int, sql text[]);
INSERT INTO q VALUES
 (1, 'C1 coverage statement, effective cache on (cached path)', 1000, ARRAY[replace(:'cached_sql', '?', '%1$L')]),
 (2, 'C2 coverage statement, live walk (cache off, the default)', 1000, ARRAY[replace(:'live_sql', '?', '%1$L')]),
 (3, 'C3 known-CVE check + team names (200 ids)', 1000, ARRAY[:'known_sql', :'names_sql']),
 (4, 'C4 service total, cached (check + coverage + names)', 1000, ARRAY[:'known_sql', replace(:'cached_sql', '?', '%1$L'), :'names_sql']),
 (5, 'C5 service total, live walk (check + coverage + names)', 1000, ARRAY[:'known_sql', replace(:'live_sql', '?', '%1$L'), :'names_sql']);

CREATE FUNCTION pg_temp.team_ids() RETURNS text LANGUAGE sql STABLE AS $$
  SELECT '{' || string_agg(md5('team' || i)::uuid::text, ',') || '}' FROM generate_series(1, 200) i
$$;
CREATE FUNCTION pg_temp.explain(stmt text) RETURNS SETOF text LANGUAGE plpgsql AS $$
BEGIN RETURN QUERY EXECUTE 'EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) ' || stmt; END $$;

\pset footer off
\pset format unaligned
\pset tuples_only on
SELECT '== ' || name || E'\n' || (SELECT string_agg(line, E'\n') FROM pg_temp.explain(format(sql[1], 'CVE-2026-0001', pg_temp.team_ids())) line)
  FROM q WHERE ord IN (1, 2) ORDER BY ord;
\pset tuples_only off
\pset format aligned

-- What the cached statement returns for the CVE: bucket totals rows (outcome IS NULL in the service's reading).
DO $$
BEGIN
    EXECUTE 'CREATE TEMP TABLE c1_rows AS ' || format((SELECT sql[1] FROM q WHERE ord = 1), 'CVE-2026-0001');
END $$;
\echo '== C1 bucket totals (TEAM rows summed; REFRESHING is kept out of the buckets and counted as stale)'
SELECT bucket, count(*) AS buckets, sum(assets) AS assets, sum(occurrences) AS occurrences, sum(open_findings) AS open_findings,
       sum(findings) AS findings, sum(stale) AS stale
  FROM c1_rows WHERE outcome_grouped = 1 GROUP BY bucket ORDER BY bucket;
\echo '== C1 exception-outcome rows'
SELECT outcome, sum(findings) AS findings FROM c1_rows WHERE outcome_grouped = 0 GROUP BY outcome ORDER BY outcome;
DO $$
DECLARE
    r record;
    rec record;
    n bigint := 0;
    started timestamptz;
    samples double precision[];
    runs int := current_setting('bench.runs')::int;
    ids text := pg_temp.team_ids();
    stmt text;
    p50 double precision; p95 double precision; worst double precision;
BEGIN
    FOR r IN SELECT * FROM q ORDER BY ord LOOP
        samples := '{}';
        FOR i IN 1..runs LOOP
            started := clock_timestamp();
            FOREACH stmt IN ARRAY r.sql LOOP
                -- Fetch every row as the JDBC reader would.
                FOR rec IN EXECUTE format(stmt, 'CVE-2026-0001', ids) LOOP n := n + 1; END LOOP;
            END LOOP;
            samples := samples || extract(epoch FROM clock_timestamp() - started) * 1000;
        END LOOP;
        SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY s), percentile_cont(0.95) WITHIN GROUP (ORDER BY s), max(s)
          INTO p50, p95, worst FROM unnest(samples) s;
        RAISE NOTICE '% : p50 % ms, p95 % ms, max % ms (budget % ms) %', r.name, round(p50::numeric, 1), round(p95::numeric, 1),
                     round(worst::numeric, 1), r.budget_ms, CASE WHEN p95 < r.budget_ms THEN 'PASS' ELSE 'MISS' END;
    END LOOP;
END $$;
