-- Directory search benchmark queries (Task D5, MVP §13). Prints EXPLAIN (ANALYZE, BUFFERS) once per query, then p50/p95
-- over :runs executions with a fresh prefix per sample. Budget: p95 < 500 ms at 100,000 and at 300,000 users.
-- The user queries repeat DirectoryService.searchUsers (token self-join, LIMIT 100, then the people by id); the group
-- query repeats searchGroups (name_key prefix, ORDER BY name_key, LIMIT 100).
\set ON_ERROR_STOP on
SET search_path = bench, public;
SELECT set_config('app.current_tenant_id', '00000000-0000-0000-0000-0000000000be', false);

\echo '== D1 user search, one-word prefix ("lov")'
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF)
SELECT t0.entity_id FROM directory_search_token t0
 WHERE t0.entity_kind = 'USER' AND t0.token = decode(md5('tok:lov'), 'hex') LIMIT 100;
\echo '== D2 user search, two-word prefix ("ada" + "lov")'
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF)
SELECT t0.entity_id FROM directory_search_token t0
  JOIN directory_search_token t1 ON t1.entity_kind = 'USER' AND t1.entity_id = t0.entity_id AND t1.token = decode(md5('tok:lov'), 'hex')
 WHERE t0.entity_kind = 'USER' AND t0.token = decode(md5('tok:ada'), 'hex') LIMIT 100;
\echo '== D3 people for the found ids'
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF)
SELECT id, display_name_enc, status, version FROM directory_user
 WHERE id IN (SELECT t0.entity_id FROM directory_search_token t0 WHERE t0.entity_kind = 'USER' AND t0.token = decode(md5('tok:lov'), 'hex') LIMIT 100);
\echo '== D4 group search by name prefix'
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF)
SELECT id, display_name, status, version FROM directory_group WHERE name_key LIKE 'platform%' AND status <> 'DELETED' ORDER BY name_key LIMIT 100;
\echo '== D5 memberships of one person'
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF)
SELECT group_id FROM directory_group_member WHERE user_id = md5('user1234')::uuid AND status = 'ACTIVE';

DO $$
DECLARE
    q record;
    started timestamptz;
    samples double precision[];
    runs int := current_setting('bench.runs')::int;
    firsts text[] := ARRAY['ada','ali','am','ann','ben','bo','car','che','dan','dav','el','er','far','fi','gr','han','iv','jan','jo','ka','li','le','ma','ni','om','pa','qu','ri','sa','ta'];
    lasts text[] := ARRAY['lov','tur','smi','jon','by','cod','hop','knu','wi','dij','rit','tho','ker','str','gos','tor','ber','ce','ka','bac','mcc','min','sha','neu','bab','bo','chu','god','hil','noe'];
    a text; b text; p95 double precision; p50 double precision; worst double precision;
BEGIN
    FOR q IN SELECT * FROM (VALUES
        ('D1 user search, one word',  500, $q$SELECT count(*) FROM (SELECT t0.entity_id FROM bench.directory_search_token t0 WHERE t0.entity_kind = 'USER' AND t0.token = decode(md5('tok:' || %L), 'hex') LIMIT 100) x$q$),
        ('D2 user search, two words', 500, $q$SELECT count(*) FROM (SELECT t0.entity_id FROM bench.directory_search_token t0 JOIN bench.directory_search_token t1 ON t1.entity_kind = 'USER' AND t1.entity_id = t0.entity_id AND t1.token = decode(md5('tok:' || %L), 'hex') WHERE t0.entity_kind = 'USER' AND t0.token = decode(md5('tok:' || %L), 'hex') LIMIT 100) x$q$),
        ('D3 user search with people', 500, $q$SELECT count(*) FROM bench.directory_user WHERE id IN (SELECT t0.entity_id FROM bench.directory_search_token t0 WHERE t0.entity_kind = 'USER' AND t0.token = decode(md5('tok:' || %L), 'hex') LIMIT 100)$q$),
        ('D4 group search',           500, $q$SELECT count(*) FROM (SELECT id FROM bench.directory_group WHERE name_key LIKE %L AND status <> 'DELETED' ORDER BY name_key LIMIT 100) x$q$)
    ) AS t(name, budget_ms, sql) LOOP
        samples := '{}';
        FOR i IN 1..runs LOOP
            a := firsts[1 + floor(random() * array_length(firsts, 1))::int];
            b := lasts[1 + floor(random() * array_length(lasts, 1))::int];
            started := clock_timestamp();
            IF q.name LIKE 'D2%' THEN EXECUTE format(q.sql, a, b);
            ELSIF q.name LIKE 'D4%' THEN EXECUTE format(q.sql, (ARRAY['platform','finance','security','payments','data','mobile','support','cloud'])[1 + floor(random() * 8)::int] || '%');
            ELSE EXECUTE format(q.sql, b); END IF;
            samples := samples || extract(epoch FROM clock_timestamp() - started) * 1000;
        END LOOP;
        SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY s), percentile_cont(0.95) WITHIN GROUP (ORDER BY s), max(s)
          INTO p50, p95, worst FROM unnest(samples) s;
        RAISE NOTICE '% : p50 % ms, p95 % ms, max % ms (budget % ms) %', q.name, round(p50::numeric, 2), round(p95::numeric, 2),
                     round(worst::numeric, 2), q.budget_ms, CASE WHEN p95 < q.budget_ms THEN 'PASS' ELSE 'FAIL' END;
    END LOOP;
END $$;
