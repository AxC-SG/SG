-- Directory seed (Task D5). Populates schema "bench" with :users people, :groups groups, memberships and the prefix-search
-- tokens exactly as DirectoryService.writeSearchTokens would write them (every prefix of every name word, 2 to 12
-- characters). Names are synthetic. Tokens are md5-derived bytea instead of the tenant HMAC: the same size and
-- distribution, which is what the index sees. Run by run_directory_benchmark.sh.
\set ON_ERROR_STOP on
SET search_path = bench, public;
SELECT set_config('app.current_tenant_id', '00000000-0000-0000-0000-0000000000be', false);

INSERT INTO identity_source (id, kind, display_name, state, created_by)
VALUES (md5('source')::uuid, 'ENTRA', 'Benchmark Entra', 'ENABLED', 'bench');

-- first names and last names make 2-word display names; the pools are small enough that a prefix matches many people
CREATE TEMP TABLE first_names AS SELECT (row_number() OVER ())::int AS n, name FROM unnest(ARRAY[
  'ada','alan','alice','amir','anna','ben','bob','carla','carol','chen','dana','dave','elena','erin','farid','fiona','grace','hana','ivan','jane',
  'jorge','kate','liam','lena','maya','nina','omar','paul','quinn','rita','sam','tara','uma','victor','wendy','xavier','yara','zoe','marcus','priya'
]) AS name;
CREATE TEMP TABLE last_names AS SELECT (row_number() OVER ())::int AS n, name FROM unnest(ARRAY[
  'lovelace','turing','smith','jones','byte','coder','hopper','knuth','wirth','dijkstra','ritchie','thompson','kernighan','stroustrup','gosling','torvalds',
  'berners','cerf','kahn','backus','mccarthy','minsky','shannon','neumann','babbage','boole','church','godel','hilbert','noether','lamport','liskov',
  'hoare','milner','pnueli','rivest','shamir','adleman','diffie','hellman'
]) AS name;

INSERT INTO directory_user (id, display_name_enc, email_enc, email_index, status, created_source_id, created_by)
SELECT md5('user' || g)::uuid,
       'enc:t1:1:' || initcap(f.name) || ' ' || initcap(l.name) || ' ' || g,
       'enc:t1:1:' || md5('mail' || g), decode(md5('mail' || g), 'hex'),
       CASE WHEN g % 50 = 0 THEN 'INACTIVE' ELSE 'ACTIVE' END, md5('source')::uuid, 'bench'
  FROM generate_series(1, :users) g
  JOIN first_names f ON f.n = 1 + (g % 40)
  JOIN last_names l ON l.n = 1 + ((g / 40) % 40);

-- tokens: the first and last name words plus a numeric word, every prefix from 2 to 12 characters
INSERT INTO directory_search_token (entity_kind, entity_id, token)
SELECT 'USER', u.id, decode(md5('tok:' || left(w.word, p.n)), 'hex')
  FROM (SELECT g, md5('user' || g)::uuid AS id FROM generate_series(1, :users) g) u
  JOIN first_names f ON f.n = 1 + (u.g % 40)
  JOIN last_names l ON l.n = 1 + ((u.g / 40) % 40)
  CROSS JOIN LATERAL (VALUES (f.name), (l.name), (u.g::text)) AS w(word)
  CROSS JOIN generate_series(2, 12) AS p(n)
 WHERE p.n <= length(w.word)
ON CONFLICT DO NOTHING;

-- groups: one per 10 people, with names that share prefixes ("platform-team-17", "finance-team-…")
INSERT INTO directory_group (id, display_name, name_key, status, created_source_id, created_by)
SELECT md5('group' || g)::uuid,
       (ARRAY['Platform','Finance','Security','Payments','Data','Mobile','Support','Cloud'])[1 + g % 8] || ' Team ' || g,
       lower((ARRAY['Platform','Finance','Security','Payments','Data','Mobile','Support','Cloud'])[1 + g % 8] || ' Team ' || g),
       'ACTIVE', md5('source')::uuid, 'bench'
  FROM generate_series(1, GREATEST(1, :users / 10)) g;

-- memberships: each person in two groups
INSERT INTO directory_group_member (id, group_id, user_id, source_id)
SELECT md5('m' || g || ':' || k)::uuid, md5('group' || (1 + (g * 7 + k * 13) % GREATEST(1, :users / 10)))::uuid, md5('user' || g)::uuid, md5('source')::uuid
  FROM generate_series(1, :users) g, generate_series(1, 2) k
ON CONFLICT DO NOTHING;

ANALYZE;
SELECT 'users' AS what, count(*) FROM directory_user UNION ALL SELECT 'groups', count(*) FROM directory_group
UNION ALL SELECT 'memberships', count(*) FROM directory_group_member UNION ALL SELECT 'search tokens', count(*) FROM directory_search_token;
