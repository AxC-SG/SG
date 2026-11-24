#!/usr/bin/env bash
# Directory search benchmark (Task D5, MVP §13: user and group search p95 < 500 ms at 100,000 and 300,000 users).
# Same conventions as run_benchmark.sh: a DISPOSABLE database, the real tenant V21 migration applied into schema "bench",
# seed from directory_seed.sql, queries from directory_queries.sql, output (EXPLAIN plans + p50/p95 per query) in
# results/<timestamp>-directory-<users>u.txt. It is a manual script and never part of the Maven test suites.
#
# Usage: run_directory_benchmark.sh [users=100000] [runs=50]
# Env:   PGHOST/PGPORT/PGUSER as usual; BENCH_DB (must start with ownership_bench_, default ownership_bench_directory).
#        KEEP_DB=1 keeps the database afterwards.
set -euo pipefail

USERS="${1:-100000}"
RUNS="${2:-50}"
DB="${BENCH_DB:-ownership_bench_directory}"
TENANT="00000000-0000-0000-0000-0000000000be"
HERE="$(cd "$(dirname "$0")" && pwd)"
MIGRATIONS="$HERE/../../../src/main/resources/db/migration/tenant"

case "$DB" in ownership_bench_*) ;; *) echo "Refusing: BENCH_DB must start with ownership_bench_ (it is dropped)" >&2; exit 2 ;; esac

mkdir -p "$HERE/results"
OUT="$HERE/results/$(date +%Y%m%dT%H%M%S)-directory-${USERS}u.txt"

dropdb --if-exists "$DB"
createdb "$DB"
trap '[ "${KEEP_DB:-0}" = 1 ] || dropdb --if-exists "$DB"' EXIT

psql -X -q -v ON_ERROR_STOP=1 -d "$DB" <<SQL
CREATE SCHEMA platform;
CREATE TABLE platform.tenants (id uuid PRIMARY KEY);
INSERT INTO platform.tenants VALUES ('$TENANT');
CREATE SCHEMA bench;
SQL

sed -e "s/\${tenantSchema}/bench/g" -e "s/\${tenantId}/$TENANT/g" "$MIGRATIONS/V21__identity_and_teams.sql" | psql -X -q -v ON_ERROR_STOP=1 -d "$DB"

{
  echo "# directory search benchmark  users=$USERS runs=$RUNS  $(date -u +%FT%TZ)"
  psql -X -At -d "$DB" -c "SELECT version()"
  psql -X -At -d "$DB" -c "SELECT datcollate FROM pg_database WHERE datname = current_database()"
  /usr/bin/time -p psql -X -q -v ON_ERROR_STOP=1 -v users="$USERS" -d "$DB" -f "$HERE/directory_seed.sql" 2>&1 | sed 's/^/seed: /'
  PGOPTIONS="-c bench.runs=$RUNS" psql -X -v ON_ERROR_STOP=1 -d "$DB" -f "$HERE/directory_queries.sql" 2>&1
} | tee "$OUT"
echo "Results: $OUT"
