#!/usr/bin/env bash
# CVE ownership coverage benchmark (Release 3 F7, MVP §13: one CVE with 100,000 expected and 300,000 qualification
# affected occurrences; coverage summary p95 < 1 s cached/projected). Same conventions as run_benchmark.sh: a DISPOSABLE
# database, real migrations (the full platform and tenant chains, see bench_full_schema.sh), seed from
# cve_coverage_seed.sql, queries from cve_coverage_queries.sql (the statement itself is rendered from the compiled code by
# render_coverage_sql.sh), output (EXPLAIN plans plus p50/p95/max) in results/<timestamp>-cve-coverage-<occurrences>o.txt.
# A manual script, never part of the Maven suites.
#
# Usage: run_cve_coverage_benchmark.sh [occurrences=100000] [runs=20]
# Env:   PGHOST/PGPORT/PGUSER as usual (a superuser: it creates the database and the ownership_bench_reader role);
#        BENCH_DB (must start with ownership_bench_, default ownership_bench_cve). KEEP_DB=1 keeps the database.
#        BACKGROUND = other ownership subjects with cache rows (default 5000000, the expected tenant's occurrences).
set -euo pipefail

OCCURRENCES="${1:-100000}"
RUNS="${2:-20}"
BACKGROUND="${BACKGROUND:-5000000}"
DB="${BENCH_DB:-ownership_bench_cve}"
TENANT="00000000-0000-0000-0000-0000000000be"
HERE="$(cd "$(dirname "$0")" && pwd)"

case "$DB" in ownership_bench_*) ;; *) echo "Refusing: BENCH_DB must start with ownership_bench_ (it is dropped)" >&2; exit 2 ;; esac
# shellcheck source=bench_full_schema.sh
. "$HERE/bench_full_schema.sh"

mkdir -p "$HERE/results"
OUT="$HERE/results/$(date +%Y%m%dT%H%M%S)-cve-coverage-${OCCURRENCES}o.txt"
trap '[ "${KEEP_DB:-0}" = 1 ] || drop_full_bench_db "$DB"' EXIT

{
  echo "# CVE ownership coverage benchmark  occurrences=$OCCURRENCES runs=$RUNS background=$BACKGROUND  $(date -u +%FT%TZ)"
  head -1 "$HERE/cve_coverage_cached.sql"
  create_full_bench_db "$DB" "$TENANT"
  psql -X -At -d "$DB" -c "SELECT version()"
  /usr/bin/time -p psql -X -q -v ON_ERROR_STOP=1 -v occurrences="$OCCURRENCES" -v background="$BACKGROUND" -d "$DB" -f "$HERE/cve_coverage_seed.sql" 2>&1 | sed 's/^/seed: /'
  BENCH_HERE="$HERE" PGOPTIONS="-c bench.runs=$RUNS" psql -X -v ON_ERROR_STOP=1 -d "$DB" -f "$HERE/cve_coverage_queries.sql" 2>&1
} | tee "$OUT"
echo "Results: $OUT"
