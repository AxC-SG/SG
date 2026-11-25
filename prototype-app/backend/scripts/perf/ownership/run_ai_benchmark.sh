#!/usr/bin/env bash
# AI ownership benchmark (Release 3 F7, MVP §13: AI systems/artifacts 250,000 expected and 750,000 qualification).
# Same conventions as run_benchmark.sh: a DISPOSABLE database, real migrations (here the full platform and tenant chains,
# see bench_full_schema.sh), seed from ai_seed.sql, queries from ai_queries.sql, output (EXPLAIN plans plus
# p50/p95/max per query) in results/<timestamp>-ai-<subjects>s.txt. A manual script, never part of the Maven suites.
#
# Usage: run_ai_benchmark.sh [subjects=250000] [runs=20]
# Env:   PGHOST/PGPORT/PGUSER as usual (a superuser: it creates the database and the ownership_bench_reader role);
#        BENCH_DB (must start with ownership_bench_, default ownership_bench_ai). KEEP_DB=1 keeps the database.
#        BACKGROUND = other ownership subjects with cache rows (default 5000000, the expected tenant's occurrences).
set -euo pipefail

SUBJECTS="${1:-250000}"
RUNS="${2:-20}"
BACKGROUND="${BACKGROUND:-5000000}"
DB="${BENCH_DB:-ownership_bench_ai}"
TENANT="00000000-0000-0000-0000-0000000000be"
HERE="$(cd "$(dirname "$0")" && pwd)"

case "$DB" in ownership_bench_*) ;; *) echo "Refusing: BENCH_DB must start with ownership_bench_ (it is dropped)" >&2; exit 2 ;; esac
# shellcheck source=bench_full_schema.sh
. "$HERE/bench_full_schema.sh"

mkdir -p "$HERE/results"
OUT="$HERE/results/$(date +%Y%m%dT%H%M%S)-ai-${SUBJECTS}s.txt"
trap '[ "${KEEP_DB:-0}" = 1 ] || drop_full_bench_db "$DB"' EXIT

{
  echo "# AI ownership benchmark  subjects=$SUBJECTS runs=$RUNS background=$BACKGROUND  $(date -u +%FT%TZ)"
  create_full_bench_db "$DB" "$TENANT"
  psql -X -At -d "$DB" -c "SELECT version()"
  /usr/bin/time -p psql -X -q -v ON_ERROR_STOP=1 -v subjects="$SUBJECTS" -v background="$BACKGROUND" -d "$DB" -f "$HERE/ai_seed.sql" 2>&1 | sed 's/^/seed: /'
  PGOPTIONS="-c bench.runs=$RUNS" psql -X -v ON_ERROR_STOP=1 -d "$DB" -f "$HERE/ai_queries.sql" 2>&1
} | tee "$OUT"
echo "Results: $OUT"
