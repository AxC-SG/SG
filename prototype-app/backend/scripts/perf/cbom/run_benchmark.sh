#!/usr/bin/env bash
# CBOM ingestion benchmark (plan B3). Pushes one generated CBOM per size through POST /api/bom/ingest against a
# disposable local PostgreSQL database (vulnwatch_it_cbom_ingest_scale) and prints one line per run:
#   cbom_ingest_benchmark components=N first_ms=… repush_ms=…
# Targets: 10,000 components in under 60 s; an unchanged re-push in under 5 s. It is a manual script and never part
# of the Maven test suites (without -Dcbom.perf the IT runs a 500-asset correctness check only).
#
# Usage: run_benchmark.sh [sizes="1000 10000 50000 100000"]
set -euo pipefail

SIZES="${1:-1000 10000 50000 100000}"
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE/../../.."

for size in $SIZES; do
  APP_PLATFORM_OWNER_BOOTSTRAP_ENABLED=false mvn -q -Ppostgres-it verify -Djacoco.skip=true -Dspotbugs.skip=true \
    -Dtest=NoSuchTest -Dsurefire.failIfNoSpecifiedTests=false \
    -Dit.test=CbomIngestionScaleBenchmarkPostgresIntegrationTest \
    -Dcbom.perf=true -Dcbom.perf.components="$size" 2>&1 | grep -E '^cbom_ingest_benchmark|FAIL|ERROR\]' || true
done
