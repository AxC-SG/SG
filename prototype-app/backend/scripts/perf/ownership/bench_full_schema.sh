#!/usr/bin/env bash
# Shared setup for the Release 3 benchmarks (run_ai_benchmark.sh, run_cve_coverage_benchmark.sh); sourced, not run.
# Unlike run_benchmark.sh (V21/V22 only) these queries touch findings, assets, inventory components, platform
# vulnerabilities and the AI tables, so this applies the real migration chains in version order: every platform
# migration (postgres_reset/V1..) into schema "platform", then every tenant migration (tenant/V1..) into schema
# "bench" with the Flyway placeholders substituted. Queries then run as a non-superuser role (ownership_bench_reader)
# so forced row-level security applies as it does for the runtime role.
#
# create_full_bench_db <db> <tenant-uuid>   (the caller has already checked the ownership_bench_ prefix)

BENCH_READER=ownership_bench_reader

# The V*.sql files of a directory, one path per line, in numeric version order (paths may contain spaces).
ordered() {
  find "$1" -maxdepth 1 -name 'V*__*.sql' | sed -E 's#^(.*/V([0-9]+)__.*)$#\2 \1#' | sort -n | cut -d' ' -f2-
}

create_full_bench_db() {
  local db="$1" tenant="$2" here migrations f
  here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  migrations="$here/../../../src/main/resources/db/migration"
  dropdb --if-exists "$db"
  createdb "$db"
  ordered "$migrations/postgres_reset" | while IFS= read -r f; do
    psql -X -q -v ON_ERROR_STOP=1 -d "$db" -f "$f" >/dev/null
  done
  psql -X -q -v ON_ERROR_STOP=1 -d "$db" <<SQL
INSERT INTO platform.tenants (id, name, schema_name, slug, status, plan_code, created_at, updated_at, max_connector_count,
                              max_daily_exposure_refreshes, max_daily_sbom_uploads, max_export_rows, max_service_account_count)
VALUES ('$tenant', 'bench', 'bench', 'bench', 'ACTIVE', 'ENTERPRISE', now(), now(), 10, 10, 10, 10, 10);
CREATE SCHEMA bench;
SQL
  ordered "$migrations/tenant" | while IFS= read -r f; do
    sed -e "s/\${tenantSchema}/bench/g" -e "s/\${tenantId}/$tenant/g" "$f" | psql -X -q -v ON_ERROR_STOP=1 -d "$db" >/dev/null
  done
  psql -X -q -d postgres -c "DO \$\$ BEGIN CREATE ROLE $BENCH_READER NOLOGIN NOSUPERUSER NOBYPASSRLS; EXCEPTION WHEN duplicate_object THEN NULL; END \$\$" 2>/dev/null
  psql -X -q -v ON_ERROR_STOP=1 -d "$db" <<SQL
GRANT USAGE ON SCHEMA bench, platform TO $BENCH_READER;
GRANT SELECT ON ALL TABLES IN SCHEMA bench, platform TO $BENCH_READER;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA bench TO $BENCH_READER;
SQL
  echo "schema: platform migrations $(ordered "$migrations/postgres_reset" | wc -l | tr -d ' ') (head V$(ordered "$migrations/postgres_reset" | tail -1 | sed -E 's#.*/V([0-9]+)__.*#\1#')), tenant migrations $(ordered "$migrations/tenant" | wc -l | tr -d ' ') (head V$(ordered "$migrations/tenant" | tail -1 | sed -E 's#.*/V([0-9]+)__.*#\1#'))"
}

drop_full_bench_db() {
  dropdb --if-exists "$1"
  # The role owns nothing outside the dropped database; it stays only while another bench database still uses it.
  psql -X -q -d postgres -c "DROP ROLE IF EXISTS $BENCH_READER" 2>/dev/null || true
}
