#!/usr/bin/env bash
# Renders the exact CVE ownership coverage statements from the compiled OwnershipReadAdapter.coverageSql(canonical=true,
# cached) into cve_coverage_cached.sql and cve_coverage_live.sql, which cve_coverage_queries.sql benchmarks. Re-run it
# after the coverage SQL changes (it needs backend/target/classes from `mvn compile` and spring-core/spring-web in
# ~/.m2). The bind marker "?" (the CVE external ID) stays in the files; the benchmark substitutes a literal.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
BACKEND="$HERE/../../.."
jar() { find "$HOME/.m2/repository/org/springframework/$1" -name "$1-*.jar" ! -name '*sources*' | sort -V | tail -1; }
CP="$BACKEND/target/classes:$(jar spring-web):$(jar spring-core)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cat > "$TMP/Render.java" <<'JAVA'
public class Render {
    public static void main(String[] args) {
        System.out.println(com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter.coverageSql(true, Boolean.parseBoolean(args[0])));
    }
}
JAVA
REV="$(git -C "$HERE" rev-parse --short HEAD)"
for mode in cached live; do
  { echo "-- Rendered by render_coverage_sql.sh from OwnershipReadAdapter.coverageSql(true, $([ $mode = cached ] && echo true || echo false)) at $REV (working tree). Do not edit."
    java -cp "$CP" "$TMP/Render.java" "$([ $mode = cached ] && echo true || echo false)"; } > "$HERE/cve_coverage_$mode.sql"
  echo "wrote $HERE/cve_coverage_$mode.sql"
done
