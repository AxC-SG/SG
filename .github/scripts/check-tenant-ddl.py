#!/usr/bin/env python3
"""Enforce that platform Flyway migrations cannot mutate tenant schemas."""

from __future__ import annotations

import json
import hashlib
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
PLATFORM_MIGRATIONS = ROOT / "prototype-app/backend/src/main/resources/db/migration/postgres_reset"
FIXTURES = ROOT / ".github/scripts/fixtures/tenant-migration-guard-cases.json"
VERSION = re.compile(r"^V(\d+)__.+\.sql$")
HEADER = "-- migration-guard: platform-only"
# This already-applied migration predates the header contract. Keep its Flyway checksum
# intact; only its exact historical bytes may omit the header. All SQL boundary checks apply.
LEGACY_HEADER_SHA256 = {
    "V36__feed_candidate_lookup_indexes.sql": "737cf829e0bedcb99a12f527deed6669cdbb30f56433f0a7a72aa398b6d17524",
}


def migration_violations(name: str, raw: bytes) -> list[str]:
    historical = LEGACY_HEADER_SHA256.get(name) == hashlib.sha256(raw).hexdigest()
    return violations(raw.decode(), require_header=not historical)



def sql_without_comments(sql: str) -> str:
    sql = re.sub(r"/\*.*?\*/", " ", sql, flags=re.DOTALL)
    return re.sub(r"--[^\n]*", " ", sql)


def violations(sql: str, require_header: bool = True) -> list[str]:
    failures: list[str] = []
    if require_header and (not sql.splitlines() or sql.splitlines()[0] != HEADER):
        failures.append("missing exact first-line platform-only header")

    body = sql_without_comments(sql)
    if re.search(r'(?i)(?:"tenant_default"|tenant_default)\s*\.', body):
        failures.append("references tenant_default")
    if re.search(r"(?is)\bexecute\s+(?:format\s*\(|['\"])", body):
        failures.append("contains dynamic SQL")

    analysis_body = re.sub(r"'(?:''|[^'])*'", "''", body)

    # Public is also a shared control-plane schema (the existing GHSA cache uses it).
    qualified = r'(?:(?:"?platform"?|"?public"?)\s*\.\s*)'
    identifier = r'"?[a-z_][a-z0-9_]*"?'
    object_patterns = [
        (r"\b(?:create|alter|drop|truncate)\s+(?:table|sequence|view|policy)\s+"
         r"(?:if\s+(?:not\s+)?exists\s+)?", "unqualified platform DDL"),
        (r"\binsert\s+into\s+", "unqualified INSERT"),
        # Do not treat trigger declarations such as `AFTER UPDATE OF ... ON`
        # as UPDATE statements. The trigger body is checked separately.
        (r"(?<!before )(?<!do )(?<!after )\bupdate\s+(?!of\b|on\b)", "unqualified UPDATE"),
        (r"\bdelete\s+from\s+", "unqualified DELETE"),
        (r"\breferences\s+", "unqualified REFERENCES"),
    ]
    for prefix, message in object_patterns:
        for match in re.finditer(prefix + rf"({qualified})?{identifier}", analysis_body, flags=re.IGNORECASE):
            if match.group(1) is None:
                failures.append(message)
                break

    index_pattern = (r"\bcreate\s+(?:unique\s+)?index\s+(?:concurrently\s+)?"
                     r"(?:if\s+not\s+exists\s+)?(?:\S+)\s+on\s+(?:only\s+)?"
                     rf"({qualified})?{identifier}")
    for match in re.finditer(index_pattern, analysis_body, flags=re.IGNORECASE):
        if match.group(1) is None:
            failures.append("unqualified index target")
            break
    return failures


def validate_fixtures() -> list[str]:
    failures: list[str] = []
    for case in json.loads(FIXTURES.read_text()):
        actual = not violations(case["sql"])
        if actual != case["valid"]:
            failures.append(f"fixture {case['name']!r}: expected valid={case['valid']}, got {actual}")
    return failures


def main() -> int:
    failures = validate_fixtures()
    for migration in sorted(PLATFORM_MIGRATIONS.glob("V*.sql")):
        match = VERSION.match(migration.name)
        if not match:
            failures.append(f"malformed migration filename: {migration.name}")
            continue
        if not sql_without_comments(migration.read_text()).strip():
            failures.append(f"{migration.name}: comment-only migration")
            continue
        if int(match.group(1)) == 1:
            sql = migration.read_text()
            if not sql.startswith(HEADER) or "${tenantId}" in sql or "${tenantSchema}" in sql:
                failures.append(f"{migration.name}: reset baseline contains tenant placeholders or missing header")
            continue
        for violation in migration_violations(migration.name, migration.read_bytes()):
            failures.append(f"{migration.name}: {violation}")

    if failures:
        print("Tenant migration boundary check failed.", file=sys.stderr)
        for failure in failures:
            print(f"  - {failure}", file=sys.stderr)
        return 1
    print("Tenant migration boundary check passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
