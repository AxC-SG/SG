#!/usr/bin/env python3
"""Validate the append-only Flyway migration lines.

Always: every migration file is named V<n>__<name>.sql and contains SQL.
With a base revision (pull requests): applied migrations are never edited,
deleted or renamed, and an added version must not already exist in the same
line on the base branch. The platform and tenant lines are versioned
independently.

There is no migration-history reset exception. A reset needs its own
explicitly authorized change to this checker.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

LINES = (
    "prototype-app/backend/src/main/resources/db/migration/postgres_reset",
    "prototype-app/backend/src/main/resources/db/migration/tenant",
)
NAME = re.compile(r"^V([0-9]+)__[A-Za-z0-9][A-Za-z0-9_.-]*\.sql$")
VERSIONED = re.compile(r"^V\d+__.+\.sql$")
SQL = re.compile(r"\b(create|alter|drop|insert|update|delete|grant)\b", re.I)

# Historical repairs, each reviewed when it happened. They match only these exact paths.
RETIRED_COLLISIONS = {
    "prototype-app/backend/src/main/resources/db/migration/postgres_reset/V4__github_security_advisories_platform.sql",
    "prototype-app/backend/src/main/resources/db/migration/postgres_reset/V4__osv_supplement.sql",
    "prototype-app/backend/src/main/resources/db/migration/tenant/V4__github_security_advisories_tenant.sql",
}
REPAIRED_OSV_RENAME = (
    "prototype-app/backend/src/main/resources/db/migration/postgres_reset/V4__osv_supplement.sql",
    "prototype-app/backend/src/main/resources/db/migration/postgres_reset/V7__osv_supplement_platform.sql",
)

# December 2026 repair: a merge into main renumbered migrations that were already applied (main's
# platform V35-V44 and tenant V97-V103). This restores their original names and moves the branch's
# new migrations after them. Only these exact renames, from the base that contains the merge, pass.
PLATFORM, TENANT = LINES
REPAIRED_MERGE_RENUMBERING = {(f"{line}/{old}", f"{line}/{new}") for line, old, new in (
    (PLATFORM, "V41__withdraw_ai_grid_rules_without_evidence.sql", "V35__withdraw_ai_grid_rules_without_evidence.sql"),
    (PLATFORM, "V42__ai_grid_rule_previews.sql", "V36__ai_grid_rule_previews.sql"),
    (PLATFORM, "V43__ai_grid_proven_rule_versions.sql", "V37__ai_grid_proven_rule_versions.sql"),
    (PLATFORM, "V44__withdraw_ai_grid_rules_with_wrong_resource_type.sql", "V38__withdraw_ai_grid_rules_with_wrong_resource_type.sql"),
    (PLATFORM, "V45__framework_registry_filter.sql", "V39__framework_registry_filter.sql"),
    (PLATFORM, "V46__correct_ai_grid_rules.sql", "V40__correct_ai_grid_rules.sql"),
    (PLATFORM, "V48__clean_up_ai_grid_rules.sql", "V41__clean_up_ai_grid_rules.sql"),
    (PLATFORM, "V49__clean_up_paused_ai_grid_rules.sql", "V42__clean_up_paused_ai_grid_rules.sql"),
    (PLATFORM, "V50__ai_grid_hardening_checks.sql", "V43__ai_grid_hardening_checks.sql"),
    (PLATFORM, "V51__ai_grid_control_text.sql", "V44__ai_grid_control_text.sql"),
    (PLATFORM, "V35__tenant_targeted_publication_progress.sql", "V45__tenant_targeted_publication_progress.sql"),
    (PLATFORM, "V36__feed_candidate_lookup_indexes.sql", "V46__feed_candidate_lookup_indexes.sql"),
    (PLATFORM, "V37__feed_document_recovery_markers.sql", "V47__feed_document_recovery_markers.sql"),
    (PLATFORM, "V38__osv_checkpoint_verification_index.sql", "V48__osv_checkpoint_verification_index.sql"),
    (PLATFORM, "V39__invalid_observation_review_index.sql", "V49__invalid_observation_review_index.sql"),
    (PLATFORM, "V40__candidate_evidence_references.sql", "V50__candidate_evidence_references.sql"),
    (PLATFORM, "V47__preserve_full_intelligence_source_fields.sql", "V51__preserve_full_intelligence_source_fields.sql"),
    (TENANT, "V102__finding_risk_reasons.sql", "V100__finding_risk_reasons.sql"),
    (TENANT, "V103__malicious_owner_notification.sql", "V101__malicious_owner_notification.sql"),
    (TENANT, "V108__close_findings_of_retired_ai_grid_rules.sql", "V102__close_findings_of_retired_ai_grid_rules.sql"),
    (TENANT, "V109__remove_rows_of_deleted_ai_grid_rules.sql", "V103__remove_rows_of_deleted_ai_grid_rules.sql"),
    (TENANT, "V97__bom_evaluation_jobs.sql", "V104__bom_evaluation_jobs.sql"),
    (TENANT, "V98__bom_evaluation_result_counts.sql", "V105__bom_evaluation_result_counts.sql"),
    (TENANT, "V104__application_component_findings.sql", "V106__application_component_findings.sql"),
    (TENANT, "V105__finding_automation.sql", "V107__finding_automation.sql"),
    (TENANT, "V106__finding_automation_inventory_scope.sql", "V108__finding_automation_inventory_scope.sql"),
    (TENANT, "V107__finding_automation_incidents.sql", "V109__finding_automation_incidents.sql"),
    (TENANT, "V99__ai_grid_preview_results.sql", "V97__ai_grid_preview_results.sql"),
    (TENANT, "V100__asset_linking_layer.sql", "V98__asset_linking_layer.sql"),
    (TENANT, "V101__asset_linking_phases_3_to_7.sql", "V99__asset_linking_phases_3_to_7.sql"),
)}


def git(root: Path, *args: str) -> list[str]:
    return subprocess.check_output(["git", *args], cwd=root, text=True).splitlines()


def versions(root: Path, ref: str, line: str) -> set[int]:
    found = set()
    for name in git(root, "ls-tree", "-r", "--name-only", ref, "--", line):
        match = NAME.match(Path(name).name)
        if match:
            found.add(int(match.group(1)))
    return found


def line_of(path: str) -> str | None:
    return next((line for line in LINES if path.startswith(line + "/")), None)


def file_failures(root: Path) -> list[str]:
    failures = []
    for line in LINES:
        for file in sorted((root / line).glob("*.sql")):
            text = file.read_text()
            if not NAME.match(file.name):
                failures.append(f"{line}/{file.name}: malformed migration filename")
            elif not text.split("--", 1)[0].strip() and not SQL.search(text):
                failures.append(f"{line}/{file.name}: migration has no substantive SQL")
    return failures


def change_failures(root: Path, base: str) -> list[str]:
    failures = []
    changed = git(root, "diff", "--name-status", "-M", f"{base}...HEAD", "--", *LINES)
    for entry in changed:
        status, *paths = entry.split("\t")
        if status.startswith("R") and tuple(paths) == REPAIRED_OSV_RENAME:
            if 7 in versions(root, base, LINES[0]):
                failures.append(f"{paths[-1]}: version V7 already exists in the base branch")
            continue
        if status.startswith("R") and tuple(paths) in REPAIRED_MERGE_RENUMBERING:
            continue
        if status == "D" and paths[0] in RETIRED_COLLISIONS:
            continue
        if status.startswith(("M", "D", "R")) and VERSIONED.match(Path(paths[0]).name):
            kind = {"M": "edited", "D": "deleted", "R": "renamed"}[status[0]]
            failures.append(f"{paths[0]}: applied migration {kind}; add a new version instead")
        if status.startswith(("A", "R", "C")):
            added = paths[-1]
            match = NAME.match(Path(added).name)
            line = line_of(added)
            if match and line and int(match.group(1)) in versions(root, base, line):
                failures.append(f"{added}: version V{match.group(1)} already exists in the base branch")
    return failures


def check(root: Path, base: str | None) -> list[str]:
    failures = file_failures(root)
    if base:
        failures += change_failures(root, base)
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", default=os.environ.get("MIGRATION_BASE_SHA") or None,
                        help="base revision for change checks (default: $MIGRATION_BASE_SHA; omitted on pushes)")
    args = parser.parse_args()
    failures = check(Path(__file__).resolve().parents[2], args.base)
    if failures:
        print("Migration check failed:", file=sys.stderr)
        print("\n".join(f"  - {failure}" for failure in failures), file=sys.stderr)
        return 1
    print("Migration check passed." + ("" if args.base else " (no base revision: file checks only)"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
