#!/usr/bin/env python3
"""Reject committed runtime records/exports without excluding source rules or test fixtures."""
from pathlib import PurePosixPath, Path
import subprocess
import sys

PREFIXES = ("prototype-app/backend/data/", "prototype-app/generated-boms/", "tmp/", "exports/", "backups/",
            "prototype-app/backend/exports/", "prototype-app/backend/backups/", "prototype-app/frontend/exports/")

def is_runtime_data(path: str) -> bool:
    return path.startswith(PREFIXES) or PurePosixPath(path).suffix.lower() in {".dump", ".sqlite", ".sqlite3", ".db"}

def main() -> int:
    root = Path(__file__).resolve().parents[2]
    tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=root).decode().split("\0")
    invalid = [path for path in tracked if path and is_runtime_data(path)]
    if invalid:
        print("Runtime data must remain local; remove these paths from Git tracking:", file=sys.stderr)
        print("\n".join(invalid), file=sys.stderr)
        return 1
    print("No runtime records or generated exports are tracked.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
