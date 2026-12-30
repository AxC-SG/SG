#!/usr/bin/env python3
"""Split the PostgreSQL integration test classes across parallel CI jobs.

Every class belongs to exactly one shard, worked out from the source tree, so a
new test class is picked up without editing any list. postgres-test-seconds.json
holds measured times for the slow classes and only affects balance: an entry
that is stale or missing never drops a test.

  postgres_shards.py <backend> <index>/<total>   prints the -Dit.test value
"""
import json
from pathlib import Path
import re
import sys

SECONDS = Path(__file__).with_name("postgres-test-seconds.json")
# Typical time of a class that is not listed in SECONDS.
DEFAULT_SECONDS = 6


def expected_classes(source):
    result = set()
    for path in Path(source).rglob("*PostgresIntegrationTest.java"):
        text = path.read_text()
        package = re.search(r"package\s+([\w.]+);", text)
        match = re.search(r"(?:^|\n)\s*(?:public\s+)?(?:final\s+)?class\s+(\w*PostgresIntegrationTest)\b", text)
        if match and package:
            result.add(package[1] + "." + match[1])
    return result


def parse_shard(value):
    match = re.fullmatch(r"(\d+)/(\d+)", value)
    if not match or not 1 <= int(match[1]) <= int(match[2]):
        raise ValueError(f"shard must be <index>/<total> with 1 <= index <= total, got {value!r}")
    return int(match[1]), int(match[2])


def shard_classes(classes, index, total, seconds=None):
    """Longest class first, each to the shard with the least work so far."""
    seconds = json.loads(SECONDS.read_text()) if seconds is None else seconds
    cost = {name: seconds.get(name.rsplit(".", 1)[-1], DEFAULT_SECONDS) for name in classes}
    shards = [(0, number, []) for number in range(1, total + 1)]
    for name in sorted(classes, key=lambda item: (-cost[item], item)):
        load, number, members = min(shards, key=lambda shard: shard[:2])
        shards[number - 1] = (load + cost[name], number, members + [name])
    return set(shards[index - 1][2])


if __name__ == "__main__":
    try:
        selected = shard_classes(expected_classes(Path(sys.argv[1]) / "src/test/java"), *parse_shard(sys.argv[2]))
        if not selected:
            raise ValueError("no PostgreSQL integration test classes selected")
    except (IndexError, ValueError) as error:
        sys.exit(f"Cannot select a test shard: {error}")
    print(",".join(sorted(selected)))
