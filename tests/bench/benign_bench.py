#!/usr/bin/env python3
"""Benign benchmark (SPEC 18, T7.1): how def0 judges repositories that are
benign but full of security material (WAF rules, attack payloads in tests,
TLS tooling).

Usage: python3 -I tests/bench/benign_bench.py DEF0_BINARY REPO_DIR...

For each repository the tracked files at HEAD are exported with `git archive`
(no untracked files, no dependencies, no .git) into a temporary directory and
scanned with `def0 scan --format json`. The table gives the verdict, file
count, time and the rules found; BLOCK and ERROR also list rule, path and
line so a reviewer can open the file. Nothing of the scanned content is
printed (SPEC 6). Write the prediction down before running it.
"""

import collections
import json
import os
import subprocess
import sys
import tempfile
import time


def head(repo):
    return subprocess.run(
        ["git", "-C", repo, "rev-parse", "--short", "HEAD"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()


def export(repo, dest):
    archive = subprocess.run(["git", "-C", repo, "archive", "HEAD"], capture_output=True, check=True)
    subprocess.run(["tar", "-x", "-C", dest], input=archive.stdout, check=True)


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    binary, repos = sys.argv[1], sys.argv[2:]
    totals = collections.Counter()
    for repo in repos:
        name = os.path.basename(os.path.abspath(repo))
        with tempfile.TemporaryDirectory(prefix="def0-bench-") as tmp:
            export(repo, tmp)
            t0 = time.monotonic()
            run = subprocess.run([binary, "scan", "--format", "json", "--", tmp], capture_output=True)
            took = time.monotonic() - t0
        report = json.loads(run.stdout)
        verdict = report["verdict"]
        totals[verdict] += 1
        rules = collections.Counter(f"{f['rule_id']}:{f['verdict']}" for f in report["findings"])
        print(f"{name:24} {head(repo)} {verdict:5} exit={run.returncode} "
              f"files={report['files_scanned']:5} {took:5.1f}s {dict(sorted(rules.items()))}")
        for f in report["findings"]:
            if f["verdict"] == "BLOCK":
                print(f"    {f['rule_id']} {f['path']}:{f['line']}:{f['column']}")
        for e in report["errors"]:
            print(f"    ERROR {e['kind']} {e['detail']} {e.get('path')}")
    print("totals:", dict(sorted(totals.items())))


if __name__ == "__main__":
    main()
