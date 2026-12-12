#!/usr/bin/env python3
"""Build a disposable consumer repository that the composite Action can run against.

The workflow checks this repository out into ``action/`` and calls ``uses: ./action``.  This script copies
the synthetic consumer into the workflow workspace root, records a base commit, makes a feature commit
for the requested scenario, and writes JUnit evidence bound to the actual checked-out revision.  The
``action/`` checkout is ignored so scanning the consumer never evaluates tsumikai's own source.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(HERE))

from run_scenarios import CONSUMER, FIXTURES, append, junit_with, replace, require_revision  # noqa: E402

SCENARIOS = ("green", "amber", "red", "stale", "merge", "error")
CONSUMER_PARTS = (".tsumikai", "app", "tests", "evidence", "infra")


def git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), "-c", "user.name=tsumikai integration",
         "-c", "user.email=integration@example.invalid", *args],
        check=True, capture_output=True, text=True).stdout.strip()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--scenario", required=True, choices=SCENARIOS)
    ap.add_argument("--root", default=".", help="consumer workspace root (default: current directory)")
    ap.add_argument("--action-dir", default="action", help="checkout path of tsumikai, relative to root")
    a = ap.parse_args(argv)
    root = Path(a.root).resolve()
    root.mkdir(parents=True, exist_ok=True)

    for part in CONSUMER_PARTS:
        shutil.copytree(CONSUMER / part, root / part, dirs_exist_ok=True)
    (root / ".gitignore").write_text(
        f"/{a.action_dir}/\n__pycache__/\n.pytest_cache/\n*.egg-info/\n")

    policy = root / ".tsumikai/policy.yaml"
    if a.scenario == "error":
        policy.write_text("gate: [\n")          # required configuration is not valid YAML
    else:
        require_revision(root)                  # evidence must name the actual checkout revision

    git(root, "init", "-q", "-b", "main")
    git(root, "add", ".gitignore", ".tsumikai", "app", "tests", "evidence", "infra")
    git(root, "commit", "-qm", "synthetic consumer base")
    git(root, "branch", "integration-base")
    git(root, "checkout", "-qb", "feature")

    if a.scenario in ("green", "merge", "error"):
        (root / "NOTES.md").write_text((FIXTURES / "docs.md").read_text())
    elif a.scenario == "amber":
        append(root / "app/main.py", (FIXTURES / "weak_route.py").read_text())
    elif a.scenario == "red":
        replace(root / "infra/main.tf", "block_public_policy     = true",
                "block_public_policy     = false")
    elif a.scenario == "stale":
        append(root / "app/main.py", "\n# non-material integration edit\n")

    git(root, "add", "-A")
    git(root, "commit", "-qm", f"integration scenario: {a.scenario}")
    if a.scenario == "merge":
        # Evaluate a synthetic pull-request merge commit, not the feature tip.
        git(root, "checkout", "-q", "main")
        git(root, "merge", "--no-ff", "-q", "feature", "-m", "synthetic pull request merge commit")
    head = git(root, "rev-parse", "HEAD")
    revision = "deadbeef0000" if a.scenario == "stale" else head
    junit_with(CONSUMER / "evidence/junit.xml", root / "junit.xml", revision=revision)

    print(f"prepared consumer for {a.scenario}: base=integration-base head={head[:12]} junit-revision={revision[:12]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
