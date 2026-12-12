#!/usr/bin/env python3
"""Assert the composite Action's outputs, report, summary and eventual job conclusion."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

EXPECTED = {
    "green": ("success", "complete", "green", "enforcing", "🟢 GREEN"),
    "amber": ("failure", "complete", "amber", "enforcing", "🟡 AMBER"),
    "red": ("failure", "complete", "red", "enforcing", "🔴 RED"),
    "stale": ("failure", "complete", "amber", "enforcing", "🟡 AMBER"),
    "merge": ("success", "complete", "green", "enforcing", "🟢 GREEN"),
    "error": ("failure", "error", None, "advisory", "⚙️ ERROR"),
}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--scenario", required=True, choices=sorted(EXPECTED))
    ap.add_argument("--outcome", required=True, help="the Action step's outcome from the workflow")
    ap.add_argument("--execution", required=True, help="the Action's execution output")
    ap.add_argument("--verdict", required=True, help="the Action's verdict output")
    ap.add_argument("--advisory", choices=("true", "false"), required=True)
    ap.add_argument("--decision", default="tsumikai-decision.json")
    ap.add_argument("--report", default="tsumikai-report.md")
    ap.add_argument("--summary", default="",
                    help="copy of the job summary exposed by the Action's summary output")
    a = ap.parse_args(argv)

    expected_outcome, execution, verdict, enforcement, heading = EXPECTED[a.scenario]
    if a.scenario in ("amber", "red", "stale") and a.advisory == "true":
        expected_outcome = "success"
    if a.scenario in ("amber", "red", "stale", "error"):
        enforcement = "advisory" if a.advisory == "true" else "enforcing"
    problems = []
    if a.outcome != expected_outcome:
        problems.append(f"step outcome {a.outcome!r}, expected {expected_outcome!r}")
    if a.execution != execution:
        problems.append(f"execution output {a.execution!r}, expected {execution!r}")
    if a.verdict != (verdict or "error"):
        problems.append(f"verdict output {a.verdict!r}, expected {(verdict or 'error')!r}")

    decision_path, report_path = Path(a.decision), Path(a.report)
    if not decision_path.exists():
        problems.append(f"{decision_path} was not written")
    else:
        decision = json.loads(decision_path.read_text())
        if decision.get("execution") != execution:
            problems.append(f"decision execution {decision.get('execution')!r}, expected {execution!r}")
        if decision.get("verdict") != verdict:
            problems.append(f"decision verdict {decision.get('verdict')!r}, expected {verdict!r}")
        if decision.get("enforcement") != enforcement:
            problems.append(f"decision enforcement {decision.get('enforcement')!r}, expected {enforcement!r}")
        if a.scenario == "error" and decision.get("error") is None:
            problems.append("the error decision does not say what failed")
    if not report_path.exists() or heading not in report_path.read_text():
        problems.append(f"{report_path} is missing or does not contain {heading!r}")
    elif a.advisory == "true" and verdict in ("amber", "red"):
        if "advisory: not enforced" not in report_path.read_text():
            problems.append("the advisory report does not say it was not enforced")

    # GITHUB_STEP_SUMMARY is per-step, so the Action captures its own summary and exposes the path.
    if not a.summary:
        problems.append("the Action did not expose the job summary it wrote")
    else:
        summary_path = Path(a.summary)
        if not summary_path.exists():
            problems.append(f"the captured job summary {summary_path} was not written")
        elif heading not in summary_path.read_text():
            problems.append("the captured job summary does not contain the decision heading")
    if problems:
        print(f"FAIL action {a.scenario}: " + "; ".join(problems))
        return 1
    print(f"PASS action {a.scenario}: outcome={a.outcome} execution={execution} verdict={a.verdict} "
          f"advisory={a.advisory} report and job summary readable")
    return 0


if __name__ == "__main__":
    sys.exit(main())
