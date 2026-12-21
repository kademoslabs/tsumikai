#!/usr/bin/env python3
"""Run tsumikai's end-to-end action contract against disposable consumer repositories.

Each scenario starts from ``examples/exports-api`` (the synthetic consumer used by CI), applies one
representative change, invokes the same ``tsumikai check`` entry point the composite Action runs, and
asserts the decision, exit code, report, and advisory behaviour.  No network or GitHub API is needed, so
the same matrix can run locally and in the ``action integration`` workflow.

Usage:
    python integration/run_scenarios.py --list
    python integration/run_scenarios.py --all
    python integration/run_scenarios.py --scenario green --scenario missing-evidence
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
CONSUMER = ROOT / "examples" / "exports-api"
FIXTURES = Path(__file__).resolve().parent / "fixtures"
JUNIT = CONSUMER / "evidence" / "junit.xml"
CLI = [sys.executable, "-c", "import sys; from tsumikai.cli import main; sys.exit(main())"]
# The same entry point, killed after the analysis has finished and before anything is published.
INTERRUPTED_CLI = [sys.executable, "-c", (
    "import os, signal, sys\n"
    "from tsumikai import cli, engine\n"
    "analyse = engine.run\n"
    "def run(*args, **kwargs):\n"
    "    analyse(*args, **kwargs)\n"
    "    os.kill(os.getpid(), signal.SIGKILL)\n"
    "engine.run = run\n"
    "sys.exit(cli.main())\n")]
TODAY = "2026-12-11"
EXPIRED = "2027-02-01"


def append(path: Path, text: str) -> None:
    path.write_text((path.read_text() if path.exists() else "") + text)


def replace(path: Path, old: str, new: str) -> None:
    text = path.read_text()
    if old not in text:
        raise AssertionError(f"{path}: fixture text not found: {old!r}")
    path.write_text(text.replace(old, new))


def require_revision(root: Path) -> None:
    replace(root / ".tsumikai/policy.yaml", "require_revision: false", "require_revision: true")


def junit_with(src: Path, dest: Path, extra: str = "", revision: str | None = None) -> Path:
    """Copy a JUnit file, optionally adding one testcase and/or a revision suite property."""
    text = src.read_text()
    props = ""
    if revision:
        props = f'<properties><property name="tsumikai.revision" value="{revision}"/></properties>'
    if props or extra:
        first, rest = text.split("<testsuite", 1)
        attrs, body = rest.split(">", 1)
        text = first + "<testsuite" + attrs + ">" + props + body
    text = text.replace("</testsuite>", extra + "</testsuite>")
    dest.write_text(text)
    return dest


@dataclass
class Case:
    name: str
    description: str
    base: Path
    head: Path
    tmp: Path
    expected_execution: str = "complete"
    expected_verdict: str | None = "green"
    expected_exit: int = 0
    expected_report: tuple[str, ...] = ()
    junit: Path | None = field(default_factory=lambda: JUNIT)
    args: list[str] = field(default_factory=list)
    use_git_base: str | None = None
    interrupted: bool = False


def _copy_case(root: Path, name: str, description: str) -> Case:
    base, head, tmp = root / "base", root / "head", root / "work"
    shutil.copytree(CONSUMER, base)
    shutil.copytree(CONSUMER, head)
    tmp.mkdir()
    return Case(name=name, description=description, base=base, head=head, tmp=tmp)


# --------------------------------------------------------------------------- scenarios

def verified_controls(c: Case) -> None:
    c.expected_report = ("🟢 GREEN — pass", "11 threat(s) mitigated", "3 of them proven")


def missing_evidence(c: Case) -> None:
    append(c.head / "app/main.py", (FIXTURES / "weak_route.py").read_text())
    c.expected_verdict, c.expected_exit = "amber", 2
    c.expected_report = ("🟡 AMBER", "mandatory control lacks passing evidence", "CTL-TENANT-ISOLATION")


def failed_verification(c: Case) -> None:
    failure = ("<testcase classname=\"tests.test_exports\" name=\"test_get_export_denies_other_tenant\">"
               "<failure>assert 200 == 404</failure></testcase>")
    c.junit = junit_with(JUNIT, c.tmp / "failed.xml", extra=failure)
    c.expected_verdict, c.expected_exit = "red", 1
    c.expected_report = ("🔴 RED", "verification test for this control failed",
                         "test_get_export_denies_other_tenant")


def skipped_test(c: Case) -> None:
    append(c.head / "app/main.py", (FIXTURES / "controlled_route.py").read_text())
    append(c.head / "tests/test_exports.py", (FIXTURES / "bound_download_test.py").read_text())
    skipped = ("<testcase classname=\"tests.test_exports\" name=\"test_download_denies_other_tenant\">"
               "<skipped/></testcase>")
    c.junit = junit_with(JUNIT, c.tmp / "skipped.xml", extra=skipped)
    c.expected_verdict, c.expected_exit = "amber", 2
    c.expected_report = ("🟡 AMBER", "test_download_denies_other_tenant", "skipped")


def stale_evidence(c: Case) -> None:
    for root in (c.base, c.head):
        require_revision(root)
    append(c.head / "app/main.py", "\n# integration fixture: non-material edit\n")
    c.junit = junit_with(JUNIT, c.tmp / "stale.xml", revision="deadbeef0000")
    c.args = ["--revision", "abc1234"]
    c.expected_verdict, c.expected_exit = "amber", 2
    c.expected_report = ("🟡 AMBER", "stale evidence", "deadbeef0000")


def approved_debt(c: Case) -> None:
    for root in (c.base, c.head):
        append(root / "app/main.py", (FIXTURES / "weak_route.py").read_text())
        replace(root / ".tsumikai/policy.yaml", "existing_debt: advisory", "existing_debt: baseline-only")
    baseline = subprocess.run(
        [*CLI, "baseline", "--repo", str(c.base),
         "--today", TODAY, "--junit", str(JUNIT)],
        env=_env(), capture_output=True, text=True)
    if baseline.returncode != 0:
        raise AssertionError(f"baseline failed: {baseline.stderr or baseline.stdout}")
    (c.head / "NOTES.md").write_text((FIXTURES / "docs.md").read_text())
    c.args = ["--today", TODAY]
    c.expected_report = ("🟢 GREEN", "Baseline debt (not introduced here)", "1 open threat(s)")


def expired_exception(c: Case) -> None:
    replace(c.head / "infra/main.tf", "block_public_policy     = true", "block_public_policy     = false")
    # Discover the stable threat fingerprint, then approve it on the base revision with an expiry.
    probe = c.tmp / "probe.json"
    _invoke(c, probe, c.tmp / "probe.md", advisory=False, extra=["--today", TODAY])
    decision = json.loads(probe.read_text())
    fingerprint = next(g["fingerprint"] for g in decision["gate_items"] if g["level"] == "block")
    exception = (f"exceptions:\n  - fingerprint: {fingerprint}\n"
                 "    reason: integration migration window\n    owner: '@team'\n"
                 "    approved_by: '@appsec'\n    expires: 2027-01-31\n")
    for root in (c.base, c.head):
        (root / ".tsumikai/exceptions.yaml").write_text(exception)
    valid = c.tmp / "valid.json"
    _invoke(c, valid, c.tmp / "valid.md", advisory=False, extra=["--today", TODAY])
    if json.loads(valid.read_text())["verdict"] != "green":
        raise AssertionError("the in-date exception did not produce the expected green")
    c.args = ["--today", EXPIRED]
    c.expected_verdict, c.expected_exit = "red", 1
    c.expected_report = ("🔴 RED", "Exception not applied", fingerprint)


def unsupported_construct(c: Case) -> None:
    (c.head / "billing").mkdir()
    (c.head / "billing/urls.py").write_text((FIXTURES / "django_urls.py").read_text())
    (c.head / "billing/views.py").write_text((FIXTURES / "django_views.py").read_text())
    c.expected_verdict, c.expected_exit = "amber", 2
    c.expected_report = ("🟡 AMBER", "UNSUPPORTED", "Django", "billing/views.py",
                         "Unsupported framework coverage: Django in billing/urls.py")


def docs_only(c: Case) -> None:
    (c.head / "NOTES.md").write_text((FIXTURES / "docs.md").read_text())
    c.expected_report = ("🟢 GREEN", "1 no-impact")


def missing_base(c: Case) -> None:
    _git(c.head, "init", "-q", "-b", "main")
    _git(c.head, "config", "user.email", "integration@example.invalid")
    _git(c.head, "config", "user.name", "tsumikai integration")
    _git(c.head, "add", "-A")
    _git(c.head, "commit", "-qm", "consumer base")
    c.use_git_base = "origin/does-not-exist"
    c.expected_execution, c.expected_verdict, c.expected_exit = "error", None, 3
    c.expected_report = ("ERROR — no verdict", "could not be resolved")


def invalid_config(c: Case) -> None:
    (c.base / ".tsumikai/policy.yaml").write_text("gate: [\n")
    (c.head / "NOTES.md").write_text((FIXTURES / "docs.md").read_text())
    c.expected_execution, c.expected_verdict, c.expected_exit = "error", None, 3
    c.expected_report = ("ERROR — no verdict", "not valid YAML")


def interrupted_evaluator(c: Case) -> None:
    c.interrupted = True
    c.expected_report = ()


SCENARIOS: dict[str, tuple[str, Callable[[Case], None]]] = {
    "verified-controls": ("Verified mandatory controls", verified_controls),
    "missing-evidence": ("Missing mandatory evidence", missing_evidence),
    "failed-verification": ("Failed mandatory verification", failed_verification),
    "skipped-test": ("Skipped mandatory test", skipped_test),
    "stale-evidence": ("Evidence from another revision", stale_evidence),
    "approved-debt": ("Existing unchanged approved debt", approved_debt),
    "expired-exception": ("Expired exception", expired_exception),
    "unsupported-construct": ("Unsupported application construct", unsupported_construct),
    "docs-only": ("Documentation-only change", docs_only),
    "missing-base": ("Missing comparison base", missing_base),
    "invalid-config": ("Invalid required configuration", invalid_config),
    "interrupted-evaluator": ("Interrupted evaluator", interrupted_evaluator),
}


# --------------------------------------------------------------------------- execution

def _env() -> dict:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(ROOT / "src") + (os.pathsep + existing if existing else "")
    return env


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=integration", "-c",
                    "user.email=integration@example.invalid", *args], check=True, capture_output=True)


def _command(c: Case, decision: Path, report: Path, advisory: bool, extra: list[str] | None = None) -> list[str]:
    cmd = [*CLI, "check", "--repo", str(c.head),
           "--json", str(decision), "--report", str(report)]
    if c.use_git_base:
        cmd += ["--base", c.use_git_base]
    else:
        cmd += ["--base-dir", str(c.base)]
    if c.junit:
        cmd += ["--junit", str(c.junit)]
    cmd += c.args + (extra or [])
    if advisory:
        cmd.append("--advisory")
    return cmd


def _invoke(c: Case, decision: Path, report: Path, advisory: bool, extra: list[str] | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(_command(c, decision, report, advisory, extra), env=_env(),
                          capture_output=True, text=True)


def _failure(case: str, label: str, message: str, detail: str = "") -> str:
    return f"FAIL {case} [{label}] {message}" + (f"\n{detail}" if detail else "")


def _check(c: Case, label: str, proc: subprocess.CompletedProcess, decision_path: Path,
           report_path: Path, advisory: bool) -> list[str]:
    problems: list[str] = []
    output = (proc.stdout or "") + (proc.stderr or "")
    expected_exit = (0 if c.expected_execution == "complete" else 3) if advisory else c.expected_exit
    if proc.returncode != expected_exit:
        problems.append(_failure(c.name, label, f"exit {proc.returncode}, expected {expected_exit}", output[-1200:]))
    if not decision_path.exists():
        problems.append(_failure(c.name, label, "no decision JSON was written", output[-1200:]))
    else:
        try:
            decision = json.loads(decision_path.read_text())
        except json.JSONDecodeError as e:
            problems.append(_failure(c.name, label, f"decision JSON is not valid: {e}"))
        else:
            if decision.get("execution") != c.expected_execution:
                problems.append(_failure(c.name, label,
                                         f"execution={decision.get('execution')!r}, expected {c.expected_execution!r}"))
            if decision.get("verdict") != c.expected_verdict:
                problems.append(_failure(c.name, label,
                                         f"verdict={decision.get('verdict')!r}, expected {c.expected_verdict!r}"))
            if advisory and decision.get("enforcement") != "advisory":
                problems.append(_failure(c.name, label, "the decision does not record advisory enforcement"))
    if not report_path.exists() or not report_path.read_text().strip():
        problems.append(_failure(c.name, label, "no readable markdown report was written"))
    else:
        text = report_path.read_text()
        for needle in c.expected_report:
            if needle not in text:
                problems.append(_failure(c.name, label, f"report does not contain {needle!r}"))
        if advisory and c.expected_execution == "complete" and c.expected_verdict != "green":
            if "advisory: not enforced" not in text:
                problems.append(_failure(c.name, label, "advisory report does not say it was not enforced"))
    return problems


def run(name: str, keep: bool) -> list[str]:
    description, prepare = SCENARIOS[name]
    tmp = Path(tempfile.mkdtemp(prefix=f"tsumikai-{name}-"))
    try:
        c = _copy_case(tmp, name, description)
        prepare(c)
        if c.interrupted:
            decision, report = c.tmp / "decision.json", c.tmp / "report.md"
            cmd = INTERRUPTED_CLI + _command(c, decision, report, advisory=False)[len(CLI):]
            proc = subprocess.run(cmd, env=_env(), capture_output=True, text=True)
            problems = []
            if proc.returncode != -signal.SIGKILL:
                problems.append(_failure(name, "interrupted",
                                         f"exit {proc.returncode}: the evaluator was not killed mid-run",
                                         ((proc.stdout or "") + (proc.stderr or ""))[-1200:]))
            if decision.exists() or report.exists():
                problems.append(_failure(name, "interrupted", "an interrupted evaluator wrote a decision or report"))
            if problems:
                return problems
            print(f"PASS {name}: evaluator killed after analysis, no decision or report (exit {proc.returncode})")
            return []

        decision, report = c.tmp / "decision.json", c.tmp / "report.md"
        proc = _invoke(c, decision, report, advisory=False)
        problems = _check(c, "enforcing", proc, decision, report, advisory=False)
        advisory_decision, advisory_report = c.tmp / "advisory.json", c.tmp / "advisory.md"
        aproc = _invoke(c, advisory_decision, advisory_report, advisory=True)
        problems += _check(c, "advisory", aproc, advisory_decision, advisory_report, advisory=True)
        if problems:
            return problems
        detail = "error" if c.expected_verdict is None else c.expected_verdict
        print(f"PASS {name}: {detail} (enforcing exit {proc.returncode}, advisory exit {aproc.returncode})")
        return []
    finally:
        if keep:
            print(f"kept {tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--scenario", action="append", choices=sorted(SCENARIOS),
                    help="run one scenario (repeatable)")
    ap.add_argument("--all", action="store_true", help="run every scenario")
    ap.add_argument("--list", action="store_true", help="list scenario names")
    ap.add_argument("--keep", action="store_true", help="keep the temporary consumer repositories")
    a = ap.parse_args(argv)
    if a.list:
        for name, (description, _) in SCENARIOS.items():
            print(f"{name:24} {description}")
        return 0
    names = list(SCENARIOS) if a.all or not a.scenario else a.scenario
    failures = []
    for name in names:
        print(f"RUN  {name}: {SCENARIOS[name][0]}")
        failures += run(name, a.keep)
    if failures:
        print("\n" + "\n".join(failures))
        print(f"\n{len(failures)} assertion(s) failed across {len(names)} scenario(s).")
        return 1
    print(f"\n{len(names)} scenario(s) passed, enforcing and advisory.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
