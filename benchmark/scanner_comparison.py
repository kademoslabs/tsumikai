#!/usr/bin/env python3
"""Scanner comparison: what do Semgrep and CodeQL say about the same changes?

The change-based benchmark (change_based.py) replays known access-control flaws as code changes and asks
tsumikai to judge each one. This script gives the identical pairs of copies to two code scanners, each
with the rule pack it ships as its standard security set, and records what each one reports that is new
in the changed copy.

This is not a ranking. A scanner looks for code that is wrong; these cases remove or omit a check, so
often no line of the result is wrong. The point is to show, with the same inputs, which kind of tool
answers which kind of question.

How a case is judged for a scanner:
  * Every finding is identified by its rule, its file and the text of the lines it points at, so a
    finding that only moved to another line number is not counted as new.
  * `new` is what the scanner reports on the changed copy and not on the copy before the change. A
    scanner run in CI on a pull request raises exactly these.
  * `on the change` is the subset of new findings in a file the case edits.
  * `re-reported` marks a new finding whose rule the scanner also stopped reporting in that file. That is
    one existing finding seen again because the change reworded its line, not a second problem.
Whether a new finding describes the planted flaw is for a person to read; every one is kept in the
results file with its rule and location.

Usage:  scanner_comparison.py [WORK_DIR] [--only semgrep|codeql] [--codeql PATH] [--threads N] [--ram MB]
Needs:  git; `semgrep` on PATH; the CodeQL CLI bundle (PATH, or --codeql). Semgrep fetches its rules from
        the Semgrep registry and is run with metrics off. Nothing from the targets is executed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import change_based as cb

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "scanner-results.json"
SEMGREP_CONFIG = "p/default"
LANG = {"juice-shop": "javascript", "NodeGoat": "javascript", "VAmPI": "python"}
# CodeQL's two published security suites. `default` is what GitHub code scanning runs unless told
# otherwise; `extended` adds lower-precision queries. One analysis runs the wider suite and each
# finding is labelled with whether the default suite would also have produced it.
SUITES = {"default": "codeql/{lang}-queries:codeql-suites/{lang}-code-scanning.qls",
          "extended": "codeql/{lang}-queries:codeql-suites/{lang}-security-extended.qls"}


def run(cmd: list, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def tree_key(target: str, edits: list) -> str:
    return target + "-" + hashlib.sha256(json.dumps(edits, sort_keys=True).encode()).hexdigest()[:10]


def build_trees(work: Path) -> dict:
    """One directory per distinct copy. Many cases share one (the application as published)."""
    trees = {}
    skip = shutil.ignore_patterns(".git", "node_modules")
    for target, cid, kind, title, expect, base_edits, head_edits in cb.CASES:
        for edits in (base_edits, head_edits):
            key = tree_key(target, edits)
            d = work / "scan" / "trees" / key
            if key not in trees and not d.exists():
                shutil.copytree(work / target, d, ignore=skip)
                cb.apply(d, edits)
            trees[key] = d
    return trees


def snippet(root: Path, rel: str, start: int, end: int) -> str:
    try:
        lines = (root / rel).read_text(errors="replace").splitlines()
    except OSError:
        return ""
    return " ".join(" ".join(lines[max(0, start - 1):max(start, end)]).split())[:400]


# ------------------------------------------------------------------- semgrep

def semgrep(tree: Path, out: Path) -> dict:
    if not out.exists():
        t0 = time.perf_counter()
        p = run(["semgrep", "scan", "--config", SEMGREP_CONFIG, "--metrics", "off", "--json", "--quiet",
                 "--no-git-ignore", "--output", str(out), str(tree)], cwd=str(out.parent))
        if not out.exists():
            raise SystemExit(f"semgrep failed on {tree.name}: {p.stderr[-600:]}")
        data = json.loads(out.read_text())
        data["_seconds"] = round(time.perf_counter() - t0, 1)
        out.write_text(json.dumps(data))
    data = json.loads(out.read_text())
    found = []
    for r in data.get("results", []):
        rel = os.path.relpath(r["path"], tree) if os.path.isabs(r["path"]) else r["path"]
        found.append({"rule": r["check_id"], "file": rel, "line": r["start"]["line"],
                      "severity": (r.get("extra") or {}).get("severity", ""),
                      "text": snippet(tree, rel, r["start"]["line"], r["end"]["line"])})
    return {"findings": found, "seconds": data.get("_seconds"), "errors": len(data.get("errors", []))}


# -------------------------------------------------------------------- codeql

def codeql_default_rules(codeql: str, lang: str, cache: Path) -> set:
    """Rule ids in the default suite, so a finding from the extended run can be labelled."""
    f = cache / f"default-rules-{lang}.json"
    if not f.exists():
        p = run([codeql, "resolve", "queries", SUITES["default"].format(lang=lang)])
        ids = set()
        for q in p.stdout.split():
            m = run([codeql, "resolve", "metadata", q])
            try:
                ids.add(json.loads(m.stdout).get("id"))
            except ValueError:
                pass
        f.write_text(json.dumps(sorted(i for i in ids if i)))
    return set(json.loads(f.read_text()))


def codeql_scan(codeql: str, tree: Path, lang: str, out: Path, threads: int, ram: int) -> dict:
    meta = out.with_suffix(".meta.json")
    if not out.exists():
        db = out.parent / (tree.name + "-db")
        t0 = time.perf_counter()
        p = run([codeql, "database", "create", str(db), f"--language={lang}", f"--source-root={tree}",
                 "--overwrite", f"--threads={threads}", f"--ram={ram}"])
        if p.returncode:
            raise SystemExit(f"codeql database create failed on {tree.name}: {p.stderr[-800:]}")
        p = run([codeql, "database", "analyze", str(db), SUITES["extended"].format(lang=lang),
                 "--format=sarif-latest", f"--output={out}", f"--threads={threads}", f"--ram={ram}"])
        if p.returncode:
            raise SystemExit(f"codeql analyze failed on {tree.name}: {p.stderr[-800:]}")
        meta.write_text(json.dumps({"seconds": round(time.perf_counter() - t0, 1)}))
        shutil.rmtree(db, ignore_errors=True)
    sarif = json.loads(out.read_text())
    found = []
    for runx in sarif.get("runs", []):
        rules = {r["id"]: r for r in runx["tool"]["driver"].get("rules", [])}
        for ext in runx["tool"].get("extensions", []):
            rules.update({r["id"]: r for r in ext.get("rules", [])})
        for r in runx.get("results", []):
            loc = (r.get("locations") or [{}])[0].get("physicalLocation", {})
            rel = loc.get("artifactLocation", {}).get("uri", "")
            reg = loc.get("region", {})
            start = reg.get("startLine", 0)
            props = (rules.get(r["ruleId"]) or {}).get("properties", {})
            found.append({"rule": r["ruleId"], "file": rel, "line": start,
                          "severity": props.get("security-severity") or props.get("problem.severity", ""),
                          "text": snippet(tree, rel, start, reg.get("endLine", start))})
    return {"findings": found, "seconds": json.loads(meta.read_text())["seconds"] if meta.exists() else None}


# ------------------------------------------------------------------- compare

def ident(f: dict) -> tuple:
    return (f["rule"], f["file"], f["text"])


def compare(case: tuple, base: dict, head: dict, default_rules: set | None = None) -> dict:
    target, cid, kind, title, expect, base_edits, head_edits = case
    edited = {e[0] for e in base_edits + head_edits}
    before = {ident(f) for f in base["findings"]}
    after = {ident(f) for f in head["findings"]}
    new = [f for f in head["findings"] if ident(f) not in before]
    dropped = {(rule, file) for rule, file, _ in before - after}
    seen, unique = set(), []
    for f in new:
        if ident(f) not in seen:
            seen.add(ident(f))
            unique.append({**f, "on_the_change": f["file"] in edited,
                           "re_reported": (f["rule"], f["file"]) in dropped,
                           **({"in_default_suite": f["rule"] in default_rules} if default_rules is not None else {})})
    return {"findings_before": len(base["findings"]), "findings_after": len(head["findings"]),
            "new": unique, "new_on_the_change": sum(1 for f in unique if f["on_the_change"]),
            "new_not_re_reported": sum(1 for f in unique if not f["re_reported"]),
            "no_longer_reported": len(before - after)}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("work", nargs="?", default=str(Path(os.environ.get("TMPDIR", "/tmp")) / "tsumikai-bench"))
    ap.add_argument("--only", choices=["semgrep", "codeql"])
    ap.add_argument("--codeql", default="codeql", help="path to the CodeQL CLI")
    ap.add_argument("--threads", type=int, default=max(1, (os.cpu_count() or 2) - 2))
    ap.add_argument("--ram", type=int, default=8000, help="memory for CodeQL, in MB")
    a = ap.parse_args()
    work = Path(a.work)
    work.mkdir(parents=True, exist_ok=True)
    cb.fetch(work)
    trees = build_trees(work)
    out = work / "scan" / "out"
    out.mkdir(parents=True, exist_ok=True)
    tools = [t for t in ("semgrep", "codeql") if a.only in (None, t)]
    versions, scans = {}, {t: {} for t in tools}
    if "semgrep" in tools:
        versions["semgrep"] = run(["semgrep", "--version"]).stdout.strip()
    if "codeql" in tools:
        versions["codeql"] = (run([a.codeql, "version", "--format=terse"]).stdout.strip()
                              or run([a.codeql, "version"]).stdout.splitlines()[0])
    for n, (key, tree) in enumerate(sorted(trees.items()), 1):
        target = key.rsplit("-", 1)[0]
        if "semgrep" in tools:
            scans["semgrep"][key] = semgrep(tree, out / f"{key}.semgrep.json")
        if "codeql" in tools:
            scans["codeql"][key] = codeql_scan(a.codeql, tree, LANG[target], out / f"{key}.codeql.sarif",
                                               a.threads, a.ram)
        print(f"  scanned {n} of {len(trees)}: {key}  "
              + "  ".join(f"{t}: {len(scans[t][key]['findings'])} finding(s), {scans[t][key]['seconds']}s"
                          for t in tools), flush=True)
    defaults = ({lang: codeql_default_rules(a.codeql, lang, out) for lang in set(LANG.values())}
                if "codeql" in tools else {})
    cases = []
    for case in cb.CASES:
        target, cid, kind, title, expect, base_edits, head_edits = case
        row = {"id": cid, "target": target, "kind": kind, "title": title}
        for t in tools:
            row[t] = compare(case, scans[t][tree_key(target, base_edits)], scans[t][tree_key(target, head_edits)],
                             defaults.get(LANG[target]) if t == "codeql" else None)
        cases.append(row)
        print(f"{cid:4} {kind:9} " + "  ".join(
            f"{t}: {len(row[t]['new'])} new ({row[t]['new_on_the_change']} on the change)" for t in tools)
            + f"  {title[:60]}")
    summary = {}
    for t in tools:
        flaws = [c for c in cases if c["kind"] == cb.F]
        rest = [c for c in cases if c["kind"] != cb.F]
        summary[t] = {"flawed_changes": len(flaws), "flawed_with_a_new_finding": sum(bool(c[t]["new"]) for c in flaws),
                      "flawed_with_a_new_finding_on_the_change": sum(bool(c[t]["new_on_the_change"]) for c in flaws),
                      "flawed_with_a_finding_that_was_not_there_before": sum(bool(c[t]["new_not_re_reported"]) for c in flaws),
                      "harmless_changes": len(rest), "harmless_with_a_new_finding": sum(bool(c[t]["new"]) for c in rest)}
    existing = json.loads(RESULTS.read_text()) if RESULTS.exists() else {}
    if a.only and existing.get("cases"):       # keep the other tool's columns from an earlier run
        old = {c["id"]: c for c in existing["cases"]}
        cases = [{**old.get(c["id"], {}), **c} for c in cases]
        summary = {**existing.get("summary", {}), **summary}
        versions = {**existing.get("versions", {}), **versions}
    RESULTS.write_text(json.dumps({
        "versions": versions, "semgrep_config": SEMGREP_CONFIG,
        "codeql_suite": "security-extended (findings carry in_default_suite)",
        "targets": {k: v[1] for k, v in cb.TARGETS.items()}, "summary": summary, "cases": cases}, indent=2) + "\n")
    for t, s in summary.items():
        print(f"\n{t}: a new finding on {s['flawed_with_a_new_finding']} of {s['flawed_changes']} flawed changes "
              f"({s['flawed_with_a_finding_that_was_not_there_before']} not counting a finding that was only re-reported); "
              f"on {s['harmless_with_a_new_finding']} of {s['harmless_changes']} harmless changes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
