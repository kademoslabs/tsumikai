"""Test evidence: how a test is bound to a control, and how that binding is matched to a JUnit result.

Binding (any language): a comment directly above the test
    // tsumikai: verifies CTL-TENANT-ISOLATION on GET /exports/{export_id}
    // tsumikai: verifies CTL-AUTHZ on DELETE /admin/x junit=pkg.AdminTest::deniesOrdinaryUser
Binding (pytest): @pytest.mark.tsumikai(control="CTL-...", route="GET /...", junit="classname::name")

Matching rule (Junit.outcome):
  1. With an explicit junit=CLASSNAME::NAME, only the testcase with exactly that classname and name matches.
  2. Otherwise a testcase matches when BOTH hold:
       name      testcase name equals the test's name, or equals it once a trailing [params]/(params)
                 suffix is removed, or ends with " " + name (runners that prefix the describe/suite title)
       location  the testcase `file` attribute is the test's file; or, when there is no `file` attribute,
                 the classname contains the test file's stem as a segment, or its last segment is the
                 test file's directory (Go packages)
  3. Outcome, in this order:
       failed            any matching testcase has a <failure> (including one that passed on a retry)
       errored           any has an <error>: the test broke before it could judge the control (fixture, setup)
       ambiguous         testcases from more than one class or file matched and no explicit junit= was given
       passed            at least one passed
       skipped           only skipped (pytest reports an expected failure this way)
       not-run           nothing matched
     Only `passed` is evidence. `failed` is a demonstrated failure of the control (red). Everything else
     means the control is unverified (amber).
  4. Two source-level checks can withhold credit from a passing pytest test: it contains no assertion
     (`no-assertions`), or it is marked xfail / skip (`expected-failure`).
"""
from __future__ import annotations

import os
import re
import xml.etree.ElementTree as ET

TEST_FILE = re.compile(
    r"(^|/)(tests?|__tests__|spec|specs)/|(^|/)test_[^/]+\.py$|_test\.(py|go)$|\.(test|spec)\.[cm]?[jt]sx?$"
    r"|Tests?\.(java|kt|cs|php)$|_spec\.rb$|(^|/)conftest\.py$")
BIND = re.compile(r"tsumikai:\s*verifies\s+(CTL-[A-Z0-9-]+)\s+(?:on\s+)?(.+)$")
DECLS = [re.compile(p) for p in (
    r"\bdef\s+(\w+)", r"\bfunc\s+(?:\([^)]*\)\s*)?(\w+)", r"\b(?:it|test)\s*\(\s*['\"`](.+?)['\"`]",
    r"\bfun\s+`?([^`(]+?)`?\s*\(", r"\b(?:void|Task)\s+(\w+)\s*\(", r"\bfn\s+(\w+)", r"\bfunction\s+(\w+)")]
REV_PROPS = {"tsumikai.revision", "revision", "commit", "git.commit", "git_sha", "sha", "commit_sha"}


def is_test(path: str) -> bool:
    return bool(TEST_FILE.search(path))


def norm_target(target: str) -> str:
    target = " ".join(target.split())
    return target if re.match(r"^(route|tf|workflow|invariant|threat):", target) else "route:" + target


def comment_bindings(path: str, text: str) -> list:
    out, lines = [], text.splitlines()
    for i, line in enumerate(lines):
        m = BIND.search(line)
        if not m:
            continue
        target = re.sub(r"\s*(\*/|-->)\s*$", "", m.group(2).strip())
        junit = None
        j = re.search(r"\s+junit=(\S+)", target)
        if j:
            junit, target = j.group(1), target[:j.start()]
        func = None
        for nxt in lines[i + 1:i + 8]:
            if BIND.search(nxt):
                continue
            func = next((d.search(nxt).group(1).strip() for d in DECLS if d.search(nxt)), None)
            if func:
                break
        out.append({"control": m.group(1), "target": norm_target(target), "file": path,
                    "func": func or (junit.split("::")[-1] if junit else "?"), "line": i + 1, "junit": junit})
    return out


class Junit:
    def __init__(self, paths: list, head_sha: str, require_revision: bool, notes: list):
        self.cases = []  # (classname, name, file, outcome)
        sha = (head_sha or "").split("+")[0]
        for p in paths:
            try:
                root = ET.parse(p).getroot()
            except (OSError, ET.ParseError) as e:
                notes.append(f"JUnit file {p} could not be read ({e}): no test evidence from it. If the test "
                             "job was interrupted, fix and rerun it; bound tests count as not run.")
                continue
            rev = next((pr.get("value") for pr in root.iter("property")
                        if (pr.get("name") or "").lower() in REV_PROPS and pr.get("value")), None)
            if rev and sha and len(rev) >= 7 and not (sha.startswith(rev) or rev.startswith(sha)):
                notes.append(f"JUnit file {p} was produced from revision {rev[:12]}, not {sha[:12]}: "
                             "stale evidence, ignored.")
                continue
            if not rev and require_revision:
                notes.append(f"JUnit file {p} does not name its revision and policy requires it "
                             "(evidence.require_revision): ignored.")
                continue
            if not rev:
                notes.append(f"JUnit file {p} does not name the revision it was produced from; it is accepted "
                             "on the pipeline's word. Add a `tsumikai.revision` property to bind it.")
            for tc in root.iter("testcase"):
                kids = {c.tag for c in tc}
                if kids & {"failure", "flakyFailure", "rerunFailure"}:
                    res = "failed"
                elif kids & {"error", "flakyError", "rerunError"}:
                    res = "errored"
                elif "skipped" in kids:
                    res = "skipped"
                else:
                    res = "passed"
                self.cases.append((tc.get("classname") or "", tc.get("name") or "",
                                   (tc.get("file") or "").replace("\\", "/").lstrip("./"), res))

    def matches(self, b: dict) -> list:
        """The testcases that satisfy the matching rule for this binding: [(classname, name, outcome)]."""
        file, name = b["file"], b["func"]
        stem = os.path.splitext(os.path.basename(file))[0]
        parent = os.path.basename(os.path.dirname(file))
        mod = os.path.splitext(file)[0].split("/")
        out = []
        for cls, tname, tfile, res in self.cases:
            if b.get("junit"):
                if f"{cls}::{tname}" == b["junit"]:
                    out.append((cls, tname, res))
                continue
            base = re.sub(r"\s*[\[(].*$", "", tname)
            if not (tname == name or base == name or tname.endswith(" " + name)):
                continue
            segs = [x for x in re.split(r"[./\\:\s]+", cls) if x]
            if tfile:
                ok = tfile.endswith(file) or file.endswith(tfile)
            elif file.endswith(".py"):
                # pytest: classname is the dotted module path, plus the class for a method
                want = b.get("cls")
                m = segs[:-1] if want or ("cls" not in b and segs and segs[-1] != stem) else segs
                n = min(len(m), len(mod))
                ok = bool(m) and m[-1] == stem and m[-n:] == mod[-n:] and (not want or segs[-1] == want)
            else:
                ok = stem in segs or (bool(segs) and segs[-1] == parent)
            if ok:
                out.append((cls, tname, res))
        return out

    def outcome(self, b: dict) -> str:
        found = self.matches(b)
        results = {r for _, _, r in found}
        if "failed" in results:
            return "failed"
        if "errored" in results:
            return "errored"
        if not b.get("junit") and len({c for c, _, _ in found}) > 1:
            return "ambiguous"
        for res in ("passed", "skipped"):
            if res in results:
                return res
        return "not-run"

    def expected(self, b: dict) -> str:
        if b.get("junit"):
            return b["junit"]
        stem = os.path.splitext(os.path.basename(b["file"]))[0]
        return f"a testcase named `{b['func']}` whose classname contains `{stem}` (or file={b['file']})"
