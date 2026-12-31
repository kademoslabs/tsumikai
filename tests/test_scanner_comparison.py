"""The scanner comparison's bookkeeping: what counts as a new finding. No scanner is run here."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "benchmark"))
import scanner_comparison as sc  # noqa: E402

CASE = ("app", "X1", "flaw", "t", "/x", [("server.ts", "a", "b")], [])


def finding(rule, file, text, line=1):
    return {"rule": rule, "file": file, "line": line, "severity": "", "text": text}


def test_a_finding_that_only_moved_is_not_new():
    base = {"findings": [finding("r1", "server.ts", "app.get('/a', h)", line=10)]}
    head = {"findings": [finding("r1", "server.ts", "app.get('/a', h)", line=14)]}
    assert sc.compare(CASE, base, head)["new"] == []


def test_new_findings_are_counted_once_and_placed():
    base = {"findings": [finding("r1", "lib.ts", "x")]}
    head = {"findings": [finding("r1", "lib.ts", "x"), finding("r2", "server.ts", "eval(q)"),
                         finding("r2", "server.ts", "eval(q)"), finding("r3", "other.ts", "y")]}
    out = sc.compare(CASE, base, head, default_rules={"r2"})
    assert [(f["rule"], f["on_the_change"], f["in_default_suite"]) for f in out["new"]] == [
        ("r2", True, True), ("r3", False, False)]
    assert out["new_on_the_change"] == 1 and out["new_not_re_reported"] == 2


def test_a_finding_on_a_reworded_line_is_marked_as_re_reported():
    """The change edits the line an existing finding points at. The scanner reports it again; it is one
    finding, not a second problem."""
    base = {"findings": [finding("rate-limit", "server.ts", "app.put('/r', auth(), h)")]}
    head = {"findings": [finding("rate-limit", "server.ts", "app.put('/r', h)")]}
    out = sc.compare(CASE, base, head)
    assert len(out["new"]) == 1 and out["new"][0]["re_reported"] and out["new_not_re_reported"] == 0


def test_published_results_match_the_write_up():
    r = json.loads((Path(sc.__file__).parent / "scanner-results.json").read_text())
    assert len(r["cases"]) == 23
    assert r["summary"]["semgrep"]["flawed_with_a_new_finding"] == 0
    assert r["summary"]["codeql"]["flawed_with_a_new_finding"] == 1
    assert r["summary"]["codeql"]["flawed_with_a_finding_that_was_not_there_before"] == 0
    assert all(r["summary"][t]["harmless_with_a_new_finding"] == 0 for t in ("semgrep", "codeql"))
