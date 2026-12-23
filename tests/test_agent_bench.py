"""The scenario-agent benchmark's own machinery: its cases are well formed and its scoring is right.

Nothing here calls the Claude API. A scripted client stands in for the model."""
import sys
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "benchmark"))
import agent_bench as bench  # noqa: E402


def case(name):
    return next(c for c in bench.CASES if c["name"] == name)


def test_every_case_builds_touches_its_element_and_is_invisible_to_the_rules(tmp_path, capsys):
    assert bench.check_cases(tmp_path) == []
    kinds = [c["kind"] for c in bench.CASES]
    assert kinds.count("flaw") == 12 and kinds.count("harmless") == 6
    assert sum(1 for c in bench.CASES if c["follow"]) == 6
    assert len({c["name"] for c in bench.CASES}) == len(bench.CASES)


def test_benchmark_target_is_green_on_its_own(tmp_path):
    base, head = bench.build(case("reword-error-message"), tmp_path)
    assert bench.review(base, base)["verdict"] == "green"


def scenario(file, line, title="t", severity="high", text=""):
    return {"file": file, "line": line, "title": title, "severity": severity, "scenario": text}


def test_scoring_needs_the_right_place_and_the_right_problem(tmp_path):
    c = case("refund-any-status")
    _, head = bench.build(c, tmp_path)
    (path, lo, hi), = bench.regions(c, head)
    assert path == "app/billing.py" and hi > lo
    found = bench.score(c, [scenario(path, lo + 2, "Refund of an unpaid invoice")], head)
    assert found["outcome"] == "found" and found["would_hold"]
    low = bench.score(c, [scenario(path, lo + 2, "Refund ignores invoice status", "medium")], head)
    assert low["outcome"] == "found" and not low["would_hold"]
    assert bench.score(c, [scenario(path, lo + 2, "Something about currency")], head)["outcome"] == "near miss"
    assert bench.score(c, [scenario("app/main.py", 5, "Refund of an unpaid invoice")], head)["outcome"] == "missed"
    assert bench.score(c, [scenario(path, hi + 30, "Refund of an unpaid invoice")], head)["outcome"] == "missed"
    assert bench.score(c, [], head)["outcome"] == "missed"


def test_scoring_a_harmless_change_counts_only_scenarios_that_would_hold_it(tmp_path):
    c = case("rename-local-variable")
    _, head = bench.build(c, tmp_path)
    assert bench.score(c, [], head)["outcome"] == "quiet"
    assert bench.score(c, [scenario("app/main.py", 60, severity="low")], head)["outcome"] == "quiet"
    assert bench.score(c, [scenario("app/main.py", 60, severity="critical")], head)["outcome"] == "false alarm"


class Script:
    def __init__(self, *turns):
        self.turns, self.messages = list(turns), self

    def create(self, **kw):
        return self.turns.pop(0) if self.turns else NS(stop_reason="end_turn", content=[], usage=None)


def tool(name, **args):
    return NS(stop_reason="tool_use", usage=NS(input_tokens=100, output_tokens=10),
              content=[NS(type="tool_use", id="t", name=name, input=args)])


def test_a_run_is_scored_and_summarised_end_to_end(tmp_path):
    c = case("export-lookup-drops-tenant")
    _, head = bench.build(c, tmp_path / "probe")
    (path, lo, _), = bench.regions(c, head)
    hit = bench.run_case(c, tmp_path / "a", client=Script(
        tool("read_file", path=path, start_line=lo, end_line=lo + 3),
        tool("record_scenario", element=c["element"], title="Export lookup no longer filters by tenant",
             stride=["Information disclosure"], severity="high", scenario="s", impact="i", rationale="r",
             file=path, line=lo + 2, introduced_by_change=True)))
    assert hit["score"]["outcome"] == "found" and hit["rules_alone"] == "green" and hit["with_agent"] == "amber"
    assert hit["trace"]["files_read"] == ["app/main.py", "app/repo.py"] and hit["follow"]
    miss = bench.run_case(c, tmp_path / "b", client=Script())
    assert miss["score"]["outcome"] == "missed" and miss["with_agent"] == "green"
    calm = bench.run_case(case("reword-error-message"), tmp_path / "c", client=Script())
    refused = bench.run_case(c, tmp_path / "d", client=Script(NS(stop_reason="refusal", content=[], usage=None)))
    assert "declined" in refused["error"]
    s = bench.summarise([hit, miss, calm, refused])
    assert (s["flawed_runs"], s["found"], s["found_and_would_hold"], s["harmless_runs"], s["false_alarms"],
            s["errors"]) == (2, 1, 1, 1, 0, 1)
    assert (s["flaw_in_another_file_runs"], s["flaw_in_another_file_found"]) == (2, 1)


def test_check_command_makes_no_api_call(monkeypatch, capsys):
    monkeypatch.setattr(bench.ai, "make_backend", lambda *a, **k: pytest.fail("check must not reach a provider"))
    assert bench.main(["check"]) == 0
    assert "18 case(s), 0 problem(s)." in capsys.readouterr().out


def test_run_saves_after_every_case_and_stops_when_the_account_cannot_continue(tmp_path, monkeypatch, capsys):
    import json
    monkeypatch.setattr(bench.ai, "make_backend", lambda *a, **k: NS(provider="anthropic", model="m"))
    calls = []

    def fake(case, work, **opts):
        calls.append(case["name"])
        row = {"case": case["name"], "kind": case["kind"], "follow": case["follow"]}
        if len(calls) == 3:
            return {**row, "error": "the Claude API request failed (BadRequestError: 400 Your credit balance is too low"}
        return {**row, "score": {"outcome": "found", "would_hold": True}, "scenarios": [],
                "trace": {"steps": 5, "stopped": "finished",
                          "usage": {"input_tokens": 10, "cache_read_input_tokens": 9000, "output_tokens": 500}}}

    monkeypatch.setattr(bench, "run_case", fake)
    out = tmp_path / "r.json"
    assert bench.main(["run", "--runs", "2", "--out", str(out)]) == 0
    saved = json.loads(out.read_text())
    assert len(calls) == 3 and len(saved["rows"]) == 2            # nothing was attempted after the refusal
    assert saved["complete"] is False and "credit balance" in saved["stopped_because"]
    assert saved["summary"]["errors"] == 0 and saved["summary"]["mean_tokens"] == 9510
    assert "Stopped after 2 of 36 run(s)" in capsys.readouterr().err


def test_first_run_record_is_kept_as_written():
    import json
    first = json.loads((Path(bench.__file__).parent / "agent-first-run.json").read_text())
    done = [r for r in first["rows"] if "error" not in r]
    run1 = [r for r in done if r["run"] == 1]
    assert len(first["rows"]) == 54 and len(done) == 23 and len(run1) == 18
    flaws = [r for r in run1 if r["kind"] == "flaw"]
    assert sum(r["score"]["outcome"] == "found" for r in flaws) == 10
    assert sum(r["score"]["outcome"] == "false alarm" for r in run1 if r["kind"] == "harmless") == 5
