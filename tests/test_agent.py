"""The scenario agent (`tsumikai hypothesize`): what it may read, what it may record, and when it stops.

No test here calls the Claude API. A scripted client plays the model's side of the conversation."""
import json
import shutil
import subprocess
from types import SimpleNamespace as NS

import pytest

from test_gate import NEW_ROUTE, append, check
from tsumikai import ai
from tsumikai.cli import main
from tsumikai.trees import DirTree, GitTree

DOWNLOAD = "route:GET /exports/{export_id}/download"


@pytest.fixture
def change(tmp_path):
    from test_gate import EXAMPLE
    base, head = tmp_path / "base", tmp_path / "head"
    shutil.copytree(EXAMPLE, base)
    shutil.copytree(EXAMPLE, head)
    append(head / "app/main.py", NEW_ROUTE)
    return base, head, check(base, head)


def use(name, _id="t1", **args):
    return NS(type="tool_use", id=_id, name=name, input=args)


def turn(*blocks):
    return NS(stop_reason="tool_use", content=list(blocks), usage=NS(input_tokens=10, output_tokens=5))


DONE = NS(stop_reason="end_turn", content=[NS(type="text", text="Nothing more.")],
          usage=NS(input_tokens=10, output_tokens=5))


class Script:
    """Replies with the scripted turns in order, and keeps what it was sent."""

    def __init__(self, *turns):
        self.turns, self.requests = list(turns), []
        self.messages = self

    def create(self, **kw):
        self.requests.append({**kw, "messages": list(kw["messages"])})
        return self.turns.pop(0) if self.turns else DONE

    def results(self, n):
        """The tool results sent back after scripted turn n (0-based)."""
        return self.requests[n + 1]["messages"][-1]["content"]


def scenario(**over):
    return {"element": DOWNLOAD, "title": "Download ignores export status", "stride": ["Information disclosure"],
            "severity": "high", "scenario": "s", "impact": "i", "rationale": "tenant_id=None is passed",
            "file": "app/main.py", "line": line_of("app/main.py", "tenant_id=None"), **over}


_HEAD = {}


def line_of(path, needle):
    return next(n for n, ln in enumerate(_HEAD["tree"].read(path).splitlines(), 1) if needle in ln)


def run(change, *turns, **kw):
    base, head, r = change
    _HEAD["tree"] = DirTree(str(head))
    client = Script(*[t() if callable(t) else t for t in turns])
    hyp, trace = ai.generate(r, DirTree(str(head)), DirTree(str(base)), client=client, **kw)
    return hyp, trace, client


def test_agent_starts_from_the_change_and_its_scenarios_feed_the_gate(change, tmp_path):
    base, head, _ = change
    hyp, trace, client = run(change, lambda: turn(use("record_scenario", **scenario())))
    first = client.requests[0]
    prompt = first["messages"][0]["content"]
    assert "download_export" in prompt and "Cross-tenant access" in prompt
    assert first["model"] == "claude-opus-5-5" and first["thinking"] == {"type": "adaptive"}
    assert {t["name"] for t in first["tools"]} == {"list_files", "read_file", "search", "record_scenario"}
    assert [h["element"] for h in hyp] == [DOWNLOAD] and hyp[0]["file"] == "app/main.py"
    assert hyp[0]["proposed_by"] == "tsumikai hypothesize (claude-opus-5-5)"
    assert trace["stopped"] == "finished" and trace["recorded"] == 1 and trace["steps"] == 2
    out = tmp_path / "h.json"
    ai.write(str(out), hyp)
    threats = check(base, head, hypotheses_path=str(out))["threats"]
    assert any(t["status"] == "hypothesis" and t["file"] == "app/main.py" for t in threats)


def test_agent_can_follow_the_code_beyond_the_changed_lines(change):
    """The point of the tools: a scenario may rest on a file the change never touched."""
    def after_reading():
        return turn(use("record_scenario", **scenario(file="app/repo.py", line=3)))
    hyp, trace, client = run(
        change,
        turn(use("list_files", path="app"), use("search", "t2", pattern=r"def get_export")),
        turn(use("read_file", path="app/repo.py", start_line=1, end_line=20)),
        after_reading)
    assert "app/repo.py" in client.results(0)[0]["content"]
    assert "app/repo.py:" in client.results(0)[1]["content"]
    assert client.results(1)[0]["content"].startswith("app/repo.py, lines 1-")
    assert [h["file"] for h in hyp] == ["app/repo.py"]
    assert "app/repo.py" in trace["files_read"]
    assert [c["tool"] for c in trace["tool_calls"]] == ["list_files", "search", "read_file", "record_scenario"]


def test_scenario_citing_a_line_the_agent_never_read_is_rejected(change):
    hyp, trace, client = run(change, lambda: turn(use("record_scenario", **scenario(file="app/repo.py", line=3))))
    sent = client.results(0)[0]
    assert hyp == [] and trace["rejected"] == 1
    assert sent["is_error"] and "you have not read app/repo.py:3" in sent["content"]


def test_scenario_for_an_element_that_did_not_change_is_rejected(change):
    hyp, _, client = run(change, lambda: turn(use("record_scenario", **scenario(element="route:GET /not/shown"))))
    assert hyp == [] and "must be one of the changed element ids" in client.results(0)[0]["content"]


def test_same_scenario_is_kept_once_and_bad_values_are_tidied(change):
    hyp, _, client = run(
        change,
        lambda: turn(use("record_scenario", **scenario(severity="apocalyptic", stride=["Tampering", "Made up"])),
                     use("record_scenario", "t2", **scenario())),
        lambda: turn(use("record_scenario", **{k: v for k, v in scenario().items() if k != "impact"})))
    assert len(hyp) == 1 and hyp[0]["severity"] == "medium" and hyp[0]["stride"] == ["Tampering"]
    assert "already recorded" in client.results(0)[1]["content"]
    assert "missing: impact" in client.results(1)[0]["content"]


def test_credential_files_are_never_shown(change):
    base, head, _ = change
    (head / ".env").write_text("API_KEY=sk-live-123\n")
    (head / "deploy").mkdir()
    (head / "deploy/prod.pem").write_text("-----BEGIN PRIVATE KEY-----\nabc\n")
    (head / "notes.txt").write_text("zebra-crossing\n")
    hyp, trace, client = run(
        change,
        turn(use("list_files"), use("read_file", "t2", path=".env"), use("search", "t3", pattern="sk-live|BEGIN PRIVATE|zebra-crossing"),
             use("read_file", "t4", path="notes.txt")),
        exclude=("notes.*",))
    listed, env, found, notes = client.results(0)
    assert ".env" not in listed["content"].split("\n") and "prod.pem" not in listed["content"]
    assert "notes.txt" not in listed["content"]
    assert env["is_error"] and "withheld" in env["content"] and notes["is_error"]
    assert found["content"] == "no matches"
    assert "sk-live-123" not in json.dumps([r["messages"] for r in client.requests], default=str)


def test_agent_cannot_read_outside_the_snapshot(change, tmp_path):
    (tmp_path / "outside.txt").write_text("secret\n")
    _, _, client = run(change, turn(use("read_file", path="../outside.txt"),
                                    use("read_file", "t2", path="/etc/passwd"),
                                    use("read_file", "t3", path="app/../../outside.txt")))
    assert all(r.get("is_error") for r in client.results(0))


def test_agent_can_compare_with_the_code_before_the_change(change):
    _, trace, client = run(change, turn(use("read_file", path="app/main.py", before_change=True, end_line=400),
                                        use("read_file", "t2", path="app/main.py", end_line=400)))
    before, after = client.results(0)
    assert "(before the change)" in before["content"] and "download_export" not in before["content"]
    assert "download_export" in after["content"]


def test_reading_the_old_version_does_not_let_a_scenario_cite_it(change):
    """A line seen only in the old file is not a line in the change being reviewed."""
    base, head, r = change
    (base / "gone.py").write_text("x = 1\n")
    _HEAD["tree"] = DirTree(str(head))
    client = Script(turn(use("read_file", path="gone.py", before_change=True)),
                    turn(use("record_scenario", **scenario(file="gone.py", line=1))))
    hyp, _ = ai.generate(r, DirTree(str(head)), DirTree(str(base)), client=client)
    assert hyp == [] and "you have not read gone.py:1" in client.results(1)[0]["content"]


def test_long_reads_are_capped_and_unknown_tools_and_bad_patterns_are_errors(change):
    base, head, _ = change
    (head / "big.py").write_text("\n".join(f"x{n} = {n}" for n in range(2000)))
    _, _, client = run(change, turn(use("read_file", path="big.py", start_line=1, end_line=2000),
                                    use("search", "t2", pattern="("), use("delete_file", "t3", path="big.py"),
                                    use("read_file", "t4", path="big.py", start_line=9999)))
    big, bad, unknown, past = client.results(0)
    assert big["content"].startswith("big.py, lines 1-400 of 2000") and "401:" not in big["content"]
    assert bad["is_error"] and "regular expression" in bad["content"]
    assert unknown["is_error"] and "no tool named delete_file" in unknown["content"]
    assert past["is_error"] and (head / "big.py").exists()


def test_step_limit_stops_the_run_and_keeps_what_was_recorded(change):
    looping = [lambda: turn(use("record_scenario", **scenario()))] + [turn(use("list_files"))] * 10
    hyp, trace, client = run(change, *looping, max_steps=3)
    assert len(client.requests) == 3 and trace["stopped"] == "step limit" and len(hyp) == 1


def test_reading_budget_is_enforced(change, monkeypatch):
    monkeypatch.setattr(ai, "MAX_SENT_CHARS", 1500)
    _, _, client = run(change, turn(use("read_file", path="app/main.py", end_line=400),
                                    use("read_file", "t2", path="app/repo.py")))
    assert any(r.get("is_error") and "budget" in r["content"] for r in client.results(0))


def test_cut_off_run_keeps_checked_scenarios_and_a_refusal_writes_nothing(change):
    cut = NS(stop_reason="max_tokens", content=[], usage=None)
    hyp, trace, _ = run(change, lambda: turn(use("record_scenario", **scenario())), cut)
    assert len(hyp) == 1 and trace["stopped"] == "max_tokens"
    with pytest.raises(ai.AIError, match="declined"):
        run(change, NS(stop_reason="refusal", content=[], usage=None))


def test_missing_credentials_are_reported_not_raised(change, tmp_path, capsys, monkeypatch):
    """The SDK raises a TypeError when it has no credentials. That must end as exit 3, not a traceback."""
    class NoCredentials:
        messages = property(lambda self: self)

        def create(self, **kw):
            raise TypeError('"Could not resolve authentication method. Expected one of api_key, auth_token"')

    with pytest.raises(ai.AIError, match="no Anthropic credentials"):
        ai.generate(change[2], DirTree(str(change[1])), client=NoCredentials())
    base, head, _ = change
    monkeypatch.setattr(ai, "_client", lambda: NoCredentials())
    out = tmp_path / "h.json"
    assert main(["hypothesize", "--repo", str(head), "--base-dir", str(base), "--out", str(out),
                 "--today", "2026-06-01"]) == 3
    err = capsys.readouterr().err
    assert not out.exists() and err.index("ANTHROPIC_API_KEY") < err.index("ant auth login")


def test_no_changed_elements_means_no_api_call(change):
    base, head, _ = change
    r = check(base, base)
    client = Script()
    hyp, trace = ai.generate(r, DirTree(str(base)), DirTree(str(base)), client=client)
    assert hyp == [] and client.requests == [] and trace["stopped"] == "nothing changed"


def test_agent_reads_the_reviewed_revision_not_the_checkout(change, tmp_path):
    """With --head the tools read git objects, so files changed on disk after the commit are not seen."""
    base, head, r = change
    git = lambda *a: subprocess.run(["git", "-C", str(head), *a], check=True, capture_output=True)  # noqa: E731
    git("init", "-q"), git("add", "-A")
    git("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "x")
    (head / "app/repo.py").write_text("# rewritten after the commit\n")
    _HEAD["tree"] = tree = GitTree(str(head), "HEAD")
    client = Script(turn(use("read_file", path="app/repo.py")))
    ai.generate(r, tree, DirTree(str(base)), client=client)
    assert "rewritten after the commit" not in client.results(0)[0]["content"]


def test_cli_writes_the_file_and_the_trace_and_fails_with_exit_3(change, tmp_path, monkeypatch, capsys):
    base, head, _ = change
    _HEAD["tree"] = DirTree(str(head))
    out, trace = tmp_path / "h.json", tmp_path / "trace.json"
    args = ["hypothesize", "--repo", str(head), "--base-dir", str(base), "--out", str(out), "--trace", str(trace),
            "--today", "2026-06-01"]
    monkeypatch.setattr(ai, "_client", lambda: Script(turn(use("read_file", path="app/repo.py")),
                                                      turn(use("record_scenario", **scenario()))))
    assert main(args) == 0
    assert [h["title"] for h in json.loads(out.read_text())] == ["Download ignores export status"]
    t = json.loads(trace.read_text())
    assert t["recorded"] == 1 and "app/repo.py" in t["files_read"] and "def " not in trace.read_text()
    assert "read 2 file(s) in 3 step(s)" in capsys.readouterr().out

    out.unlink()
    monkeypatch.setattr(ai, "_client", lambda: Script(NS(stop_reason="refusal", content=[], usage=None)))
    assert main(args) == 3 and not out.exists()
    assert "declined" in capsys.readouterr().err
