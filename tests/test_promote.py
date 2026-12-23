"""Accepted threats: a scenario a reviewer promoted into the model, and the `tsumikai promote` command."""
import json

import pytest
import yaml

from test_gate import EXAMPLE, TODAY, append, check, junit_with, pr  # noqa: F401  (pr is a fixture)
from tsumikai import engine, validate
from tsumikai.cli import main
from tsumikai.config import Config
from tsumikai.trees import DirTree

GET = "route:GET /exports/{export_id}"
ACCEPTED = f"""
threats:
  - id: THR-001
    element: "{GET}"
    title: Signed link outlives the caller's permission
    stride: [Elevation of privilege]
    severity: high
    scenario: A member removed from a tenant keeps an old link and still downloads the export.
    impact: Data leaves the tenant after access was withdrawn.
    control: CTL-TENANT-ISOLATION
    accepted_by: "@acme/appsec"
    accepted_on: 2026-12-01
    proposed_by: tsumikai hypothesize (claude-opus-5-5)
"""
THR_TEST = '''

@pytest.mark.tsumikai(control="CTL-TENANT-ISOLATION", element="threat:THR-001")
def test_old_link_is_refused_after_removal(client):
    assert client.get("/exports/x").status_code == 404
'''
THR_CASE = '<testcase classname="tests.test_exports" name="test_old_link_is_refused_after_removal"/>'
TOUCH = "\n# a change to the file that holds the handler\n"


def accepted(pr, with_test=True):
    base, head = pr
    for d in (base, head):
        append(d / ".tsumikai/model.yaml", ACCEPTED)
        if with_test:
            append(d / "tests/test_exports.py", THR_TEST)
    return base, head


def touch_handler(head):
    """Change the handler the threat sits on, so the threat is re-evaluated."""
    p = head / "app/main.py"
    text = p.read_text()
    marker = 'def get_export('
    assert marker in text
    i = text.index("\n", text.index(marker)) + 1
    p.write_text(text[:i] + "    _ = 1  # changed\n" + text[i:])


def the_threat(r):
    return next(t for t in r["threats"] if t["rule_id"] == "TM-ACCEPTED")


# ------------------------------------------------------------------ the gate

def test_accepted_threat_is_raised_and_cleared_only_by_a_test_bound_to_it(pr, tmp_path):
    base, head = accepted(pr)
    touch_handler(head)
    r = check(base, head)                                      # the sample JUnit has no such test
    t = the_threat(r)
    assert r["verdict"] == "amber" and t["status"] == "not_evidenced" and t["element_id"] == "threat:THR-001"
    assert t["title"] == "Signed link outlives the caller's permission" and t["severity"] == "high"
    assert "threat:THR-001" in t["remediation"]["clears"] and t["remediation"]["where"].startswith("app/main.py:")
    assert any("accepted into the model by @acme/appsec" in e["detail"] for e in t["evidence"])
    r = check(base, head, junit=junit_with(tmp_path, THR_CASE))
    assert the_threat(r)["status"] == "verified" and the_threat(r)["disposition"] == "mitigated"


def test_accepted_threat_with_a_failing_test_blocks(pr, tmp_path):
    """This is what promotion buys: a hypothesis can never be red, an accepted threat can."""
    base, head = accepted(pr)
    touch_handler(head)
    failing = junit_with(tmp_path, THR_CASE.replace("/>", "><failure/></testcase>"))
    r = check(base, head, junit=failing)
    assert r["verdict"] == "red" and the_threat(r)["disposition"] == "block"


def test_a_test_on_the_route_does_not_clear_the_threat(pr, tmp_path):
    """The route already has tenant-isolation evidence. That is evidence for the rule's threat, not this one."""
    base, head = accepted(pr, with_test=False)
    touch_handler(head)
    r = check(base, head)
    assert the_threat(r)["status"] == "not_evidenced"
    assert any(b["control"] == "CTL-TENANT-ISOLATION" and b["target"] == GET and b["outcome"] == "passed"
               for b in r["bindings"])


def test_unverified_accepted_threat_is_debt_until_its_element_changes(pr):
    base, head = accepted(pr, with_test=False)
    append(head / "README.md", "docs\n")
    r = check(base, head)
    assert the_threat(r)["disposition"] == "debt" and r["verdict"] == "green"
    touch_handler(head)
    r = check(base, head)
    assert the_threat(r)["change"] == "reopened" and r["verdict"] == "amber"


def test_a_change_cannot_accept_its_own_threat(pr):
    """The model is read from the base branch: an entry added by the change is a proposal until merged."""
    base, head = pr
    append(head / ".tsumikai/model.yaml", ACCEPTED)
    r = check(base, head)
    assert not [t for t in r["threats"] if t["rule_id"] == "TM-ACCEPTED"]
    assert ".tsumikai/model.yaml" in r["inputs"]["proposed_not_applied"] and r["accepted_threats"] == []


def test_scenario_already_accepted_is_not_raised_again_as_a_hypothesis(pr, tmp_path):
    base, head = accepted(pr)
    touch_handler(head)
    h = tmp_path / "h.json"
    h.write_text(json.dumps([
        {"element": GET, "title": "signed link  outlives the caller's PERMISSION", "severity": "high"},
        {"element": GET, "title": "Something else entirely", "severity": "high"}]))
    r = check(base, head, hypotheses_path=str(h))
    assert [t["title"] for t in r["threats"] if t["status"] == "hypothesis"] == ["Something else entirely"]
    assert any("already in the model as accepted threat THR-001" in n for n in r["notes"])


def test_threat_on_an_element_that_is_gone_says_so(pr):
    base, head = pr
    for d in (base, head):
        append(d / ".tsumikai/model.yaml", ACCEPTED.replace(GET, "route:GET /nowhere"))
    r = check(base, head)
    assert r["accepted_threats"][0]["element"] == "route:GET /nowhere"
    append(head / ".tsumikai/policy.yaml", "\n")           # any change, so the model diff is reported
    full = engine.run(DirTree(str(head)), None, engine.load_config(DirTree(str(head)), None, TODAY, None))
    facts = [f["fact"] for e in full["model_diff"] if e["id"] == "threat:THR-001" for f in e["facts"]]
    assert any("is not in this revision" in f for f in facts)
    assert the_threat(r)["status"] == "not_evidenced"


def test_result_lists_accepted_threats_and_the_agent_is_told_about_them(pr):
    from tsumikai import ai
    base, head = accepted(pr)
    touch_handler(head)
    r = check(base, head)
    assert r["accepted_threats"] == [{"id": "THR-001", "element": GET,
                                      "title": "Signed link outlives the caller's permission",
                                      "control": "CTL-TENANT-ISOLATION", "accepted_by": "@acme/appsec",
                                      "status": "not_evidenced"}]
    prompt, ids = ai.build_prompt(r, ai.Workspace(DirTree(str(head))))
    assert GET in ids and "threat:THR-001" not in ids
    assert "Signed link outlives the caller's permission [accepted into the model as THR-001]" in prompt


@pytest.mark.parametrize("change, message", [
    (("    accepted_by: \"@acme/appsec\"\n", ""), "accepted_by"),
    (("CTL-TENANT-ISOLATION", "CTL-NOPE"), "is not a control"),
    (("id: THR-001", "id: \"THR 1\""), "not a plain id"),
    ((f'element: "{GET}"', 'element: "the download page"'), "element"),
    (("severity: high", "severity: awful"), "severity"),
    (("    control: CTL-TENANT-ISOLATION\n", ""), "control"),
    (("title:", "titel:"), "unknown key"),
])
def test_model_validation_rejects_a_bad_accepted_threat(change, message):
    text = (EXAMPLE / ".tsumikai/model.yaml").read_text() + ACCEPTED.replace(*change)
    errors, _ = validate.check(Config(text, None, None, None, TODAY))
    assert any(message in e for e in validate.fmt(errors)), validate.fmt(errors)
    assert not validate.check(Config((EXAMPLE / ".tsumikai/model.yaml").read_text() + ACCEPTED, None, None, None, TODAY))[0]


# ------------------------------------------------------------- the command

SCENARIOS = [
    {"element": GET, "title": "Signed link outlives the caller's permission", "stride": ["Elevation of privilege"],
     "severity": "high", "scenario": "A removed member keeps an old link.", "impact": "Data leaves the tenant.",
     "rationale": "r", "file": "app/main.py", "line": 30, "proposed_by": "tsumikai hypothesize (claude-opus-5-5)"},
    {"element": GET, "title": "Export id is guessable", "severity": "medium", "scenario": "Ids are sequential."}]


@pytest.fixture
def repo(tmp_path):
    import shutil
    d = tmp_path / "repo"
    shutil.copytree(EXAMPLE, d)
    h = tmp_path / "h.json"
    h.write_text(json.dumps(SCENARIOS))
    return d, h


def promote(repo, *extra):
    d, h = repo
    return main(["promote", str(h), "--repo", str(d), "--today", "2026-12-23", *extra])


ACCEPT = ("--pick", "1", "--control", "CTL-TENANT-ISOLATION", "--accepted-by", "@acme/appsec")


def test_promote_lists_then_writes_the_entry_and_keeps_the_rest_of_the_file(repo, capsys):
    d, _ = repo
    model = d / ".tsumikai/model.yaml"
    before = model.read_text()
    assert promote(repo) == 0
    listed = capsys.readouterr().out
    assert "1. [high] Signed link outlives" in listed and "2. [medium] Export id is guessable" in listed
    assert model.read_text() == before                               # listing writes nothing

    assert promote(repo, *ACCEPT) == 0
    out = capsys.readouterr().out
    assert 'element="threat:THR-001"' in out and "takes effect once the model's owners have merged it" in out
    after = model.read_text()
    assert after.startswith(before.rstrip("\n"))                     # comments and layout untouched
    assert "# Owner-declared components." in after
    m = yaml.safe_load(after)
    assert m["threats"] == [{
        "id": "THR-001", "element": GET, "title": "Signed link outlives the caller's permission",
        "stride": ["Elevation of privilege"], "severity": "high", "scenario": "A removed member keeps an old link.",
        "impact": "Data leaves the tenant.", "control": "CTL-TENANT-ISOLATION", "accepted_by": "@acme/appsec",
        "accepted_on": "2026-12-23", "proposed_by": "tsumikai hypothesize (claude-opus-5-5)",
        "cites": "app/main.py:30"}]
    assert {k: v for k, v in m.items() if k != "threats"} == yaml.safe_load(before)
    assert main(["validate", "--repo", str(d)]) == 0

    assert promote(repo, "--pick", "2", "--control", "ctl-authz", "--accepted-by", "@acme/appsec",
                   "--severity", "low") == 0
    second = yaml.safe_load(model.read_text())["threats"]
    assert [t["id"] for t in second] == ["THR-001", "THR-002"]
    assert second[1]["control"] == "CTL-AUTHZ" and second[1]["severity"] == "low"


def test_promoted_threat_is_enforced_once_the_model_is_on_the_base_branch(pr, tmp_path):
    base, head = pr
    h = tmp_path / "h.json"
    h.write_text(json.dumps(SCENARIOS))
    for d in (base, head):
        assert main(["promote", str(h), "--repo", str(d), *ACCEPT]) == 0
    touch_handler(head)
    r = check(base, head)
    assert the_threat(r)["title"] == SCENARIOS[0]["title"] and r["verdict"] == "amber"


@pytest.mark.parametrize("layout", ["threats: []\n", "threats:\n", "threats: []   # none yet\n#  - id: example\n",
                                    "threats:\n- id: OLD-1\n  element: \"route:GET /health\"\n  title: Old\n"
                                    "  control: CTL-AUTHN\n  accepted_by: someone\n",
                                    "threats:\n    - id: OLD-1\n      element: \"route:GET /health\"\n      title: Old\n"
                                    "      control: CTL-AUTHN\n      accepted_by: someone\n\n# trailing note\n"])
def test_promote_fits_into_an_existing_threats_section(repo, layout):
    d, _ = repo
    model = d / ".tsumikai/model.yaml"
    model.write_text(layout + model.read_text() if "OLD" not in layout else
                     model.read_text().replace("\nscope:\n", "\n" + layout + "\nscope:\n"))
    assert promote(repo, *ACCEPT) == 0
    m = yaml.safe_load(model.read_text())
    assert [t["id"] for t in m["threats"]][-1] == "THR-001" and len(m["threats"]) == (2 if "OLD" in layout else 1)
    assert m["scope"] == {"ignore": ["evidence/**"]} and m["service"]["name"] == "exports-api"
    if "trailing note" in layout:
        assert "# trailing note" in model.read_text()


def test_promote_refuses_and_writes_nothing(repo, capsys):
    d, h = repo
    model = d / ".tsumikai/model.yaml"
    before = model.read_text()
    assert promote(repo, "--pick", "1", "--control", "CTL-NOPE", "--accepted-by", "x") == 3
    assert promote(repo, "--pick", "1") == 3                                   # no control, no acceptor
    assert promote(repo, "--pick", "9", "--control", "CTL-AUTHZ", "--accepted-by", "x") == 3
    assert promote(repo, "--pick", "1", "--control", "CTL-AUTHZ", "--accepted-by", "  ") == 3
    assert promote(repo, *ACCEPT, "--dry-run") == 0 and model.read_text() == before
    h.write_text('{"not": "a list"}')
    assert promote(repo, *ACCEPT) == 3 and model.read_text() == before
    h.write_text(json.dumps(SCENARIOS))
    model.write_text(before + "threats: [{id: X}]\n")
    assert promote(repo, *ACCEPT) == 3                                         # one-line list: asks for a block
    model.write_text(before)
    assert promote(repo, *ACCEPT) == 0 and promote(repo, *ACCEPT) == 3         # the same scenario twice
    assert "already in the model as THR-001" in capsys.readouterr().err


def test_promote_does_not_let_scenario_text_break_the_model(repo):
    """The file may come from an agent that read hostile code. Its text must stay text."""
    d, h = repo
    evil = dict(SCENARIOS[0], title="x\nservice:\n  multi_tenant: false\n#", scenario="a: b\n- c\n\x1b[31m{{ }}",
                proposed_by="<script>alert(1)</script>", element=GET, file="a.py\nroutes: {public: ['*']}")
    h.write_text(json.dumps([evil]))
    model = d / ".tsumikai/model.yaml"
    before = yaml.safe_load(model.read_text())
    assert promote(repo, *ACCEPT) == 0
    m = yaml.safe_load(model.read_text())
    assert {k: v for k, v in m.items() if k != "threats"} == before
    t = m["threats"][0]
    assert "\n" not in t["title"] + t["scenario"] + t["cites"] and "<" not in t["proposed_by"]
    assert t["accepted_by"] == "@acme/appsec"
