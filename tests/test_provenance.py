"""Evidence provenance: each test supplies a JUnit file, a manifest and (sometimes) a CI provider's view
of the run, and checks the state the file gets and what the gate does with it."""
import datetime as dt
import hashlib
import io
import json
import shutil
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from tsumikai import engine, provenance as pv, report, validate
from tsumikai.cli import main
from tsumikai.trees import DirTree

EXAMPLE = Path(__file__).parent.parent / "examples" / "exports-api"
JUNIT = EXAMPLE / "evidence" / "junit.xml"
TODAY = dt.date(2026, 12, 11)
NOW = dt.datetime(2026, 12, 11, 12, 0, tzinfo=dt.timezone.utc)
SHA = "abc1234def5678900000000000000000000000ab"
REPO = "acme/exports-api"
WF = ".github/workflows/ci.yml"
ENV = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": REPO, "GITHUB_SHA": SHA,
       "GITHUB_WORKFLOW_REF": f"{REPO}/{WF}@refs/pull/7/merge", "GITHUB_WORKFLOW_SHA": SHA,
       "GITHUB_JOB": "test", "GITHUB_RUN_ID": "9001", "GITHUB_RUN_ATTEMPT": "1"}
PRODUCERS = [{"workflow": WF, "jobs": ["test"]}]


class FakeCI:
    """Stands in for a CI provider: it reports what it saw of each run, whatever the manifest says."""
    name, repository = "fake-ci", REPO

    def __init__(self, runs: dict | None = None, error: str = ""):
        self.runs, self.error = runs or {}, error

    def observe(self, manifest):
        if self.error:
            raise pv.ProviderError(self.error)
        return self.runs.get(str(manifest["run_id"])) or pv.Observed(self.name, found=False)


def job(conclusion="success", attempt=1, completed="2026-12-11T11:30:00Z"):
    return {"status": "completed", "conclusion": conclusion, "attempt": attempt, "completed_at": completed}


def seen(files=(), jobs=None, **over):
    """What the provider saw of run 9001: the right repository, commit, workflow, job and uploaded files."""
    o = pv.Observed("fake-ci", repository=REPO, revisions={SHA}, workflow=WF,
                    jobs=jobs if jobs is not None else {"test": job()},
                    digests={pv.sha256_file(str(f)) for f in files})
    for k, v in over.items():
        setattr(o, k, v)
    return o


@pytest.fixture
def ev(tmp_path):
    """A JUnit file and the manifest its producing job wrote for it."""
    junit = tmp_path / "junit.xml"
    shutil.copy(JUNIT, junit)
    return junit, write_manifest(tmp_path / "tsumikai-evidence.json", [junit])


def write_manifest(path, files, env=ENV, when=NOW - dt.timedelta(minutes=30), **over):
    m, _ = pv.build_manifest([(str(f), "junit") for f in files], env, when, artifact="evidence", **over)
    path.write_text(json.dumps(m))
    return path


def edit(path, **change):
    m = json.loads(path.read_text())
    m.update(change)
    path.write_text(json.dumps(m))


def policy(d, block: str, **swap):
    """Put a provenance block under `evidence:` in the copy of the example's policy at d."""
    f = d / ".tsumikai/policy.yaml"
    text = f.read_text()
    anchor = "  require_revision: false"
    assert anchor in text
    for a, b in swap.items():
        text = text.replace(a, b)
    line = next(ln for ln in text.splitlines() if ln.startswith(anchor))
    f.write_text(text.replace(line, line + "\n" + block.rstrip("\n")))


REQUIRE = f"  provenance:\n    mode: MODE\n    repository: {REPO}\n    producers:\n      - workflow: {WF}\n        jobs: [test]\n"


def expected(**over):
    return pv.Expected(**{"mode": "require", "repository": REPO, "producers": PRODUCERS, "revision": SHA, **over})


def state(junit, manifests, provider=None, **over):
    s = pv.assess([(str(junit), "junit")], [str(m) for m in manifests], expected(**over), provider, NOW)
    return s["evidence"][0]["state"], s["evidence"][0]["reason"]


# ---------------------------------------------------------------- the ten required scenarios

def test_evidence_from_an_approved_producer_is_verified(ev):
    junit, manifest = ev
    s = pv.assess([(str(junit), "junit")], [str(manifest)], expected(), FakeCI({"9001": seen([junit])}), NOW)
    e = s["evidence"][0]
    assert e["state"] == "verified" and e["observed_by"] == "fake-ci"
    assert (e["repository"], e["workflow"], e["job"], e["run_id"], e["run_attempt"]) == (REPO, WF, "test", "9001", "1")
    assert e["digest"] == pv.sha256_file(str(junit))[:12]


def test_matching_revision_from_another_repository_is_rejected(ev):
    junit, manifest = ev
    edit(manifest, repository_id="mallory/exports-api")
    st, why = state(junit, [manifest], FakeCI({"9001": seen([junit])}))
    assert st == "repository_mismatch" and "mallory/exports-api" in why
    # the manifest names the right repository, but the provider says the run belongs to another one
    edit(manifest, repository_id=REPO)
    st, why = state(junit, [manifest], FakeCI({"9001": seen([junit], repository="mallory/exports-api")}))
    assert st == "repository_mismatch" and "the run belongs to mallory/exports-api" in why


def test_matching_revision_from_an_unapproved_workflow_is_rejected(ev):
    junit, manifest = ev
    edit(manifest, workflow_id=".github/workflows/nightly.yml")
    st, why = state(junit, [manifest])
    assert st == "producer_mismatch" and "not an approved producer" in why
    # a manifest that names the approved workflow while the run used another one
    edit(manifest, workflow_id=WF)
    st, why = state(junit, [manifest], FakeCI({"9001": seen([junit], workflow=".github/workflows/nightly.yml")}))
    assert st == "producer_mismatch" and "the run used .github/workflows/nightly.yml" in why


def test_evidence_from_the_wrong_job_is_rejected(ev):
    junit, manifest = ev
    edit(manifest, job_id="lint")
    assert state(junit, [manifest])[0] == "producer_mismatch"
    # the approved job name is claimed, but the run has no such job
    edit(manifest, job_id="test")
    st, why = state(junit, [manifest], FakeCI({"9001": seen([junit], jobs={"lint": job()})}))
    assert st == "producer_mismatch" and "no job named `test`" in why and "lint" in why


def test_a_file_changed_after_the_manifest_was_written_fails_integrity(ev):
    junit, manifest = ev
    junit.write_text(junit.read_text().replace("</testsuite>", '<testcase classname="x" name="y"/></testsuite>'))
    st, why = state(junit, [manifest], FakeCI({"9001": seen([junit])}))
    assert st == "integrity_failure" and "digest in the manifest" in why


def test_a_rewritten_manifest_does_not_hide_a_file_the_run_never_uploaded(ev, tmp_path):
    junit, manifest = ev
    uploaded = tmp_path / "uploaded.xml"
    shutil.copy(junit, uploaded)                      # what the producing run really uploaded
    junit.write_text(junit.read_text().replace("</testsuite>", '<testcase classname="x" name="y"/></testsuite>'))
    write_manifest(manifest, [junit])                 # the attacker rewrites the manifest to match
    st, why = state(junit, [manifest], FakeCI({"9001": seen([uploaded])}))
    assert st == "integrity_failure" and "not a file the run uploaded" in why


def test_old_evidence_is_expired(ev):
    junit, manifest = ev
    old = seen([junit], jobs={"test": job(completed="2026-12-09T10:00:00Z")})
    st, why = state(junit, [manifest], FakeCI({"9001": old}))
    assert st == "expired" and "policy allows 24" in why
    assert state(junit, [manifest], FakeCI({"9001": old}), max_age_hours=72)[0] == "verified"
    # the provider's time decides, not the manifest's own timestamp
    edit(manifest, generated_at="2026-12-01T00:00:00Z")
    assert state(junit, [manifest], FakeCI({"9001": seen([junit])}))[0] == "verified"
    assert state(junit, [manifest])[0] == "expired"


def test_evidence_from_a_superseded_attempt_is_expired(ev):
    junit, manifest = ev
    rerun = seen([junit], jobs={"test": job(attempt=2)})
    st, why = state(junit, [manifest], FakeCI({"9001": rerun}))
    assert st == "expired" and "ran again in attempt 2" in why


def test_a_missing_required_matrix_job_makes_the_evidence_incomplete(tmp_path):
    matrix = [{"workflow": WF, "jobs": ["test (3.11)", "test (3.12)"]}]
    a, b = tmp_path / "a.xml", tmp_path / "b.xml"
    a.write_text(JUNIT.read_text())
    b.write_text(JUNIT.read_text().replace("</testsuite>", "<!-- 3.12 --></testsuite>"))
    ma = write_manifest(tmp_path / "a.json", [a], job_id="test (3.11)")
    mb = write_manifest(tmp_path / "b.json", [b], job_id="test (3.12)")
    ci = FakeCI({"9001": seen([a, b], jobs={"test (3.11)": job(), "test (3.12)": job()})})
    st, why = state(a, [ma], ci, producers=matrix)
    assert st == "incomplete" and "test (3.12)" in why
    both = pv.assess([(str(a), "junit"), (str(b), "junit")], [str(ma), str(mb)], expected(producers=matrix), ci, NOW)
    assert [e["state"] for e in both["evidence"]] == ["verified", "verified"]
    # a leg that reported but did not finish counts as missing
    edit(mb, completion_status="cancelled")
    both = pv.assess([(str(a), "junit"), (str(b), "junit")], [str(ma), str(mb)], expected(producers=matrix), ci, NOW)
    assert [e["state"] for e in both["evidence"]] == ["incomplete", "incomplete"]


def test_evidence_production_that_did_not_finish_is_incomplete(ev):
    junit, manifest = ev
    cancelled = FakeCI({"9001": seen([junit], jobs={"test": job(conclusion="cancelled")})})
    st, why = state(junit, [manifest], cancelled)
    assert st == "incomplete" and "cancelled" in why
    running = FakeCI({"9001": seen([junit], jobs={"test": {"status": "in_progress", "conclusion": None, "attempt": 1}})})
    assert state(junit, [manifest], running)[0] == "incomplete"
    # a job whose tests failed still produced complete evidence
    assert state(junit, [manifest], FakeCI({"9001": seen([junit], jobs={"test": job(conclusion="failure")})}))[0] == "verified"
    edit(manifest, completion_status="partial")
    st, why = state(junit, [manifest], FakeCI({"9001": seen([junit])}))
    assert st == "incomplete" and "partial" in why


def test_duplicate_or_conflicting_records_are_ambiguous(ev, tmp_path):
    junit, manifest = ev
    copy = tmp_path / "copy.json"
    shutil.copy(manifest, copy)
    ci = FakeCI({"9001": seen([junit])})
    assert state(junit, [manifest, copy], ci)[0] == "verified"          # an identical copy is one record
    edit(copy, producer="other-tool")                                    # same job and run, different record
    st, why = state(junit, [manifest, copy], ci)
    assert st == "ambiguous" and "2" in why
    edit(copy, job_id="other", producer="")                              # two jobs claim the same file
    assert state(junit, [manifest, copy], ci, producers=[{"workflow": WF, "jobs": []}])[0] == "ambiguous"


def test_local_evidence_without_a_provider_is_unverified(ev, tmp_path):
    junit, manifest = ev
    st, why = state(junit, [manifest])
    assert st == "unverified" and "self-declared" in why
    assert state(junit, [])[1] == "no evidence manifest was supplied (--evidence-manifest)"
    local = write_manifest(tmp_path / "local.json", [junit], env={}, revision=SHA)
    assert json.loads(local.read_text())["provider"] == "local"
    assert state(junit, [local], repository=None, producers=[])[0] == "unverified"


# ---------------------------------------------------------------- other states

def test_an_unknown_manifest_version_is_unsupported(ev):
    junit, manifest = ev
    edit(manifest, schema_version=2)
    st, why = state(junit, [manifest], FakeCI({"9001": seen([junit])}))
    assert st == "unsupported" and "schema_version 2" in why
    manifest.write_text("not json")
    s = pv.assess([(str(junit), "junit")], [str(manifest)], expected(), None, NOW)
    assert s["manifests"][0]["state"] == "unsupported" and s["evidence"][0]["state"] == "unverified"


def test_evidence_for_another_revision_is_rejected(ev):
    junit, manifest = ev
    assert state(junit, [manifest], revision="f" * 40)[0] == "revision_mismatch"
    # the manifest claims this revision; the provider says the run was for another commit
    st, why = state(junit, [manifest], FakeCI({"9001": seen([junit], revisions={"e" * 40})}))
    assert st == "revision_mismatch" and "the run was for revision eeeeeeeeeeee" in why


def test_a_run_the_provider_does_not_know_is_rejected(ev):
    junit, manifest = ev
    st, why = state(junit, [manifest], FakeCI({}))
    assert st == "producer_mismatch" and "run 9001 does not exist" in why


def test_evidence_without_a_named_artifact_cannot_be_verified(ev):
    junit, manifest = ev
    unseen = seen([junit], digests=None, digest_note="the manifest names no artifact")
    assert state(junit, [manifest], FakeCI({"9001": unseen})) == ("unverified", "the manifest names no artifact")


def test_evidence_for_another_environment_is_rejected(ev):
    junit, manifest = ev
    edit(manifest, environment="staging")
    ci = FakeCI({"9001": seen([junit])})
    assert state(junit, [manifest], ci, environment="production")[0] == "producer_mismatch"
    assert state(junit, [manifest], ci, environment="staging")[0] == "verified"


def test_hostile_manifest_values_do_not_reach_the_report(ev):
    junit, manifest = ev
    edit(manifest, job_id="test|<img src=x onerror=alert(1)>\n## heading `x`", token="ghs_secret",
         actor="someone@example.com")
    s = pv.assess([(str(junit), "junit")], [str(manifest)], expected(), None, NOW)
    text = json.dumps(s)
    assert "ghs_secret" not in text and "someone@example.com" not in text
    assert "<img" not in text and "|" not in s["evidence"][0]["job"] and "`" not in s["evidence"][0]["job"]


# ---------------------------------------------------------------- policy: what the gate does with it

def gate(tmp_path, junit, manifests, provider=None, mode="require", change_workflow=False, **kw):
    """A change that reopens the example's mandatory controls, so they need this revision's evidence."""
    base, head = tmp_path / "base", tmp_path / "head"
    for d in (base, head):
        shutil.copytree(EXAMPLE, d)
        policy(d, REQUIRE.replace("MODE", mode))
    with open(head / "app/main.py", "a") as f:
        f.write("\n")
    if change_workflow:
        with open(head / WF, "a") as f:
            f.write("\n# edited by the change\n")
    b, h = DirTree(str(base)), DirTree(str(head))
    cfg = engine.load_config(h, b, TODAY, kw.pop("environment", None))
    assert not validate.check(cfg)[0]
    r = engine.run(h, b, cfg, head_sha=SHA, junit_paths=[str(junit)], manifest_paths=[str(m) for m in manifests],
                   provider=provider, now=NOW, **kw)
    r["markdown"] = report.markdown(r)
    return r


def test_verified_evidence_gets_credit_under_require(ev, tmp_path):
    junit, manifest = ev
    r = gate(tmp_path, junit, [manifest], FakeCI({"9001": seen([junit])}))
    assert r["verdict"] == "green" and all(b["outcome"] == "passed" for b in r["bindings"])
    assert r["provenance"]["evidence"][0]["state"] == "verified" and r["provenance"]["provider"] == "fake-ci"
    assert "**verified**" in r["markdown"] and "Evidence provenance" in r["markdown"]
    assert "verified" in report.console(r)


def test_unverified_evidence_cannot_satisfy_a_mandatory_control_under_require(ev, tmp_path):
    junit, manifest = ev
    r = gate(tmp_path, junit, [manifest])
    assert r["verdict"] == "amber" and all(b["outcome"] == "not-run" for b in r["bindings"])
    g = next(g for g in r["gate_items"] if g["level"] == "review")
    assert "mandatory control lacks passing evidence" in g["reason"] and "provenance is not verified" in g["reason"]
    assert any("provenance is `unverified`" in n and "self-declared" in n for n in r["notes"])
    assert "**unverified**" in r["markdown"]


def test_the_same_evidence_keeps_its_credit_in_report_mode(ev, tmp_path):
    junit, manifest = ev
    r = gate(tmp_path, junit, [manifest], mode="report")
    assert r["verdict"] == "green" and r["provenance"]["evidence"][0]["state"] == "unverified"
    assert "does not change this decision" in r["markdown"]
    edit(manifest, repository_id="mallory/exports-api")
    r = gate(tmp_path / "again", junit, [manifest], mode="report")
    assert r["verdict"] == "green" and any("provenance `repository_mismatch`" in n for n in r["notes"])


def test_provenance_can_be_switched_off(ev, tmp_path):
    junit, manifest = ev
    r = gate(tmp_path, junit, [manifest], mode="off")
    assert r["verdict"] == "green" and r["provenance"] == {"mode": "off", "provider": None, "evidence": [], "manifests": []}
    assert "Evidence provenance" not in r["markdown"]


def test_rejected_evidence_cannot_satisfy_a_mandatory_control(ev, tmp_path):
    junit, manifest = ev
    edit(manifest, repository_id="mallory/exports-api")
    r = gate(tmp_path, junit, [manifest], FakeCI({"9001": seen([junit])}))
    assert r["verdict"] == "amber" and r["provenance"]["evidence"][0]["state"] == "repository_mismatch"
    assert any("is not used: provenance is `repository_mismatch`" in n for n in r["notes"])


def test_a_failing_test_in_rejected_evidence_is_amber_not_red(ev, tmp_path):
    junit, manifest = ev
    junit.write_text(junit.read_text().replace("/>", "><failure/></testcase>"))
    write_manifest(manifest, [junit])
    verified = gate(tmp_path / "v", junit, [manifest], FakeCI({"9001": seen([junit])}))
    assert verified["verdict"] == "red"            # from a verified producer, a failing test is a real failure
    forged = gate(tmp_path / "f", junit, [manifest])
    assert forged["verdict"] == "amber"            # a file of unknown origin cannot block a merge either


def test_evidence_from_a_workflow_the_change_edits_is_rejected(ev, tmp_path):
    junit, manifest = ev
    r = gate(tmp_path, junit, [manifest], FakeCI({"9001": seen([junit])}), change_workflow=True)
    e = r["provenance"]["evidence"][0]
    assert e["state"] == "producer_mismatch" and "this change edits .github/workflows/ci.yml" in e["reason"]
    assert all(b["outcome"] == "not-run" for b in r["bindings"])


def test_a_provider_failure_is_a_run_error_not_a_finding(ev, tmp_path):
    junit, manifest = ev
    with pytest.raises(engine.RunError, match="could not be checked.*GitHub answered 503"):
        gate(tmp_path / "a", junit, [manifest], FakeCI(error="GitHub answered 503 for /runs."))
    r = gate(tmp_path / "b", junit, [manifest], FakeCI(error="GitHub answered 503 for /runs."), mode="report")
    assert r["verdict"] == "green" and any("could not be checked with the CI provider" in n for n in r["notes"])
    with pytest.raises(engine.RunError, match="evidence manifest could not be read"):
        gate(tmp_path / "c", junit, [tmp_path / "missing.json"])


def test_a_scan_of_unverified_origin_cannot_block_under_require(ev, tmp_path):
    junit, manifest = ev
    sarif = tmp_path / "scan.sarif"
    sarif.write_text(json.dumps({"runs": [{
        "tool": {"driver": {"name": "semgrep"}}, "versionControlProvenance": [{"revisionId": SHA}],
        "results": [{"ruleId": "sqli", "level": "error", "message": {"text": "SQL injection"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/main.py"},
                                                         "region": {"startLine": 3}}}]}]}]}))
    m, _ = pv.build_manifest([(str(junit), "junit"), (str(sarif), "sarif")], ENV, NOW, artifact="evidence")
    manifest.write_text(json.dumps(m))

    def run(root, provider):
        base, head = root / "base", root / "head"
        for d in (base, head):
            shutil.copytree(EXAMPLE, d)
            policy(d, REQUIRE.replace("MODE", "require"), **{"trusted: []": 'trusted: ["semgrep/*"]'})
        with open(head / "app/main.py", "a") as f:
            f.write("\n")
        b, h = DirTree(str(base)), DirTree(str(head))
        cfg = engine.load_config(h, b, TODAY, None)
        return engine.run(h, b, cfg, head_sha=SHA, junit_paths=[str(junit)], sarif_paths=[str(sarif)],
                          manifest_paths=[str(manifest)], provider=provider, now=NOW)

    trusted = run(tmp_path / "t", FakeCI({"9001": seen([junit, sarif])}))
    assert trusted["verdict"] == "red"             # a verified scan, and policy trusts the rule
    unknown = run(tmp_path / "u", None)
    finding = next(t for t in unknown["threats"] if t["rule_id"] == "EXT-semgrep-sqli")
    assert unknown["verdict"] == "amber" and finding["disposition"] == "review"


def test_policy_settings_are_validated(tmp_path):
    def errors(text):
        d = tmp_path / str(len(list(tmp_path.iterdir())))
        shutil.copytree(EXAMPLE, d)
        policy(d, text)
        tree = DirTree(str(d))
        return " ".join(validate.fmt(validate.check(engine.load_config(tree, None, TODAY, None))[0]))

    assert errors("  provenance: {mode: report}\n") == ""
    assert "`strict` is not one of off, report, require" in errors("  provenance: {mode: strict}\n")
    assert "no evidence could ever be verified" in errors("  provenance: {mode: require}\n")
    assert "unknown setting" in errors("  provenance: {producer: x}\n")
    assert "not a repository name" in errors("  provenance: {repository: just-a-name}\n")
    assert "not a positive number" in errors("  provenance: {max_age_hours: 0}\n")
    assert "missing: the path of the workflow" in errors("  provenance: {producers: [{jobs: [test]}]}\n")


# ---------------------------------------------------------------- command line

def test_cli_writes_a_manifest_and_verifies_it_locally(tmp_path, monkeypatch, capsys):
    for k in ("GITHUB_ACTIONS", "CIRCLECI", "GITHUB_TOKEN", "TSUMIKAI_GITHUB_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.chdir(tmp_path)
    shutil.copy(JUNIT, tmp_path / "junit.xml")
    assert main(["evidence", "manifest", "--junit", "junit.xml", "--revision", SHA, "--producer", "pytest"]) == 0
    m = json.loads((tmp_path / "tsumikai-evidence.json").read_text())
    assert m["schema_version"] == 1 and m["provider"] == "local" and m["completion_status"] == "complete"
    assert m["subjects"] == [{"path": "junit.xml", "kind": "junit", "sha256": pv.sha256_file("junit.xml")}]
    capsys.readouterr()
    code = main(["evidence", "verify", "--manifest", "tsumikai-evidence.json", "--junit", "junit.xml",
                 "--revision", SHA, "--workflow", "local", "--job", "local"])
    out = capsys.readouterr().out
    assert code == 1 and "unverified" in out and "self-declared" in out      # local: useful, never verified
    (tmp_path / "junit.xml").write_text("<testsuite/>")
    main(["evidence", "verify", "--manifest", "tsumikai-evidence.json", "--junit", "junit.xml", "--revision", SHA])
    assert "integrity_failure" in capsys.readouterr().out


def test_cli_manifest_records_a_missing_result_file_as_failed_production(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["evidence", "manifest", "--junit", "never-written.xml", "--revision", SHA]) == 0
    m = json.loads((tmp_path / "tsumikai-evidence.json").read_text())
    assert m["subjects"] == [] and m["completion_status"] == "failed"
    assert not pv.load_manifest("tsumikai-evidence.json")["problem"]
    assert "could not be read" in capsys.readouterr().err


def test_manifest_identity_is_read_from_the_ci_environment():
    gh, _ = pv.build_manifest([], ENV, NOW)
    assert (gh["provider"], gh["repository_id"], gh["workflow_id"], gh["job_id"], gh["run_id"], gh["run_attempt"]) == \
        ("github-actions", REPO, WF, "test", "9001", 1)
    circle, _ = pv.build_manifest([], {"CIRCLECI": "true", "CIRCLE_PROJECT_USERNAME": "acme",
                                       "CIRCLE_PROJECT_REPONAME": "exports-api", "CIRCLE_SHA1": SHA,
                                       "CIRCLE_JOB": "test", "CIRCLE_WORKFLOW_ID": "wf-1"}, NOW)
    assert (circle["provider"], circle["repository_id"], circle["workflow_id"], circle["run_id"]) == \
        ("circleci", REPO, ".circleci/config.yml", "wf-1")


def test_check_command_reports_provenance(tmp_path, monkeypatch, capsys):
    for k in ("GITHUB_ACTIONS", "GITHUB_TOKEN", "TSUMIKAI_GITHUB_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    base, head = tmp_path / "base", tmp_path / "head"
    shutil.copytree(EXAMPLE, base)
    shutil.copytree(EXAMPLE, head)
    manifest = write_manifest(tmp_path / "m.json", [JUNIT])
    out = tmp_path / "decision.json"
    code = main(["check", "--repo", str(head), "--base-dir", str(base), "--junit", str(JUNIT), "--revision", SHA,
                 "--evidence-manifest", str(manifest), "--json", str(out), "--today", str(TODAY)])
    r = json.loads(out.read_text())
    assert code == 0 and r["provenance"]["mode"] == "report"
    assert r["provenance"]["evidence"][0]["state"] in ("unverified", "expired")
    assert r["evidence_inputs"]["manifests"] == [str(manifest)]
    assert "evidence provenance" in capsys.readouterr().out


def test_require_without_a_token_on_github_is_a_run_error(ev, tmp_path, monkeypatch, capsys):
    junit, manifest = ev
    base, head = tmp_path / "base", tmp_path / "head"
    for d in (base, head):
        shutil.copytree(EXAMPLE, d)
        policy(d, REQUIRE.replace("MODE", "require"))
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_REPOSITORY", REPO)
    for k in ("GITHUB_TOKEN", "TSUMIKAI_GITHUB_TOKEN", "GITHUB_STEP_SUMMARY", "GITHUB_OUTPUT"):
        monkeypatch.delenv(k, raising=False)
    code = main(["check", "--repo", str(head), "--base-dir", str(base), "--junit", str(junit), "--revision", SHA,
                 "--evidence-manifest", str(manifest)])
    assert code == 3 and "permissions: actions: read" in capsys.readouterr().err


# ---------------------------------------------------------------- the GitHub Actions provider

class FakeGitHub:
    """A local HTTP server that answers the four GitHub endpoints the provider reads."""

    def __init__(self, files: dict, **over):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for name, data in files.items():
                z.writestr(name, data)
        self.zip = buf.getvalue()
        self.run = {"repository": {"full_name": REPO}, "head_sha": SHA, "path": WF, "run_attempt": 1}
        self.jobs = [{"name": "test", "status": "completed", "conclusion": "success", "run_attempt": 1,
                      "completed_at": "2026-12-11T11:30:00Z"}]
        self.artifacts = [{"id": 5, "name": "evidence", "expired": False, "size_in_bytes": len(self.zip),
                           "digest": "sha256:" + hashlib.sha256(self.zip).hexdigest()}]
        self.status, self.seen = 200, []
        for k, v in over.items():
            setattr(self, k, v)
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                fake.seen.append((self.path, self.headers.get("Authorization")))
                path = self.path.split("?")[0]
                if fake.status != 200:
                    return self._send(fake.status, b"{}")
                if path == f"/repos/{REPO}/actions/runs/9001":
                    return self._send(200, json.dumps(fake.run).encode())
                if path == f"/repos/{REPO}/actions/runs/9001/jobs":
                    return self._send(200, json.dumps({"jobs": fake.jobs}).encode())
                if path == f"/repos/{REPO}/actions/runs/9001/artifacts":
                    return self._send(200, json.dumps({"artifacts": fake.artifacts}).encode())
                if path == f"/repos/{REPO}/actions/artifacts/5/zip":
                    self.send_response(302)
                    self.send_header("Location", f"http://localhost:{fake.port}/blob/5.zip")   # another host
                    self.end_headers()
                    return None
                if path == "/blob/5.zip":
                    return self._send(200, fake.zip)
                return self._send(404, b"{}")

            def _send(self, code, body):
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def provider(self, own_run="9001"):
        return pv.GitHubActions("ghs_test_token", REPO, f"http://127.0.0.1:{self.port}", own_run, SHA)


@pytest.fixture
def github(ev):
    junit, manifest = ev
    fake = FakeGitHub({"junit.xml": junit.read_bytes(), "tsumikai-evidence.json": manifest.read_bytes()})
    yield fake
    fake.server.shutdown()


def test_github_provider_verifies_evidence_against_the_run_and_its_artifact(ev, github):
    junit, manifest = ev
    assert state(junit, [manifest], github.provider()) == ("verified", "confirmed by github-actions")
    # the token goes to the API and does not follow the redirect to blob storage
    tokens = {path.split("?")[0]: auth for path, auth in github.seen}
    assert tokens[f"/repos/{REPO}/actions/runs/9001"] == "Bearer ghs_test_token"
    assert tokens["/blob/5.zip"] is None


def test_github_provider_rejects_a_file_that_is_not_in_the_artifact(ev, github):
    junit, manifest = ev
    junit.write_text(junit.read_text() + "<!-- changed after upload -->")
    write_manifest(manifest, [junit])
    assert state(junit, [manifest], github.provider())[0] == "integrity_failure"


def test_github_provider_reports_the_run_it_saw_not_the_one_claimed(ev, github):
    junit, manifest = ev
    github.run["head_sha"] = "e" * 40
    assert state(junit, [manifest], github.provider(own_run="1"))[0] == "revision_mismatch"
    github.run["head_sha"] = SHA
    github.jobs[0]["conclusion"] = "cancelled"
    assert state(junit, [manifest], github.provider())[0] == "incomplete"
    edit(manifest, run_id="4242")
    assert state(junit, [manifest], github.provider()) == ("producer_mismatch", f"run 4242 does not exist in {REPO}")


def test_github_provider_trusts_its_own_run_for_the_merge_commit(ev, github):
    junit, manifest = ev
    github.run["head_sha"] = "e" * 40        # a pull request run reports the branch head, not the merge commit
    assert state(junit, [manifest], github.provider(own_run="9001"))[0] == "verified"


def test_github_provider_failures_are_operational_errors(ev, github):
    junit, manifest = ev
    github.status = 403
    with pytest.raises(pv.ProviderError, match="403.*actions: read"):
        state(junit, [manifest], github.provider())
    github.status = 200
    github.artifacts[0]["digest"] = "sha256:" + "0" * 64
    with pytest.raises(pv.ProviderError, match="does not match the digest GitHub recorded"):
        state(junit, [manifest], github.provider())
    with pytest.raises(pv.ProviderError, match="must use https"):
        pv.GitHubActions("t", REPO, "http://example.com")


def test_provider_is_only_chosen_inside_github_actions_with_a_token():
    assert pv.provider_from_env({}, "auto") is None
    assert pv.provider_from_env({"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": REPO}, "auto") is None
    env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": REPO, "GITHUB_TOKEN": "t", "GITHUB_RUN_ID": "9001"}
    assert pv.provider_from_env(env, "auto").name == "github-actions"
    assert pv.provider_from_env(env, "none") is None
    with pytest.raises(pv.ProviderError, match="needs GITHUB_ACTIONS=true"):
        pv.provider_from_env({}, "github-actions")


# ---------------------------------------------------------------- hypotheses: who proposed the scenarios

SWF = ".github/workflows/scenarios.yml"
SENV = {**ENV, "GITHUB_WORKFLOW_REF": f"{REPO}/{SWF}@refs/pull/7/merge", "GITHUB_JOB": "scenarios",
        "GITHUB_RUN_ID": "9002"}
HYP_POLICY = (REQUIRE.replace("MODE", "report")
              + f"  hypotheses:\n    required: REQ\n    producers:\n      - workflow: {SWF}\n        jobs: [scenarios]\n")
SCENARIO = {"element": "route:GET /health", "title": "Health reveals the build", "severity": "low",
            "scenario": "s", "impact": "i", "rationale": "r", "proposed_by": "scenario-agent"}


def hyp_file(tmp_path, scenarios=(), env=SENV, name="tsumikai-scenarios.json"):
    """A hypotheses file and the manifest its producing job wrote for it."""
    h = tmp_path / "hypotheses.json"
    h.write_text(json.dumps(list(scenarios)))
    m, _ = pv.build_manifest([(str(h), "hypotheses")], env, NOW - dt.timedelta(minutes=30), artifact="scenarios")
    (tmp_path / name).write_text(json.dumps(m))
    return h, tmp_path / name


def saw_scenarios(files, **over):
    return seen(files, jobs={"scenarios": job()}, workflow=SWF, **over)


def hyp_gate(tmp_path, hyp=None, manifests=(), provider=None, required=True, edit_code=True, **kw):
    """A change to the example's public health handler: green on its own."""
    base, head = tmp_path / "base", tmp_path / "head"
    for d in (base, head):
        shutil.copytree(EXAMPLE, d)
        policy(d, HYP_POLICY.replace("REQ", "true" if required else "false"))
    if edit_code:
        p = head / "app/main.py"
        p.write_text(p.read_text().replace('return {"ok": True}', 'return {"ok": True, "v": 2}', 1))
    else:
        (head / "NOTES.md").write_text("a note\n")
    b, h = DirTree(str(base)), DirTree(str(head))
    cfg = engine.load_config(h, b, TODAY, None)
    assert not validate.check(cfg)[0]
    r = engine.run(h, b, cfg, head_sha=SHA, junit_paths=[str(JUNIT)], hypotheses_path=str(hyp) if hyp else None,
                   manifest_paths=[str(m) for m in manifests], provider=provider, now=NOW, **kw)
    r["markdown"] = report.markdown(r)
    return r


def held_for_scenarios(r):
    return [g for g in r["gate_items"] if g.get("rule") == "HYP-REQUIRED"]


def test_required_scenario_pass_missing_holds_the_change(tmp_path):
    r = hyp_gate(tmp_path)
    g, = held_for_scenarios(r)
    assert r["verdict"] == "amber" and "no hypotheses file was supplied" in g["reason"]
    assert r["hypotheses"] == {"required": True, "file": None, "provenance": None, "proposed_by": [],
                               "satisfied": False}
    assert "No independent threat scenarios" in r["markdown"]


def test_scenarios_from_the_approved_job_satisfy_the_requirement(tmp_path):
    h, m = hyp_file(tmp_path)
    r = hyp_gate(tmp_path, h, [m], FakeCI({"9002": saw_scenarios([h])}))
    assert r["verdict"] == "green" and not held_for_scenarios(r)
    assert r["hypotheses"]["satisfied"] and r["hypotheses"]["provenance"] == "verified"
    rec, = [e for e in r["provenance"]["evidence"] if e["kind"] == "hypotheses"]
    assert rec["job"] == "scenarios" and rec["workflow"] == SWF


def test_scenarios_from_the_test_job_are_not_independent(tmp_path):
    """The job that runs the change's own tests is approved for evidence, not for scenarios."""
    h, m = hyp_file(tmp_path, env=ENV)
    r = hyp_gate(tmp_path, h, [m], FakeCI({"9001": seen([h])}))
    g, = held_for_scenarios(r)
    assert "producer_mismatch" in g["reason"] and "not an approved producer" in g["reason"]


def test_a_manifest_that_calls_the_file_test_evidence_does_not_count(tmp_path):
    h, m = hyp_file(tmp_path)
    data = json.loads(m.read_text())
    data["subjects"][0]["kind"] = "junit"
    m.write_text(json.dumps(data))
    r = hyp_gate(tmp_path, h, [m], FakeCI({"9002": saw_scenarios([h])}))
    assert held_for_scenarios(r) and r["hypotheses"]["provenance"] == "unverified"


def test_self_declared_scenarios_do_not_satisfy_the_requirement(tmp_path):
    h, m = hyp_file(tmp_path)
    g, = held_for_scenarios(hyp_gate(tmp_path, h, [m]))
    assert "`unverified`" in g["reason"] and "self-declared" in g["reason"]


def test_a_scenario_file_edited_after_the_job_is_held_and_still_used(tmp_path):
    h, m = hyp_file(tmp_path)
    h.write_text(json.dumps([SCENARIO]))                    # emptied or rewritten after the job ran
    r = hyp_gate(tmp_path, h, [m], FakeCI({"9002": saw_scenarios([])}))
    assert "integrity_failure" in held_for_scenarios(r)[0]["reason"]
    assert any(t["status"] == "hypothesis" for t in r["threats"])
    assert any("scenarios are still used" in n for n in r["notes"])


def test_scenarios_from_a_workflow_the_change_edits_do_not_count(tmp_path):
    h, m = hyp_file(tmp_path)
    orig = shutil.copytree

    def with_workflow(src, dst, *a, **k):
        out = orig(src, dst, *a, **k)
        (Path(dst) / SWF).parent.mkdir(parents=True, exist_ok=True)
        (Path(dst) / SWF).write_text("jobs: {}\n" + ("# edited\n" if Path(dst).name == "head" else ""))
        return out
    shutil.copytree = with_workflow
    try:
        r = hyp_gate(tmp_path, h, [m], FakeCI({"9002": saw_scenarios([h])}))
    finally:
        shutil.copytree = orig
    assert "this change edits" in held_for_scenarios(r)[0]["reason"]


def test_a_designated_reviewer_stands_in_for_the_scenario_pass(tmp_path):
    r = hyp_gate(tmp_path, reviewed_by="@acme/appsec")
    assert r["verdict"] == "green" and not held_for_scenarios(r)
    assert any("independent scenario pass" in n and "@acme/appsec" in n for n in r["notes"])


def test_a_change_that_touches_nothing_modelled_needs_no_scenario_pass(tmp_path):
    r = hyp_gate(tmp_path, edit_code=False)
    assert r["verdict"] == "green" and not held_for_scenarios(r)


def test_without_the_requirement_scenarios_work_as_before_and_record_their_proposer(tmp_path):
    h, m = hyp_file(tmp_path, [SCENARIO, {**SCENARIO, "title": "Second", "proposed_by": "<b>evil</b>\n| x"},
                               {"element": "route:GET /health", "title": "Third"}])
    r = hyp_gate(tmp_path, h, [m], required=False)
    assert r["verdict"] == "green" and not held_for_scenarios(r)
    assert r["hypotheses"]["proposed_by"] == ["?b?evil?/b??? x", "not stated", "scenario-agent"]
    t = next(t for t in r["threats"] if t["title"] == "Health reveals the build")
    details = [e["detail"] for e in t["evidence"]]
    assert any("proposed by scenario-agent, as the file states" in d for d in details)
    assert any("produced by job `scenarios`" in d and "unverified" in d for d in details)
    assert "<b>" not in r["markdown"].split("Health reveals")[1][:2000]
    r2 = hyp_gate(tmp_path / "x", h, [], required=False)
    t2 = next(t for t in r2["threats"] if t["title"] == "Third")
    assert any("does not say who proposed" in e["detail"] for e in t2["evidence"])
    assert any("no evidence manifest lists it" in e["detail"] for e in t2["evidence"])


def test_a_provider_failure_with_required_scenarios_is_a_run_error(tmp_path):
    h, m = hyp_file(tmp_path)
    with pytest.raises(engine.RunError, match="could not be checked"):
        hyp_gate(tmp_path, h, [m], FakeCI(error="rate limited"))


def test_hypotheses_policy_is_validated(tmp_path):
    shutil.copytree(EXAMPLE, tmp_path / "r")

    def problems(block, **swap):
        shutil.rmtree(tmp_path / "r"), shutil.copytree(EXAMPLE, tmp_path / "r")
        policy(tmp_path / "r", block, **swap)
        e, w = validate.check(engine.load_config(DirTree(str(tmp_path / "r")), None, TODAY, None))
        return [f for _, f, _ in e], [f for _, f, _ in w]
    assert problems("  hypotheses:\n    required: true\n")[0] == ["evidence.hypotheses.producers"]
    assert problems("  hypotheses:\n    require: true\n")[0] == ["evidence.hypotheses.require"]
    assert problems(HYP_POLICY.replace("REQ", "true").replace("mode: report", "mode: off"))[0] == \
        ["evidence.hypotheses.required"]
    same_job = HYP_POLICY.replace("REQ", "true").replace(SWF, WF).replace("[scenarios]", "[test]")
    assert problems(same_job) == ([], ["evidence.hypotheses.producers"])
    assert problems(HYP_POLICY.replace("REQ", "true")) == ([], [])


def test_cli_writes_and_verifies_a_manifest_for_a_hypotheses_file(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    for k in ("GITHUB_ACTIONS", "CIRCLECI"):
        monkeypatch.delenv(k, raising=False)
    (tmp_path / "h.json").write_text("[]")
    assert main(["evidence", "manifest", "--hypotheses", "h.json", "--out", "m.json", "--revision", SHA]) == 0
    assert json.loads((tmp_path / "m.json").read_text())["subjects"][0]["kind"] == "hypotheses"
    assert main(["evidence", "verify", "--manifest", "m.json", "--hypotheses", "h.json", "--revision", SHA,
                 "--provenance-provider", "none"]) == 1
    out = capsys.readouterr().out
    assert "unverified" in out and "h.json" in out and "evidence.hypotheses.producers" in out
