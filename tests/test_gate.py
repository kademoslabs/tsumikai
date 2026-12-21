"""Each test is one PR scenario against the example service: base = examples/exports-api, head = base + a change."""
import datetime as dt
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from tsumikai import compose, engine, report, validate
from tsumikai.cli import detect_base, main
from tsumikai.evidence import Junit, comment_bindings
from tsumikai.extract_iac import Expr, parse_hcl
from tsumikai.model import fingerprint
from tsumikai.trees import DirTree

EXAMPLE = Path(__file__).parent.parent / "examples" / "exports-api"
GO_ROOT = Path(__file__).parent.parent / "examples" / "go-root-package"
TODAY = dt.date(2026, 12, 11)

NEW_ROUTE = '''

@app.get("/exports/{export_id}/download")
def download_export(export_id: str, user=Depends(get_current_user)):
    return repo.get_export(export_id, tenant_id=None)
'''
NEW_ROUTE_TEST = '''

@pytest.mark.tsumikai(control="CTL-TENANT-ISOLATION", route="GET /exports/{export_id}/download")
def test_download_denies_other_tenant(client):
    assert client.get("/exports/x/download").status_code == 404
'''
JUNIT = EXAMPLE / "evidence" / "junit.xml"


@pytest.fixture
def pr(tmp_path):
    base, head = tmp_path / "base", tmp_path / "head"
    shutil.copytree(EXAMPLE, base)
    shutil.copytree(EXAMPLE, head)
    return base, head


def check(base, head, junit=JUNIT, **kw):
    b, h = DirTree(str(base)), DirTree(str(head))
    cfg = engine.load_config(h, b, kw.pop("today", TODAY), kw.pop("environment", None), kw.pop("approved", None))
    errors, _ = validate.check(cfg)
    assert not errors, errors
    r = engine.run(h, b, cfg, head_sha=kw.pop("head_sha", "abc1234"), junit_paths=[str(junit)] if junit else None, **kw)
    report.markdown(r)  # the report must always render
    return r


def append(path: Path, text: str):
    path.write_text((path.read_text() if path.exists() else "") + text)


def junit_with(tmp_path, extra: str) -> Path:
    p = tmp_path / "junit.xml"
    p.write_text(JUNIT.read_text().replace("</testsuite>", extra + "</testsuite>"))
    return p


def item(r, needle):
    return next(g for g in r["gate_items"] if needle in g["title"])


# ---------------------------------------------------------------- green

def test_unchanged_service_is_green(pr):
    assert check(*pr)["verdict"] == "green"


def test_docs_only_change_is_green_with_explicit_classification(pr):
    base, head = pr
    append(head / "README.md", "# docs\n")
    r = check(base, head)
    assert r["verdict"] == "green" and r["coverage"]["no-impact"] == ["README.md"] and not r["model_diff"]


def test_new_route_with_control_and_passing_test_is_green(pr, tmp_path):
    base, head = pr
    append(head / "app/main.py", NEW_ROUTE.replace("user=Depends(get_current_user)",
                                                   "user=Depends(get_current_user), tenant=Depends(tenant_scope)"))
    append(head / "tests/test_exports.py", NEW_ROUTE_TEST)
    junit = junit_with(tmp_path, '<testcase classname="tests.test_exports" name="test_download_denies_other_tenant"/>')
    r = check(base, head, junit=junit)
    assert r["verdict"] == "green"
    t = next(t for t in r["threats"] if t["rule_id"] == "TM-I-TENANT" and "download" in t["element_id"])
    assert t["status"] == "verified"


# ---------------------------------------------------------------- amber

def test_new_route_without_tenant_evidence_is_amber_not_red(pr):
    base, head = pr
    append(head / "app/main.py", NEW_ROUTE)
    r = check(base, head)
    assert r["verdict"] == "amber"
    g = item(r, "Cross-tenant access via GET /exports/{export_id}/download")
    assert g["level"] == "review" and "pytest.mark.tsumikai" in g["clears"]
    t = next(t for t in r["threats"] if t["fingerprint"] == g["fingerprint"])
    assert t["confidence"] == "unresolved" and t["severity"] == "critical" and t["change"] == "new"
    assert "tenant_scope" in t["remediation"]["snippet"]  # remediation uses the repo's own convention


def test_marker_without_passing_test_is_amber_for_mandatory_control(pr):
    base, head = pr
    append(head / "app/main.py", NEW_ROUTE.replace("user=Depends(get_current_user)",
                                                   "user=Depends(get_current_user), tenant=Depends(tenant_scope)"))
    r = check(base, head)
    t = next(t for t in r["threats"] if t["rule_id"] == "TM-I-TENANT" and "download" in t["element_id"])
    assert r["verdict"] == "amber" and t["status"] == "unverified"


def test_skipped_test_is_not_evidence(pr, tmp_path):
    base, head = pr
    append(head / "app/main.py", NEW_ROUTE.replace("user=Depends(get_current_user)",
                                                   "user=Depends(get_current_user), tenant=Depends(tenant_scope)"))
    append(head / "tests/test_exports.py", NEW_ROUTE_TEST)
    junit = junit_with(tmp_path, '<testcase classname="tests.test_exports" name="test_download_denies_other_tenant"><skipped/></testcase>')
    assert check(base, head, junit=junit)["verdict"] == "amber"


def test_removing_a_control_reopens_the_gate(pr):
    base, head = pr
    main_py = head / "app/main.py"
    main_py.write_text(main_py.read_text().replace('user=Depends(require_role("admin"))', "user=Depends(get_current_user)"))
    (head / "tests/test_exports.py").write_text("")  # and the test that proved it is deleted
    r = check(base, head)
    g = item(r, "Privileged operation DELETE /admin/tenants/{tenant_id}")
    assert r["verdict"] == "amber" and g["level"] == "review"
    t = next(t for t in r["threats"] if t["fingerprint"] == g["fingerprint"])
    assert any("lost it in this change" in e["detail"] for e in t["evidence"])


def test_unclassified_public_bucket_is_amber(pr):
    base, head = pr
    append(head / "infra/main.tf", '\nresource "aws_s3_bucket" "site" {\n  acl = "public-read"\n}\n')
    r = check(base, head)
    assert r["verdict"] == "amber" and r["ctm"]["tm_update_needed"]


def test_unresolvable_terraform_value_is_a_gap_until_the_plan_is_supplied(pr, tmp_path):
    base, head = pr
    append(head / "infra/main.tf", '\nresource "aws_db_instance" "db" {\n  publicly_accessible = var.public\n}\n')
    r = check(base, head)
    assert r["verdict"] == "amber" and "--tf-plan" in r["coverage"]["gaps"][0]["clears"]
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps({"resource_changes": [{
        "address": "aws_db_instance.db", "mode": "managed", "type": "aws_db_instance", "name": "db",
        "change": {"actions": ["create"], "after": {"publicly_accessible": False}, "after_unknown": {}}}]}))
    assert check(base, head, plan_path=str(plan))["verdict"] == "green"


def test_shared_control_change_needs_proof_on_every_route_that_uses_it(pr):
    base, head = pr
    auth = head / "app/auth.py"
    auth.write_text(auth.read_text().replace("if user is None:", "if user is None and False:"))
    r = check(base, head)
    assert r["verdict"] == "amber" and item(r, "Shared control `get_current_user` changed")


def test_hypotheses_can_ask_for_review_but_never_fail(pr, tmp_path):
    base, head = pr
    append(head / "app/main.py", NEW_ROUTE.replace("/download", "/dl").replace(
        "user=Depends(get_current_user)", "user=Depends(get_current_user), tenant=Depends(tenant_scope)"))
    append(head / "tests/test_exports.py", NEW_ROUTE_TEST.replace("/download", "/dl"))
    junit = junit_with(tmp_path, '<testcase classname="tests.test_exports" name="test_download_denies_other_tenant"/>')
    hyp = tmp_path / "h.json"
    hyp.write_text(json.dumps([{"element": "route:GET /exports/{export_id}/dl", "title": "Signed URL outlives revocation",
                                "severity": "critical", "stride": ["Information disclosure"]}]))
    r = check(base, head, junit=junit, hypotheses_path=str(hyp))
    assert r["verdict"] == "amber" and not [g for g in r["gate_items"] if g["level"] == "block"]


# ------------------------------------------------------------------ red

def test_failing_verification_test_is_red(pr, tmp_path):
    base, head = pr
    junit = tmp_path / "junit.xml"
    junit.write_text(JUNIT.read_text().replace(
        'name="test_get_export_denies_other_tenant" time="0.01"/>',
        'name="test_get_export_denies_other_tenant"><failure>assert 200 == 404</failure></testcase>'))
    r = check(base, head, junit=junit)
    g = item(r, "Cross-tenant access via GET /exports/{export_id}")
    assert r["verdict"] == "red" and g["level"] == "block" and "test_get_export_denies_other_tenant" in g["clears"]


def test_public_access_to_private_store_is_red(pr):
    base, head = pr
    tf = head / "infra/main.tf"
    tf.write_text(tf.read_text().replace("block_public_policy     = true", "block_public_policy     = false"))
    r = check(base, head)
    g = item(r, "Public access block disabled")
    assert r["verdict"] == "red" and g["reason"] == "prohibited configuration verified in this revision"


@pytest.mark.parametrize("hcl,needle", [
    ('resource "aws_iam_policy" "p" {\n policy = jsonencode({Statement=[{Effect="Allow", Action="*", Resource="*"}]})\n}', "every action on every resource"),
    ('resource "aws_security_group_rule" "ssh" {\n type="ingress"\n from_port=22\n to_port=22\n protocol="tcp"\n cidr_blocks=["0.0.0.0/0"]\n}', "22/SSH"),
    ('resource "aws_iam_role" "r" {\n assume_role_policy = <<EOF\n{"Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}\nEOF\n}', "assumed by any AWS principal"),
])
def test_prohibited_cloud_configuration_is_red(pr, hcl, needle):
    base, head = pr
    append(head / "infra/main.tf", "\n" + hcl + "\n")
    r = check(base, head)
    assert r["verdict"] == "red" and item(r, needle)["level"] == "block"


def test_privileged_workflow_running_pr_code_is_red(pr):
    base, head = pr
    (head / ".github/workflows/label.yml").write_text(
        "on: pull_request_target\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
        "      - run: echo \"${{ github.event.pull_request.title }}\"\n")
    r = check(base, head)
    assert r["verdict"] == "red"
    assert {t["rule_id"] for t in r["threats"] if t["disposition"] == "block"} == {"GHA-PWN-REQUEST", "GHA-SCRIPT-INJECTION"}


def test_strict_convention_makes_absence_confirmed(pr):
    base, head = pr
    for d in (base, head):
        m = d / ".tsumikai/model.yaml"
        m.write_text(m.read_text().replace("authentication:   {markers: [get_current_user, require_role]}",
                                           "authentication:   {markers: [get_current_user, require_role], strict: true}"))
    append(head / "app/main.py", '\n\n@app.get("/reports")\ndef reports():\n    return []\n')
    r = check(base, head)
    assert r["verdict"] == "red" and item(r, "Unauthenticated access to GET /reports")["level"] == "block"


# ------------------------------------------- exceptions, debt, policy, evidence

def _except(root, fp, expires):
    (root / ".tsumikai/exceptions.yaml").write_text(
        f"exceptions:\n  - fingerprint: {fp}\n    reason: migration window\n    owner: '@team'\n"
        f"    approved_by: '@appsec'\n    expires: {expires}\n    environments: [staging]\n")


def test_existing_debt_does_not_block_unrelated_changes(pr):
    base, head = pr
    for d in (base, head):
        append(d / "app/main.py", NEW_ROUTE)  # the weak route already exists on the base branch
    append(head / "README.md", "docs\n")
    r = check(base, head)
    assert r["verdict"] == "green" and any(t["disposition"] == "debt" for t in r["threats"])


def test_pr_cannot_relax_its_own_policy(pr):
    base, head = pr
    append(head / "app/main.py", NEW_ROUTE)
    pol = head / ".tsumikai/policy.yaml"
    pol.write_text(pol.read_text().replace("mandatory_controls: [CTL-TENANT-ISOLATION, CTL-AUTHZ, CTL-DATA-EXPOSURE]",
                                           "mandatory_controls: []").replace("review_at: high", "review_at: critical")
                   .replace("amber_blocks: true", "amber_blocks: false"))
    r = check(base, head)
    assert r["verdict"] == "amber" and r["policy"]["source"] == "base revision"


# ----------------------------------------------------------- units + CLI + git

def test_hcl_parser_keeps_unresolved_values_distinct_from_literals():
    top = parse_hcl('resource "aws_s3_bucket" "b" {\n  acl = var.acl # c\n  tags = { a = "x", b = 1 }\n'
                    '  n = 1 + var.x\n  s = "pre-${var.x}"\n  lifecycle {\n    prevent_destroy = true\n  }\n}\n')
    b = top["resource"][0]
    assert isinstance(b["acl"], Expr) and isinstance(b["n"], Expr) and isinstance(b["s"], Expr)
    assert b["tags"] == {"a": "x", "b": 1} and b["lifecycle"][0]["prevent_destroy"] is True


def test_flask_routes_are_extracted():
    from tsumikai.extract_python import extract
    src = ('from flask import Blueprint\nbp = Blueprint("x", __name__, url_prefix="/api")\n'
           '@bp.route("/items/<int:item_id>", methods=["GET", "DELETE"])\n@login_required\ndef item(item_id):\n    audit_log()\n')
    routes = extract("x.py", src)["routes"]
    assert [(r["method"], r["path"]) for r in routes] == [("GET", "/api/items/{item_id}"), ("DELETE", "/api/items/{item_id}")]
    assert routes[0]["decorators"] == ["login_required"] and routes[0]["calls"] == ["audit_log"] and routes[0]["framework"] == "flask"


def test_cli_against_git_history(tmp_path, capsys):
    repo = tmp_path / "repo"
    shutil.copytree(EXAMPLE, repo)
    def g(*a):
        subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com", *a],
                       check=True, capture_output=True)
    g("init", "-q", "-b", "main"); g("add", "-A"); g("commit", "-qm", "base")
    g("checkout", "-qb", "feature")
    append(repo / "app/main.py", NEW_ROUTE)
    g("commit", "-qam", "add download")
    out = tmp_path / "decision.json"
    code = main(["check", "--repo", str(repo), "--base", "main", "--junit", str(JUNIT), "--json", str(out)])
    assert code == 2 and json.loads(out.read_text())["verdict"] == "amber"
    assert main(["check", "--repo", str(repo), "--base", "main", "--junit", str(JUNIT), "--advisory"]) == 0
    assert main(["check", "--repo", str(repo), "--base", "main", "--head", "main", "--junit", str(JUNIT)]) == 0


def test_baseline_records_owned_dated_debt(pr, capsys):
    _, head = pr
    append(head / "app/main.py", NEW_ROUTE)
    assert main(["baseline", "--repo", str(head), "--today", "2026-12-11"]) == 0
    text = (head / ".tsumikai/baseline.yaml").read_text()
    assert "@acme/exports-team" in text and "2026-12-18" in text  # critical => due in 7 days
    assert main(["check", "--repo", str(head), "--full", "--junit", str(JUNIT)]) == 0


# ------------------------------------------------ a change cannot approve itself

PUBLIC = ("block_public_policy     = true", "block_public_policy     = false")


def _make_public(head):
    tf = head / "infra/main.tf"
    tf.write_text(tf.read_text().replace(*PUBLIC))


def test_exception_proposed_by_the_same_change_is_not_applied(pr):
    base, head = pr
    _make_public(head)
    fp = item(check(base, head), "Public access block disabled")["fingerprint"]
    _except(head, fp, "2027-01-31")
    r = check(base, head)
    assert r["verdict"] == "red" and r["inputs"]["proposed_not_applied"] == [".tsumikai/exceptions.yaml"]
    assert any("Proposed, not applied" in n for n in r["notes"])


def test_exception_merged_to_base_is_green_visible_and_expires(pr):
    base, head = pr
    _make_public(head)
    fp = item(check(base, head), "Public access block disabled")["fingerprint"]
    for d in (base, head):
        _except(d, fp, "2027-01-31")
    r = check(base, head)
    assert r["verdict"] == "green" and "Accepted risk (visible exception)" in report.markdown(r)
    assert check(base, head, today=dt.date(2027, 2, 1))["verdict"] == "red"      # expired on its own
    assert check(base, head, environment="prod")["verdict"] == "red"             # bound to staging only
    assert check(base, head, environment="staging")["verdict"] == "green"


def test_head_inputs_are_honoured_only_when_base_policy_and_codeowners_allow_it(pr):
    base, head = pr
    for d in (base, head):
        pol = d / ".tsumikai/policy.yaml"
        pol.write_text(pol.read_text().replace("inputs_from: base", "inputs_from: head-if-codeowners"))
    _make_public(head)
    fp = item(check(base, head), "Public access block disabled")["fingerprint"]
    _except(head, fp, "2027-01-31")
    # a CODEOWNERS pattern names reviewers; it does not show that one approved this revision
    r = check(base, head)
    assert r["verdict"] == "red" and any("--inputs-approved-by" in n for n in r["notes"])
    assert check(base, head, approved="@acme/security")["verdict"] == "green"   # the pipeline attests approval
    (base / ".github/CODEOWNERS").unlink()
    assert check(base, head, approved="@acme/security")["verdict"] == "red"     # no protection on base


def test_model_edits_in_a_change_do_not_scope_out_its_own_files(pr):
    base, head = pr
    (head / "deploy.sh").write_text("#!/bin/sh\n")
    assert check(base, head)["coverage"]["gaps"][0]["where"] == "deploy.sh"
    m = head / ".tsumikai/model.yaml"
    m.write_text(m.read_text().replace('ignore: ["evidence/**"]', 'ignore: ["evidence/**", "*.sh"]'))
    assert check(base, head)["verdict"] == "amber"          # self-serve ignore is only a proposal
    (base / ".tsumikai/model.yaml").write_text(m.read_text())
    assert check(base, head)["verdict"] == "green"          # owners merged it first


def test_reviewer_attestation_clears_coverage_gaps_but_not_missing_evidence(pr):
    base, head = pr
    (head / "deploy.sh").write_text("#!/bin/sh\n")
    assert check(base, head, reviewed_by="@appsec-lead")["verdict"] == "green"
    append(head / "app/main.py", NEW_ROUTE)
    assert check(base, head, reviewed_by="@appsec-lead")["verdict"] == "amber"


# ------------------------------------------------ test binding <-> JUnit result

def _junit(tmp_path, body, props=""):
    p = tmp_path / "j.xml"
    p.write_text(f"<testsuites><testsuite><properties>{props}</properties>{body}</testsuite></testsuites>")
    return [str(p)]


def test_junit_matching_rule(tmp_path):
    b = {"file": "tests/test_exports.py", "func": "test_denies", "junit": None}
    j = lambda body: Junit(_junit(tmp_path, body), "", False, [])  # noqa: E731
    assert j('<testcase classname="tests.test_exports" name="test_denies"/>').outcome(b) == "passed"
    assert j('<testcase classname="tests.test_exports.TestX" name="test_denies[other-tenant]"/>').outcome(b) == "passed"
    assert j('<testcase classname="x" file="tests/test_exports.py" name="test_denies"/>').outcome(b) == "passed"
    # same function name in a different file is not this test
    assert j('<testcase classname="tests.test_other" name="test_denies"/>').outcome(b) == "not-run"
    assert j('<testcase classname="x" file="tests/test_other.py" name="test_denies"/>').outcome(b) == "not-run"
    assert j('<testcase classname="tests.test_exports" name="test_denies"><skipped/></testcase>').outcome(b) == "skipped"
    both = ('<testcase classname="tests.test_exports" name="test_denies[a]"/>'
            '<testcase classname="tests.test_exports" name="test_denies[b]"><error/></testcase>')
    assert j(both).outcome(b) == "errored"      # a fixture error is not a failed assertion
    assert j(both.replace("<error/>", "<failure/>")).outcome(b) == "failed"   # one failing parameter outweighs a pass
    retried = '<testcase classname="tests.test_exports" name="test_denies"><flakyFailure/></testcase>'
    assert j(retried).outcome(b) == "failed"    # failed, then passed on retry: the failure stands
    twice = ('<testcase classname="tests.test_exports" name="test_denies"/>'
             '<testcase classname="x" file="pkg/tests/test_exports.py" name="test_denies"/>')
    assert j(twice).outcome(b) == "ambiguous"   # two different tests match: no credit
    assert j(twice).outcome({**b, "junit": "tests.test_exports::test_denies"}) == "passed"
    # a pytest binding knows its class: a same-named method on another class is a different test
    m = {**b, "cls": "TestA"}
    assert j('<testcase classname="tests.test_exports.TestA" name="test_denies"/>').outcome(m) == "passed"
    assert j('<testcase classname="tests.test_exports.TestB" name="test_denies"/>').outcome(m) == "not-run"
    explicit = {**b, "junit": "com.acme.ExportIT::deniesOtherTenant"}
    assert j('<testcase classname="com.acme.ExportIT" name="deniesOtherTenant"/>').outcome(explicit) == "passed"
    assert j('<testcase classname="tests.test_exports" name="test_denies"/>').outcome(explicit) == "not-run"
    # JS runners prefix the suite title; Go reports the package as classname
    js = {"file": "test/exports.test.ts", "func": "denies other tenant", "junit": None}
    assert j('<testcase classname="exports.test" file="test/exports.test.ts" name="exports denies other tenant"/>').outcome(js) == "passed"
    go = {"file": "internal/api/exports_test.go", "func": "TestDenies", "junit": None}
    assert j('<testcase classname="github.com/acme/svc/internal/api" name="TestDenies"/>').outcome(go) == "passed"


def test_junit_from_another_revision_is_not_evidence(pr, tmp_path):
    base, head = pr
    cases = JUNIT.read_text().split("<testsuite ", 1)[1].split(">", 1)[1].rsplit("</testsuite>", 1)[0]
    stale = _junit(tmp_path, cases, '<property name="tsumikai.revision" value="deadbeef0000"/>')
    append(head / "app/main.py", "\n")  # nothing material changes; the three mandatory controls must still prove out
    b, h = DirTree(str(base)), DirTree(str(head))
    r = engine.run(h, b, engine.load_config(h, b, TODAY, None), head_sha="abc1234", junit_paths=stale)
    assert r["verdict"] == "amber" and any("stale evidence" in n for n in r["notes"])
    good = _junit(tmp_path, cases, '<property name="tsumikai.revision" value="abc1234"/>')
    r = engine.run(h, b, engine.load_config(h, b, TODAY, None), head_sha="abc1234", junit_paths=good)
    assert r["verdict"] == "green" and all(x["outcome"] == "passed" for x in r["bindings"])


def test_unmatched_binding_is_reported_with_the_expected_id(pr, tmp_path):
    base, head = pr
    append(head / "app/main.py", NEW_ROUTE.replace("user=Depends(get_current_user)",
                                                   "user=Depends(get_current_user), tenant=Depends(tenant_scope)"))
    append(head / "tests/test_exports.py", NEW_ROUTE_TEST)
    r = check(base, head)  # the sample JUnit has no result for the new test
    assert r["verdict"] == "amber"
    assert any("no JUnit result matched" in n and "test_download_denies_other_tenant" in n for n in r["notes"])
    assert [b for b in r["bindings"] if b["added_in_this_change"]][0]["test"] == "test_download_denies_other_tenant"


# ------------------------------------------------ scanner findings

def _sarif_file(tmp_path, rev):
    p = tmp_path / f"{rev}.sarif"
    p.write_text(json.dumps({"runs": [{"tool": {"driver": {"name": "scanner"}},
                                       "versionControlProvenance": [{"revisionId": rev}],
                                       "results": [{"ruleId": "sqli", "level": "error", "message": {"text": "SQL injection"},
                                                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/repo.py"},
                                                                                        "region": {"startLine": 4}}}]}]}]}))
    return [str(p)]


def test_scanner_finding_needs_triage_and_blocks_only_when_policy_trusts_the_rule(pr, tmp_path):
    base, head = pr
    append(head / "app/repo.py", "\n# changed\n")
    stale = check(base, head, sarif_paths=_sarif_file(tmp_path, "0ld0ld0"))
    assert stale["verdict"] == "green" and any("stale, ignored" in n for n in stale["notes"])
    r = check(base, head, sarif_paths=_sarif_file(tmp_path, "abc1234"))
    g = item(r, "scanner: SQL injection")
    assert r["verdict"] == "amber" and "triage" in g["reason"]     # right revision, unverified finding
    append(base / ".tsumikai/policy.yaml", "external_findings:\n  trusted: ['scanner/sqli']\n")
    assert check(base, head, sarif_paths=_sarif_file(tmp_path, "abc1234"))["verdict"] == "red"
    for d in (base, head):
        (d / ".tsumikai/exceptions.yaml").write_text(
            f"exceptions:\n  - fingerprint: {g['fingerprint']}\n    reason: false positive, query is parameterised\n"
            "    owner: '@team'\n    approved_by: '@appsec'\n    expires: 2027-03-01\n")
    assert check(base, head, sarif_paths=_sarif_file(tmp_path, "abc1234"))["verdict"] == "green"


# ------------------------------------------------ any repository: other stacks

def routes_of(path, src):
    from tsumikai.extract_lex import extract
    return {f"{r['method']} {r['path']}": r for r in extract(path, src)["routes"]}


def test_express_routes_see_middleware_in_registration_order_and_ignore_http_clients():
    r = routes_of("src/app.js", """
const express = require('express'); const app = express(); const admin = express.Router();
app.get('/health', (req, res) => res.send('ok'));
app.use(requireAuth);
app.use('/admin', admin);
admin.delete('/tenants/:id', requireRole('admin'), async (req, res) => { auditLog(req.user); });
axios.get('/api/other', {});
""")
    assert set(r) == {"GET /health", "DELETE /admin/tenants/{id}"}
    assert "requireAuth" not in r["GET /health"]["depends"]        # registered before app.use(requireAuth)
    assert {"requireAuth", "requireRole"} <= set(r["DELETE /admin/tenants/{id}"]["depends"])
    assert "auditLog" in r["DELETE /admin/tenants/{id}"]["calls"]


def test_commented_out_routes_and_guards_are_not_read_as_code():
    from tsumikai.extract_lex import strip_comments
    src = """
const express = require('express'); const app = express();
// app.put('/api/products/:id', isAuthorized())
/* app.delete('/api/products/:id', denyAll())
   app.use(requireAuth) */
app.get('/api/products', (req, res) => res.json([]))   // app.use(lateGuard)
const docs = 'http://example.test//not-a-comment'
"""
    r = routes_of("server.ts", src)
    assert set(r) == {"GET /api/products"}                       # a disabled guard is not a control
    assert not {"requireAuth", "lateGuard"} & set(r["GET /api/products"]["depends"])
    stripped = strip_comments(src)
    assert len(stripped) == len(src) and stripped.count("\n") == src.count("\n")   # offsets and lines kept
    assert "//not-a-comment" in stripped
    go = routes_of("main.go", 'package main\nfunc main() {\n\tr := gin.Default()\n'
                              '\t// r.GET("/old", AuthRequired(), old)\n\tr.GET("/new", handler)\n}\n')
    assert set(go) == {"GET /new"}


def test_routes_module_that_is_handed_its_router_is_extracted():
    # No mention of the framework anywhere: `app` arrives as an argument.
    r = routes_of("app/routes/index.js", """
const index = (app, db) => {
    app.get("/benefits", isLoggedIn, benefitsHandler.displayBenefits);
    app.get("/allocations/:userId", isLoggedIn, allocationsHandler.displayAllocations);
    app.post("/login", sessionHandler.handleLoginRequest);
};
module.exports = index;
""")
    assert set(r) == {"GET /benefits", "GET /allocations/{userId}", "POST /login"}
    assert "isLoggedIn" in r["GET /benefits"]["depends"] and "isLoggedIn" not in r["POST /login"]["depends"]


def test_route_registrations_that_cannot_be_modelled_are_reported_not_skipped(pr):
    from tsumikai.extract_lex import extract
    unknown = extract("api.js", "module.exports = (api) => {\n  api.get('/users', (req, res) => res.json([]))\n}\n")
    assert unknown["routes"] == [] and any("`api`" in u for u in unknown["unresolved"])
    dynamic = extract("t.js", "const router = require('express').Router()\n"
                              "for (const page of pages) { router.get(`/${page}`, (req, res) => res.render(page)) }\n")
    assert dynamic["routes"] == [] and dynamic["unresolved"] == ["Express route paths built at run time"]
    client = extract("client.js", "const users = await axios.get('/api/users', config)\nhttp.post('/x', body)\n")
    assert client["js"]["funcs"] == {} and {k: v for k, v in client.items() if k != "js"} == {
        "routes": [], "unresolved": [], "path_guards": []}             # an HTTP client call is not a route
    base, head = pr
    (head / "web").mkdir()
    (head / "web/api.js").write_text("module.exports = (api) => {\n  api.get('/users', (req, res) => res.json([]))\n}\n")
    out = check(base, head)
    gap = next(g for g in out["coverage"]["gaps"] if g["where"] == "web/api.js")
    assert out["verdict"] == "amber" and "not a recognised router" in gap["reason"]


def test_a_mount_that_serves_content_is_an_endpoint():
    r = routes_of("server.ts", """
const express = require('express'); const app = express();
app.use('/ftp', serveIndexMiddleware, serveIndex('ftp', { icons: true }))
app.use('/private', requireAuth)
app.use('/private/files', express.static('files'))
app.use('/support/logs/:file', serveLogFiles())
app.use('/solve', verify.serverSideChallenges())
app.use(express.static('public'))
""")
    assert set(r) == {"ANY /ftp", "ANY /private/files", "ANY /support/logs/{file}"}
    assert "requireAuth" in r["ANY /private/files"]["depends"]      # the earlier guard on the prefix applies
    assert "requireAuth" not in r["ANY /ftp"]["depends"]


def test_removing_a_guard_only_registration_is_a_control_removed_not_a_route_removed(pr):
    # The route is served elsewhere (generated at run time); this file only registers its guard.
    src = ("const express = require('express'); const app = express();\n"
           "app.put('/api/products/:id', security.require_role())\n"
           "app.get('/api/reports', security.require_role(), reports.list())\n"
           "app.get('/api/status', status.show())\n")
    r = routes_of("server.ts", src)
    assert r["PUT /api/products/{id}"]["registers_only"] == [["security.require_role"]]
    base, head = pr
    for d in (base, head):
        (d / "web").mkdir()
    (base / "web/server.ts").write_text(src)

    def without(line):
        (head / "web/server.ts").write_text("\n".join(x for x in src.splitlines() if line not in x) + "\n")
        return check(base, head)

    out = without("/api/products/:id")                           # deleted, or commented out: the same thing
    item = next(g for g in out["gate_items"] if g["title"] == "Control removed from PUT /api/products/{id}")
    assert out["verdict"] == "amber" and item["level"] == "review" and "require_role" in item["reason"]
    assert check(base, head, reviewed_by="@appsec")["verdict"] == "green"
    # a registration with a handler of its own going away is the route going away
    assert without("/api/reports")["verdict"] == "green"
    # one call that is not a control marker may be the handler, so its removal is a route removal too
    assert without("/api/status")["verdict"] == "green"


def test_removing_a_path_guard_that_changes_no_route_in_its_file_is_a_control_removed(pr):
    # /api/items is generated at run time and /admin is a router from another file: neither is a route here.
    src = ("const express = require('express'); const app = express();\n"
           "app.use('/api/items/:id', security.require_role())\n"
           "app.use('/admin', security.require_role(), adminRouter)\n"
           "app.use('/reports', security.require_role())\n"
           "app.get('/reports/daily', reports.daily())\n"
           "app.use('/assets', compression())\n"
           "app.use('/orders', security.require_role())\n"
           "app.post('/orders', security.require_role(), orders.create())\n"
           "app.get('/orders', security.get_current_user(), orders.list())\n")
    base, head = pr
    for d in (base, head):
        (d / "web").mkdir()
    (base / "web/server.ts").write_text(src)

    def change(old, new=""):
        assert old in src
        (head / "web/server.ts").write_text(src.replace(old, new))
        out = check(base, head)
        return out["verdict"], [g["title"] for g in out["gate_items"] if g["title"].startswith("Control removed")]

    assert change("app.use('/api/items/:id', security.require_role())\n") == \
        ("amber", ["Control removed from /api/items/{id}"])
    assert change("security.require_role(), adminRouter", "adminRouter") == ("amber", ["Control removed from /admin"])
    assert check(base, head, reviewed_by="@appsec")["verdict"] == "green"
    # widened to a parent path, the guard still applies
    assert change("app.use('/api/items/:id', security", "app.use('/api/items', security") == ("green", [])
    # a route in the same file carries the guard, so its removal is judged on that route, once
    verdict, removed = change("app.use('/reports', security.require_role())\n")
    assert verdict == "amber" and removed == []
    # the routes under it keep a guard of their own, so none is held; the path guard covered every other method too
    assert change("app.use('/orders', security.require_role())\n") == ("amber", ["Control removed from /orders"])
    # the guard and the only route under it removed together: the route is gone
    assert change("app.use('/reports', security.require_role())\napp.get('/reports/daily', reports.daily())\n") \
        == ("green", [])
    # middleware that is not a control marker is not a control
    assert change("app.use('/assets', compression())\n") == ("green", [])


def test_openapi_server_base_path_is_part_of_every_operation():
    from tsumikai.extract_lex import openapi
    ops = lambda text: {f"{r['method']} {r['path']}" for r in openapi("openapi.yaml", text)["routes"]}
    paths = "paths:\n  /orders:\n    post: {operationId: createOrder}\n"
    assert ops("openapi: 3.0.0\nservers:\n  - url: /b2b/v2\n" + paths) == {"POST /b2b/v2/orders"}
    assert ops("openapi: 3.0.0\nservers:\n  - url: https://api.example.test/v1/\n" + paths) == {"POST /v1/orders"}
    assert ops("swagger: '2.0'\nbasePath: /api\n" + paths) == {"POST /api/orders"}
    assert ops("openapi: 3.0.0\nservers:\n  - url: https://api.example.test\n" + paths) == {"POST /orders"}
    # servers that disagree about the prefix leave the declared paths as they are
    assert ops("openapi: 3.0.0\nservers:\n  - url: /v1\n  - url: /v2\n" + paths) == {"POST /orders"}


def test_openapi_operation_is_linked_to_the_python_handler_it_names(tmp_path):
    (tmp_path / ".tsumikai").mkdir()
    (tmp_path / ".tsumikai/model.yaml").write_text(
        "version: 1\nservice: {name: api, owners: ['@t'], exposure: internet}\n"
        "conventions:\n  authentication: {markers: [token_validator]}\n")
    (tmp_path / "openapi.yml").write_text(
        "openapi: 3.0.0\npaths:\n  /me:\n    get: {operationId: api_views.users.me}\n"
        "  /users/_debug:\n    get: {operationId: api_views.users.debug}\n"
        "  /books:\n    get: {operationId: api_views.books.missing}\n")
    (tmp_path / "api_views").mkdir()
    (tmp_path / "api_views/__init__.py").write_text("")
    (tmp_path / "api_views/users.py").write_text(
        "from flask import request\n\ndef token_validator(h):\n    return h\n\n"
        "def me():\n    return token_validator(request.headers.get('Authorization'))\n\n"
        "def debug():\n    return {'users': []}\n")
    t = DirTree(str(tmp_path))
    r = engine.run(t, None, engine.load_config(t, None, TODAY, None), head_sha="abc1234")
    authn = {x["element_id"][6:]: x for x in r["threats"] if x["control_id"] == "CTL-AUTHN"}
    assert authn["GET /me"]["status"] == "implemented"            # the check inside the handler is seen
    assert authn["GET /users/_debug"]["status"] == "not_evidenced"
    assert authn["GET /books"]["status"] == "not_evidenced"       # names no function: still declared-only
    assert r["contract"]["correlated"] == ["route:GET /me", "route:GET /users/_debug"]
    assert r["contract"]["unimplemented"] == ["route:GET /books"]


@pytest.mark.parametrize("path,src,route,marker", [
    ("x.controller.ts", "@UseGuards(JwtAuthGuard)\n@Controller('exports')\nexport class C {\n  @Get(':id')\n  @UseGuards(TenantGuard)\n  one(@Param('id') id: string) { return 1; }\n}", "GET /exports/{id}", "TenantGuard"),
    ("A.java", '@RestController\n@RequestMapping("/api")\npublic class A {\n  @DeleteMapping("/t/{id}")\n  @PreAuthorize("hasRole(\'ADMIN\')")\n  public void del(@PathVariable Long id) { audit.record(id); }\n}', "DELETE /api/t/{id}", "PreAuthorize"),
    ("C.cs", '[Authorize]\n[Route("api/[controller]")]\npublic class ExportsController : ControllerBase {\n  [HttpGet("{id:int}")]\n  public IActionResult Get(int id) { return Ok(); }\n}', "GET /api/exports/{id}", "Authorize"),
    ("P.cs", 'app.MapPost("/exports", (Req r) => svc.Create(r)).RequireAuthorization();', "POST /exports", "RequireAuthorization"),
    ("main.go", 'func main() {\n api := r.Group("/api", AuthRequired())\n api.GET("/exports/:id", getExport)\n http.Get("https://x/y")\n}', "GET /api/exports/{id}", "AuthRequired"),
    ("routes/api.php", "<?php\nRoute::middleware(['auth:sanctum'])->prefix('exports')->group(function () {\n Route::get('/{id}', [C::class, 'show']);\n});", "GET /exports/{id}", "auth"),
    ("app/api/exports/[id]/route.ts", "export async function GET(req) { await requireSession(); }", "GET /api/exports/{id}", "requireSession"),
])
def test_routes_and_markers_in_other_stacks(path, src, route, marker):
    r = routes_of(path, src)
    assert list(r) == [route]
    assert marker in set(r[route]["decorators"]) | set(r[route]["depends"]) | set(r[route]["calls"])


def test_go_service_end_to_end_with_comment_bound_test(tmp_path):
    base, head = tmp_path / "base", tmp_path / "head"
    for d in (base, head):
        (d / ".tsumikai").mkdir(parents=True)
        (d / ".tsumikai/model.yaml").write_text(
            "service: {name: go-svc, multi_tenant: true, exposure: internet}\n"
            "assets: [{id: exports, sensitivity: restricted, tenant_scoped: true, routes: ['/api/exports*']}]\n"
            "conventions:\n  authentication: {markers: [AuthRequired]}\n  tenant_isolation: {markers: [TenantScope]}\n")
        (d / "main.go").write_text('package main\nfunc main() {\n api := r.Group("/api", AuthRequired())\n}\n')
    append(head / "main.go", 'func routes() {\n api.GET("/exports/:id", TenantScope(), getExport)\n}\n')
    r = check(base, head, junit=None)
    assert r["verdict"] == "amber" and "tsumikai: verifies CTL-TENANT-ISOLATION on GET /api/exports/{id}" in \
        item(r, "Cross-tenant access")["clears"]
    (head / "api").mkdir()
    (head / "api/exports_test.go").write_text(
        "package main\n// tsumikai: verifies CTL-TENANT-ISOLATION on GET /api/exports/{id}\n"
        "func TestExportDeniesOtherTenant(t *testing.T) {}\n")
    j = tmp_path / "go.xml"
    j.write_text('<testsuite><testcase classname="github.com/acme/go-svc/api" name="TestExportDeniesOtherTenant"/></testsuite>')
    assert check(base, head, junit=j)["verdict"] == "green"


def test_go_chi_example_records_current_cross_file_extraction_limits():
    # examples/go-chi is the regression target for issue #4. Its effective inventory is /health plus
    # /api/exports and its children; the current file-local extractor sees only the paths below.
    root = Path(__file__).parent.parent / "examples" / "go-chi"
    observed = {}
    for path in sorted(root.rglob("*.go")):
        observed.update(routes_of(str(path), path.read_text()))
    assert set(observed) == {"GET /health", "GET /", "GET /{id}"}
    assert "GET /api/exports/{id}/download" not in observed
    assert all("Authenticate" not in r["depends"] and "RequireExportRead" not in r["depends"]
               for r in observed.values())


def test_laravel_example_records_current_extraction_limits():
    # examples/laravel-api is served under /api and guards /exports/mine in the controller constructor.
    # The file-local extractor applies neither: paths carry no /api prefix and that route shows no guard.
    path = Path(__file__).parent.parent / "examples" / "laravel-api" / "routes" / "api.php"
    observed = routes_of("routes/api.php", path.read_text())
    assert set(observed) == {"GET /health", "GET /exports/public-summary", "GET /exports/mine",
                             "GET /exports/{export}", "GET /admin/exports", "DELETE /admin/exports/{export}"}
    assert not observed["GET /exports/mine"]["depends"]              # controller middleware is not seen
    assert "auth" in observed["GET /exports/{export}"]["depends"]    # route-level middleware is
    assert "auth" in observed["GET /admin/exports"]["depends"]       # and so is group middleware
    assert "can" in observed["DELETE /admin/exports/{export}"]["depends"]


def test_go_root_package_test_needs_explicit_junit_binding(tmp_path):
    root = tmp_path / "go-root-package"
    shutil.copytree(GO_ROOT, root)
    t = DirTree(str(root))
    cfg = engine.load_config(t, None, TODAY, None)
    errors, _ = validate.check(cfg)
    assert not errors, errors
    matched = engine.run(t, None, cfg, head_sha="abc1234",
                         junit_paths=[str(root / "evidence" / "junit.xml")])
    assert matched["verdict"] == "green"
    assert [(b["control"], b["target"], b["outcome"]) for b in matched["bindings"]] == [
        ("CTL-TENANT-ISOLATION", "route:GET /api/exports/{id}", "passed")]
    unmatched = engine.run(t, None, cfg, head_sha="abc1234",
                           junit_paths=[str(root / "evidence" / "unmatched-junit.xml")])
    assert unmatched["verdict"] == "amber"
    assert [b["outcome"] for b in unmatched["bindings"]] == ["not-run"]
    assert any("no JUnit result matched" in n and "example.com/exportsvc::TestExportDeniesOtherTenant" in n
               for n in unmatched["notes"])


def test_route_known_only_from_an_api_contract_needs_proof(pr):
    base, head = pr
    (head / "openapi.yaml").write_text(
        "openapi: 3.0.0\nsecurity: [{get_current_user: []}]\npaths:\n  /reports:\n    get: {operationId: listReports}\n")
    r = check(base, head)
    t = next(t for t in r["threats"] if t["rule_id"] == "TM-S-AUTHN" and t["element_id"] == "route:GET /reports")
    assert r["verdict"] == "amber" and t["status"] == "unverified"
    assert "API contract" in t["evidence"][0]["detail"]


# ------------------------------------------------ depth: across files and into helpers

def test_router_prefix_and_dependencies_from_another_file(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app/__init__.py").write_text("")
    (tmp_path / "app/main.py").write_text(
        "from fastapi import Depends, FastAPI\nfrom .auth import get_current_user\nfrom .routers import reports\n"
        "app = FastAPI()\napp.include_router(reports.router, prefix='/v1', dependencies=[Depends(get_current_user)])\n")
    (tmp_path / "app/auth.py").write_text("def get_current_user():\n    return 1\n")
    (tmp_path / "app/routers").mkdir()
    (tmp_path / "app/routers/__init__.py").write_text("")
    (tmp_path / "app/routers/reports.py").write_text(
        "from fastapi import APIRouter\nfrom ..services import load\nrouter = APIRouter(prefix='/reports')\n"
        "@router.get('/{report_id}')\ndef get_report(report_id: str):\n    return load(report_id)\n")
    (tmp_path / "app/services.py").write_text(
        "from .audit import audit_log\ndef load(report_id):\n    audit_log(report_id)\n")
    (tmp_path / "app/audit.py").write_text("def audit_log(x):\n    pass\n")
    t = DirTree(str(tmp_path))
    a = engine.analyse(t, engine.load_config(t, None, TODAY, None), None, False, None, {})
    el = a.elements["route:GET /v1/reports/{report_id}"]
    assert "get_current_user" in el.props["depends"]                      # from include_router in main.py
    assert "audit_log" in el.props["calls"] and el.props["via"]["audit_log"] == "load"   # reached through a helper


def test_change_in_a_called_function_marks_the_route_changed_and_reopens_its_gap(pr):
    base, head = pr
    for d in (base, head):
        append(d / "app/main.py", NEW_ROUTE)        # pre-existing gap: download route without tenant evidence
    assert check(base, head)["verdict"] == "green"  # untouched debt does not block
    append(head / "app/repo.py", "\n\ndef get_export(export_id, tenant_id):\n    return None  # rewritten\n")
    r = check(base, head)
    changed = {e["id"] for e in r["model_diff"] if e["change"] == "changed"}
    assert "route:GET /exports/{export_id}/download" in changed
    g = item(r, "Cross-tenant access via GET /exports/{export_id}/download")
    assert r["verdict"] == "amber" and "reopened" in g["title"]


# ------------------------------------------------ other clouds, any CI

@pytest.mark.parametrize("hcl,needle", [
    ('resource "google_compute_firewall" "ssh" {\n source_ranges = ["0.0.0.0/0"]\n allow {\n  protocol = "tcp"\n  ports = ["22"]\n }\n}', "22/SSH"),
    ('resource "google_project_iam_member" "o" {\n role = "roles/owner"\n member = "user:a@example.com"\n}', "project Owner"),
    ('resource "azurerm_network_security_rule" "rdp" {\n direction = "Inbound"\n access = "Allow"\n source_address_prefix = "*"\n destination_port_range = "3389"\n}', "3389/RDP"),
    ('resource "azurerm_mssql_firewall_rule" "all" {\n start_ip_address = "0.0.0.0"\n end_ip_address = "255.255.255.255"\n}', None),
])
def test_gcp_and_azure_exposure(pr, hcl, needle):
    base, head = pr
    append(head / "infra/main.tf", "\n" + hcl + "\n")
    r = check(base, head)
    if needle:
        assert r["verdict"] == "red" and item(r, needle)["level"] == "block"
    else:
        assert r["verdict"] == "amber" and item(r, "opens the database")  # store not classified in the model


def test_plan_addresses_inside_modules_line_up_with_source():
    from tsumikai.extract_iac import plan_resources
    plan = {"resource_changes": [
        {"address": "module.data.aws_s3_bucket.exports", "mode": "managed", "type": "aws_s3_bucket", "name": "exports",
         "change": {"actions": ["no-op"], "after": {"bucket": "x"}}},
        {"address": "module.a.aws_iam_role.r", "mode": "managed", "type": "aws_iam_role", "name": "r",
         "change": {"actions": ["create"], "after": {"name": "a"}}},
        {"address": "module.b.aws_iam_role.r", "mode": "managed", "type": "aws_iam_role", "name": "r",
         "change": {"actions": ["create"], "after": {"name": "b"}}}]}
    assert [r["address"] for r in plan_resources("p.json", json.dumps(plan))] == [
        "aws_s3_bucket.exports", "module.a.aws_iam_role.r", "module.b.aws_iam_role.r"]


@pytest.mark.parametrize("env,expected", [
    ({"GITHUB_BASE_REF": "main"}, "origin/main"),
    ({"CI_MERGE_REQUEST_DIFF_BASE_SHA": "abc"}, "abc"),
    ({"SYSTEM_PULLREQUEST_TARGETBRANCH": "refs/heads/release"}, "origin/release"),
    ({"BITBUCKET_PR_DESTINATION_BRANCH": "main"}, "origin/main"),
    ({"CHANGE_TARGET": "main"}, "origin/main"),
    ({"TSUMIKAI_BASE": "v1.2", "GITHUB_BASE_REF": "main"}, "v1.2"),
    ({}, None),
])
def test_base_is_detected_on_any_ci(env, expected):
    assert detect_base(env)[0] == expected


def test_comment_binding_forms():
    b = comment_bindings("x.spec.ts", "/* tsumikai: verifies CTL-AUTHN on GET /a junit=Suite::name */\nit('x', () => {})")[0]
    assert (b["control"], b["target"], b["junit"], b["func"]) == ("CTL-AUTHN", "route:GET /a", "Suite::name", "x")


def test_ai_hypotheses_are_limited_to_shown_elements_and_feed_the_gate(pr, tmp_path):
    pytest.importorskip("pydantic")
    from types import SimpleNamespace as NS
    from tsumikai import ai
    base, head = pr
    append(head / "app/main.py", NEW_ROUTE)
    r = check(base, head)
    seen = {}

    class FakeMessages:
        def parse(self, **kw):
            seen.update(kw)
            mk = lambda el: NS(element=el, title="Download ignores export status", stride=["Information disclosure"],  # noqa: E731
                               severity="high", scenario="s", impact="i", rationale="line 47")
            return NS(stop_reason="end_turn", parsed_output=NS(hypotheses=[
                mk("route:GET /exports/{export_id}/download"), mk("route:GET /not/shown")]))

    hyp = ai.generate(r, DirTree(str(head)), client=NS(messages=FakeMessages()))
    assert [h["element"] for h in hyp] == ["route:GET /exports/{export_id}/download"]
    prompt = seen["messages"][0]["content"]
    assert "download_export" in prompt and "Cross-tenant access" in prompt and seen["model"] == "claude-opus-5-5"
    out = tmp_path / "h.json"
    ai.write(str(out), hyp)
    assert any(t["status"] == "hypothesis" for t in check(base, head, hypotheses_path=str(out))["threats"])


# ------------------------------------------------- evidence that earns no credit

DL = '<testcase classname="tests.test_exports" name="test_download_denies_other_tenant">%s</testcase>'


def _download(pr, test=NEW_ROUTE_TEST):
    base, head = pr
    append(head / "app/main.py", NEW_ROUTE.replace("tenant_id=None", "tenant_id=tenant_scope(user)"))
    append(head / "tests/test_exports.py", test)
    return base, head


METADATA = "route:GET /exports/{export_id}"
DOWNLOAD = "route:GET /exports/{export_id}/download"
TENANT = "CTL-TENANT-ISOLATION"


def _tenant_threat(r, element):
    return next(t for t in r["threats"] if t["element_id"] == element and t["control_id"] == TENANT)


def _tenant_gate_item(r, element):
    return next((g for g in r["gate_items"]
                 if g.get("element") == element and g.get("control") == TENANT), None)


def test_metadata_evidence_cannot_satisfy_the_download_operation(pr):
    base, head = _download(pr)                 # both operations exist in the head fixture
    r = check(base, head)                      # the JUnit evidence only covers the metadata test
    assert _tenant_threat(r, METADATA)["status"] == "verified"
    assert _tenant_threat(r, DOWNLOAD)["status"] == "unverified"
    assert r["verdict"] == "amber"
    targets = {b["target"] for b in r["bindings"] if b["control"] == TENANT
               and b["test"] in ("test_get_export_denies_other_tenant", "test_download_denies_other_tenant")}
    assert targets == {METADATA, DOWNLOAD}     # each operation has its own binding identity
    g = _tenant_gate_item(r, DOWNLOAD)
    assert g["level"] == "review" and g["reason"] == "mandatory control lacks passing evidence for this revision"
    assert _tenant_gate_item(r, METADATA) is None


def test_a_download_operation_with_no_test_bound_stays_unresolved(pr):
    base, head = _download(pr, test="")        # the route exists; nobody wrote a test for it
    r = check(base, head)
    assert not [b for b in r["bindings"] if b["target"] == DOWNLOAD]
    assert _tenant_threat(r, METADATA)["status"] == "verified"   # a passing metadata test changes nothing here
    download = _tenant_threat(r, DOWNLOAD)
    assert (download["status"], r["verdict"]) == ("unverified", "amber")
    assert any("(none bound)" in e["detail"] for e in download["evidence"])
    g = _tenant_gate_item(r, DOWNLOAD)
    assert g["level"] == "review" and g["reason"] == "mandatory control lacks passing evidence for this revision"
    assert 'route="GET /exports/{export_id}/download"' in g["clears"]      # says which test to write
    assert _tenant_gate_item(r, METADATA) is None


@pytest.mark.parametrize("case,status,verdict", [
    ("", "verified", "green"),
    ("<failure/>", "failed", "red"),
    ("<skipped/>", "unverified", "amber"),
])
def test_download_evidence_is_evaluated_only_for_the_download_operation(pr, tmp_path, case, status, verdict):
    base, head = _download(pr)
    r = check(base, head, junit=junit_with(tmp_path, DL % case))
    assert _tenant_threat(r, METADATA)["status"] == "verified"   # metadata keeps its own passing evidence
    download = _tenant_threat(r, DOWNLOAD)
    assert (download["status"], download["severity"], r["verdict"]) == (status, "critical", verdict)
    g = _tenant_gate_item(r, DOWNLOAD)
    if verdict == "green":
        assert g is None
    elif verdict == "red":
        assert g["level"] == "block" and g["reason"] == "the verification test for this control failed on this revision"
    else:
        assert g["level"] == "review" and g["reason"] == "mandatory control lacks passing evidence for this revision"
    assert _tenant_gate_item(r, METADATA) is None


def test_fixture_error_is_unverified_not_a_failed_control(pr, tmp_path):
    base, head = _download(pr)
    r = check(base, head, junit=junit_with(tmp_path, DL % "<error/>"))
    assert r["verdict"] == "amber" and any("errored before" in n for n in r["notes"])
    assert check(base, head, junit=junit_with(tmp_path, DL % "<failure/>"))["verdict"] == "red"
    assert check(base, head, junit=junit_with(tmp_path, DL % ""))["verdict"] == "green"


def test_a_test_that_cannot_fail_earns_no_credit(pr, tmp_path):
    empty = NEW_ROUTE_TEST.replace('    assert client.get("/exports/x/download").status_code == 404', "    ...")
    base, head = _download(pr, empty)
    r = check(base, head, junit=junit_with(tmp_path, DL % ""))
    assert r["verdict"] == "amber" and any("no assertion" in n for n in r["notes"])


def test_expected_failure_marker_earns_no_credit(pr, tmp_path):
    marked = NEW_ROUTE_TEST.replace("@pytest.mark.tsumikai", "@pytest.mark.xfail\n@pytest.mark.tsumikai")
    base, head = _download(pr, marked)
    r = check(base, head, junit=junit_with(tmp_path, DL % ""))
    assert r["verdict"] == "amber" and any("xfail" in n for n in r["notes"])


def test_unreadable_junit_is_missing_evidence_not_a_crash(pr, tmp_path):
    base, head = _download(pr)
    bad = tmp_path / "bad.xml"
    bad.write_text("<testsuites><testsuite>")
    r = check(base, head, junit=bad)
    assert r["verdict"] == "amber" and any("could not be read" in n for n in r["notes"])


# ----------------------------------------- convention breach vs a proven failure

def _strict(pr, gate=""):
    base, head = pr
    for d in (base, head):
        m = d / ".tsumikai/model.yaml"
        m.write_text(m.read_text().replace("authentication:   {markers: [get_current_user, require_role]}",
                                           "authentication:   {markers: [get_current_user, require_role], strict: true}"))
        if gate:
            pol = d / ".tsumikai/policy.yaml"
            pol.write_text(pol.read_text().replace("convention_breach: block", gate))
    append(head / "app/main.py", '\n\n@app.get("/reports")\ndef reports():\n    return []\n')
    return base, head


def test_convention_breach_is_reported_as_a_breach_and_policy_can_hold_instead_of_block(pr):
    base, head = _strict(pr, "convention_breach: review")
    g = item(check(base, head), "Unauthenticated access to GET /reports")
    assert g["level"] == "review" and "convention breach, not proof" in g["reason"]


def test_a_passing_test_verifies_the_control_even_when_the_strict_marker_is_absent(pr, tmp_path):
    base, head = _strict(pr)
    append(head / "tests/test_exports.py", '\n\n@pytest.mark.tsumikai(control="CTL-AUTHN", route="GET /reports")\n'
           'def test_reports_rejects_anonymous(client):\n    assert client.get("/reports").status_code == 401\n')
    j = junit_with(tmp_path, '<testcase classname="tests.test_exports" name="test_reports_rejects_anonymous"/>')
    r = check(base, head, junit=j)
    assert not [g for g in r["gate_items"] if "Unauthenticated" in g["title"]]


# ------------------------------------------------------ debt, assumptions, mounts

def test_existing_debt_can_be_required_to_be_in_the_reviewed_baseline(pr):
    base, head = pr
    for d in (base, head):
        append(d / "app/main.py", NEW_ROUTE)                       # the gap exists on both sides
        pol = d / ".tsumikai/policy.yaml"
        pol.write_text(pol.read_text().replace("existing_debt: advisory", "existing_debt: baseline-only"))
    append(head / "README.md", "docs\n")
    r = check(base, head)
    assert r["verdict"] == "amber" and "not in the reviewed baseline" in r["gate_items"][0]["reason"]
    assert main(["baseline", "--repo", str(base), "--today", "2026-12-11"]) == 0
    assert check(base, head)["verdict"] == "green"                 # recorded on base: tracked debt


def test_expired_assumption_stops_counting_as_evidence(pr):
    base, head = pr
    for d in (base, head):
        m = d / ".tsumikai/model.yaml"
        m.write_text(m.read_text()
                     .replace('scope: ["GET /health"]', 'scope: ["GET /health", "GET /ping"]')
                     .replace("review_by: 2027-06-30", "review_by: 2026-06-30")
                     .replace('    - route: "GET /health"',
                              '    - {route: "GET /ping", approved_by: "@acme/appsec", reason: probe}\n'
                              '    - route: "GET /health"'))
        pol = d / ".tsumikai/policy.yaml"
        pol.write_text(pol.read_text().replace("review_at: high", "review_at: low"))
    append(head / "app/main.py", '\n\n@app.get("/ping")\ndef ping():\n    return "ok"\n')
    r = check(base, head)
    assert r["verdict"] == "amber"
    assert any("gateway-rate-limit-health" in n and "no longer counts" in n for n in r["notes"])
    assert check(base, head, today=dt.date(2026, 6, 1))["verdict"] == "green"   # before the review date it counted


def test_router_mounted_twice_yields_both_effective_routes(tmp_path):
    (tmp_path / "api.py").write_text(
        "from fastapi import APIRouter\nrouter = APIRouter()\n\n@router.get('/items')\ndef items():\n    return []\n")
    (tmp_path / "main.py").write_text(
        "from fastapi import FastAPI\nfrom api import router\napp = FastAPI()\n"
        "app.include_router(router, prefix='/v1')\napp.include_router(router, prefix='/internal')\n")
    t = DirTree(str(tmp_path))
    r = engine.run(t, None, engine.load_config(t, None, TODAY, None))
    assert {"route:GET /v1/items", "route:GET /internal/items"} <= {m["id"] for m in r["model_diff"]}


# ------------------------------------------------------------------- invariants

INVARIANT = """
invariants:
  - id: INV-TENANT-001
    statement: An export belongs to exactly one tenant through creation, processing and download.
    applies_to: ["/exports*", "app/worker.py"]
    required_controls: [CTL-TENANT-ISOLATION]
    severity: critical
    owner: "@acme/exports-team"
"""
INV_TEST = '''

@pytest.mark.tsumikai(control="CTL-TENANT-ISOLATION", element="invariant:INV-TENANT-001")
def test_export_keeps_its_tenant_end_to_end(client, worker):
    assert worker.run_once().tenant_id == "a"
'''
INV_CASE = '<testcase classname="tests.test_exports" name="test_export_keeps_its_tenant_end_to_end"/>'


def _invariant(pr, with_test=True):
    base, head = pr
    for d in (base, head):
        append(d / ".tsumikai/model.yaml", INVARIANT)
        (d / "app/worker.py").write_text("def run_once():\n    return None\n")
        if with_test:
            append(d / "tests/test_exports.py", INV_TEST)
    return base, head


def test_invariant_change_in_an_unrouted_component_needs_its_end_to_end_test(pr, tmp_path):
    base, head = _invariant(pr)
    (head / "app/worker.py").write_text("def run_once():\n    return 'changed'\n")   # no route touched
    r = check(base, head)                                                  # the sample JUnit has no such test
    g = item(r, "Invariant INV-TENANT-001")
    assert r["verdict"] == "amber" and "invariant:INV-TENANT-001" in g["clears"]
    assert check(base, head, junit=junit_with(tmp_path, INV_CASE))["verdict"] == "green"
    failing = junit_with(tmp_path, INV_CASE.replace("/>", "><failure/></testcase>"))
    assert check(base, head, junit=failing)["verdict"] == "red"


def test_unverified_invariant_is_debt_until_its_flow_changes(pr):
    base, head = _invariant(pr, with_test=False)
    append(head / "README.md", "docs\n")
    assert check(base, head)["verdict"] == "green"                         # untouched: existing debt
    (head / "app/worker.py").write_text("def run_once():\n    return 'changed'\n")
    assert check(base, head)["verdict"] == "amber"                         # the flow changed: reopened


# ---------------------------------------- execution, decision and enforcement

def _git_repo(tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(EXAMPLE, repo)
    run = lambda *a: subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True)  # noqa: E731
    run("init", "-q", "-b", "main")
    run("config", "user.email", "t@example.com")
    run("config", "user.name", "t")
    run("add", "-A")
    run("commit", "-q", "-m", "base")
    return repo, run


def test_advisory_reports_the_real_verdict_but_does_not_enforce(pr, tmp_path):
    base, head = pr
    _make_public(head)
    out = tmp_path / "d.json"
    args = ["check", "--repo", str(head), "--base-dir", str(base), "--junit", str(JUNIT), "--json", str(out)]
    assert main(args) == 1
    assert main(args + ["--advisory"]) == 0
    d = json.loads(out.read_text())
    assert (d["verdict"], d["execution"], d["enforcement"], d["exit_code"]) == ("red", "complete", "advisory", 0)


def test_unresolvable_base_is_an_error_not_a_colour_even_in_advisory(tmp_path, monkeypatch):
    repo, _ = _git_repo(tmp_path)
    out, gh = tmp_path / "d.json", tmp_path / "gh.txt"
    monkeypatch.setenv("GITHUB_OUTPUT", str(gh))
    assert main(["check", "--repo", str(repo), "--base", "origin/nope", "--json", str(out), "--advisory"]) == 3
    d = json.loads(out.read_text())
    assert d["execution"] == "error" and d["verdict"] is None and "could not be resolved" in d["error"]
    assert "execution=error" in gh.read_text() and "verdict=error" in gh.read_text()


@pytest.mark.parametrize("file,old,new,needle", [
    ("policy.yaml", "gate:", "gate: [", "not valid YAML"),
    ("policy.yaml", "block_at: high", "block_at: hgih", "is not one of"),
    ("policy.yaml", "review_at: high", "reveiw_at: high", "unknown gate setting"),
    ("model.yaml", "assumptions:", "asumptions:", "unknown top-level key"),
])
def test_untrustworthy_gate_inputs_give_no_verdict(pr, file, old, new, needle, capsys):
    base, head = pr
    p = base / ".tsumikai" / file
    p.write_text(p.read_text().replace(old, new, 1))
    assert main(["check", "--repo", str(head), "--base-dir", str(base), "--junit", str(JUNIT)]) == 3
    assert needle in capsys.readouterr().err


def test_missing_scanner_input_and_usage_errors_are_errors(pr):
    base, head = pr
    assert main(["check", "--repo", str(head), "--base-dir", str(base), "--findings", "/nonexistent.sarif"]) == 3
    with pytest.raises(SystemExit) as e:
        main(["check", "--no-such-flag"])
    assert e.value.code == 3                                    # argparse's default 2 would read as amber


# --------------------------------------------------------- developer commands

def test_validate_reports_file_and_field(pr, capsys):
    _, head = pr
    assert main(["validate", "--repo", str(head), "--today", "2026-12-11"]) == 0
    (head / ".tsumikai/exceptions.yaml").write_text("exceptions:\n  - fingerprint: nope\n    expires: someday\n")
    m = head / ".tsumikai/model.yaml"
    m.write_text(m.read_text().replace("control: CTL-RATE-LIMIT", "control: CTL-RATELIMIT"))
    assert main(["validate", "--repo", str(head), "--today", "2026-12-11"]) == 1
    out = capsys.readouterr().out
    assert "assumptions[0].control" in out and "exceptions[0].fingerprint" in out


def test_explain_coverage_and_controls(pr, capsys):
    base, head = pr
    append(head / "app/main.py", NEW_ROUTE)
    fp = item(check(base, head), "Cross-tenant")["fingerprint"]
    scope = ["--repo", str(head), "--base-dir", str(base), "--junit", str(JUNIT)]
    assert main(["explain", fp[:9]] + scope) == 0
    out = capsys.readouterr().out
    assert "Clears when" in out and "Until it is fixed" in out and "CWE-639" in out
    assert main(["explain", "TSM-000000000000"] + scope) == 1
    capsys.readouterr()
    assert main(["coverage"] + scope) == 0
    out = capsys.readouterr().out
    assert "route:GET /exports/{export_id}/download" in out and "Bound tests: 3" in out
    assert main(["controls"]) == 0 and main(["controls", "ctl-authz"]) == 0
    assert "CWE-862" in capsys.readouterr().out


def test_a_confirmed_failure_and_a_missing_obligation_are_both_reported_under_red(pr, tmp_path):
    base, head = pr
    append(head / "app/main.py", NEW_ROUTE)                                  # tenant isolation: no evidence
    junit = tmp_path / "junit.xml"
    junit.write_text(JUNIT.read_text().replace(
        'name="test_delete_tenant_denies_unprivileged_user" time="0.01"/>',
        'name="test_delete_tenant_denies_unprivileged_user"><failure>assert 200 == 403</failure></testcase>'))
    r = check(base, head, junit=junit)
    levels = [g["level"] for g in r["gate_items"]]
    assert r["verdict"] == "red" and levels[0] == "block" and "review" in levels   # the failure comes first


# ------------------------------------------- parsed is not the same as understood

DJANGO_URLS = "from django.urls import path\nfrom . import views\n\nurlpatterns = [path('exports/<int:pk>/', views.export)]\n"
DJANGO_VIEW = "from django.http import JsonResponse\n\ndef export(request, pk):\n    return JsonResponse({})\n"


def test_django_files_are_a_visible_gap_not_a_silent_pass(pr, capsys):
    base, head = pr
    (head / "billing").mkdir()
    (head / "billing/urls.py").write_text(DJANGO_URLS)
    (head / "billing/views.py").write_text(DJANGO_VIEW)
    r = check(base, head)
    gaps = {g["where"]: g["reason"] for g in r["coverage"]["gaps"]}
    assert r["verdict"] == "amber" and set(gaps) == {"billing/urls.py", "billing/views.py"}
    assert "Django" in gaps["billing/views.py"] and "read without error" in gaps["billing/views.py"]
    cap = next(c for c in r["capabilities"] if c["component"] == "Django")
    assert cap["state"] == "unsupported"
    assert check(base, head, reviewed_by="@acme/appsec")["verdict"] == "green"      # a person looked
    # the framework stays visible on every later run, even when the change does not touch it
    shutil.copytree(head / "billing", base / "billing")
    append(head / "README.md", "docs\n")
    r = check(base, head)
    assert r["verdict"] == "green" and any(c["state"] == "unsupported" for c in r["capabilities"])
    assert "UNSUPPORTED" in report.markdown(r) and "not analysed: Django" in report.console(r)



# Django URL configurations (issue 8): parsing a URLconf is not the same as knowing its routes.

def _django(pr, files: dict, **kw):
    base, head = pr
    for name, text in files.items():
        (head / name).parent.mkdir(parents=True, exist_ok=True)
        (head / name).write_text(text)
    r = check(base, head, **kw)
    return r, {g["where"]: g for g in r["coverage"]["gaps"]}


def test_a_basic_django_url_configuration_is_named_as_one(pr):
    r, gaps = _django(pr, {"billing/urls.py": DJANGO_URLS})
    g = gaps["billing/urls.py"]
    assert r["verdict"] == "amber" and g["framework"] == "Django" and g["construct"] == "url-configuration"
    assert "URL configuration detected (path())" in g["reason"] and "route extraction is incomplete" in g["reason"]
    assert "API inventory" in g["clears"] and "--reviewed-by" in g["clears"] and "extend framework support" in g["clears"]
    item = next(i for i in r["gate_items"] if "billing/urls.py" in i["title"])
    assert item["level"] == "review" and item["title"] == "Unsupported framework coverage: Django in billing/urls.py"
    md = report.markdown(r)
    assert "Unsupported framework coverage: Django in billing/urls.py" in md and "Supply an API inventory" in md
    assert "Unsupported framework coverage: Django in billing/urls.py" in report.console(r)
    cap = next(c for c in r["capabilities"] if c["component"] == "Django")
    assert cap["state"] == "unsupported" and "URL configuration: billing/urls.py" in cap["reason"]


def test_django_include_and_re_path_are_reported(pr):
    _, gaps = _django(pr, {
        "proj/urls.py": "from django.urls import include, path\n\n"
                        "urlpatterns = [path('billing/', include('billing.urls'))]\n",
        "legacy/urls.py": "from django.urls import re_path\nfrom . import views\n\n"
                          "urlpatterns = [re_path(r'^exports/(?P<pk>\\d+)/$', views.export)]\n",
        "old/urls.py": "import django.conf.urls as u\nfrom . import views\n\n"
                       "urlpatterns = [u.url(r'^x/$', views.x)]\n"})
    assert "(include(), path())" in gaps["proj/urls.py"]["reason"]
    assert "(re_path())" in gaps["legacy/urls.py"]["reason"]
    assert "(url())" in gaps["old/urls.py"]["reason"]


def test_a_nested_url_configuration_is_found_through_include(pr):
    """The included file imports nothing from Django, so before this it parsed and passed in silence."""
    nested = "from .routes import api_patterns\n\nurlpatterns = list(api_patterns)\n"
    r, gaps = _django(pr, {"billing/urls.py": nested})
    assert r["verdict"] == "green" and not gaps                       # alone, nothing says it is Django
    r, gaps = _django(pr, {
        "billing/urls.py": nested,
        "proj/urls.py": "from django.urls import include, path\nfrom billing import urls as billing_urls\n\n"
                        "urlpatterns = [path('billing/', include('billing.urls')),\n"
                        "               path('b2/', include((billing_urls, 'billing')))]\n"})
    g = gaps["billing/urls.py"]
    assert r["verdict"] == "amber" and g["framework"] == "Django"
    assert "included by proj/urls.py" in g["reason"] and "(urlpatterns" in g["reason"]
    # ROOT_URLCONF establishes the root the same way
    base, head = pr
    (head / "proj/urls.py").unlink()
    (head / "proj/settings.py").write_text("ROOT_URLCONF = 'billing.urls'\n")
    r = check(base, head)
    assert "billing/urls.py" in {g["where"] for g in r["coverage"]["gaps"]}


def test_django_rest_framework_router_registration_is_reported(pr):
    _, gaps = _django(pr, {
        "api/urls.py": "from rest_framework.routers import DefaultRouter\nfrom . import views\n\n"
                       "router = DefaultRouter()\nrouter.register(r'exports', views.ExportViewSet)\n"
                       "urlpatterns = router.urls\n",
        "api/nested.py": "from rest_framework_nested import routers\nfrom . import views\n\n"
                         "class Mine(routers.NestedSimpleRouter):\n    pass\n\n"
                         "r = Mine()\nr.register('items', views.ItemViewSet)\n"})
    g = gaps["api/urls.py"]
    assert g["framework"] == "Django REST Framework"
    assert "Django REST Framework router registration" in g["reason"]
    assert "Django REST Framework router registration" in gaps["api/nested.py"]["reason"]   # no urlpatterns needed


def test_an_unrelated_urlpatterns_variable_is_not_django(pr):
    r, gaps = _django(pr, {
        "tools/urls.py": "import re\n\nurlpatterns = [re.compile(r'https?://\\S+')]\n\n"
                         "def path(x):\n    return x\n\ndef include(x):\n    return x\n\n"
                         "class Registry:\n    def register(self, *a):\n        pass\n\n"
                         "router = Registry()\nrouter.register('a', 1)\nlinks = [path('a'), include('b')]\n"})
    assert r["verdict"] == "green" and not gaps
    assert not any("Django" in c["component"] for c in r["capabilities"])
    assert "Django" not in report.markdown(r)


def test_changed_django_routes_follow_the_coverage_policy(pr):
    base, head = pr
    for d in (base, head):
        (d / "billing").mkdir()
        (d / "billing/urls.py").write_text(DJANGO_URLS)
    changed = DJANGO_URLS.replace("]\n", ", path('exports/<int:pk>/delete/', views.delete)]\n")
    (head / "billing/urls.py").write_text(changed)
    r = check(base, head)                                            # no API inventory supplied
    assert r["verdict"] == "amber" and [g["where"] for g in r["coverage"]["gaps"]] == ["billing/urls.py"]
    for d in (base, head):
        pol = d / ".tsumikai/policy.yaml"
        pol.write_text(pol.read_text().replace("coverage_gaps: review", "coverage_gaps: advisory"))
    r = check(base, head)
    assert r["verdict"] == "green" and [g["where"] for g in r["coverage"]["gaps"]] == ["billing/urls.py"]
    assert "billing/urls.py" in report.markdown(r)                   # advisory still shows the gap


def test_fastapi_and_flask_extraction_is_unchanged_by_django_detection(pr):
    r, gaps = _django(pr, {
        "web/app.py": "from flask import Flask\n\napp = Flask(__name__)\nurlpatterns = []\n\n"
                      "@app.route('/ping')\ndef ping():\n    return 'ok'\n"})
    assert not gaps and "route:GET /ping" in {m["id"] for m in r["model_diff"]}
    assert {c["component"]: c["state"] for c in r["capabilities"]}["fastapi routes"] == "supported"


def test_unsupported_frameworks_in_pattern_languages_are_flagged(tmp_path):
    (tmp_path / "server.ts").write_text("import { ApolloServer } from '@apollo/server';\nnew ApolloServer({});\n")
    (tmp_path / "svc.go").write_text('package main\nimport "google.golang.org/grpc"\nfunc main() { grpc.NewServer() }\n')
    (tmp_path / "ok.go").write_text('package main\nimport "fmt"\nfunc main() { fmt.Println() }\n')
    t = DirTree(str(tmp_path))
    r = engine.run(t, None, engine.load_config(t, None, TODAY, None))
    assert {g["where"] for g in r["coverage"]["gaps"]} == {"server.ts", "svc.go"}
    assert {c["component"] for c in r["capabilities"] if c["state"] == "unsupported"} == {"GraphQL", "gRPC"}


def test_openapi_is_reconciled_with_code_not_trusted(pr):
    base, head = pr
    spec = ("openapi: 3.0.0\npaths:\n  /exports:\n    post: {operationId: create}\n"
            "  /reports:\n    get: {operationId: reports}\n")
    for d in (base, head):
        (d / "openapi.yaml").write_text(spec)
    append(head / "app/main.py", NEW_ROUTE)                                  # in code, not in the contract
    r = check(base, head)
    c = r["contract"]
    assert c["correlated"] == ["route:POST /exports"] and c["unimplemented"] == ["route:GET /reports"]
    assert "route:GET /exports/{export_id}/download" in c["undocumented"]
    assert any("not declared in the OpenAPI contract" in n and "/download" in n for n in r["notes"])
    assert next(x for x in r["capabilities"] if x["component"] == "OpenAPI contract")["state"] == "inventory_only"


# ------------------------------------------------------------ security impact

def test_impact_separates_direct_edits_from_routes_reached_through_changed_code(pr, capsys):
    base, head = pr
    repo_py = head / "app/repo.py"                                       # no route file is edited for this
    repo_py.write_text(repo_py.read_text().replace(
        "def get_export(export_id, tenant_id):\n    ...", "def get_export(export_id, tenant_id):\n    return None"))
    append(head / "app/main.py", NEW_ROUTE)
    r = check(base, head)
    i = r["impact"]
    assert i["routes_added"] == ["GET /exports/{export_id}/download"]
    assert i["routes_changed_directly"] == []
    hit = {x["route"]: x["via"] for x in i["routes_affected_indirectly"]}
    assert "get_export" in hit["GET /exports/{export_id}"]
    assert i["controls_outstanding"] >= 1 and i["controls_verified"] >= 1
    assert "Security impact of this change" in report.markdown(r)
    scope = ["--repo", str(head), "--base-dir", str(base), "--junit", str(JUNIT)]
    assert main(["impact"] + scope) == 0
    assert "via get_export" in capsys.readouterr().out


def test_many_findings_with_one_root_cause_are_one_line(pr):
    base, head = pr
    extra = "".join(f'\n\n@app.get("/exports/{{export_id}}/part{n}")\ndef part{n}(export_id: str, '
                    f'user=Depends(get_current_user)):\n    return repo.get_export(export_id, tenant_id=None)\n'
                    for n in range(4))
    append(head / "app/main.py", extra)
    r = check(base, head)
    assert len([g for g in r["gate_items"] if g["control"] == "CTL-TENANT-ISOLATION"]) == 4     # all kept, with IDs
    assert "CTL-TENANT-ISOLATION on 4 elements" in report.console(r)
    assert "**CTL-TENANT-ISOLATION on 4 elements**" in report.markdown(r)


def test_doctor_and_untracked_files(tmp_path, capsys):
    repo, run = _git_repo(tmp_path)
    assert main(["doctor", "--repo", str(repo)]) == 0
    out = capsys.readouterr().out
    assert "fastapi routes: supported" in out and "3 of 3 required control tests are bound" in out
    (repo / "billing.py").write_text(DJANGO_VIEW)                    # not staged
    (repo / "notes.txt").write_text("scratch\n")                     # a type tsumikai does not read: not counted
    assert main(["check", "--repo", str(repo), "--full", "--junit", str(JUNIT)]) == 0
    assert "not evaluated: 1 untracked file(s) (billing.py)" in capsys.readouterr().out        # console says so too
    assert main(["check", "--repo", str(repo), "--full", "--junit", str(JUNIT), "--format", "markdown"]) == 0
    assert "1 untracked file(s) were not evaluated (billing.py)" in capsys.readouterr().out
    assert main(["check", "--repo", str(repo), "--full", "--junit", str(JUNIT), "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["untracked"] == ["billing.py"]
    run("add", "-A")
    assert main(["doctor", "--repo", str(repo)]) == 1
    assert "Django: UNSUPPORTED" in capsys.readouterr().out


# --------------------------------------------------------- control composition

COMPOSED = """
controls:
  CTL-STREAM-DELIVERY:
    name: Stream the export through the service
    enforce: The service reads the object with its own credentials and streams it to the verified caller.
    acceptance: ["The storage location is never sent to the client."]
    stride: [Information disclosure]
  CTL-SCOPED-LINK:
    name: Deliver through a short-lived link scoped to one object
    enforce: The link names one object, expires within minutes and is issued only after the ownership check.
    acceptance: ["A link for tenant A's export cannot fetch tenant B's.", "An expired link is refused."]
invariants:
  - id: INV-DELIVERY
    statement: An export file reaches only members of the tenant that owns it.
    applies_to: ["/exports*", "app/worker.py"]
    severity: critical
    required_controls:
      all_of:
        - CTL-TENANT-ISOLATION
        - any_of: [CTL-STREAM-DELIVERY, CTL-SCOPED-LINK]
"""


def _composed(pr, tmp_path, *bound, model=COMPOSED):
    """bound: (control, outcome) pairs, each a test bound to the invariant with that JUnit outcome."""
    base, head = pr
    cases = ""
    for d in (base, head):
        append(d / ".tsumikai/model.yaml", model)
        (d / "app/worker.py").write_text("def run_once():\n    return None\n")
    for control, outcome in bound:
        name = "test_inv_" + control.lower().replace("-", "_")
        for d in (base, head):
            append(d / "tests/test_exports.py", f'\n\n@pytest.mark.tsumikai(control="{control}", '
                   f'element="invariant:INV-DELIVERY")\ndef {name}(client):\n    assert client\n')
        body = {"passed": "/>", "failed": "><failure/></testcase>", "skipped": "><skipped/></testcase>"}[outcome]
        cases += f'<testcase classname="tests.test_exports" name="{name}"{body}'
    (head / "app/worker.py").write_text("def run_once():\n    return 'changed'\n")       # the flow changed
    r = check(base, head, junit=junit_with(tmp_path, cases) if cases else JUNIT)
    return r, {t["rule_id"]: t for t in r["threats"] if t["element_id"] == "invariant:INV-DELIVERY"}


GROUP = "TM-INVARIANT/any_of(CTL-SCOPED-LINK,CTL-STREAM-DELIVERY)"


def test_one_alternative_with_its_own_passing_test_meets_an_any_of(pr, tmp_path):
    r, t = _composed(pr, tmp_path, ("CTL-TENANT-ISOLATION", "passed"), ("CTL-SCOPED-LINK", "passed"))
    assert r["verdict"] == "green" and set(t) == {"TM-INVARIANT/CTL-TENANT-ISOLATION", GROUP}
    assert t[GROUP]["status"] == "verified" and t[GROUP]["requires"] == "any one of CTL-STREAM-DELIVERY, CTL-SCOPED-LINK"
    assert any("proven for CTL-SCOPED-LINK" in e["detail"] for e in t[GROUP]["evidence"])


def test_a_met_alternative_never_hides_a_missing_member_of_the_all_of(pr, tmp_path):
    r, t = _composed(pr, tmp_path, ("CTL-STREAM-DELIVERY", "passed"))
    assert r["verdict"] == "amber" and t[GROUP]["status"] == "verified"
    assert t["TM-INVARIANT/CTL-TENANT-ISOLATION"]["disposition"] == "review"
    assert [g["control"] for g in r["gate_items"]] == ["CTL-TENANT-ISOLATION"]


def test_an_any_of_with_no_proven_alternative_is_amber_and_lists_them(pr, tmp_path):
    r, t = _composed(pr, tmp_path, ("CTL-TENANT-ISOLATION", "passed"), ("CTL-SCOPED-LINK", "skipped"))
    g = t[GROUP]
    assert r["verdict"] == "amber" and g["status"] == "not_evidenced" and g["disposition"] == "review"
    assert g["control_id"] == "CTL-SCOPED-LINK"                       # the alternative the team has started on
    assert [a["control"] for a in g["remediation"]["alternatives"]] == ["CTL-STREAM-DELIVERY", "CTL-SCOPED-LINK"]
    assert "any one of CTL-STREAM-DELIVERY, CTL-SCOPED-LINK" in g["remediation"]["clears"]
    assert "**Requirement.** any one of" in report.markdown(r) and "Requirement: any one of" in report.explain(g, r)


def test_a_failing_alternative_is_not_outvoted_by_a_passing_one(pr, tmp_path):
    r, t = _composed(pr, tmp_path, ("CTL-TENANT-ISOLATION", "passed"), ("CTL-STREAM-DELIVERY", "passed"),
                     ("CTL-SCOPED-LINK", "failed"))
    assert r["verdict"] == "red" and t[GROUP]["status"] == "failed" and t[GROUP]["control_id"] == "CTL-SCOPED-LINK"
    assert any("not outvoted" in e["detail"] for e in t[GROUP]["evidence"])


def test_nested_groups_and_the_list_form_keep_their_meaning(pr, tmp_path):
    nested = COMPOSED.replace("        - any_of: [CTL-STREAM-DELIVERY, CTL-SCOPED-LINK]",
                              "        - any_of:\n            - CTL-STREAM-DELIVERY\n"
                              "            - all_of: [CTL-SCOPED-LINK, CTL-AUDIT]")
    rule = "TM-INVARIANT/any_of(CTL-STREAM-DELIVERY,all_of(CTL-AUDIT,CTL-SCOPED-LINK))"
    r, t = _composed(pr, tmp_path, ("CTL-TENANT-ISOLATION", "passed"), ("CTL-SCOPED-LINK", "passed"), model=nested)
    assert t[rule]["status"] == "not_evidenced"                       # the inner all_of is half met
    assert t[rule]["requires"] == "any one of CTL-STREAM-DELIVERY, (all of CTL-SCOPED-LINK, CTL-AUDIT)"
    assert compose.obligations(compose.parse(["CTL-A", {"all_of": ["CTL-B", {"any_of": ["CTL-C", "CTL-D"]}]}])) == [
        ("ctl", "CTL-A"), ("ctl", "CTL-B"), ("any_of", [("ctl", "CTL-C"), ("ctl", "CTL-D")])]
    # the original list form is an all_of with the same threat IDs as before composition existed
    assert fingerprint("exports-api", "invariant:INV-TENANT-001", "TM-INVARIANT/CTL-TENANT-ISOLATION") in {
        t["fingerprint"] for t in check(*_invariant(pr))["threats"]}


@pytest.mark.parametrize("bad, message", [
    ("required_controls: {any_of: []}", "any_of needs a non-empty list"),
    ("required_controls: {one_of: [CTL-AUTHN]}", "exactly one key, all_of or any_of"),
    ("required_controls: {all_of: [CTL-AUTHN], any_of: [CTL-AUDIT]}", "exactly one key"),
    ("required_controls: {any_of: [CTL-AUTHN, CTL-NOPE]}", "`CTL-NOPE` is not a control"),
])
def test_malformed_compositions_are_input_errors(tmp_path, bad, message):
    (tmp_path / ".tsumikai").mkdir()
    (tmp_path / ".tsumikai/model.yaml").write_text(
        "service: {name: s}\ninvariants:\n  - id: I\n    statement: s\n    applies_to: ['/x']\n    " + bad + "\n")
    t = DirTree(str(tmp_path))
    errors, _ = validate.check(engine.load_config(t, None, TODAY, None))
    assert any(message in m for _, _, m in errors), errors


def test_model_defined_controls_are_validated_and_listed(tmp_path, capsys):
    (tmp_path / ".tsumikai").mkdir()
    model = tmp_path / ".tsumikai/model.yaml"
    model.write_text("service: {name: s}\ncontrols:\n  CTL-AUTHN: {name: mine, enforce: x}\n"
                     "  ctl-lower: {name: n, enforce: e, acceptance: [a]}\n  CTL-NEW: {name: n, colour: red}\n")
    t = DirTree(str(tmp_path))
    errors = [f"{f}: {m}" for _, f, m in validate.check(engine.load_config(t, None, TODAY, None))[0]]
    assert any("controls.CTL-AUTHN: is a built-in control" in e for e in errors)
    assert any("controls.ctl-lower: a control ID is CTL-" in e for e in errors)
    assert any("controls.CTL-NEW.colour: unknown key" in e for e in errors)
    assert any("controls.CTL-NEW.enforce: missing" in e for e in errors)
    model.write_text("service: {name: s}\n" + COMPOSED)
    assert validate.check(engine.load_config(DirTree(str(tmp_path)), None, TODAY, None)) == ([], [])
    assert main(["controls", "--repo", str(tmp_path)]) == 0
    assert "CTL-SCOPED-LINK" in capsys.readouterr().out
    assert main(["controls", "CTL-SCOPED-LINK", "--repo", str(tmp_path)]) == 0
    assert "Defined in .tsumikai/model.yaml" in capsys.readouterr().out


# ------------------------------------------------ cross-component architecture

NO_ARCH_MODEL = """version: 1
service: {name: exports-api, owners: ["@acme/exports-team"], exposure: internet, multi_tenant: true}
assets:
  - {id: tenant-exports, sensitivity: restricted, tenant_scoped: true, routes: ["/exports*"]}
routes:
  privileged: ["/admin/*"]
conventions:
  authentication: {markers: [get_current_user, require_role]}
  authorization: {markers: [require_role]}
  tenant_isolation: {markers: [tenant_scope]}
  audit_logging: {markers: [audit_log]}
  rate_limiting: {markers: [limiter.limit]}
  input_validation: {markers: [validate_body]}
scope: {ignore: ["evidence/**"]}
"""

ARCH_DECLARATIONS = """components:
  - {id: exports-api, type: service, paths: ["app/main.py"]}
  - {id: admin-api, type: service, paths: ["app/admin.py"]}
  - {id: shared-auth, type: service, paths: ["app/auth.py"]}
  - {id: export-worker, type: worker, paths: ["app/worker.py"]}
  - {id: export-queue, type: queue}
  - {id: export-storage, type: data_store, paths: ["app/repo.py"]}
flows:
  - {id: export-request, source: exports-api, destination: export-queue, data: [tenant_identifier, export_identifier]}
  - {id: export-processing, source: export-queue, destination: export-worker}
  - {id: export-persistence, source: export-worker, destination: export-storage}
  - {id: auth-to-exports, source: shared-auth, destination: exports-api}
  - {id: auth-to-admin, source: shared-auth, destination: admin-api}
trust_boundaries:
  - {id: tenant-edge, name: Tenant to platform, components: [exports-api, admin-api]}
  - {id: platform-data, name: Platform-managed data, components: [export-worker, export-storage]}
"""

ARCH_MODEL = NO_ARCH_MODEL + ARCH_DECLARATIONS


def with_arch(pr):
    base, head = pr
    for d in (base, head):
        (d / ".tsumikai/model.yaml").write_text(ARCH_MODEL)
    return base, head


def arch(r):
    assert r["architecture"] is not None
    return r["architecture"]


def test_architecture_directed_flow_identifies_the_directly_modified_component(pr):
    base, head = with_arch(pr)
    (head / "app/worker.py").write_text("def run_once():\n    return 1\n")
    r = check(base, head)
    a = arch(r)
    assert a["direct_components"] == ["export-worker"]
    assert {"export-queue", "exports-api"} <= set(a["upstream_components"])
    assert "export-storage" in a["downstream_components"]
    assert {"export-request", "export-processing", "export-persistence"} <= set(a["flows_affected"])
    assert {"tenant-edge", "platform-data"} <= set(a["boundaries_affected"])
    assert not [g for g in r["gate_items"] if g["rule"].startswith("ARCH-")]
    md = report.markdown(r)
    assert "Cross-component architecture" in md and "Directly modified components" in md
    assert "export-worker" in report.architecture(r) and "export-worker" in report.console(r)
    assert any(row["rule"] == "ARCH-DATA-IN-TRANSIT" for row in r["stride"]["flow:export-processing"])
    assert any(row["rule"] == "ARCH-BOUNDARY-MEMBERSHIP"
               for row in r["stride"]["trust-boundary:platform-data"])
    assert "STRIDE for <code>flow:export-processing</code>" in md and "flow carries" in md


def test_architecture_worker_change_reopens_an_api_security_invariant(pr):
    base, head = with_arch(pr)
    inv = ("invariants:\n  - {id: INV-ARCH-001, statement: Tenant ownership survives export processing.,\n"
           "     applies_to: [\"/exports*\"], flows: [export-processing],\n"
           "     required_controls: [CTL-TENANT-ISOLATION], severity: critical}\n")
    for d in (base, head):
        append(d / ".tsumikai/model.yaml", inv)
        (d / "app/worker.py").write_text("def run_once():\n    return None\n")
    (head / "app/worker.py").write_text("def run_once():\n    return 'changed'\n")
    r = check(base, head)
    a = arch(r)
    assert "INV-ARCH-001" in r["impact"]["invariants_affected"]
    assert a["invariants"] == ["INV-ARCH-001"]
    assert [c["control"] for c in a["controls_to_reassess"]] == ["CTL-TENANT-ISOLATION"]
    g = item(r, "Invariant INV-ARCH-001")
    assert r["verdict"] == "amber" and "invariant:INV-ARCH-001" in g["clears"]
    assert "INV-ARCH-001" in r["impact"]["architecture"]["invariants"]


def test_architecture_shared_dependency_affects_multiple_routes(pr):
    base, head = with_arch(pr)
    append(head / "app/auth.py", "\n# shared middleware changed\n")
    r = check(base, head)
    a = arch(r)
    assert a["direct_components"] == ["shared-auth"]
    assert {"exports-api", "admin-api"} <= set(a["downstream_components"])
    assert {"auth-to-exports", "auth-to-admin"} <= set(a["flows_affected"])
    indirect = {x["id"]: x for x in a["indirect_components"]}
    assert indirect["exports-api"]["direction"] == "downstream"
    assert indirect["admin-api"]["via"] == ["auth-to-admin"]


def test_architecture_removed_data_flow_is_listed_and_reviewed(pr):
    base, head = with_arch(pr)
    m = head / ".tsumikai/model.yaml"
    m.write_text(m.read_text().replace(
        "  - {id: export-processing, source: export-queue, destination: export-worker}\n", ""))
    r = check(base, head)
    a = arch(r)
    assert a["flows_removed"] == ["export-processing"]
    assert {"export-queue", "export-worker"} <= set(a["direct_components"])
    g = item(r, "Data flow `export-processing` was removed")
    assert r["verdict"] == "amber" and g["level"] == "review" and g["rule"] == "ARCH-FLOW-REMOVED"
    assert "--reviewed-by" in g["clears"] and "base branch" not in g["clears"]
    reviewed = check(base, head, reviewed_by="@acme/appsec")
    assert reviewed["verdict"] == "green"
    assert not [x for x in reviewed["gate_items"] if x.get("rule", "").startswith("ARCH-")]
    assert any(e["id"] == "flow:export-processing" and e["change"] == "removed"
               for e in r["model_diff"])
    assert "Removed data flows" in report.architecture(r)


def test_architecture_changed_trust_boundary_is_listed_and_reviewed(pr):
    base, head = with_arch(pr)
    m = head / ".tsumikai/model.yaml"
    m.write_text(m.read_text().replace("components: [export-worker, export-storage]",
                                       "components: [export-storage]"))
    r = check(base, head)
    a = arch(r)
    assert [row["id"] for row in a["boundaries_changed"]] == ["platform-data"]
    assert "platform-data" in a["boundaries_affected"] and "export-worker" in a["direct_components"]
    g = item(r, "Trust boundary `platform-data` changed")
    assert r["verdict"] == "amber" and g["rule"] == "ARCH-BOUNDARY-CHANGED"
    assert "Trust boundary `platform-data` changed" in report.markdown(r)


def test_architecture_added_flow_to_external_component_is_reviewed(pr):
    base, head = with_arch(pr)
    m = head / ".tsumikai/model.yaml"
    text = m.read_text().replace(
        "flows:\n",
        "  - {id: partner, type: external}\nflows:\n"
        "  - {id: partner-egress, source: exports-api, destination: partner, data: [export_identifier]}\n", 1)
    assert text != m.read_text()
    m.write_text(text)
    r = check(base, head)
    a = arch(r)
    assert a["flows_added"] == ["partner-egress"]
    g = item(r, "Data flow `partner-egress` was added")
    assert r["verdict"] == "amber" and g["level"] == "review" and g["rule"] == "ARCH-FLOW-ADDED"
    assert "--reviewed-by" in g["clears"]
    reviewed = check(base, head, reviewed_by="@acme/appsec")
    assert reviewed["verdict"] == "green"
    assert not [x for x in reviewed["gate_items"] if x.get("rule", "").startswith("ARCH-")]


def test_architecture_added_trust_boundary_is_reviewed(pr):
    base, head = with_arch(pr)
    m = head / ".tsumikai/model.yaml"
    m.write_text(m.read_text() + "  - {id: partner-zone, name: Partner zone, components: [export-storage]}\n")
    r = check(base, head)
    a = arch(r)
    assert a["boundaries_added"] == ["partner-zone"]
    g = item(r, "Trust boundary `partner-zone` was added")
    assert r["verdict"] == "amber" and g["level"] == "review" and g["rule"] == "ARCH-BOUNDARY-ADDED"
    assert "--reviewed-by" in g["clears"]
    reviewed = check(base, head, reviewed_by="@acme/appsec")
    assert reviewed["verdict"] == "green"
    assert not [x for x in reviewed["gate_items"] if x.get("rule", "").startswith("ARCH-")]


@pytest.mark.parametrize("key", ["components", "flows", "trust_boundaries"])
def test_architecture_wrongly_shaped_head_model_falls_back_to_reviewed_model(pr, key):
    base, head = with_arch(pr)
    m = head / ".tsumikai/model.yaml"
    m.write_text(m.read_text() + f"\n{key}: 5\n")   # last duplicate key wins in YAML
    r = check(base, head)
    assert r["verdict"] == "green"
    assert arch(r)["components_declared"] == 6       # the reviewed (base) model still applies
    assert any("wrongly shaped" in n and "reviewed model still applies" in n for n in r["notes"])


def test_architecture_cli_command_and_full_review_has_no_direct_components(pr, capsys):
    base, head = with_arch(pr)
    append(head / "app/worker.py", "\ndef run_once():\n    return 1\n")
    assert main(["architecture", "--repo", str(head), "--base-dir", str(base), "--junit", str(JUNIT)]) == 0
    assert "Directly modified components" in capsys.readouterr().out
    t = DirTree(str(head))
    r = engine.run(t, None, engine.load_config(t, None, TODAY, None), junit_paths=[str(JUNIT)])
    assert arch(r)["direct_components"] == []        # --full: nothing was "changed" by this review


def test_architecture_unrelated_component_change_has_no_architecture_impact(pr):
    base, head = with_arch(pr)
    append(head / "README.md", "docs\n")
    r = check(base, head)
    a = arch(r)
    assert a["direct_components"] == [] and a["indirect_components"] == []
    assert a["flows_affected"] == [] and a["unmapped_files"] == []
    assert not [g for g in r["gate_items"] if g["rule"].startswith("ARCH-")]
    assert r["verdict"] == "green"


def test_architecture_dependency_cycle_is_reported_and_traversal_is_bounded(pr):
    base, head = with_arch(pr)
    cycle = "  - {id: storage-to-api, source: export-storage, destination: exports-api}\n"
    for d in (base, head):
        m = d / ".tsumikai/model.yaml"
        m.write_text(m.read_text().replace(
            "  - {id: auth-to-exports, source: shared-auth, destination: exports-api}\n",
            cycle + "  - {id: auth-to-exports, source: shared-auth, destination: exports-api}\n"))
    append(head / "app/main.py", "\n# api changed\n")
    r = check(base, head)
    a = arch(r)
    assert a["cycles"] and {"exports-api", "export-queue", "export-worker", "export-storage"} <= set(a["cycles"][0])
    assert a["direct_components"] == ["exports-api"]
    assert "exports-api" not in {x["id"] for x in a["indirect_components"]}
    assert "export-storage" in a["downstream_components"]
    assert "Dependency cycle" in report.architecture(r)


def test_architecture_unresolved_component_reference_is_a_clear_input_error(pr, capsys):
    base, head = with_arch(pr)
    for d in (base, head):
        m = d / ".tsumikai/model.yaml"
        m.write_text(m.read_text().replace("destination: export-worker}", "destination: no-such-component}"))
    code = main(["check", "--repo", str(head), "--base-dir", str(base), "--junit", str(JUNIT)])
    err = capsys.readouterr().err
    assert code == 3 and "execution=error" not in err
    assert "no-such-component" in err and "not a declared component" in err


def test_architecture_unresolved_boundary_and_invariant_references_are_input_errors(pr):
    base, head = with_arch(pr)
    for d in (base, head):
        m = d / ".tsumikai/model.yaml"
        m.write_text(m.read_text().replace("components: [export-worker, export-storage]",
                                           "components: [export-worker, missing-member]"))
        append(m, "invariants:\n  - {id: I, statement: s, flows: [missing-flow], "
                  "required_controls: [CTL-AUTHN]}\n")
    t = DirTree(str(head))
    errors, _ = validate.check(engine.load_config(t, None, TODAY, None))
    msgs = " | ".join(m for _, _, m in errors)
    assert "missing-member" in msgs and "not a declared component" in msgs
    assert "missing-flow" in msgs and "not a declared flow" in msgs


def test_architecture_inferred_flow_is_never_confirmed(pr):
    base, head = with_arch(pr)
    for d in (base, head):
        m = d / ".tsumikai/model.yaml"
        m.write_text(m.read_text().replace("destination: admin-api}", "destination: admin-api, origin: inferred}"))
    r = check(base, head)
    a = arch(r)
    unresolved = {x["id"]: x for x in a["unresolved_assumptions"]}
    assert unresolved["auth-to-admin"]["confidence"] == "provisional"
    assert any("auth-to-admin" in n and "do not treat it as a confirmed relationship" in n for n in r["notes"])
    assert "Unresolved architectural assumptions" in report.markdown(r)


def test_architecture_existing_applies_to_only_model_still_works(pr):
    base, head = pr
    for d in (base, head):
        (d / ".tsumikai/model.yaml").write_text(NO_ARCH_MODEL)
        append(d / ".tsumikai/model.yaml", INVARIANT)
        (d / "app/worker.py").write_text("def run_once():\n    return None\n")
    (head / "app/worker.py").write_text("def run_once():\n    return 'changed'\n")
    r = check(base, head)
    assert r["architecture"] is None
    assert "INV-TENANT-001" in r["impact"]["invariants_affected"]
    assert item(r, "Invariant INV-TENANT-001")["level"] == "review"
    assert r["verdict"] == "amber"


def arch_rules(r):
    return sorted(g["rule"] for g in r["gate_items"] if g["rule"].startswith("ARCH-"))


def test_architecture_flow_crossing_a_trust_boundary_gets_the_caller_check(pr):
    base, head = with_arch(pr)
    (head / "app/worker.py").write_text("def run_once():\n    return 1\n")
    r = check(base, head)
    crossing = r["stride"]["flow:export-processing"]  # queue (outside) -> worker (inside platform-data)
    assert any(row["rule"] == "ARCH-BOUNDARY-CALLER" for row in crossing)
    assert "crosses platform-data" in crossing[0]["reason"]
    inside = r["stride"]["flow:export-persistence"]  # worker -> storage, both inside platform-data
    assert not any(row["rule"] == "ARCH-BOUNDARY-CALLER" for row in inside)
    assert "crosses" not in inside[0]["reason"]


def test_architecture_removed_component_is_reviewed_and_its_flows_count_as_removed(pr):
    base, head = with_arch(pr)
    m = head / ".tsumikai/model.yaml"
    text = m.read_text().replace('  - {id: export-storage, type: data_store, paths: ["app/repo.py"]}\n', "")
    assert text != m.read_text()
    m.write_text(text)
    r = check(base, head)
    a = arch(r)
    assert a["components_removed"] == ["export-storage"] and a["flows_detached"] == ["export-persistence"]
    assert r["verdict"] == "amber"
    assert arch_rules(r) == ["ARCH-COMPONENT-REMOVED", "ARCH-FLOW-REMOVED"]
    assert "--reviewed-by" in item(r, "Component `export-storage` was removed")["clears"]
    assert item(r, "Data flow `export-persistence` no longer resolves")
    assert "endpoint is no longer declared" in report.markdown(r)
    assert check(base, head, reviewed_by="@acme/appsec")["verdict"] == "green"


@pytest.mark.parametrize("old, new", [
    ("{id: exports-api, type: service", "{id: exports-api, type: external"),
    ('{id: export-worker, type: worker, paths: ["app/worker.py"]}', "{id: export-worker, type: worker}"),
])
def test_architecture_changed_component_type_or_paths_is_reviewed(pr, old, new):
    base, head = with_arch(pr)
    m = head / ".tsumikai/model.yaml"
    assert old in m.read_text()
    m.write_text(m.read_text().replace(old, new))
    r = check(base, head)
    assert r["verdict"] == "amber" and arch_rules(r) == ["ARCH-COMPONENT-CHANGED"]
    assert check(base, head, reviewed_by="@acme/appsec")["verdict"] == "green"


def test_architecture_added_component_alone_is_not_held(pr):
    base, head = with_arch(pr)
    m = head / ".tsumikai/model.yaml"
    m.write_text(m.read_text().replace("flows:\n", "  - {id: partner, type: external}\nflows:\n", 1))
    r = check(base, head)
    assert arch(r)["components_added"] == ["partner"] and not arch_rules(r)


def test_architecture_deleted_model_counts_as_removing_what_it_declared(pr):
    base, head = with_arch(pr)
    (head / ".tsumikai/model.yaml").unlink()
    r = check(base, head)
    assert r["verdict"] == "amber"
    assert {"ARCH-FLOW-REMOVED", "ARCH-COMPONENT-REMOVED", "ARCH-BOUNDARY-CHANGED"} <= set(arch_rules(r))
    assert any("is deleted in this revision" in n for n in r["notes"])


def test_architecture_test_files_are_not_unmapped_and_quiet_changes_add_no_console_line(pr):
    base, head = with_arch(pr)
    (head / "tests/test_extra.py").write_text("def test_x():\n    assert True\n")
    r = check(base, head)
    assert arch(r)["unmapped_files"] == []
    assert "architecture:" not in report.console(r)
    (head / "app/extra.py").write_text("def helper():\n    return 1\n")
    r = check(base, head)
    assert arch(r)["unmapped_files"] == ["app/extra.py"]
    assert "architecture:" in report.console(r)


def test_architecture_command_lists_the_declared_graph(pr):
    base, head = with_arch(pr)
    text = report.architecture(check(base, head))
    assert "Declared components" in text and "export-queue   queue" in text
    assert "export-processing   export-queue -> export-worker   crosses platform-data" in text
    assert "tenant-edge   admin-api, exports-api" in text


# ---------------------------------------------------------------- JavaScript handler following, ownership

JS_MODEL = ("service: {name: shop, exposure: internet}\n"
            "routes: {owned: ['/baskets/*']}\n"
            "conventions:\n  authentication: {markers: [isLoggedIn]}\n")
JS_SERVER = ("import express from 'express'\n"
             "import { isLoggedIn } from './lib/auth'\n"
             "import { showBasket } from './routes/basket'\n"
             "const OrdersHandler = require('./routes/orders')\n"
             "const app = express()\n"
             "const orders = new OrdersHandler(db)\n"
             "app.get('/baskets/:id', isLoggedIn, wrap(showBasket()))\n"
             "app.get('/orders', orders.list)\n")
JS_BASKET = ("export function showBasket () {\n"
             "  return async (req, res) => {\n"
             "    if (sessionOf(req).basketId !== req.params.id) { res.status(403).end(); return }\n"
             "    res.json(await Basket.findByPk(req.params.id))\n"
             "  }\n}\n")
JS_ORDERS = ("function OrdersHandler (db) {\n"
             "  this.list = (req, res) => {\n    isLoggedIn(req)\n    res.json(db.all())\n  }\n}\n"
             "module.exports = OrdersHandler\n")


def js_shop(tmp_path):
    base, head = tmp_path / "b", tmp_path / "h"
    for d in (base, head):
        for sub in (".tsumikai", "routes", "lib", "test"):
            (d / sub).mkdir(parents=True)
        (d / ".tsumikai/model.yaml").write_text(JS_MODEL)
        (d / "server.ts").write_text(JS_SERVER)
        (d / "routes/basket.ts").write_text(JS_BASKET)
        (d / "routes/orders.js").write_text(JS_ORDERS)
        (d / "lib/auth.ts").write_text("export const isLoggedIn = (req, res, next) => { next() }\n")
    return base, head


def test_js_module_reads_imports_instances_and_function_bodies():
    from tsumikai.extract_lex import js_follow, js_module
    m = js_module("import a, { b as c, type T } from './x'\nimport * as ns from './y'\n"
                  "const { d, e: f } = require('./z')\nconst g = require('./w')\n"
                  "const h = new Handler(db)\n"
                  "export const one = async (req, res) => res.json(two(req))\n"
                  "class K {\n  async list (req, res) {\n    three()\n  }\n}\n"
                  "exports.four = function (req, res) { five() }\n")
    assert m["imports"] == {"a": ("./x", "default"), "c": ("./x", "b"), "ns": ("./y", "*"),
                            "d": ("./z", "d"), "f": ("./z", "e"), "g": ("./w", "*")}
    assert m["instances"] == {"h": "Handler"}
    assert m["funcs"]["one"]["calls"] == ["res.json", "two"] and m["funcs"]["list"]["calls"] == ["three"]
    assert m["funcs"]["four"]["calls"] == ["five"]
    files = {"app.js": js_module("const h = require('./handlers')\n"), "handlers/index.js": js_module(
        "exports.show = (req, res) => { helper() }\nfunction helper () { deep() }\n")}
    assert [(f, n) for f, n, _ in js_follow(files, "app.js", "h.show")] == [
        ("handlers/index.js", "show"), ("handlers/index.js", "helper")]
    assert js_follow(files, "app.js", "res.json") == [] and js_follow(files, "app.js", "lodash.map") == []


def test_express_handler_in_another_file_is_followed_and_its_change_marks_the_route(tmp_path):
    base, head = js_shop(tmp_path)
    full = check(head, head, junit=None)                      # same tree: nothing changed
    assert full["verdict"] == "green"
    # the guard called inside a handler in another file is seen on the route
    r = engine.run(DirTree(str(head)), None, engine.load_config(DirTree(str(head)), None, TODAY, None))
    authn = next(t for t in r["threats"] if t["element_id"] == "route:GET /orders" and t["control_id"] == "CTL-AUTHN")
    assert authn["status"] == "implemented"
    assert any("reached through `list()`" in e["detail"] for e in authn["evidence"])
    # a change inside the handler file is a change to the route, reported as indirect
    (head / "routes/orders.js").write_text(JS_ORDERS.replace("db.all()", "db.all({ deleted: true })"))
    r = check(base, head, junit=None)
    assert r["impact"]["routes_affected_indirectly"] == [{"route": "GET /orders", "via": ["list"]}]
    assert r["impact"]["routes_changed_directly"] == []
    # a comment or re-indentation is not a change
    (head / "routes/orders.js").write_text(JS_ORDERS.replace("    res.json(db.all())", "\n        res.json(db.all())  // all of them"))
    assert check(base, head, junit=None)["impact"]["routes_affected_indirectly"] == []


def test_owned_route_needs_an_ownership_test_when_its_handler_changes(tmp_path):
    base, head = js_shop(tmp_path)
    removed = JS_BASKET.replace("    if (sessionOf(req).basketId !== req.params.id) { res.status(403).end(); return }\n", "")
    assert removed != JS_BASKET
    (head / "routes/basket.ts").write_text(removed)            # the ownership check goes, the route stays
    r = check(base, head, junit=None)
    g = item(r, "Access to another user's record via GET /baskets/{id}")
    assert r["verdict"] == "amber" and g["level"] == "review" and g["control"] == "CTL-OBJECT-OWNERSHIP"
    assert "reopened" in g["title"] and "CTL-OBJECT-OWNERSHIP on GET /baskets/{id}" in g["clears"]
    assert check(base, head, junit=None, reviewed_by="@appsec")["verdict"] == "amber"   # not a reviewer's call
    # /orders is not listed as owned, so it carries no ownership threat
    assert not [t for t in r["threats"] if t["control_id"] == "CTL-OBJECT-OWNERSHIP" and "/orders" in t["element_id"]]
    # with a passing test bound to the control, the same handler edit passes
    for d in (base, head):
        (d / "test/basket.spec.ts").write_text(
            "// tsumikai: verifies CTL-OBJECT-OWNERSHIP on GET /baskets/{id}\n"
            "it('refuses another user', async () => { expect(res.status).toBe(403) })\n")
    j = tmp_path / "js.xml"
    j.write_text('<testsuite><testcase classname="basket" file="test/basket.spec.ts" name="refuses another user"/></testsuite>')
    assert check(base, head, junit=j)["verdict"] == "green"


def test_without_owned_routes_there_is_no_ownership_rule(pr):
    base, head = pr
    r = check(base, head)
    assert not [t for t in r["threats"] if t["control_id"] == "CTL-OBJECT-OWNERSHIP"]
    assert not [row for rows in r["stride"].values() for row in rows if row["rule"] == "TM-I-OWNER"]
    for d in (base, head):
        m = d / ".tsumikai/model.yaml"
        m.write_text(m.read_text().replace('  privileged: ["/admin/*"]', '  privileged: ["/admin/*"]\n  owned: ["/exports/*"]'))
    r = check(base, head)
    owned = [t for t in r["threats"] if t["control_id"] == "CTL-OBJECT-OWNERSHIP"]
    assert [t["element_id"] for t in owned] == ["route:GET /exports/{export_id}"] and r["verdict"] == "green"


def test_chained_express_routes_are_read_one_route_per_verb():
    from tsumikai.extract_lex import extract
    src = ("const validateToken = require('../middleware/auth').validateToken\n"
           "module.exports = (router) => {\n"
           "  router.route('/v2/notes')\n"
           "    .get(validateToken, controller.list, guard.check(['user:read']))\n"
           "    .post(validateToken, controller.create);\n"
           "  router.route('/v2/notes/:id').get(controller.read)\n"
           "  // router.route('/v2/old').get(controller.old)\n"
           "  router.route('/v2/greet').get((req, res) => { res.send(render()) })\n"
           "}\n")
    r = routes_of("routes/notes.js", src)
    assert set(r) == {"GET /v2/notes", "POST /v2/notes", "GET /v2/notes/{id}", "GET /v2/greet"}
    assert {"validateToken", "guard.check"} <= set(r["GET /v2/notes"]["depends"])
    assert "validateToken" in r["POST /v2/notes"]["depends"] and r["POST /v2/notes"]["handler"] == "controller.create"
    assert "validateToken" not in r["GET /v2/notes/{id}"]["depends"]
    assert r["GET /v2/notes"]["line"] == 4 and r["POST /v2/notes"]["line"] == 5
    assert r["GET /v2/greet"]["calls"] == ["render", "res.send"]
    assert extract("routes/notes.js", src)["unresolved"] == []


def test_route_objects_that_cannot_be_followed_are_reported_not_skipped():
    from tsumikai.extract_lex import extract
    stored = extract("r.js", "const router = require('express').Router()\n"
                             "const notes = router.route('/notes')\nnotes.get(list)\n")
    assert stored["routes"] == [] and stored["unresolved"] == ["Express routes added to a stored `route()` object"]
    dynamic = extract("r.js", "const router = require('express').Router()\n"
                              "router.route(`/${name}`).get(list)\nrouter.route(prefix + '/x').get(list)\n")
    assert dynamic["routes"] == [] and dynamic["unresolved"] == ["Express route paths built at run time"]


def test_removing_a_guard_from_a_chained_route_is_held(tmp_path):
    base, head = tmp_path / "b", tmp_path / "h"
    src = ("const router = require('express').Router()\n"
           "router.route('/v2/notes/:id')\n  .get(validateToken, controller.read)\n  .delete(validateToken, controller.remove)\n")
    for d in (base, head):
        (d / ".tsumikai").mkdir(parents=True)
        (d / ".tsumikai/model.yaml").write_text(
            "service: {name: notes, exposure: internet}\nconventions:\n  authentication: {markers: [validateToken]}\n")
        (d / "routes.js").write_text(src)
    (head / "routes.js").write_text(src.replace(".get(validateToken, controller.read)", ".get(controller.read)"))
    r = check(base, head, junit=None)
    assert r["verdict"] == "amber" and item(r, "Unauthenticated access to GET /v2/notes/{id}")
    assert not [g for g in r["gate_items"] if "DELETE" in g["title"]]


# --------------------------------------------------------- public routes

HEALTH_EDIT = ('    return {"ok": True}', '    return {"ok": True, "service": "exports"}')
PUBLIC_ENTRY = ('    - route: "GET /health"\n      approved_by: "@acme/appsec"\n'
                '      reason: "liveness probe, returns no data"\n')


def _edit_health(head):
    p = head / "app/main.py"
    p.write_text(p.read_text().replace(*HEALTH_EDIT, 1))


def test_edit_to_an_approved_public_handler_is_green(pr):
    base, head = pr
    _edit_health(head)
    assert check(base, head)["verdict"] == "green"


@pytest.mark.parametrize("entry", ['    - "GET /health"\n', '    - route: "GET /health"\n'])
def test_public_route_without_approver_is_held_and_says_why(pr, entry, capsys):
    base, head = pr
    for d in (base, head):
        m = d / ".tsumikai/model.yaml"
        assert PUBLIC_ENTRY in m.read_text()
        m.write_text(m.read_text().replace(PUBLIC_ENTRY, entry))
    _edit_health(head)
    r = check(base, head)
    assert r["verdict"] == "amber"
    item = next(g for g in r["gate_items"] if g["element"] == "route:GET /health")
    assert item["rule"] == "TM-S-AUTHN" and "approved_by" in item["clears"]
    _, warnings = validate.check(engine.load_config(DirTree(str(head)), None, TODAY, None))
    assert any(f == "routes.public[0]" and "GET /health" in msg and "approved_by" in msg for _, f, msg in warnings)
    assert main(["validate", "--repo", str(head), "--today", "2026-12-11"]) == 0
    assert "routes.public[0]" in capsys.readouterr().out


# --------------------------------------------------------- inline checks

FLASK_APP = '''from flask import Flask, abort, g, redirect

app = Flask(__name__)


@app.route("/notes", methods=["POST"])
def create_note():
    """Create a note."""
    if 'username' not in g.session:
        return redirect("/login")
    return save(g.session["username"])
'''
CHECK = "    if 'username' not in g.session:\n        return redirect(\"/login\")\n"
CHECK_MODEL = ('version: 1\nservice: {name: notes, owners: ["@o"], exposure: internet}\n'
               'conventions:\n  authentication: {checks: ["\'username\' not in g.session"]}\n')


def _notes(tmp_path, base_src, head_src, model=CHECK_MODEL):
    for name, src in (("base", base_src), ("head", head_src)):
        d = tmp_path / name
        (d / ".tsumikai").mkdir(parents=True)
        (d / ".tsumikai/model.yaml").write_text(model)
        (d / "app.py").write_text(src)
    return check(tmp_path / "base", tmp_path / "head", junit=None)


def _authn(r):
    return [t for t in r["threats"] if t["rule_id"] == "TM-S-AUTHN" and t["element_id"] == "route:POST /notes"]


def test_inline_check_counts_as_the_control(tmp_path):
    r = _notes(tmp_path, FLASK_APP, FLASK_APP.replace("return save(", "audit()\n    return save("))
    assert r["verdict"] == "green"
    t, = _authn(r)
    assert t["status"] == "implemented"
    assert any("starts with `if 'username' not in g.session:`" in e["detail"] for e in t["evidence"])


def test_removing_the_inline_check_is_a_new_threat(tmp_path):
    r = _notes(tmp_path, FLASK_APP, FLASK_APP.replace(CHECK, ""))
    assert r["verdict"] == "amber"
    t, = _authn(r)
    assert t["change"] == "new" and any("lost it in this change" in e["detail"] for e in t["evidence"])
    item = next(g for g in r["gate_items"] if g["element"] == "route:POST /notes" and g["rule"] == "TM-S-AUTHN")
    assert "as the first statement of the handler" in item["clears"]


@pytest.mark.parametrize("body", [
    # the work runs before the check
    "    save(g.session)\n" + CHECK,
    # the branch can fall through
    "    if 'username' not in g.session:\n        log()\n",
    # the check has an else branch, so it is not an early exit
    "    if 'username' not in g.session:\n        return redirect('/login')\n    else:\n        pass\n",
    # the check is inside another block
    "    if flag:\n" + CHECK.replace("    ", "        "),
    # another condition
    "    if 'user' not in g.session:\n        return redirect('/login')\n",
    # another way out of the handler runs before the check
    "    if debug():\n        return dump()\n" + CHECK,
    # only mentioned in a comment
    "    # if 'username' not in g.session: return\n",
])
def test_inline_check_in_the_wrong_place_earns_nothing(tmp_path, body):
    src = FLASK_APP.replace(CHECK, body)
    r = _notes(tmp_path, src, src)
    assert _authn(r)[0]["status"] == "not_evidenced"


@pytest.mark.parametrize("body", [
    '    if "username" not in g.session:\n        abort(401)\n',
    "    if ('username' not in g.session):\n        raise Unauthorized()\n",
    "    if 'username' not in g.session:\n        if api:\n            abort(401)\n        else:\n"
    "            return redirect('/login')\n",
])
def test_inline_check_forms_that_count(tmp_path, body):
    src = FLASK_APP.replace(CHECK, body)
    assert _authn(_notes(tmp_path, src, src))[0]["status"] == "implemented"


def test_inline_check_that_is_not_python_is_an_error(tmp_path):
    (tmp_path / ".tsumikai").mkdir()
    (tmp_path / ".tsumikai/model.yaml").write_text(CHECK_MODEL.replace("\'username\' not in g.session", "if not:"))
    errors, _ = validate.check(engine.load_config(DirTree(str(tmp_path)), None, TODAY, None))
    assert [f for _, f, _ in errors] == ["conventions.authentication.checks[0]"]


def test_inline_checks_of_two_controls_in_a_row(tmp_path):
    model = CHECK_MODEL + '  authorization: {checks: ["not g.session.get(\'admin\')"]}\n'
    src = FLASK_APP.replace('"/notes"', '"/admin/notes"').replace(
        CHECK, CHECK + "    if not g.session.get('admin'):\n        abort(403)\n")
    r = _notes(tmp_path, src, src, model)
    seen = {t["control_id"]: [e["detail"] for e in t["evidence"] if e["state"] == "observed"]
            for t in r["threats"] if t["element_id"] == "route:POST /admin/notes"}
    assert "if 'username' not in g.session:" in seen["CTL-AUTHN"][0]
    assert "if not g.session.get('admin'):" in seen["CTL-AUTHZ"][0]     # mandatory: still needs its test
