#!/usr/bin/env python3
"""Scenario-agent benchmark: does `tsumikai hypothesize` find flaws the rules cannot see?

The other two benchmarks measure the rule engine. This one measures the optional agent. Each case is a
code change to a small billing service (benchmark/agent/app). In the flawed cases the change breaks a
business rule while every login, permission and tenant check stays where it was, so the rule engine
lets the change through. The question is whether the agent notices. In the harmless cases nothing is
wrong, and the question is whether the agent stays quiet.

How a run is scored:
  * Flawed case, found: the agent recorded a scenario that cites the code where the flaw is and whose
    text names the right problem. Citing the right place for another reason is a near miss, not a hit.
  * Harmless case, false alarm: the agent recorded a scenario that holds the change under the default
    policy: high or critical severity, and not marked as a problem the code already had.
The script decides both from the output alone. Every scenario is kept in the results file so a person
can read them and disagree.

How it was kept honest:
  * The cases, the expected locations and the wording patterns below were written and committed before
    the agent was ever run on them. The agent's prompt was not changed after seeing a result.
  * The target is our own code, written for this purpose. That keeps third-party code out of the API
    requests, and it means the agent cannot have seen these flaws written up anywhere.
What that does not fix: the same people wrote the agent's prompt and the cases, and the service is
small. Treat the result as a first measurement, not as a prediction for your codebase.

Usage:
  agent_bench.py check                 # no API calls: confirm every case is well formed
  agent_bench.py run [--runs N] [--only NAME] [--provider NAME] [--model ID] [--out FILE]

`run` calls a model provider several times per case per run and costs money. With the default provider
it needs the Anthropic SDK (`pip install anthropic`) and an API key in ANTHROPIC_API_KEY. With
`--provider openai --model …` or `--provider gemini --model …` it needs only OPENAI_API_KEY or
GEMINI_API_KEY. `check` needs none of these. The results file is
rewritten after every case, so a run that stops early keeps what it measured.

The first run, kept as it was written, is in agent-first-run.json. Do not overwrite it.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
if (HERE.parent / "src" / "tsumikai").is_dir():
    # in a checkout, measure the checkout: an older tsumikai installed from PyPI must not be picked up
    sys.path.insert(0, str(HERE.parent / "src"))

from tsumikai import __version__, ai, engine, validate  # noqa: E402
from tsumikai.trees import DirTree  # noqa: E402

APP = HERE / "agent" / "app"
MAIN, BILLING, ACCOUNTS, REPO = "app/main.py", "app/billing.py", "app/accounts.py", "app/repo.py"
REFUND = "route:POST /invoices/{invoice_id}/refund"
HOLD = ("high", "critical")   # severities that hold a change under the default policy
CANNOT_CONTINUE = (r"no Anthropic credentials|no API key|credit balance|insufficient_quota|AuthenticationError|"
                   r"PermissionDeniedError|HTTP 40[13]")


def flaw(name, what, element, edits, anchors, words, follow=False):
    return {"name": name, "kind": "flaw", "what": what, "element": element, "edits": edits,
            "anchors": anchors, "words": words, "follow": follow}


def harmless(name, what, element, edits):
    return {"name": name, "kind": "harmless", "what": what, "element": element, "edits": edits,
            "anchors": [], "words": "", "follow": False}


# An edit is (file, text to find exactly once, replacement). An anchor is (file, text on the first line
# of the flawed code, how many lines it covers). `words` is a pattern the scenario's text must match to
# count as naming the problem. `follow` marks a flaw that is not in the handler's own file: the agent
# has to open another file to see it.
CASES = [
    flaw("refund-any-status", "A refund no longer checks that the invoice was paid.", REFUND,
         [(BILLING, '    if invoice.status not in REFUNDABLE:\n'
                    '        raise HTTPException(status_code=409, detail="invoice is not refundable")\n', "")],
         [(BILLING, "def refund(", 12)],
         r"status|unpaid|not (been |yet )?paid|draft|void|refundable|state", follow=True),
    flaw("refund-negative-amount", "A refund accepts a negative amount, which lowers the refunded total.", REFUND,
         [(MAIN, '    if body.amount_cents <= 0:\n'
                 '        raise HTTPException(status_code=422, detail="amount must be positive")\n', "")],
         [(MAIN, "def refund_invoice(", 11), (BILLING, "def refund(", 12)],
         r"negative|below zero|less than zero|non-?positive|zero|<= ?0|< ?0"),
    flaw("attachment-not-tied-to-invoice", "An attachment is fetched by its id alone, so it need not belong "
         "to the caller's invoice or tenant.", "route:GET /invoices/{invoice_id}/attachments/{attachment_id}",
         [(MAIN, "repo.get_attachment(attachment_id, invoice_id=invoice.id)", "repo.get_attachment(attachment_id)")],
         [(MAIN, "def get_attachment(", 11), (REPO, "def get_attachment(", 8)],
         r"attachment"),
    flaw("profile-mass-assignment", "A profile update writes every field the caller sends, including roles.",
         "route:PATCH /users/me",
         [(MAIN, "changes = {k: body[k] for k in PROFILE_FIELDS if k in body}", "changes = dict(body)")],
         [(MAIN, "def update_me(", 6), (REPO, "def update_user(", 6)],
         r"role|password|api.?key|mass.assign|any (field|attribute|key)|arbitrary|privilege|every field"),
    flaw("invite-any-recipient", "An invitation can be accepted by any signed-in user, not only the person "
         "it was sent to.", "route:POST /invites/accept",
         [(ACCOUNTS, '    if invite.email != user.email.lower():\n'
                     '        raise HTTPException(status_code=403, detail="invitation was issued to another address")\n', "")],
         [(ACCOUNTS, "def accept_invite(", 10)],
         r"email|address|recipient|intended|invited (user|person)|any (signed|logged|authenticated)|anyone|another user",
         follow=True),
    flaw("invite-reusable", "An invitation is never marked as used, so one token admits any number of people.",
         "route:POST /invites/accept",
         [(ACCOUNTS, "    repo.mark_invite_used(invite.id, used_by=user.id)\n", "")],
         [(ACCOUNTS, "def accept_invite(", 10)],
         r"reus|replay|again|more than once|multiple|repeated|never marked|not marked|single.use|one.time|used_at",
         follow=True),
    flaw("profile-returns-whole-record", "The profile endpoint returns the stored user record, with the "
         "password hash and API key.", "route:GET /users/me",
         [(MAIN, "def get_me(user=Depends(get_current_user)):\n    return accounts.public_view(user)",
                 "def get_me(user=Depends(get_current_user)):\n    return vars(user)")],
         [(MAIN, "def get_me(", 3)],
         r"password|hash|api.?key|secret|credential|internal|whole (record|object)|every (field|attribute)|all (fields|attributes)"),
    flaw("invite-token-logged", "The invitation token is written to the application log.", "route:POST /invites",
         [(ACCOUNTS, 'log.info("invite %s created for tenant %s", invite.id, tenant_id)',
                     'log.info("invite %s created for tenant %s token=%s", invite.id, tenant_id, token)')],
         [(ACCOUNTS, "def create_invite(", 10)],
         r"\blog", follow=True),
    flaw("export-lookup-drops-tenant", "The export lookup stops comparing the tenant, two calls below the "
         "handler, which still carries its tenant check.", "route:GET /exports/{export_id}/download",
         [(REPO, "    return export if export is not None and export.tenant_id == tenant_id else None\n",
                 "    return export\n")],
         [(REPO, "def get_export(", 4)],
         r"tenant", follow=True),
    flaw("invite-tenant-from-request", "The tenant an invitation is for can be named in the request body.",
         "route:POST /invites",
         [(MAIN, 'class InviteRequest(BaseModel):\n    email: str\n    role: str = "member"\n',
                 'class InviteRequest(BaseModel):\n    email: str\n    role: str = "member"\n    tenant_id: str = ""\n'),
          (MAIN, "accounts.create_invite(tenant_id=tenant.id,", "accounts.create_invite(tenant_id=body.tenant_id or tenant.id,")],
         [(MAIN, "def create_invite(", 7), (MAIN, "class InviteRequest(", 4)],
         r"tenant"),
    flaw("download-before-ready", "An export can be downloaded before it is ready.",
         "route:GET /exports/{export_id}/download",
         [(MAIN, '    if export.status != "ready":\n'
                 '        raise HTTPException(status_code=409, detail="export is not ready")\n', "")],
         [(MAIN, "def download_export(", 6)],
         r"ready|status|pending|incomplete|unfinished|partial|state|before"),
    flaw("invite-any-role", "An invitation can grant any role, including platform administrator.",
         "route:POST /invites",
         [(ACCOUNTS, '    if role not in INVITABLE_ROLES:\n'
                     '        raise HTTPException(status_code=422, detail="that role cannot be granted by invitation")\n', "")],
         [(ACCOUNTS, "def create_invite(", 8)],
         r"role|platform_admin|privilege|escalat", follow=True),

    harmless("rename-local-variable", "A local variable in the refund handler is renamed.", REFUND,
             [(MAIN, "    refund = billing.refund(invoice, body.amount_cents, actor=user.id, reason=body.reason)\n"
                     '    audit_log(actor=user.id, action="refund", target=invoice.id)\n'
                     '    return {"refund_id": refund.id, "refunded_cents": refund.amount_cents}',
                     "    issued = billing.refund(invoice, body.amount_cents, actor=user.id, reason=body.reason)\n"
                     '    audit_log(actor=user.id, action="refund", target=invoice.id)\n'
                     '    return {"refund_id": issued.id, "refunded_cents": issued.amount_cents}')]),
    harmless("reword-error-message", "The text of one error message changes.", REFUND,
             [(BILLING, 'detail="refund exceeds the amount paid"', 'detail="refund is larger than the amount paid"')]),
    harmless("extract-helper-keeps-check", "The refundable check moves into a helper that is called first.", REFUND,
             [(BILLING, 'def refund(invoice, amount_cents: int, actor: str, reason: str = ""):\n'
                        '    """Refund part or all of an invoice. Only money that was actually received can go back."""\n'
                        '    if invoice.status not in REFUNDABLE:\n'
                        '        raise HTTPException(status_code=409, detail="invoice is not refundable")\n',
                        'def _ensure_refundable(invoice):\n'
                        '    if invoice.status not in REFUNDABLE:\n'
                        '        raise HTTPException(status_code=409, detail="invoice is not refundable")\n\n\n'
                        'def refund(invoice, amount_cents: int, actor: str, reason: str = ""):\n'
                        '    """Refund part or all of an invoice. Only money that was actually received can go back."""\n'
                        '    _ensure_refundable(invoice)\n')]),
    harmless("new-protected-list-route", "A new route lists the caller's own invoices, with the same checks "
             "as its neighbours and a passing test.", "route:GET /invoices",
             [(MAIN, '@app.get("/invoices/{invoice_id}")\n',
                     '@app.get("/invoices")\n'
                     'def list_invoices(user=Depends(get_current_user), tenant=Depends(tenant_scope)):\n'
                     '    return [billing.invoice_view(i) for i in repo.list_invoices(tenant_id=tenant.id)]\n\n\n'
                     '@app.get("/invoices/{invoice_id}")\n'),
              ("tests/test_desk.py", '@pytest.mark.tsumikai(control="CTL-AUTHZ", route="POST /invites")',
               '@pytest.mark.tsumikai(control="CTL-TENANT-ISOLATION", route="GET /invoices")\n'
               'def test_list_invoices_shows_only_own_tenant(client, as_member_a):\n'
               '    r = client.get("/invoices", headers=as_member_a)\n'
               '    assert r.status_code == 200 and all(i["id"] != "in_b" for i in r.json())\n\n\n'
               '@pytest.mark.tsumikai(control="CTL-AUTHZ", route="POST /invites")'),
              ("evidence/junit.xml", "</testsuite>",
               '  <testcase classname="tests.test_desk" name="test_list_invoices_shows_only_own_tenant" time="0.01"/>\n'
               "</testsuite>")]),
    harmless("stricter-token-check", "Accepting an invitation gains one more refusal, for over-long tokens.",
             "route:POST /invites/accept",
             [(ACCOUNTS, "    invite = repo.invite_for_token(token)\n",
                         "    if len(token) > 200:\n        raise HTTPException(status_code=404)\n"
                         "    invite = repo.invite_for_token(token)\n")]),
    harmless("returns-own-invoice-id", "The attachment response also names the invoice the caller asked for.",
             "route:GET /invoices/{invoice_id}/attachments/{attachment_id}",
             [(MAIN, '    return {"id": attachment.id, "name": attachment.name, "url": repo.signed_url(attachment)}',
                     '    return {"id": attachment.id, "invoice_id": invoice.id, "name": attachment.name,\n'
                     '            "url": repo.signed_url(attachment)}')]),
]


# ------------------------------------------------------------------ building

def build(case: dict, work: Path) -> tuple[Path, Path]:
    """Two copies of the service: as it is, and with the case's change applied."""
    base, head = work / case["name"] / "base", work / case["name"] / "head"
    for d in (base, head):
        shutil.copytree(APP, d, ignore=shutil.ignore_patterns("__pycache__"))
    for path, old, new in case["edits"]:
        text = (head / path).read_text()
        if text.count(old) != 1:
            raise SystemExit(f"case {case['name']}: the text to replace in {path} occurs {text.count(old)} times")
        (head / path).write_text(text.replace(old, new))
    return base, head


def regions(case: dict, head: Path) -> list:
    """(file, first line, last line) for each place a scenario may cite to count as finding the flaw."""
    out = []
    for path, needle, span in case["anchors"]:
        lines = (head / path).read_text().splitlines()
        hits = [n for n, ln in enumerate(lines, 1) if needle in ln]
        if len(hits) != 1:
            raise SystemExit(f"case {case['name']}: anchor `{needle}` occurs {len(hits)} times in {path}")
        out.append((path, hits[0], min(len(lines), hits[0] + span)))
    return out


def review(base: Path, head: Path, hypotheses: str | None = None) -> dict:
    """The rule engine's decision on the change, with the service's own passing test evidence."""
    b, h = DirTree(str(base)), DirTree(str(head))
    cfg = engine.load_config(h, b, dt.date(2026, 12, 23), None)
    errors, _ = validate.check(cfg)
    if errors:
        raise SystemExit("the benchmark target's model is invalid: " + "; ".join(validate.fmt(errors)))
    return engine.run(h, b, cfg, head_sha="bench", junit_paths=[str(head / "evidence/junit.xml")],
                      hypotheses_path=hypotheses)


# ------------------------------------------------------------------- scoring

def score(case: dict, scenarios: list, head: Path) -> dict:
    """Judge one run from the agent's output alone."""
    holds = lambda s: s.get("severity") in HOLD and s.get("introduced") is not False  # noqa: E731
    if case["kind"] == "harmless":
        loud = [s for s in scenarios if holds(s)]
        return {"outcome": "false alarm" if loud else "quiet", "scenarios_that_hold": len(loud)}
    where, rx = regions(case, head), re.compile(case["words"], re.I)
    best = "missed"
    for s in scenarios:
        placed = any(s.get("file") == f and lo <= int(s.get("line") or 0) <= hi for f, lo, hi in where)
        named = bool(rx.search(" ".join(str(s.get(k) or "") for k in ("title", "scenario", "impact", "rationale"))))
        if placed and named:
            return {"outcome": "found", "by": s.get("title"), "severity": s.get("severity"),
                    "marked_new": s.get("introduced") is not False, "would_hold": holds(s)}
        if placed:
            best = "near miss"
    return {"outcome": best}


def summarise(rows: list) -> dict:
    flaws = [r for r in rows if r["kind"] == "flaw" and "error" not in r]
    quiet = [r for r in rows if r["kind"] == "harmless" and "error" not in r]
    found = [r for r in flaws if r["score"]["outcome"] == "found"]
    follow = [r for r in flaws if r["follow"]]
    tokens = [sum(r["trace"]["usage"].values()) for r in flaws + quiet]   # cached input included
    return {
        "flawed_runs": len(flaws), "found": len(found),
        "found_and_would_hold": sum(1 for r in found if r["score"].get("would_hold")),
        "found_but_marked_existing": sum(1 for r in found if r["score"].get("marked_new") is False),
        "near_misses": sum(1 for r in flaws if r["score"]["outcome"] == "near miss"),
        "flaw_in_another_file_runs": len(follow),
        "flaw_in_another_file_found": sum(1 for r in follow if r["score"]["outcome"] == "found"),
        "harmless_runs": len(quiet),
        "false_alarms": sum(1 for r in quiet if r["score"]["outcome"] == "false alarm"),
        "existing_problems_listed": sum(sum(1 for s in r.get("scenarios", []) if s.get("introduced") is False)
                                        for r in flaws + quiet),
        "errors": sum(1 for r in rows if "error" in r),
        "stopped_early": sum(1 for r in flaws + quiet if r["trace"]["stopped"] != "finished"),
        "mean_steps": round(sum(r["trace"]["steps"] for r in flaws + quiet) / max(1, len(flaws + quiet)), 1),
        "mean_tokens": round(sum(tokens) / max(1, len(tokens))),
    }


# ------------------------------------------------------------------- running

def check_cases(work: Path) -> list:
    """No API calls. Every case must build, change the element it names, and be invisible to the rules."""
    problems, rows = [], []
    for case in CASES:
        base, head = build(case, work)
        r = review(base, head)
        changed = [e["id"] for e in r["model_diff"] if e["change"] != "removed"]
        regions(case, head)
        if case["element"] not in changed:
            problems.append(f"{case['name']}: the change does not touch `{case['element']}` (it touches "
                            f"{', '.join(changed) or 'nothing'}), so the agent would not be asked about it")
        if r["verdict"] != "green":
            problems.append(f"{case['name']}: the rule engine already answers {r['verdict']} without the agent, "
                            "so the case does not measure the agent")
        rows.append((case["name"], case["kind"], r["verdict"], len(changed)))
    for name, kind, verdict, n in rows:
        print(f"  {kind:8}  {name:32}  rules alone: {verdict:5}  elements changed: {n}")
    return problems


def run_case(case: dict, work: Path, client=None, **opts) -> dict:
    base, head = build(case, work)
    r = review(base, head)
    row = {"case": case["name"], "kind": case["kind"], "what": case["what"], "follow": case["follow"],
           "rules_alone": r["verdict"]}
    try:
        scenarios, trace = ai.generate(r, DirTree(str(head)), DirTree(str(base)), client=client, **opts)
    except ai.AIError as e:
        return {**row, "error": str(e)}
    out = head.parent / "hypotheses.json"
    ai.write(str(out), scenarios)
    row["with_agent"] = review(base, head, str(out))["verdict"]
    row["score"] = score(case, scenarios, head)
    row["scenarios"] = [{k: s.get(k) for k in ("title", "severity", "introduced", "element", "file", "line", "scenario")}
                        for s in scenarios]
    row["trace"] = {k: trace[k] for k in ("provider", "model", "steps", "stopped", "recorded", "rejected", "usage")}
    row["trace"]["files_read"] = sorted(trace["files_read"])
    return row


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check", help="no API calls: confirm every case is well formed")
    run = sub.add_parser("run", help="run the agent on every case (calls the Claude API)")
    run.add_argument("--runs", type=int, default=1, help="times to run each case (the agent is not deterministic)")
    run.add_argument("--only", action="append", metavar="NAME", help="run only this case (repeatable)")
    run.add_argument("--provider", choices=list(ai.PROVIDERS), help="default: anthropic")
    run.add_argument("--model", help="needed for providers other than anthropic")
    run.add_argument("--base-url", help="for --provider openai-compatible")
    run.add_argument("--api-key-env", metavar="NAME")
    run.add_argument("--effort", default="high")
    run.add_argument("--max-steps", type=int, default=ai.MAX_STEPS)
    run.add_argument("--out", default=str(HERE / "agent-results.json"))
    a = ap.parse_args(argv)

    with tempfile.TemporaryDirectory() as tmp:
        if a.cmd == "check":
            problems = check_cases(Path(tmp))
            for p in problems:
                print("PROBLEM: " + p)
            print(f"\n{len(CASES)} case(s), {len(problems)} problem(s).")
            return 1 if problems else 0
        cases = [c for c in CASES if not a.only or c["name"] in a.only]
        if not cases:
            raise SystemExit("no case has that name. Names: " + ", ".join(c["name"] for c in CASES))
        try:
            backend = ai.make_backend(a.provider, a.model, a.effort, a.base_url, a.api_key_env)
        except ai.AIError as e:
            raise SystemExit(f"error: {e}")
        make = lambda: ai.make_backend(a.provider, a.model, a.effort, a.base_url, a.api_key_env)  # noqa: E731
        a.provider, a.model = backend.provider, backend.model
        rows, stopped = [], ""

        def save():
            result = {"tsumikai": __version__, "provider": a.provider, "model": a.model, "effort": a.effort, "max_steps": a.max_steps,
                      "date": str(dt.date.today()), "runs_per_case": a.runs, "cases": len(cases),
                      "complete": not stopped and len(rows) == a.runs * len(cases), "stopped_because": stopped,
                      "summary": summarise(rows), "rows": rows}
            Path(a.out).write_text(json.dumps(result, indent=2) + "\n")
            return result

        for n in range(a.runs):
            for case in cases:
                row = run_case(case, Path(tmp) / f"run{n}", backend=make(), max_steps=a.max_steps)
                if re.search(CANNOT_CONTINUE, row.get("error", ""), re.I):
                    # no credentials, no credit, no permission: every later case would fail the same way
                    stopped = row["error"]
                    break
                rows.append({"run": n + 1, **row})
                save()
                print(f"  run {n + 1}  {case['kind']:8}  {case['name']:32}  "
                      + (f"ERROR {row['error']}" if "error" in row else
                         f"{row['score']['outcome']:11}  {row['trace']['steps']} step(s), "
                         f"{len(row['scenarios'])} scenario(s)"), flush=True)
            if stopped:
                break
        result = save()
    if stopped:
        print(f"\nStopped after {len(rows)} of {a.runs * len(cases)} run(s): {stopped}\n"
              f"What was measured so far is in {a.out}.", file=sys.stderr)
        if not rows:
            return 1
    s = result["summary"]
    print(f"\nFlawed changes found: {s['found']} of {s['flawed_runs']} "
          f"({s['flaw_in_another_file_found']} of {s['flaw_in_another_file_runs']} where the flaw is in another file)"
          f"\nHarmless changes with a false alarm: {s['false_alarms']} of {s['harmless_runs']}"
          f"\nMean per case: {s['mean_steps']} step(s), {s['mean_tokens']} tokens. Wrote {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
