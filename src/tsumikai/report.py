"""Renders the decision as a PR summary organised by the four questions."""
from __future__ import annotations

LIGHT = {"green": "🟢 GREEN — pass", "amber": "🟡 AMBER — review required", "red": "🔴 RED — fail"}
ICON = {"block": "🔴", "review": "🟡", "advisory": "⚪", "debt": "⚪", "accepted": "🟢", "mitigated": "🟢"}


def _cell(s) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def _evidence(t: dict) -> str:
    return "<br>".join(f"*{e['state']}*: {_cell(e['detail'])}" + (f" (`{e['source']}`)" if e["source"] else "")
                       for e in t["evidence"])


CAP = {"supported": "supported", "partial": "partial", "inventory_only": "inventory only",
       "unsupported": "UNSUPPORTED", "unknown": "unknown", "excluded": "excluded"}


def _grouped(items: list) -> list:
    """One line per root cause: gate items that share a level, control and reason are shown together."""
    groups: dict = {}
    for g in items:
        key = (g["level"], g["control"], g["reason"]) if g.get("control") else (g["level"], g["title"], id(g))
        groups.setdefault(key, []).append(g)
    return list(groups.values())


def impact_lines(r: dict) -> list:
    i = r.get("impact")
    if not i:
        return []
    ind = i["routes_affected_indirectly"]
    rows = [("Files changed", i["files_changed"]),
            ("Routes added", len(i["routes_added"])),
            ("Routes changed directly", len(i["routes_changed_directly"])),
            ("Routes affected through code they call", len(ind)),
            ("Routes removed", len(i["routes_removed"])),
            ("Cloud resources and workflows changed", len(i["other_elements_changed"])),
            ("Invariants affected", len(i["invariants_affected"])),
            ("Controls that apply to what changed", i["controls_required"]),
            ("… proven by a passing bound test", i["controls_verified"]),
            ("… seen in code or owner-confirmed", i["controls_observed"]),
            ("… outstanding (hold this change)", i["controls_outstanding"]),
            ("… accepted, below threshold or existing debt", i["controls_accepted_or_debt"])]
    return [(k, v) for k, v in rows]


def impact(r: dict) -> str:
    i = r.get("impact")
    if not i:
        return "No base to compare against (full review): impact is the whole repository. Pass --base."
    o = [f"{r['service']} @ {r['revision']} vs {r['base']}", ""]
    o += [f"  {k:48} {v}" for k, v in impact_lines(r)]
    for title, key in (("Added", "routes_added"), ("Changed directly", "routes_changed_directly"),
                       ("Removed", "routes_removed")):
        if i[key]:
            o += ["", title] + [f"  {x}" for x in i[key]]
    if i["routes_affected_indirectly"]:
        o += ["", "Affected through code they call (the route itself was not edited)"]
        o += [f"  {x['route']}" + (f"   via {', '.join(x['via'])}" if x["via"] else "") for x in i["routes_affected_indirectly"]]
    if i["other_elements_changed"]:
        o += ["", "Cloud resources and workflows"] + [f"  {x}" for x in i["other_elements_changed"]]
    if i["invariants_affected"]:
        o += ["", "Invariants whose flow changed"] + [f"  {x}" for x in i["invariants_affected"]]
    o += ["", f"Outstanding: {len(r['gate_items'])}"]
    for grp in _grouped(r["gate_items"]):
        g = grp[0]
        o.append(f"  {ICON[g['level']]} " + (g["title"] if len(grp) == 1 else
                 f"{g['control']} on {len(grp)} elements: " + ", ".join(x["element"].split(":", 1)[1] for x in grp[:6])
                 + ("…" if len(grp) > 6 else "")))
        o.append(f"       why:    {g['reason']}")
        if len(grp) == 1:
            o.append(f"       clears: {g['clears']}")
    if not r["gate_items"]:
        o.append("  nothing")
    return "\n".join(o)


def error(reason: str) -> str:
    return "\n".join([
        "# ⚙️ ERROR — no verdict", "",
        "tsumikai could not establish a trustworthy decision for this revision. This is not green, amber "
        "or red: fix the run and repeat it.", "", f"**Reason.** {reason}", ""])


def explain(t: dict, r: dict) -> str:
    m = t.get("remediation") or {}
    el = next((e for e in r["model_diff"] if e["id"] == t["element_id"]), None)
    o = [f"{t['fingerprint']}  {t['title']}",
         f"  decision   {t['disposition']}" + (f": {t['gate_reason']}" if t["gate_reason"] else ""),
         f"  severity   {t['severity']}    confidence {t['confidence']}    status {t['status']}    change {t['change'] or 'n/a'}",
         f"  rule       {t['rule_id']}    STRIDE {', '.join(t['stride']) or 'n/a'}"
         + (f"    {m['cwe']}" if m.get("cwe") else ""),
         f"  element    {t['element_id']}" + (f"  ({el['change']} in this change)" if el else "  (not touched by this change)"),
         f"  where      {t['file']}:{t['line']}" if t["line"] else f"  where      {t['file']}",
         "", "What can go wrong", f"  {t['scenario']}", f"  {t['impact']}", "", "Evidence considered"]
    o += [f"  [{e['state']}] {e['detail']}" + (f"  ({e['source']})" if e["source"] else "") for e in t["evidence"]] or ["  none"]
    wanted = t.get("alternatives") or [t["control_id"]]
    tests = [b for b in r["bindings"] if b["target"] == t["element_id"] and b["control"] in wanted]
    if t.get("requires"):
        o += ["", f"Requirement: {t['requires']}", "Tests bound to those controls on this element"]
        o += [f"  {b['control']}: {b['test']} ({b['where']}): {b['outcome']}" for b in tests] or ["  none"]
    else:
        o += ["", "Tests bound to this control on this element"]
        o += [f"  {b['test']} ({b['where']}): {b['outcome']}" for b in tests] or ["  none"]
    if t.get("exception"):
        e = t["exception"]
        o += ["", f"Accepted by exception: {e['approved_by']}, owner {e['owner']}, until {e['expires']}. {e['reason']}"]
    if m:
        o += ["", f"What to do: {m['control']} {m['name']}", f"  {m['enforce']}"]
        if m.get("alternatives"):
            o += [f"  The requirement is: {m['requires']}. The controls it names:"]
            o += [f"    {x['control']}  {x['name']}" for x in m["alternatives"]]
        if m.get("reference"):
            o.append(f"  {m['reference']}")
        if m.get("mitigation"):
            o += ["", "Until it is fixed", f"  {m['mitigation']}"]
        o += ["", "Acceptance criteria"] + [f"  - {a}" for a in m["acceptance"]]
        if m.get("test"):
            o += ["", "Verification test"] + ["  " + ln for ln in m["test"].rstrip().splitlines()]
        o += ["", "Clears when", f"  {m['clears']}", f"  {m['exception']}"]
        if m.get("residual"):
            o += ["", "Residual risk", f"  {m['residual']}"]
    return "\n".join(o)


def coverage(r: dict) -> str:
    cov, o = r["coverage"], [f"{r['service']} @ {r['revision']}" + (f" vs {r['base']}" if r["base"] else " (full review)")]
    o += ["", "Files" + (" changed" if r["base"] else "") + ": " + ", ".join(
        f"{len(cov[k])} {k}" for k in ("analysed", "no-impact", "ignored", "delegated", "gate-config"))
        + f", {len(cov['gaps'])} gap(s)"]
    for g in cov["gaps"]:
        o.append(f"  GAP  {g['where']}: {g['reason']}")
    for p in cov["ignored"]:
        o.append(f"  ignored by scope.ignore: {p}")
    o += ["", "Analysis coverage (whole repository)"]
    o += [f"  {CAP[c['state']]:15} {c['component']}: {c['reason']}" for c in r.get("capabilities") or []] or ["  nothing recognised"]
    c = r.get("contract")
    if c:
        for label, key in (("declared in OpenAPI, no implementation found", "unimplemented"),
                           ("in code, not declared in OpenAPI", "undocumented")):
            o += [f"  {label}: {e[6:]}" for e in c[key]]
    by_el: dict = {}
    for t in r["threats"]:
        by_el.setdefault(t["element_id"], []).append(t)
    shown = [e for e in r["model_diff"] if e["change"] != "removed"]
    o += ["", f"Elements in scope: {len(shown)}", "  status: verified = passing bound test; implemented = seen in code "
          "or owner-confirmed; anything else is open"]
    for e in shown:
        o.append(f"  {e['id']}  [{e['change']}]  {e['file']}")
        for t in sorted(by_el.get(e["id"], []), key=lambda t: t["control_id"]):
            o.append(f"      {t['control_id'] or t['rule_id']:24} {t['status']:18} {t['disposition']}")
        ruled = [row for row in r["stride"].get(e["id"], []) if not row["applicable"]]
        for row in ruled:
            o.append(f"      {row['category']:24} not applicable     {row['reason']}")
    o += ["", f"Bound tests: {len(r['bindings'])}"]
    for b in r["bindings"]:
        o.append(f"  {b['outcome']:17} {b['control']} on {b['target']}  <- {b['test']} ({b['where']})")
    o += ["", "Not analysed at all: anything without an extractor (see the README's support table). "
          "Rules that did not fire are not proof of absence."]
    return "\n".join(o)


def markdown(r: dict) -> str:
    o = [f"# {LIGHT[r['verdict']]}"
         + (" (advisory: not enforced)" if r.get("enforcement") == "advisory" and r["verdict"] != "green" else ""), "",
         f"**tsumikai threat model** for `{r['service']}` · revision `{r['revision']}`"
         + (f" vs base `{r['base']}`" if r["base"] else " · full review (no base)")
         + (f" · environment `{r['environment']}`" if r["environment"] else ""),
         f"Policy: {r['policy']['source']} (`{r['policy']['sha256']}`) · model, exceptions, baseline: "
         f"{r['inputs']['read_from']} · blocks confirmed risk at "
         f"**{r['policy']['gate']['block_at']}** · reviews unresolved risk at **{r['policy']['gate']['review_at']}**", ""]

    threats = r["threats"]
    by = lambda d: [t for t in threats if t["disposition"] == d]  # noqa: E731
    if r["gate_items"]:
        o += ["## Why, and what clears it", "", "| | Item | Reason | Clears when |", "|---|---|---|---|"]
        for grp in _grouped(r["gate_items"]):
            g = grp[0]
            if len(grp) < 3:
                for g in grp:
                    fp = f" `{g['fingerprint']}`" if g["fingerprint"] else ""
                    o.append(f"| {ICON[g['level']]} | {_cell(g['title'])}{fp} | {_cell(g['reason'])} | {_cell(g['clears'])} |")
                continue
            # one root cause, many elements: one row here, every item and its ID in section 3
            where = "<br>".join(f"`{_cell(x['element'].split(':', 1)[1])}` `{x['fingerprint']}`" for x in grp)
            o.append(f"| {ICON[g['level']]} | **{g['control']} on {len(grp)} elements**<br>{where} | {_cell(g['reason'])} "
                     f"| For each element: a passing test bound to {g['control']} on it. Details per element in section 3. |")
        o.append("")
    if r.get("impact"):
        o += ["## Security impact of this change", "", "| | |", "|---|---:|"]
        o += [f"| {k} | {v} |" for k, v in impact_lines(r)]
        ind = r["impact"]["routes_affected_indirectly"]
        if ind:
            o += ["", "Routes affected through code they call: " + "; ".join(
                f"`{x['route']}`" + (f" (via `{'`, `'.join(x['via'])}`)" if x["via"] else "") for x in ind[:12])
                + ("…" if len(ind) > 12 else "")]
        o.append("")
    else:
        o += ["No new or worsened threat is above policy for this revision, and every changed file was "
              "classified. Residual risk and exceptions are listed below.", ""]

    # Q1
    o += ["## 1. What are we working on?", ""]
    if r["model_diff"]:
        o += ["| Element | Change | Where | Facts (evidence state) |", "|---|---|---|---|"]
        for e in r["model_diff"]:
            facts = "<br>".join(f"{_cell(f['fact'])} — *{f['state']}*" for f in e["facts"]) or "—"
            where = f"`{e['file']}:{e['line']}`" if e["line"] else f"`{e['file']}`"
            o.append(f"| `{_cell(e['id'])}` | {e['change']} | {where} | {facts} |")
    else:
        o.append("No modelled element (route, cloud resource, workflow) was added, changed or removed.")
    cov = r["coverage"]
    o += ["", "Changed files: " + ", ".join(f"{len(cov[k])} {k}" for k in
                                             ("analysed", "no-impact", "ignored", "delegated", "gate-config"))
          + f", **{len(cov['gaps'])} coverage gap(s)**."]
    caps = r.get("capabilities") or []
    if caps:
        o += ["", "<details" + (" open" if any(c["state"] in ("unsupported", "unknown") for c in caps) else "")
              + "><summary>What tsumikai could and could not analyse in this repository</summary>", "",
              "| Component | Coverage | Detail |", "|---|---|---|"]
        o += [f"| {_cell(c['component'])} | {CAP[c['state']]} | {_cell(c['reason'])} |" for c in caps]
        o += ["", "</details>", ""]
    if cov["delegated"]:
        o.append(f"Dependency manifests ({', '.join(cov['delegated'])}) are left to your SCA tool, not judged here.")
    if r["ctm"]["tm_update_needed"]:
        o.append("**`potential-tm-update`**: this change adds or removes elements the service model does not "
                 "yet describe. Update `.tsumikai/model.yaml` (asset, sensitivity, privileged/public routes).")
    o.append("")

    # Q2
    o += ["## 2. What can go wrong?", ""]
    for eid, rows in r["stride"].items():
        if not rows:
            continue
        o += [f"<details><summary>STRIDE for <code>{eid}</code></summary>", "",
              "| Category | Applies? | Why | Control status |", "|---|---|---|---|"]
        for row in rows:
            o.append(f"| {row['category']} | {'yes' if row['applicable'] else 'no'} | {_cell(row['reason'])} "
                     f"| {row['status']} |")
        if not eid.startswith("route:"):
            o.append("| other categories | — | no rule matched; that is not proof of absence | — |")
        o += ["", "</details>", ""]
    live = [t for t in threats if t["disposition"] in ("block", "review", "advisory", "accepted")]
    if live:
        o += ["| | Threat | STRIDE | Severity | Status / confidence | Evidence |", "|---|---|---|---|---|---|"]
        for t in live:
            o.append(f"| {ICON[t['disposition']]} | {_cell(t['title'])} `{t['fingerprint']}` | "
                     f"{', '.join(t['stride'])} | {t['severity']} | {t['status']} / {t['confidence']} ({t['change']}) "
                     f"| {_evidence(t)} |")
        o.append("")
    else:
        o += ["No open threats on changed elements.", ""]

    # Q3
    o += ["## 3. What are we going to do about it?", ""]
    todo = [t for t in threats if t["disposition"] in ("block", "review", "advisory") and t["remediation"]]
    if not todo:
        o += ["Nothing to remediate for this change.", ""]
    for t in todo:
        m = t["remediation"]
        o += [f"<details{' open' if t['disposition'] != 'advisory' else ''}><summary>{ICON[t['disposition']]} "
              f"<b>{t['title']}</b> → {m['control']} {m['name']}"
              + (f" ({m['cwe']})" if m.get("cwe") else "") + "</summary>", "",
              f"**Scenario.** {t['scenario']}  ", f"**Impact.** {t['impact']}  ",
              f"**Where.** `{m['where']}`  ", f"**The control must.** {m['enforce']}", ""]
        if m.get("alternatives"):
            o += [f"**Requirement.** {m['requires']}. Each control counts only through its own passing bound "
                  "test; a failing test is never outvoted by an alternative.", "",
                  "| Control | What it must enforce |", "|---|---|"]
            o += [f"| `{x['control']}` {_cell(x['name'])} | {_cell(x['enforce'])} |" for x in m["alternatives"]]
            o.append("")
        if m.get("note"):
            o += [f"> {m['note']}", ""]
        if m.get("reference"):
            o += [f"**Existing pattern in this repository.** {m['reference']}", ""]
        if m.get("snippet"):
            o += [f"```{m.get('lang', '')}", m["snippet"].rstrip(), "```", ""]
        if m.get("mitigation"):
            o += [f"**Until it is fixed (temporary mitigation).** {m['mitigation']}", ""]
        o += ["**Acceptance criteria**"] + [f"- {a}" for a in m["acceptance"]] + [""]
        if m.get("test"):
            o += ["**Verification test** (bind it so the gate can see it)", f"```{m.get('test_lang', '')}",
                  m["test"].rstrip(), "```", ""]
        if m.get("residual"):
            o += [f"**Residual risk once the control is in place.** {m['residual']}", ""]
        o += [f"**Clears the gate when:** {m['clears']}  ", m["exception"], "", "</details>", ""]

    # Q4
    o += ["## 4. Did we do a good job?", ""]
    mit = by("mitigated")
    verified = [t for t in mit if t["status"] == "verified"]
    o.append(f"- **Controls in place:** {len(mit)} threat(s) mitigated, {len(verified)} of them proven by a "
             "passing bound test on this revision.")
    for t in by("accepted"):
        e = t["exception"]
        o.append(f"- **Accepted risk (visible exception):** {t['title']} `{t['fingerprint']}` — approved by "
                 f"{e['approved_by']}, owner {e['owner']}, expires {e['expires']}. Reason: {e['reason']}"
                 + (f" Compensating control: {e['compensating_control']}" if e.get("compensating_control") else ""))
    for p in r["exception_problems"]:
        o.append(f"- **Exception not applied:** `{p['fingerprint']}` — {p['problem']}.")
    debt = by("debt")
    if debt:
        overdue = [t for t in debt if (t.get("debt") or {}).get("overdue")]
        o.append(f"- **Baseline debt (not introduced here):** {len(debt)} open threat(s), {len(overdue)} overdue.")
        o += ["", "<details><summary>Baseline debt</summary>", "", "| Threat | Severity | Owner | Due |", "|---|---|---|---|"]
        for t in debt:
            d = t.get("debt") or {}
            o.append(f"| {_cell(t['title'])} `{t['fingerprint']}` | {t['severity']} | {d.get('owner') or 'unassigned'} "
                     f"| {d.get('due') or 'run `tsumikai baseline`'}{' ⚠ overdue' if d.get('overdue') else ''} |")
        o += ["", "</details>"]
    if cov["gaps"]:
        o.append(f"- **Not covered:** {len(cov['gaps'])} changed file(s)/value(s) could not be analysed.")
    for g in cov["gaps"]:
        if g.get("reviewed_by"):
            o.append(f"- **Coverage gap reviewed by {g['reviewed_by']}:** `{g['where']}`.")
    for n in r["notes"]:
        o.append(f"- {n}")
    if r["bindings"]:
        o += ["", "<details><summary>Verification evidence: which test proves which control</summary>", "",
              "| Control | Element | Test | JUnit result |", "|---|---|---|---|"]
        for b in r["bindings"]:
            new = " — **added in this change: check it really exercises the control**" if b["added_in_this_change"] else ""
            o.append(f"| {b['control']} | `{_cell(b['target'])}` | `{_cell(b['test'])}` (`{b['where']}`){new} | {b['outcome']} |")
        o += ["", "A passing result shows the bound test passed. Whether the test is a meaningful check of the "
              "control is a reviewer's judgement.", "", "</details>"]
    if r["ctm"]["checklist"]:
        o += ["", "<details><summary>Continuous threat modelling checklist triggered by this change</summary>", ""]
        o += [f"- **If** {c['if']}, **then** {c['then']}. ({c['control']})" for c in r["ctm"]["checklist"]]
        o += ["", "</details>"]
    o += ["", "<sub>Scope of this decision: the elements above, at this revision"
          + (f", for `{r['environment']}`" if r["environment"] else "")
          + ". Static analysis shows that a control is applied, not that its logic is right; that is what the "
            "bound verification tests are for. Green means policy was met, not that no risk remains.</sub>", ""]
    return "\n".join(o)


def console(r: dict) -> str:
    o = [LIGHT[r["verdict"]] + f"  ({r['service']} @ {r['revision']})"]
    for grp in _grouped(r["gate_items"]):
        g = grp[0]
        if len(grp) < 3:
            for g in grp:
                o.append(f"  {ICON[g['level']]} {g['title']}\n       why:    {g['reason']}\n       clears: {g['clears']}")
        else:
            names = ", ".join(x["element"].split(":", 1)[1] for x in grp[:5]) + ("…" if len(grp) > 5 else "")
            o.append(f"  {ICON[g['level']]} {g['control']} on {len(grp)} elements: {names}\n       why:    {g['reason']}\n"
                     f"       clears: a passing test bound to {g['control']} on each (run `tsumikai impact` for the list)")
    i = r.get("impact")
    if i:
        o.append(f"  impact: {i['files_changed']} file(s) changed; routes: {len(i['routes_added'])} added, "
                 f"{len(i['routes_changed_directly'])} changed, {len(i['routes_affected_indirectly'])} affected "
                 f"through code they call; controls: {i['controls_required']} apply, {i['controls_verified']} "
                 f"proven, {i['controls_outstanding']} outstanding")
    weak = [c for c in r.get("capabilities") or [] if c["state"] in ("unsupported", "unknown")]
    for c in weak[:4]:
        o.append(f"  not analysed: {c['component']}: {c['reason']}")
    skipped = r.get("untracked") or []
    if skipped:
        o.append(f"  not evaluated: {len(skipped)} untracked file(s) ({', '.join(skipped[:5])}"
                 + ("…" if len(skipped) > 5 else "") + "). Stage them with `git add` to include them.")
    n = lambda d: sum(1 for t in r["threats"] if t["disposition"] == d)  # noqa: E731
    o.append(f"  threats: {n('block')} blocking, {n('review')} need review, {n('advisory')} advisory, "
             f"{n('accepted')} accepted, {n('debt')} baseline debt, {n('mitigated')} mitigated; "
             f"{len(r['coverage']['gaps'])} coverage gap(s)")
    return "\n".join(o)
