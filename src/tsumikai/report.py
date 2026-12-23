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


def architecture_lines(r: dict) -> list:
    a = r.get("architecture")
    if not a:
        return []
    return [("Components declared", a["components_declared"]),
            ("Data flows declared", a["flows_declared"]),
            ("Trust boundaries declared", a["boundaries_declared"]),
            ("Components modified directly", len(a["direct_components"])),
            ("Components affected indirectly", len(a["indirect_components"])),
            ("Data flows affected", len(a["flows_affected"])),
            ("Data flows removed", len(a["flows_removed"])),
            ("Trust boundaries affected", len(a["boundaries_affected"])),
            ("Invariants affected", len(a["invariants"])),
            ("Controls requiring reassessment", len(a["controls_to_reassess"])),
            ("Unresolved architectural assumptions", len(a["unresolved_assumptions"])),
            ("Dependency cycles", len(a["cycles"])),
            ("Changed source files with no component", len(a["unmapped_files"]))]


def architecture(r: dict) -> str:
    a = r.get("architecture")
    if not a:
        return "No components, data flows or trust boundaries are declared in the model."
    o = [f"{r['service']} @ {r['revision']}" + (f" vs {r['base']}" if r["base"] else " (full review)"), ""]
    o += [f"  {k:46} {v}" for k, v in architecture_lines(r)]
    d = a.get("declared") or {}
    if d.get("components"):
        o += ["", "Declared components"]
        o += [f"  {c['id']}   {c['type']}" + (f"   {', '.join(c['paths'])}" if c["paths"] else "")
              for c in d["components"]]
    if d.get("flows"):
        o += ["", "Declared data flows"]
        o += [f"  {f['id']}   {f['source']} -> {f['destination']}"
              + (f"   carries {', '.join(f['data'])}" if f["data"] else "")
              + (f"   crosses {', '.join(f['crosses'])}" if f["crosses"] else "")
              + ("   (provisional)" if f["confidence"] == "provisional" else "") for f in d["flows"]]
    if d.get("boundaries"):
        o += ["", "Declared trust boundaries"]
        o += [f"  {b['id']}   {', '.join(b['components']) or 'no components'}" for b in d["boundaries"]]
    for title, key in (("Directly modified components", "direct_components"),
                       ("Upstream dependencies", "upstream_components"),
                       ("Downstream dependencies", "downstream_components"),
                       ("Affected data flows", "flows_affected"),
                       ("Added data flows", "flows_added"),
                       ("Removed data flows", "flows_removed"),
                       ("Data flows whose endpoint is no longer declared", "flows_detached"),
                       ("Affected trust boundaries", "boundaries_affected"),
                       ("Affected invariants", "invariants")):
        if a[key]:
            o += ["", title] + [f"  {x}" for x in a[key]]
    if a["indirect_components"]:
        o += ["", "Indirect dependencies (the component itself was not edited)"]
        o += [f"  {x['id']}   {x['direction']}   {x['hops']} hop(s) via {', '.join(x['via'])}"
              for x in a["indirect_components"]]
    if a["boundaries_crossed"]:
        o += ["", "Flows crossing a trust boundary"]
        o += [f"  {bid}: {', '.join(fids)}" for bid, fids in a["boundaries_crossed"].items() if fids]
    if a["controls_to_reassess"]:
        o += ["", "Controls requiring reassessment"]
        o += [f"  {c['control']} on {c['invariant']}: {c['status']}   evidence required: {c['evidence_required']}"
              for c in a["controls_to_reassess"]]
    if a["unresolved_assumptions"]:
        o += ["", "Unresolved architectural assumptions"] + [f"  {x['detail']}" for x in a["unresolved_assumptions"]]
    if a["cycles"]:
        o += ["", "Dependency cycles"] + [f"  {' -> '.join(c)}" for c in a["cycles"]]
    if a["unmapped_files"]:
        o += ["", "Changed source files with no declared component"] + [f"  {p}" for p in a["unmapped_files"]]
    return "\n".join(o)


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
            ("Accepted threats affected", len(i["accepted_threats_affected"])),
            ("Controls that apply to what changed", i["controls_required"]),
            ("… proven by a passing bound test", i["controls_verified"]),
            ("… seen in code or owner-confirmed", i["controls_observed"]),
            ("… outstanding (hold this change)", i["controls_outstanding"]),
            ("… accepted, below threshold or existing debt", i["controls_accepted_or_debt"])]
    if i.get("architecture"):
        a = i["architecture"]
        rows += [("Components changed directly", len(a["direct_components"])),
                 ("Components affected indirectly", len(a["indirect_components"])),
                 ("Data flows affected", len(a["flows_affected"])),
                 ("Trust boundaries affected", len(a["boundaries_affected"]))]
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
    if i["accepted_threats_affected"]:
        o += ["", "Accepted threats whose element changed"] + [f"  {x}" for x in i["accepted_threats_affected"]]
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


def provenance_shown(r: dict) -> bool:
    """The provenance section is shown when policy enforces it, a manifest was supplied, or a file was
    rejected. A plain local run with no manifest stays quiet."""
    p = r.get("provenance") or {}
    return bool(p.get("evidence")) and (p["mode"] == "require" or bool(p["manifests"])
                                        or any(e["state"] != "unverified" for e in p["evidence"]))


def provenance_lines(r: dict) -> list:
    p = r["provenance"]
    o = [f"evidence provenance (policy mode: {p['mode']}; checked with: {p['provider'] or 'no CI provider'})"]
    for e in p["evidence"]:
        who = f"{e['job']} in {e['workflow']}, run {e['run_id']} attempt {e['run_attempt']}" if e["manifest"] else "no manifest"
        o.append(f"  {e['state']:19} {e['file']}  [{who}]" + (f"  {e['reason']}" if e["reason"] else ""))
    return o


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


RECON = {"matched": "matched", "source_only": "source only", "specification_only": "specification only",
         "ambiguous": "ambiguous", "conflicting": "conflicting", "unresolved": "unresolved"}


def _recon_summary(c: dict) -> str:
    return ", ".join(f"{n} {RECON[s]}" for s, n in c["summary"].items() if n) or "no operations"


def _recon_side(side, key: str) -> str:
    return f"{side['method']} {side['path']} ({side[key]})" if side else "—"


def reconciliation_lines(r: dict) -> list:
    """Plain-text lines for the API inventory reconciliation: every operation that is not a plain match."""
    c = r.get("contract")
    if not c or "operations" not in c:
        return []
    o = [f"API inventory (source code and OpenAPI compared): {_recon_summary(c)}"]
    o += [f"  document {d['path']}: {d['operations']} operation(s), describes {d['scope']}"
          + ("" if d["state"] == "read" else f" [{d['state']}]") for d in c["documents"]]
    for x in c["operations"]:
        if x["state"] == "matched" and not x["normalised"]:
            continue
        o.append(f"  {RECON[x['state']]:18} source: {_recon_side(x['source'], 'file')}   "
                 f"specification: {_recon_side(x['specification'], 'document')}"
                 + (f"   {x['reason']}" if x["reason"] else ""))
    return o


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
        o += [""] + reconciliation_lines(r)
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

    if r.get("architecture"):
        a = r["architecture"]
        o += ["## Cross-component architecture", "", "| | |", "|---|---:|"]
        o += [f"| {k} | {v} |" for k, v in architecture_lines(r)]
        for title, key in (("Directly modified components", "direct_components"),
                           ("Upstream dependencies", "upstream_components"),
                           ("Downstream dependencies", "downstream_components"),
                           ("Affected data flows", "flows_affected"),
                           ("Removed data flows", "flows_removed"),
                           ("Data flows whose endpoint is no longer declared", "flows_detached"),
                           ("Affected trust boundaries", "boundaries_affected"),
                           ("Affected invariants", "invariants")):
            if a[key]:
                o += ["", f"**{title}:** " + ", ".join(f"`{_cell(x)}`" for x in a[key])]
        if a["indirect_components"]:
            o += ["", "**Indirect dependencies (the component itself was not edited):** " + "; ".join(
                f"`{_cell(x['id'])}` ({x['direction']}, {x['hops']} hop(s) via "
                f"{', '.join('`' + _cell(f) + '`' for f in x['via'])})" for x in a["indirect_components"])]
        crossed = [(bid, fids) for bid, fids in a["boundaries_crossed"].items() if fids]
        if crossed:
            o += ["", "**Flows crossing a trust boundary:** " + "; ".join(
                f"`{_cell(bid)}`: {', '.join('`' + _cell(f) + '`' for f in fids)}" for bid, fids in crossed)]
        if a["controls_to_reassess"]:
            o += ["", "**Controls requiring reassessment**", "", "| Control | Invariant | Status | Evidence required |",
                  "|---|---|---|---|"]
            o += [f"| `{_cell(c['control'])}` | `{_cell(c['invariant'])}` | {_cell(c['status'])} "
                  f"| {_cell(c['evidence_required'])} |" for c in a["controls_to_reassess"]]
        if a["unresolved_assumptions"]:
            o += ["", "**Unresolved architectural assumptions**"]
            o += [f"- {_cell(x['detail'])}" for x in a["unresolved_assumptions"]]
        if a["cycles"]:
            o += ["", "**Dependency cycles:** " + "; ".join(
                " -> ".join(f"`{_cell(c)}`" for c in cyc) for cyc in a["cycles"])
                + ". Traversal stops at components already visited."]
        if a["unmapped_files"]:
            o += ["", "**Incomplete architectural coverage:** changed source files with no declared component: "
                  + ", ".join(f"`{_cell(p)}`" for p in a["unmapped_files"])]
        o.append("")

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
    c = r.get("contract")
    if c and "operations" in c:
        rows = [x for x in c["operations"] if x["state"] != "matched" or x["normalised"]]
        o += ["", "<details" + (" open" if c["summary"]["ambiguous"] or c["summary"]["conflicting"] else "")
              + f"><summary>API inventory: source code and OpenAPI compared ({_recon_summary(c)})</summary>", "",
              "Documents: " + "; ".join(f"`{d['path']}` ({d['operations']} operation(s), describes `{d['scope']}`"
                                        + ("" if d["state"] == "read" else f", {d['state']}") + ")"
                                        for d in c["documents"]), ""]
        if rows:
            o += ["| Result | In source | In specification | Detail |", "|---|---|---|---|"]
            o += [f"| {RECON[x['state']]} | {_cell(_recon_side(x['source'], 'file'))} "
                  f"| {_cell(_recon_side(x['specification'], 'document'))} | {_cell(x['reason'])} |" for x in rows[:40]]
            if len(rows) > 40:
                o += ["", f"…and {len(rows) - 40} more. The JSON decision lists every operation."]
        else:
            o.append("Every operation is in both, with the same method and path.")
        o += ["", "A declaration in OpenAPI is never proof that a control is implemented. Only *matched* "
              "operations are treated as one operation.", "", "</details>", ""]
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
    if provenance_shown(r):
        p = r["provenance"]
        o += ["", "<details><summary>Evidence provenance: where each evidence file came from</summary>", "",
              f"Policy mode: `{p['mode']}`. Checked with: {p['provider'] or 'no CI provider'}.", "",
              "| File | State | Producer | Run | Digest | Reason |", "|---|---|---|---|---|---|"]
        for e in p["evidence"]:
            producer = f"`{_cell(e['job'])}` in `{_cell(e['workflow'])}`" if e["manifest"] else "no manifest"
            run = f"{_cell(e['run_id'])} (attempt {_cell(e['run_attempt'])})" if e["manifest"] else ""
            o.append(f"| `{_cell(e['file'])}` | **{e['state']}** | {producer} | {run} | "
                     f"{('`' + e['digest'] + '`') if e['digest'] else ''} | {_cell(e['reason'])} |")
        o += ["", ("Only `verified` evidence is used." if p["mode"] == "require" else
                   "Provenance is reported and does not change this decision, except that policy requires "
                   "scenarios from an approved job." if (r.get("hypotheses") or {}).get("required") else
                   "Provenance is reported and does not change this decision.")
              + " Provenance shows where a result came from, not that the test or finding is right."
              + (" Scenarios from a hypotheses file are used whatever its state."
                 if any(e["kind"] == "hypotheses" for e in p["evidence"]) else ""),
              "", "</details>"]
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
    a = r.get("architecture")
    if a and any(a[k] for k in ("direct_components", "indirect_components", "flows_affected", "flows_removed",
                                "boundaries_affected", "invariants", "cycles", "unmapped_files")):
        o.append(f"  architecture: {len(a['direct_components'])} component(s) changed directly"
                 + (f" ({', '.join(a['direct_components'])})" if a["direct_components"] else "")
                 + f", {len(a['indirect_components'])} affected indirectly; flows: "
                 f"{len(a['flows_affected'])} affected, {len(a['flows_removed'])} removed; "
                 f"{len(a['boundaries_affected'])} trust boundary(ies), "
                 f"{len(a['invariants'])} invariant(s), {len(a['cycles'])} cycle(s); "
                 f"{len(a['unmapped_files'])} changed file(s) with no component")
    if provenance_shown(r):
        o += ["  " + line for line in provenance_lines(r)]
    if (r.get("contract") or {}).get("operations") is not None:
        o.append(f"  api inventory: {_recon_summary(r['contract'])}")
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
