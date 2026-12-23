"""Checks the .tsumikai/ inputs before they are used to decide anything.

An error means the input cannot be trusted to mean what its author intended (a misspelt key or value
would silently fall back to a default), so `check` refuses to produce a verdict. A warning is reported
and the run continues."""
from __future__ import annotations

import re

import yaml

from . import architecture, compose
from .config import DATA, DIR, Config, to_date
from .extract_python import check_text
from .model import SENSITIVITY, SEVERITIES

MODEL_KEYS = {"version", "service", "assets", "routes", "conventions", "assumptions", "invariants", "scope",
              "controls", "components", "flows", "trust_boundaries", "threats"}
THREAT_KEYS = {"id", "element", "title", "stride", "severity", "scenario", "impact", "control", "accepted_by",
               "accepted_on", "proposed_by", "cites"}
COMPONENT_KEYS = {"id", "type", "name", "paths", "description"}
FLOW_KEYS = {"id", "source", "destination", "data", "origin", "confidence", "description"}
BOUNDARY_KEYS = {"id", "name", "components", "description"}
CONTROL_KEYS = {"name", "enforce", "acceptance", "cwe", "stride", "mitigation", "residual", "test"}
CONTROL_ID = re.compile(r"^CTL-[A-Z0-9]+(-[A-Z0-9]+)*$")
STRIDE = ["Spoofing", "Tampering", "Repudiation", "Information disclosure", "Denial of service",
          "Elevation of privilege"]
POLICY_KEYS = {"version", "gate", "evidence", "external_findings", "mandatory_controls",
               "allowed_public_ports", "debt_due_days"}
GATE = {
    "block_at": SEVERITIES, "review_at": SEVERITIES, "amber_blocks": [True, False],
    "existing_debt": ["advisory", "baseline-only", "gate"], "convention_breach": ["block", "review"],
    "coverage_gaps": ["review", "advisory"], "inputs_from": ["base", "head-if-codeowners"],
    "reopen_on_change": [True, False],
}
FP = re.compile(r"^TSM-[0-9A-Fa-f]{12}$")


def _producers(err: list, file: str, field: str, producers: list) -> None:
    for i, x in enumerate(producers):
        g = f"{field}.producers[{i}]"
        if not isinstance(x, dict) or not isinstance(x.get("workflow"), str) or not x.get("workflow"):
            err.append((file, g + ".workflow", "missing: the path of the workflow that produces it"))
            continue
        for k in sorted(set(x) - {"workflow", "jobs"}):
            err.append((file, f"{g}.{k}", "unknown setting (misspelt? it would be ignored)"))
        jobs = x.get("jobs") or []
        if not isinstance(jobs, list) or not all(isinstance(j, str) and j for j in jobs):
            err.append((file, g + ".jobs", "must be a list of job names"))


def check(cfg: Config) -> tuple[list, list]:
    """Returns (errors, warnings); each item is (file, field, message)."""
    err, warn = [], []
    controls = set(cfg.catalog["controls"])
    conventions = {c.get("convention") for c in cfg.catalog["controls"].values() if c.get("convention")}
    M, P = f"{DIR}/model.yaml", f"{DIR}/policy.yaml"

    def enum(file, field, value, allowed):
        if value is not None and value not in allowed:
            err.append((file, field, f"`{value}` is not one of {', '.join(map(str, allowed))}"))

    # ---- model
    m = cfg.model
    for k in sorted(set(m) - MODEL_KEYS):
        err.append((M, k, "unknown top-level key (misspelt? it would be ignored)"))
    svc = m.get("service") or {}
    enum(M, "service.exposure", svc.get("exposure"), ["internet", "internal"])
    enum(M, "service.default_sensitivity", svc.get("default_sensitivity"), SENSITIVITY)
    if cfg.has_model and not svc.get("name"):
        warn.append((M, "service.name", "missing; threat fingerprints include the service name"))
    seen = set()
    for i, a in enumerate(m.get("assets") or []):
        f = f"assets[{i}]"
        if not a.get("id"):
            err.append((M, f, "asset has no id"))
        elif a["id"] in seen:
            err.append((M, f, f"duplicate asset id `{a['id']}`"))
        seen.add(a.get("id"))
        enum(M, f + ".sensitivity", a.get("sensitivity"), SENSITIVITY)
        enum(M, f + ".exposure", a.get("exposure"), ["private", "public"])
        if a.get("exposure") == "public" and not a.get("approved_by"):
            warn.append((M, f, "public asset without approved_by: public access to it is not treated as approved"))
    for i, r in enumerate((m.get("routes") or {}).get("public") or []):
        if not (isinstance(r, dict) and r.get("approved_by")):
            name = r.get("route") if isinstance(r, dict) else r
            warn.append((M, f"routes.public[{i}]",
                         f"`{name}` has no approved_by, so the route is still required to authenticate. "
                         'Write it as {route: "...", approved_by: "...", reason: "..."}'))
    for k in sorted(set(m.get("conventions") or {}) - conventions):
        err.append((M, f"conventions.{k}", f"unknown convention; known: {', '.join(sorted(conventions))}"))
    for k, c in sorted((m.get("conventions") or {}).items()):
        for i, expr in enumerate((c or {}).get("checks") or []):
            if check_text(expr) is None:
                err.append((M, f"conventions.{k}.checks[{i}]", f"`{expr}` is not a Python expression. Write the "
                            "condition of the `if` that starts the handler, such as \"'user' not in session\""))
    for i, a in enumerate(m.get("assumptions") or []):
        f = f"assumptions[{i}]"
        if a.get("control") not in controls:
            err.append((M, f + ".control", f"`{a.get('control')}` is not a control in the catalogue"))
        if not a.get("confirmed_by"):
            warn.append((M, f, "no confirmed_by: an unconfirmed assumption is not evidence"))
        if a.get("review_by") is None:
            warn.append((M, f, "no review_by date: the assumption never comes up for re-confirmation"))
        elif to_date(a["review_by"]) is None:
            err.append((M, f + ".review_by", f"`{a['review_by']}` is not a date (YYYY-MM-DD)"))
        elif to_date(a["review_by"]) < cfg.today:
            warn.append((M, f, f"due for review on {a['review_by']}: it no longer counts as evidence"))
    # ---- owner-declared architecture
    for key in ("components", "flows", "trust_boundaries"):
        if m.get(key) is not None and not isinstance(m.get(key), list):
            err.append((M, key, "must be a list of declarations"))
    components: dict = {}
    for i, c in enumerate(architecture.declared(m, "components")):
        f = f"components[{i}]"
        cid = str(c["id"])
        if not cid.strip():
            err.append((M, f + ".id", "empty: a component needs a stable id"))
        elif cid in components:
            err.append((M, f + ".id", f"duplicate component id `{cid}`"))
        else:
            components[cid] = c
        for k in sorted(set(c) - COMPONENT_KEYS):
            err.append((M, f"{f}.{k}", f"unknown key; known: {', '.join(sorted(COMPONENT_KEYS))}"))
        ctype = str(c.get("type") or "service")
        if ctype not in architecture.COMPONENT_TYPES:
            warn.append((M, f + ".type", f"`{ctype}` is not a known component type; the id and paths still work"))
        paths = c.get("paths") or []
        if not isinstance(paths, list) or any(not isinstance(p, str) for p in paths):
            err.append((M, f + ".paths", "must be a list of repository path globs"))
    flows: dict = {}
    for i, flow in enumerate(architecture.declared(m, "flows")):
        f = f"flows[{i}]"
        fid = str(flow["id"])
        if not fid.strip():
            err.append((M, f + ".id", "empty: a flow needs a stable id"))
        elif fid in flows:
            err.append((M, f + ".id", f"duplicate flow id `{fid}`"))
        else:
            flows[fid] = flow
        for k in sorted(set(flow) - FLOW_KEYS):
            err.append((M, f"{f}.{k}", f"unknown key; known: {', '.join(sorted(FLOW_KEYS))}"))
        for end in ("source", "destination"):
            ref = str(flow.get(end) or "")
            if not ref:
                err.append((M, f"{f}.{end}", f"missing: a directed flow needs a {end} component"))
            elif ref not in components:
                err.append((M, f"{f}.{end}", f"`{ref}` is not a declared component"
                            + (": " + ", ".join(sorted(components)) if components else "; declare components first")))
        data = flow.get("data") or []
        if not isinstance(data, list) or any(not isinstance(d, str) for d in data):
            err.append((M, f + ".data", "must be a list of data names carried by the flow"))
        enum(M, f + ".origin", flow.get("origin"), architecture.ORIGINS)
        enum(M, f + ".confidence", flow.get("confidence"), architecture.CONFIDENCES)
        if (str(flow.get("origin") or "declared") == "inferred"
                and str(flow.get("confidence") or "") == "confirmed"):
            err.append((M, f + ".confidence", "an inferred flow cannot be confirmed; leave confidence unset "
                        "(provisional) or change origin"))
    boundaries: dict = {}
    for i, b in enumerate(architecture.declared(m, "trust_boundaries")):
        f = f"trust_boundaries[{i}]"
        bid = str(b["id"])
        if not bid.strip():
            err.append((M, f + ".id", "empty: a trust boundary needs a stable id"))
        elif bid in boundaries:
            err.append((M, f + ".id", f"duplicate trust boundary id `{bid}`"))
        else:
            boundaries[bid] = b
        for k in sorted(set(b) - BOUNDARY_KEYS):
            err.append((M, f"{f}.{k}", f"unknown key; known: {', '.join(sorted(BOUNDARY_KEYS))}"))
        members = b.get("components") or []
        if not isinstance(members, list):
            err.append((M, f + ".components", "must be a list of component ids"))
        else:
            for ref in members:
                if str(ref) not in components:
                    err.append((M, f + ".components", f"`{ref}` is not a declared component"))
    custom = m.get("controls") or {}
    if not isinstance(custom, dict):
        err.append((M, "controls", "must be a mapping of control ID to its definition"))
        custom = {}
    builtin = set(yaml.safe_load((DATA / "controls.yaml").read_text())["controls"])
    for cid, c in custom.items():
        f = f"controls.{cid}"
        if cid in builtin:
            err.append((M, f, "is a built-in control and cannot be redefined; choose another ID"))
            continue
        if not CONTROL_ID.match(str(cid)):
            err.append((M, f, "a control ID is CTL- followed by upper-case letters, digits and hyphens"))
        if not isinstance(c, dict):
            err.append((M, f, "must be a mapping with at least name and enforce"))
            continue
        for k in sorted(set(c) - CONTROL_KEYS):
            err.append((M, f"{f}.{k}", f"unknown key; known: {', '.join(sorted(CONTROL_KEYS))}"))
        for k in ("name", "enforce"):
            if not c.get(k):
                err.append((M, f"{f}.{k}", "missing: say what the control is and what it must enforce"))
        if not c.get("acceptance"):
            warn.append((M, f, "no acceptance criteria: reviewers cannot tell what a bound test should assert"))
        for s in c.get("stride") or []:
            enum(M, f + ".stride", s, STRIDE)
    seen = set()
    for i, inv in enumerate(m.get("invariants") or []):
        f = f"invariants[{i}]"
        if not inv.get("id"):
            err.append((M, f, "invariant has no id"))
        elif inv["id"] in seen:
            err.append((M, f, f"duplicate invariant id `{inv['id']}`"))
        seen.add(inv.get("id"))
        if not (inv.get("statement") or inv.get("description")):
            err.append((M, f, "invariant has no statement"))
        if not (inv.get("applies_to") or inv.get("flows") or inv.get("components")):
            err.append((M, f + ".applies_to", "empty: name the routes (\"GET /exports/*\"), files "
                        "(\"app/worker.py\"), flows or components in the flow"))
        for key, known in (("flows", flows), ("components", components)):
            refs = inv.get(key) or []
            if not isinstance(refs, list):
                err.append((M, f"{f}.{key}", "must be a list of ids"))
                continue
            for ref in refs:
                if str(ref) not in known:
                    err.append((M, f"{f}.{key}", f"`{ref}` is not a declared {key[:-1]}"))
        if not inv.get("required_controls"):
            err.append((M, f + ".required_controls", "empty: an invariant needs at least one control to verify"))
        else:
            try:
                for c in compose.leaves(compose.parse(inv["required_controls"])):
                    if c not in controls:
                        err.append((M, f + ".required_controls", f"`{c}` is not a control in the catalogue or "
                                    "under `controls` in this model"))
            except ValueError as e:
                err.append((M, f + ".required_controls", str(e)))
        enum(M, f + ".severity", inv.get("severity"), SEVERITIES)
    accepted = m.get("threats") or []
    if not isinstance(accepted, list):
        err.append((M, "threats", "must be a list of accepted threats"))
        accepted = []
    seen = set()
    for i, d in enumerate(accepted):
        f = f"threats[{i}]"
        if not isinstance(d, dict):
            err.append((M, f, "must be a mapping with id, element, title, control and accepted_by"))
            continue
        for k in sorted(set(d) - THREAT_KEYS):
            err.append((M, f"{f}.{k}", "unknown key (misspelt? it would be ignored)"))
        tid = d.get("id")
        if not isinstance(tid, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", tid):
            err.append((M, f + ".id", "missing or not a plain id such as THR-001"))
        elif tid in seen:
            err.append((M, f + ".id", f"duplicate threat id `{tid}`"))
        seen.add(tid)
        el = d.get("element")
        if not isinstance(el, str) or not re.match(r"^(route|tf|workflow):.", el):
            err.append((M, f + ".element", "missing: the element the threat sits on, written as in the report, "
                        "for example \"route:GET /exports/{export_id}/download\""))
        if not d.get("title"):
            err.append((M, f + ".title", "missing: a short name for the threat"))
        if not d.get("control"):
            err.append((M, f + ".control", "missing: the control that answers this threat. Without one, nothing "
                        "can show the threat is dealt with"))
        elif d["control"] not in controls:
            err.append((M, f + ".control", f"`{d['control']}` is not a control in the catalogue or under "
                        "`controls` in this model"))
        if not d.get("accepted_by"):
            err.append((M, f + ".accepted_by", "missing: who agreed this threat is real. A threat nobody "
                        "accepted is a hypothesis, and belongs in a hypotheses file"))
        enum(M, f + ".severity", d.get("severity"), SEVERITIES)
        for s in d.get("stride") or []:
            enum(M, f + ".stride", s, STRIDE)
        if not d.get("scenario"):
            warn.append((M, f + ".scenario", "empty: reviewers cannot tell what a bound test should attempt"))

    # ---- policy
    p = cfg.policy_raw
    for k in sorted(set(p) - POLICY_KEYS):
        err.append((P, k, "unknown top-level key (misspelt? it would be ignored)"))
    for k, v in (p.get("gate") or {}).items():
        if k not in GATE:
            err.append((P, f"gate.{k}", "unknown gate setting (misspelt? it would be ignored)"))
        else:
            enum(P, f"gate.{k}", v, GATE[k])
    for c in p.get("mandatory_controls") or []:
        if c not in controls:
            err.append((P, "mandatory_controls", f"`{c}` is not a control in the catalogue"))
    for k in (p.get("debt_due_days") or {}):
        enum(P, "debt_due_days", k, SEVERITIES)
    prov = (p.get("evidence") or {}).get("provenance") if isinstance(p.get("evidence"), dict) else None
    if prov is not None and not isinstance(prov, dict):
        err.append((P, "evidence.provenance", "must be a mapping"))
    elif prov:
        f = "evidence.provenance"
        for k in sorted(set(prov) - {"mode", "repository", "producers", "max_age_hours"}):
            err.append((P, f"{f}.{k}", "unknown setting (misspelt? it would be ignored)"))
        enum(P, f + ".mode", "off" if prov.get("mode") is False else prov.get("mode"), ["off", "report", "require"])
        repo = prov.get("repository")
        if repo is not None and not (isinstance(repo, str) and re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", repo)):
            err.append((P, f + ".repository", f"`{repo}` is not a repository name (owner/name)"))
        age = prov.get("max_age_hours")
        if age is not None and (isinstance(age, bool) or not isinstance(age, (int, float)) or age <= 0):
            err.append((P, f + ".max_age_hours", f"`{age}` is not a positive number of hours"))
        producers = prov.get("producers") or []
        if not isinstance(producers, list):
            err.append((P, f + ".producers", "must be a list of {workflow, jobs}"))
            producers = []
        _producers(err, P, f, producers)
        if prov.get("mode") == "require" and not producers:
            err.append((P, f + ".producers", "empty: with mode `require` no evidence could ever be verified. "
                        "Name the workflow and jobs that produce it"))

    hyp = (p.get("evidence") or {}).get("hypotheses") if isinstance(p.get("evidence"), dict) else None
    if hyp is not None and not isinstance(hyp, dict):
        err.append((P, "evidence.hypotheses", "must be a mapping"))
    elif hyp:
        f = "evidence.hypotheses"
        for k in sorted(set(hyp) - {"required", "producers"}):
            err.append((P, f"{f}.{k}", "unknown setting (misspelt? it would be ignored)"))
        enum(P, f + ".required", hyp.get("required"), [True, False])
        producers = hyp.get("producers") or []
        if not isinstance(producers, list):
            err.append((P, f + ".producers", "must be a list of {workflow, jobs}"))
            producers = []
        _producers(err, P, f, producers)
        if hyp.get("required") is True:
            if not producers:
                err.append((P, f + ".producers", "empty: with `required: true` no hypotheses file could ever be "
                            "verified. Name the workflow and job that propose scenarios"))
            if isinstance(prov, dict) and prov.get("mode") in ("off", False):
                err.append((P, f + ".required", "needs evidence.provenance.mode `report` or `require`: with "
                            "`off` the origin of a hypotheses file is never checked"))
            evidence_jobs = {(x.get("workflow"), j) for x in (prov or {}).get("producers") or []
                             if isinstance(x, dict) for j in (x.get("jobs") or [""])} if isinstance(prov, dict) else set()
            for x in producers:
                if isinstance(x, dict) and any((x.get("workflow"), j) in evidence_jobs for j in (x.get("jobs") or [""])):
                    warn.append((P, f + ".producers", f"`{x.get('workflow')}` names a job that also produces "
                                 "test evidence. A job that runs the change's own code is not an independent "
                                 "source of scenarios"))

    # ---- exceptions and baseline
    E, B = f"{DIR}/exceptions.yaml", f"{DIR}/baseline.yaml"
    for i, e in enumerate(cfg.exceptions):
        f = f"exceptions[{i}]"
        if not FP.match(str(e.get("fingerprint") or "")):
            err.append((E, f + ".fingerprint", f"`{e.get('fingerprint')}` is not a threat ID (TSM- and 12 hex digits)"))
        missing = [k for k in ("approved_by", "owner", "reason", "expires") if not e.get(k)]
        if missing:
            warn.append((E, f, f"missing {', '.join(missing)}: the exception is not applied"))
        elif to_date(e["expires"]) is None:
            err.append((E, f + ".expires", f"`{e['expires']}` is not a date (YYYY-MM-DD)"))
        elif to_date(e["expires"]) < cfg.today:
            warn.append((E, f, f"expired on {e['expires']}: the exception is not applied"))
    for i, d in enumerate(cfg.baseline_raw):
        f = f"debt[{i}]"
        if not isinstance(d, dict) or not FP.match(str(d.get("fingerprint") or "")):
            err.append((B, f + ".fingerprint", "missing or not a threat ID (TSM- and 12 hex digits)"))
            continue
        if not d.get("owner") or d.get("owner") == "unassigned":
            warn.append((B, f, f"`{d['fingerprint']}` has no owner"))
        if d.get("due") and to_date(d["due"]) is None:
            err.append((B, f + ".due", f"`{d['due']}` is not a date (YYYY-MM-DD)"))
        elif d.get("due") and to_date(d["due"]) < cfg.today:
            warn.append((B, f, f"`{d['fingerprint']}` was due on {d['due']}"))
    return err, warn


def fmt(items: list) -> list:
    return [f"{file}: {field}: {msg}" for file, field, msg in items]
