"""Checks the .tsumikai/ inputs before they are used to decide anything.

An error means the input cannot be trusted to mean what its author intended (a misspelt key or value
would silently fall back to a default), so `check` refuses to produce a verdict. A warning is reported
and the run continues."""
from __future__ import annotations

import re

import yaml

from . import compose
from .config import DATA, DIR, Config, to_date
from .model import SENSITIVITY, SEVERITIES

MODEL_KEYS = {"version", "service", "assets", "routes", "conventions", "assumptions", "invariants", "scope",
              "controls"}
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
        if isinstance(r, dict) and not r.get("approved_by"):
            warn.append((M, f"routes.public[{i}]", "no approved_by: the route is still required to authenticate"))
    for k in sorted(set(m.get("conventions") or {}) - conventions):
        err.append((M, f"conventions.{k}", f"unknown convention; known: {', '.join(sorted(conventions))}"))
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
        if not inv.get("applies_to"):
            err.append((M, f + ".applies_to", "empty: name the routes (\"GET /exports/*\") and files (\"app/worker.py\") in the flow"))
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
