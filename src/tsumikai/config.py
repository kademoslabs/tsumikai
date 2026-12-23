"""Loads the owner-reviewed service model, the gate policy, exceptions and the control catalogue."""
from __future__ import annotations

import datetime as dt
import hashlib
from fnmatch import fnmatch
from pathlib import Path

import yaml

from .extract_python import check_text
from .model import SENSITIVITY, SEVERITIES

DATA = Path(__file__).parent / "data"
DIR = ".tsumikai"

DEFAULT_POLICY = {
    "gate": {
        "block_at": "high",          # confirmed new/worsened residual risk at or above this -> red
        "review_at": "high",         # unresolved new/worsened risk at or above this -> amber
        "amber_blocks": True,        # amber holds the merge (exit code 2)
        "existing_debt": "advisory", # advisory | baseline-only (must be listed in the reviewed baseline) | gate
        "convention_breach": "block",  # block | review: a strict marker is absent and nothing verifies the control
        "coverage_gaps": "review",   # review | advisory
        "inputs_from": "base",       # base | head-if-codeowners : where model/exceptions/baseline are read from
        "reopen_on_change": True,    # existing open threats re-enter the gate when their element changes
    },
    "evidence": {
        "require_revision": False,   # True: JUnit files must name the revision they were produced from
        # Where evidence came from (docs/provenance.md). mode: off | report (diagnostics only) | require
        # (only evidence a CI provider confirmed gets credit).
        "provenance": {"mode": "report", "repository": None, "producers": [], "max_age_hours": 24},
        # Proposed threat scenarios (--hypotheses). required: a change to the model is held for review
        # unless a hypotheses file is supplied whose provenance is verified against these producers.
        "hypotheses": {"required": False, "producers": []},
    },
    "external_findings": {"trusted": []},      # "tool/rule" globs whose findings may block without human triage
    "mandatory_controls": ["CTL-TENANT-ISOLATION", "CTL-OBJECT-OWNERSHIP", "CTL-AUTHZ", "CTL-DATA-EXPOSURE"],
    "allowed_public_ports": [80, 443],
    "debt_due_days": {"critical": 7, "high": 30, "medium": 90, "low": 180},
}


def to_date(v) -> dt.date | None:
    if isinstance(v, dt.datetime):
        return v.date()
    if isinstance(v, dt.date):
        return v
    if isinstance(v, str):
        try:
            return dt.date.fromisoformat(v)
        except ValueError:
            return None
    return None


def _merge(base: dict, over: dict) -> dict:
    out = dict(base)
    for k, v in (over or {}).items():
        out[k] = _merge(base[k], v) if isinstance(v, dict) and isinstance(base.get(k), dict) else v
    return out


def _route_match(pattern: str, method: str, path: str) -> bool:
    pattern = pattern.strip()
    if " " in pattern:
        return fnmatch(f"{method} {path}", pattern)
    return fnmatch(path, pattern)


class Config:
    def __init__(self, model_text: str | None, policy_text: str | None, exceptions_text: str | None,
                 baseline_text: str | None, today: dt.date, environment: str | None = None,
                 policy_source: str = "built-in defaults"):
        self.model = yaml.safe_load(model_text) if model_text else {}
        self.model = self.model or {}
        self.has_model = bool(model_text)
        self.policy_raw = (yaml.safe_load(policy_text) if policy_text else {}) or {}
        self.policy = _merge(DEFAULT_POLICY, self.policy_raw)
        prov = (self.policy.get("evidence") or {}).get("provenance")
        if isinstance(prov, dict) and prov.get("mode") is False:
            prov["mode"] = "off"      # YAML reads a bare `off` as false
        self.policy_source = policy_source
        self.policy_hash = hashlib.sha256((policy_text or "defaults").encode()).hexdigest()[:16]
        self.exceptions = ((yaml.safe_load(exceptions_text) or {}) if exceptions_text else {}).get("exceptions") or []
        self.baseline_raw = ((yaml.safe_load(baseline_text) or {}) if baseline_text else {}).get("debt") or []
        self.baseline = {d["fingerprint"]: d for d in self.baseline_raw if isinstance(d, dict) and d.get("fingerprint")}
        self.catalog = yaml.safe_load((DATA / "controls.yaml").read_text())
        # Owner-defined controls from the model extend the catalogue. They never replace a built-in one.
        custom = self.model.get("controls")
        for cid, c in (custom.items() if isinstance(custom, dict) else []):
            if cid not in self.catalog["controls"] and isinstance(c, dict):
                self.catalog["controls"][cid] = {
                    **c, "name": str(c.get("name") or cid), "enforce": " ".join(str(c.get("enforce") or "").split()),
                    "acceptance": [str(x) for x in c.get("acceptance") or []], "custom": True}
        self.today = today
        self.environment = environment
        self.inputs_source = "head revision"
        self.pending: list = []        # .tsumikai files edited by the change but not applied to this decision
        self.reviewed_by: str | None = None
        self.service = self.model.get("service") or {}
        self.name = self.service.get("name", "unnamed-service")
        self.mandatory = set(self.policy["mandatory_controls"])

    # ---- service facts -------------------------------------------------
    @property
    def default_sensitivity(self) -> str:
        return self.service.get("default_sensitivity", "internal")

    @property
    def internet_facing(self) -> bool:
        return self.service.get("exposure", "internet") != "internal"

    def severity(self, base: int, sensitivity: str, cap: str | None = None) -> str:
        """base 1..3 (rule weight) adjusted by data sensitivity and exposure."""
        adj = {"public": -1, "internal": 0, "confidential": 1, "restricted": 2}.get(sensitivity, 0)
        n = base + adj + (0 if self.internet_facing else -1)
        n = max(1, min(4, n))
        if cap:
            n = min(n, SEVERITIES.index(cap) + 1)
        return SEVERITIES[n - 1]

    def ignored(self, path: str) -> bool:
        return any(fnmatch(path, g) for g in (self.model.get("scope") or {}).get("ignore") or [])

    def conv(self, name: str) -> dict:
        c = (self.model.get("conventions") or {}).get(name) or {}
        return {"markers": c.get("markers") or [], "strict": bool(c.get("strict")), "example": c.get("example"),
                "checks": [t for t in map(check_text, c.get("checks") or []) if t]}

    def _best_asset(self, hits: list) -> dict | None:
        if not hits:
            return None
        return max(hits, key=lambda a: SENSITIVITY.index(a.get("sensitivity", "internal")))

    def asset_for_route(self, method: str, path: str) -> dict | None:
        return self._best_asset([a for a in self.model.get("assets") or []
                                 if any(_route_match(g, method, path) for g in a.get("routes") or [])])

    def asset_for_resource(self, candidates: list) -> dict | None:
        return self._best_asset([a for a in self.model.get("assets") or []
                                 if any(fnmatch(c, g) for g in a.get("resources") or [] for c in candidates)])

    def match_routes(self, key: str, method: str, path: str) -> bool:
        return any(_route_match(g, method, path) for g in (self.model.get("routes") or {}).get(key) or []
                   if isinstance(g, str))

    def public_route(self, method: str, path: str) -> dict | None:
        for e in (self.model.get("routes") or {}).get("public") or []:
            e = {"route": e} if isinstance(e, str) else e
            if _route_match(e.get("route", ""), method, path):
                return e
        return None

    def lapsed_assumptions(self) -> list:
        return [a for a in self.model.get("assumptions") or []
                if (to_date(a.get("review_by")) or self.today) < self.today]

    def assumption(self, control_id: str, method: str, path: str) -> tuple:
        """An owner-confirmed fact (e.g. 'the gateway authenticates every request').
        Returns (valid assumption or None, lapsed assumption or None): a lapsed one no longer counts."""
        lapsed = None
        for a in self.model.get("assumptions") or []:
            if a.get("control") != control_id or not a.get("confirmed_by"):
                continue
            if not any(_route_match(g, method, path) for g in a.get("scope") or ["*"]):
                continue
            review = to_date(a.get("review_by"))
            if review and review < self.today:
                lapsed = a
                continue
            return a, None
        return None, lapsed

    # ---- exceptions ----------------------------------------------------
    def exception_for(self, fp: str) -> tuple[dict | None, str]:
        """Returns (exception, problem). A valid exception has an approver, owner, reason and unexpired date."""
        problem = ""
        for e in self.exceptions:
            if e.get("fingerprint") != fp:
                continue
            envs = e.get("environments") or ["*"]
            if self.environment and "*" not in envs and self.environment not in envs:
                problem = f"exception exists but not for environment '{self.environment}'"
                continue
            missing = [k for k in ("approved_by", "owner", "reason", "expires") if not e.get(k)]
            if missing:
                problem = f"exception is missing {', '.join(missing)}"
                continue
            exp = to_date(e["expires"])
            if exp is None or exp < self.today:
                problem = f"exception expired on {e['expires']}"
                continue
            return {**e, "expires": str(exp)}, ""
        return None, problem
