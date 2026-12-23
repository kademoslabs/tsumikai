"""Question 2 — what can go wrong? STRIDE rules per element, each mapped to one catalogue control.

A rule never asserts more than its evidence supports:
  confirmed   the configuration or test result was observed (can turn the gate red)
  unresolved  we found no evidence of the control; that is not proof it is absent (amber at most)
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from . import compose
from .config import DIR, Config
from .extract_iac import Expr
from .model import SEVERITIES, Element, Evidence, Threat, fingerprint

MUTATING = {"POST", "PUT", "PATCH", "DELETE"}
PRIV_HINT = {"admin", "internal", "manage", "management", "sudo", "superuser"}
AUTH_HINT = {"login", "signin", "token", "password", "reset", "otp", "mfa", "register", "signup"}
ADMIN_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 1433: "MSSQL", 1521: "Oracle",
               6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch", 11211: "Memcached", 2379: "etcd"}
OPEN_CIDRS = {"0.0.0.0/0", "::/0"}
PRIVESC = {"iam:*", "iam:passrole", "iam:createpolicyversion", "iam:attachrolepolicy", "iam:attachuserpolicy",
           "iam:putrolepolicy", "iam:putuserpolicy", "iam:createaccesskey", "iam:updateassumerolepolicy"}
UNTRUSTED = re.compile(
    r"\$\{\{[^}]*(github\.event\.(issue\.(title|body)|pull_request\.(title|body|head\.ref|head\.label)|"
    r"comment\.body|review\.body|review_comment\.body|discussion\.(title|body)|head_commit\.message|"
    r"commits[^}]*message)|github\.head_ref)[^}]*\}\}")


@dataclass
class Ctx:
    cfg: Config
    tests: dict  # (control_id, element_id) -> [binding with "outcome"]
    threats: dict = field(default_factory=dict)
    matrix: dict = field(default_factory=dict)   # element_id -> STRIDE rows (incl. ruled-out categories)
    unknowns: list = field(default_factory=list)  # (element_id, what could not be resolved)

    def add(self, el: Element, rule_id, stride, title, scenario, impact, severity, control, status,
            confidence, evidence, prohibited=False, why="", requires="", alternatives=()):
        fp = fingerprint(self.cfg.name, el.id, rule_id)
        self.threats[fp] = Threat(rule_id, stride, title, el.id, el.file, el.line, scenario, impact, severity,
                                  control, status, confidence, evidence, fp, prohibited,
                                  requires=requires, alternatives=list(alternatives))
        for cat in stride:
            self.matrix.setdefault(el.id, []).append(
                {"category": cat, "rule": rule_id, "applicable": True, "reason": why or title, "status": status})

    def rule_out(self, el: Element, cat: str, rule_id: str, reason: str):
        self.matrix.setdefault(el.id, []).append(
            {"category": cat, "rule": rule_id, "applicable": False, "reason": reason, "status": "n/a"})


# --------------------------------------------------------------------- routes

def _marker_hit(names: set, markers: list) -> str | None:
    for m in markers:
        for n in names:
            if n == m or n.endswith("." + m):
                return n
    return None


def _inline_hit(cfg, opening: list, wanted: list) -> str | None:
    """The handler's opening check that is one of `wanted`. Only checks the model declares may come
    before it: any other early exit is a way out of the handler that runs before the check."""
    declared = {k for name in cfg.model.get("conventions") or {} for k in cfg.conv(name)["checks"]}
    for k in opening:
        if k in wanted:
            return k
        if k not in declared:
            return None
    return None


NO_CREDIT = {
    "errored": "errored before it could judge the control (fixture or setup failure)",
    "ambiguous": "matched testcases in more than one class or file; add junit=CLASSNAME::NAME to the binding",
    "skipped": "was skipped (or is an expected failure)",
    "not-run": "has no matching JUnit result for this revision",
    "no-assertions": "contains no assertion, so passing proves nothing",
    "expected-failure": "is marked xfail or skip, so it cannot verify the control",
}


def test_state(ctx: Ctx, control: str, el: Element):
    """Behavioural evidence for (control, element). Returns (status or None, evidence, any bound)."""
    ev = []
    bound = ctx.tests.get((control, el.id), [])
    for b in bound:
        why = NO_CREDIT.get(b["outcome"])
        ev.append(Evidence(f"test-{b['outcome']}", f"{b['func']} is bound to this control"
                           + (f" but {why}" if why else ""), f"{b['file']}:{b['line']}"))
    outcomes = [b["outcome"] for b in bound]
    if "failed" in outcomes:
        return "failed", ev, True
    if bound and all(o == "passed" for o in outcomes):
        return "verified", ev, True
    return None, ev, bool(bound)


def control_state(ctx: Ctx, control: str, el: Element, extra_hit: str | None = None):
    """Evidence ladder: passing bound test > marker in code / owner-confirmed assumption > nothing."""
    cfg, p = ctx.cfg, el.props
    cdef = cfg.catalog["controls"][control]
    conv = cfg.conv(cdef.get("convention", ""))
    loc = f"{el.file}:{el.line}"
    status, ev, bound = test_state(ctx, control, el)
    if status:
        return status, "confirmed", ev

    names = set(p["decorators"]) | set(p["depends"]) | set(p["calls"])
    hit = _marker_hit(names, conv["markers"]) or extra_hit
    inline = _inline_hit(cfg, p.get("checks") or [], conv["checks"])
    assumption, lapsed = cfg.assumption(control, p["method"], p["path"])
    if hit and p.get("declared_only"):
        ev.append(Evidence("inferred", f"`{hit}` is declared for this operation in the API contract; the "
                           "implementation was not analysed, so this needs a passing bound test or an "
                           "owner-confirmed assumption", loc))
        return "unverified", "unresolved", ev
    if hit or inline:
        via = (p.get("via") or {}).get(hit)
        ev.append(Evidence("observed", f"`{hit}` on handler `{p['handler']}`"
                           + (f", reached through `{via}()`" if via else ""), loc) if hit else
                  Evidence("observed", f"handler `{p['handler']}` starts with `if {inline}:` and that branch "
                           "always leaves the function", loc))
        if control in cfg.mandatory:
            ev.append(Evidence("missing", "mandatory control: needs a passing bound test for this revision "
                               + ("(the bound test earned no credit)" if bound else "(none bound)")))
            return "unverified", "unresolved", ev
        return "implemented", "confirmed", ev
    if assumption:
        ev.append(Evidence("owner-confirmed", f"{assumption.get('statement', assumption.get('id'))} "
                           f"(confirmed by {assumption['confirmed_by']})",
                           f".tsumikai/model.yaml assumptions/{assumption.get('id', '?')}"))
        return "implemented", "confirmed", ev
    if lapsed:
        ev.append(Evidence("expired", f"assumption `{lapsed.get('id', '?')}` (confirmed by "
                           f"{lapsed['confirmed_by']}) was due for review on {lapsed.get('review_by')} and no "
                           "longer counts; its owner must re-confirm it", ".tsumikai/model.yaml"))
    if conv["markers"] or conv["checks"]:
        known = conv["markers"] + [f"if {k}:" for k in conv["checks"]]
        ev.append(Evidence("missing", f"none of the {cdef['convention']} markers "
                           f"({', '.join(known)}) on handler `{p['handler']}`", loc))
    else:
        ev.append(Evidence("unknown", f"no `{cdef['convention']}` convention declared in .tsumikai/model.yaml, "
                           "so the control cannot be recognised in code", loc))
    if conv["strict"]:
        # A convention breach is a policy fact (owners require this marker). It is not a demonstration
        # that the security property fails: a passing bound test still verifies the control.
        ev.append(Evidence("owner-confirmed", f"the model makes the {cdef['convention']} markers mandatory "
                           "(strict). This is a convention breach; it does not show the control fails",
                           ".tsumikai/model.yaml"))
        return "convention_breach", "confirmed", ev
    return "not_evidenced", "unresolved", ev


def invariant_rules(ctx: Ctx, el: Element):
    """A business invariant spans several components. Each required control needs its own passing test
    bound to the invariant; tests on a single route do not show the property holds across the flow.

    `required_controls` may compose controls (see compose.py). Each member of the outer all_of is one
    obligation and one threat, so a satisfied alternative never hides a missing mandatory control."""
    inv, p = el.props["inv"], el.props
    stmt = " ".join(str(inv.get("statement") or inv.get("description") or "").split())
    el.facts.append((f"invariant: {stmt}", "owner-confirmed"))
    el.facts.append((f"spans {len(p['routes'])} route(s) and {len(p['files'])} file(s)"
                     + ("" if p["routes"] or p["files"] else ": applies_to matches nothing in this repository"),
                     "observed" if p["routes"] or p["files"] else "unknown"))
    sev = inv.get("severity") if inv.get("severity") in SEVERITIES else "high"
    catalog = ctx.cfg.catalog["controls"]
    for ob in compose.obligations(compose.parse(inv.get("required_controls"))):
        controls, single = compose.leaves(ob), ob[0] == "ctl"
        state, ev, bound_any = {}, [], []
        for control in controls:
            status, tev, bound = test_state(ctx, control, el)
            state[control] = status or "not_evidenced"
            if bound:
                bound_any.append(control)
            if single:
                ev += tev
                if not status:
                    ev.append(Evidence("missing", f"no passing test is bound to {control} on `{el.id}`"
                                       + (" (the bound test earned no credit)" if bound else "")))
            else:
                ev += [Evidence(e.state, e.detail.replace("this control", control), e.source) for e in tev]
                if not bound:
                    ev.append(Evidence("missing", f"no test is bound to {control} on `{el.id}`"))
        status = compose.evaluate(ob, state.get)
        requires = "" if single else compose.words(ob)
        if not single:
            met = [c for c in controls if state[c] == "verified"]
            failed = [c for c in controls if state[c] == "failed"]
            if status == "verified":
                ev.append(Evidence("observed", f"requirement met ({requires}): proven for {', '.join(met)}"))
            elif status == "failed":
                ev.append(Evidence("missing", f"the test bound to {', '.join(failed)} failed. A failing control "
                                   f"is not outvoted by an alternative ({requires}): fix it, or remove the "
                                   "binding if that control is no longer how the requirement is met"))
            else:
                ev.append(Evidence("missing", f"requirement not met ({requires})"
                                   + (f": so far only {', '.join(met)} is proven" if met else
                                      ": none of these has a passing bound test")))
        # the control to work on: one that failed, else one the team has started on, else the first written
        lead = next((c for c in controls if state[c] == "failed"), None) or next(
            (c for c in bound_any if state[c] != "verified"), None) or next(
            (c for c in controls if state[c] != "verified"), controls[0])
        stride = list(inv.get("stride") or [])
        for c in ([] if stride else controls):
            stride += [s for s in (catalog.get(c) or {}).get("stride") or [] if s not in stride]
        ctx.add(el, f"TM-INVARIANT/{compose.key(ob)}", stride,
                f"Invariant {inv['id']} is not verified for {requires or controls[0]}",
                f"A change to any component in the flow ({', '.join((p['routes'] + p['files'])[:6]) or 'none matched'}) "
                f"breaks: {stmt}", inv.get("impact") or "The business rule fails even though each route "
                "passes its own checks.", sev, lead, status,
                "confirmed" if status in ("verified", "failed") else "unresolved", ev, why=stmt,
                requires=requires, alternatives=[] if single else controls)


def threat_rules(ctx: Ctx, el: Element):
    """A threat scenario a reviewer accepted into the model. Someone proposed it (an agent or a person);
    an owner agreed it is real and named the control that answers it. From then on it is part of the
    model: it counts only through a passing test bound to that control on the threat itself, and a
    failing test blocks. A change to the element it sits on re-opens it while it is unverified."""
    d, target = el.props["thr"], el.props["target"]
    control, where = str(d["control"]), f"{DIR}/model.yaml threats/{d['id']}"
    title = " ".join(str(d.get("title") or "").split())
    el.facts.append((f"accepted threat on `{d.get('element')}`: {title}", "owner-confirmed"))
    el.facts.append((f"accepted by {d.get('accepted_by')}" + (f" on {d['accepted_on']}" if d.get("accepted_on") else ""),
                     "owner-confirmed"))
    if d.get("proposed_by"):
        el.facts.append((f"first proposed by {d['proposed_by']}, as recorded when it was accepted", "unknown"))
    if target is None:
        el.facts.append((f"`{d.get('element')}` is not in this revision: the threat applies to nothing here", "unknown"))
    status, ev, bound = test_state(ctx, control, el)
    if not status:
        ev.append(Evidence("missing", f"no passing test is bound to {control} on `{el.id}`"
                           + (" (the bound test earned no credit)" if bound else "")))
    ev.append(Evidence("owner-confirmed", f"accepted into the model by {d.get('accepted_by')}"
                       + (f" on {d['accepted_on']}" if d.get("accepted_on") else ""), where))
    cdef = ctx.cfg.catalog["controls"].get(control) or {}
    ctx.add(el, "TM-ACCEPTED", list(d.get("stride") or cdef.get("stride") or ["Unclassified"]), title,
            " ".join(str(d.get("scenario") or title).split()),
            " ".join(str(d.get("impact") or "The accepted scenario can be carried out.").split()),
            d.get("severity") if d.get("severity") in SEVERITIES else "high", control,
            status or "not_evidenced", "confirmed" if status else "unresolved", ev, why=title)


def route_rules(ctx: Ctx, el: Element):
    cfg, p = ctx.cfg, el.props
    m, path, route = p["method"], p["path"], f"{p['method']} {p['path']}"
    asset = cfg.asset_for_route(m, path)
    sens = asset["sensitivity"] if asset and asset.get("sensitivity") else cfg.default_sensitivity
    segs = set(path.strip("/").lower().split("/"))
    public = cfg.public_route(m, path)
    priv_owner, priv_hint = cfg.match_routes("privileged", m, path), bool(segs & PRIV_HINT)
    privileged = priv_owner or priv_hint
    mutating = m in MUTATING

    el.facts.append((f"{route} handled by `{p['handler']}` ({p['framework']})", "observed"))
    el.facts.append((f"data: asset `{asset['id']}`, sensitivity {sens}", "owner-confirmed") if asset else
                    (f"data: no asset mapped; assuming service default sensitivity ({sens})", "inferred"))
    if privileged:
        el.facts.append(("privileged operation", "owner-confirmed" if priv_owner else "inferred"))
    if public and public.get("approved_by"):
        el.facts.append((f"public (unauthenticated) by approval of {public['approved_by']}", "owner-confirmed"))
    elif public:
        el.facts.append(("listed as public in the model without approved_by: still required to authenticate",
                         "unknown"))

    def rule(cat, rule_id, control, applies, reason, title, scenario, impact, base, cap=None, extra=None):
        if not applies:
            ctx.rule_out(el, cat, rule_id, reason)
            return
        status, conf, ev = control_state(ctx, control, el, extra)
        ctx.add(el, rule_id, [cat], title, scenario, impact, cfg.severity(base, sens, cap), control,
                status, conf, ev, why=reason)

    # Spoofing
    approved = bool(public and public.get("approved_by"))
    rule("Spoofing", "TM-S-AUTHN", "CTL-AUTHN", not approved,
         f"approved public route ({public.get('approved_by')}: {public.get('reason', 'no reason given')})"
         if approved else "listed under routes.public without approved_by, so it still needs a verified caller"
         if public else "every non-public entry point needs a verified caller",
         f"Unauthenticated access to {route}",
         f"An anonymous caller invokes {route} directly and the handler runs without a verified identity.",
         f"Anyone on the network path can read or change {sens} data served by this route.", 3)

    # Tampering
    has_body = m in ("POST", "PUT", "PATCH")
    rule("Tampering", "TM-T-INPUT", "CTL-INPUT-VALIDATION", has_body,
         "state-changing method accepts a caller-controlled body" if has_body
         else f"{m} carries no request body to validate",
         f"Unvalidated input changes state via {route}",
         f"A caller sends unexpected or extra fields to {route} (e.g. tenant, owner, role) and the "
         "handler applies them.",
         "Stored data is modified in ways the caller is not entitled to.", 2, cap="medium",
         extra="typed request model" if p.get("typed_body") else None)

    # Repudiation
    audit = privileged or (mutating and sens in ("confidential", "restricted"))
    rule("Repudiation", "TM-R-AUDIT", "CTL-AUDIT", audit,
         "privileged or sensitive state change must be attributable" if audit
         else "not privileged and does not change sensitive data",
         f"Unattributable action via {route}",
         f"An actor performs {route} and later denies it; no audit record ties the action to an identity.",
         "Incidents cannot be investigated and misuse cannot be proven.", 2, cap="medium")

    # Information disclosure (cross-tenant)
    multi = bool(cfg.service.get("multi_tenant"))
    if not multi:
        applies, why = False, "service is not declared multi-tenant in the model"
    elif asset is not None and "tenant_scoped" in asset:
        applies = bool(asset["tenant_scoped"])
        why = (f"asset `{asset['id']}` is tenant-scoped" if applies
               else f"asset `{asset['id']}` is declared not tenant-scoped (owner-confirmed)")
    elif p["params"]:
        applies, why = True, f"route takes an object reference ({', '.join(p['params'])}) in a multi-tenant service (inferred)"
    else:
        applies, why = False, "no object reference and no tenant-scoped asset mapped"
    rule("Information disclosure", "TM-I-TENANT", "CTL-TENANT-ISOLATION", applies, why,
         f"Cross-tenant access via {route}",
         f"A member of tenant A calls {route} with an identifier that belongs to tenant B and the handler "
         "looks the object up without applying the caller's tenant.",
         f"One tenant reads or changes another tenant's {sens} data.", 3)

    # Information disclosure (another user's record). Opt-in: only when the model lists owned routes.
    if (cfg.model.get("routes") or {}).get("owned"):
        owned = cfg.match_routes("owned", m, path)
        rule("Information disclosure", "TM-I-OWNER", "CTL-OBJECT-OWNERSHIP", owned,
             "declared in the model as serving records that belong to one user (routes.owned)" if owned
             else "not listed under routes.owned in the model",
             f"Access to another user's record via {route}",
             f"A logged-in user calls {route} with an identifier that belongs to someone else and the handler "
             "returns or changes the record without checking who owns it.",
             f"Any user can read or change other users' {sens} data.", 3)

    # Denial of service
    hint = bool(segs & AUTH_HINT) and cfg.internet_facing
    expensive = cfg.match_routes("expensive", m, path)
    dos = bool(public) or expensive or hint
    rule("Denial of service", "TM-D-RATE", "CTL-RATE-LIMIT", dos,
         ("public route" if public else "declared expensive in the model" if expensive
          else "authentication endpoint on an internet-facing service (inferred)") if dos
         else "not public, not declared expensive, not an authentication endpoint",
         f"Unbounded calls to {route}",
         f"A caller invokes {route} in a loop (credential guessing, or repeatedly triggering expensive work).",
         "Service degradation for other users, or brute-forced credentials.", 2, cap="medium")

    # Elevation of privilege
    rule("Elevation of privilege", "TM-E-AUTHZ", "CTL-AUTHZ", privileged,
         ("declared privileged in the model" if priv_owner else "path looks administrative (inferred)")
         if privileged else "not classified as a privileged operation",
         f"Privileged operation {route} without a permission check",
         f"An ordinary authenticated user calls {route} and the handler performs the privileged action "
         "because it checks identity but not permission.",
         f"Any user can act as an administrator over {sens} data.", 3)


# ------------------------------------------------------------------ terraform

def _as_list(v) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _policy_statements(v):
    """Normalise an IAM policy (dict, JSON string) into statements. Returns None when unresolvable."""
    if isinstance(v, Expr):
        return [] if "aws_iam_policy_document" in v else None  # data documents are analysed on their own
    if isinstance(v, str):
        try:
            v = json.loads(v)
        except ValueError:
            return None
    if not isinstance(v, dict):
        return None
    out = []
    for s in _as_list(v.get("Statement")):
        if not isinstance(s, dict):
            return None
        pr = s.get("Principal")
        principals = ([str(pr)] if isinstance(pr, str) else
                      [str(x) for val in pr.values() for x in _as_list(val)] if isinstance(pr, dict) else [])
        out.append({"effect": s.get("Effect", "Allow"), "actions": [str(a) for a in _as_list(s.get("Action"))],
                    "resources": [str(r) for r in _as_list(s.get("Resource"))], "principals": principals,
                    "condition": bool(s.get("Condition"))})
    return out


def _doc_statements(body: dict) -> list:
    out = []
    for s in _as_list(body.get("statement")):
        if not isinstance(s, dict):
            continue
        principals = [str(i) for pb in _as_list(s.get("principals")) if isinstance(pb, dict)
                      for i in _as_list(pb.get("identifiers"))]
        out.append({"effect": s.get("effect", "Allow"), "actions": [str(a) for a in _as_list(s.get("actions"))],
                    "resources": [str(r) for r in _as_list(s.get("resources"))], "principals": principals,
                    "condition": bool(s.get("condition"))})
    return out


def tf_rules(ctx: Ctx, el: Element):
    cfg, typ, body = ctx.cfg, el.props["type"], el.props["body"]
    src = f"{el.file}:{el.line}" if el.line else el.file

    def unknown(attr):
        ctx.unknowns.append((el.id, f"`{attr}` on {el.name} is not statically resolvable "
                             f"({str(body.get(attr))[:60]}); supply the effective plan with --tf-plan"))

    def exposure(rule_id, title, how, stride, scenario=None):
        refs = re.findall(r"\b(?:aws|google|azurerm)_\w+\.\w+", " ".join(str(v) for v in body.values()))
        names = [str(body[k]) for k in ("bucket", "identifier", "cluster_identifier", "name", "instance",
                                        "storage_account_name") if isinstance(body.get(k), str)]
        asset = cfg.asset_for_resource([el.name] + refs + names)
        ev = [Evidence("observed", how, src)]
        if asset and asset.get("exposure") == "public":
            ev.append(Evidence("owner-confirmed", f"asset `{asset['id']}` is approved for public exposure "
                               f"by {asset.get('approved_by', 'model owners')}", ".tsumikai/model.yaml"))
            status, conf, sev, proh = "implemented", "confirmed", "low", False
            el.facts.append((f"public exposure approved (asset `{asset['id']}`)", "owner-confirmed"))
        elif asset:
            sens = asset.get("sensitivity", "confidential")
            ev.append(Evidence("owner-confirmed", f"asset `{asset['id']}` is classified {sens}, "
                               f"exposure {asset.get('exposure', 'private')}", ".tsumikai/model.yaml"))
            status, conf, proh = "missing", "confirmed", True
            sev = "critical" if sens == "restricted" else "high"
            el.facts.append((f"stores asset `{asset['id']}` ({sens}, private)", "owner-confirmed"))
        else:
            ev.append(Evidence("unknown", "this store is not classified as an asset in .tsumikai/model.yaml, "
                               "so whether public exposure is acceptable is undecided"))
            status, conf, sev, proh = "not_evidenced", "unresolved", "high", False
            el.facts.append(("data classification of this store", "unknown"))
        ctx.add(el, rule_id, stride, title,
                scenario or f"Anyone on the internet reaches {el.name} because {how}.",
                "Bulk disclosure (and, if writable, tampering) of the stored data.",
                sev, "CTL-DATA-EXPOSURE", status, conf, ev, proh)

    el.facts.append((f"{el.name} declared ({el.props['source']})", "observed"))

    if typ in ("aws_s3_bucket", "aws_s3_bucket_acl"):
        acl = body.get("acl")
        if isinstance(acl, Expr):
            unknown("acl")
        elif acl in ("public-read", "public-read-write", "authenticated-read"):
            exposure("TF-PUBLIC-STORE", f"Public ACL on {el.name}", f'acl = "{acl}"',
                     ["Information disclosure"] + (["Tampering"] if acl == "public-read-write" else []))
    if typ == "aws_s3_bucket_public_access_block":
        flags = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
        off = [f for f in flags if body.get(f) is False]
        for f in flags:
            if isinstance(body.get(f), Expr):
                unknown(f)
        if off:
            exposure("TF-PUBLIC-STORE", f"Public access block disabled on {el.name}",
                     f"{', '.join(off)} = false", ["Information disclosure"],
                     f"The safeguard that stops {el.name} being made public is off ({', '.join(off)} = false). "
                     "This setting alone does not show objects are readable today: any public ACL or bucket "
                     "policy, now or later, would take effect.")
    if typ == "aws_s3_bucket_policy":
        st = _policy_statements(body.get("policy"))
        if st is None:
            unknown("policy")
        elif any(s["effect"] == "Allow" and "*" in s["principals"] and not s["condition"] for s in st):
            exposure("TF-PUBLIC-STORE", f"Bucket policy on {el.name} allows any principal",
                     'an Allow statement has Principal "*" and no Condition', ["Information disclosure"])
    if typ in ("aws_db_instance", "aws_rds_cluster_instance", "aws_redshift_cluster"):
        pa = body.get("publicly_accessible")
        if isinstance(pa, Expr):
            unknown("publicly_accessible")
        elif pa is True:
            exposure("TF-PUBLIC-DB", f"Database {el.name} is publicly accessible",
                     "publicly_accessible = true", ["Information disclosure"])

    # network ingress
    ingress = []
    if typ == "aws_security_group":
        ingress = [i for i in _as_list(body.get("ingress")) if isinstance(i, dict)]
    elif typ == "aws_security_group_rule" and body.get("type") == "ingress":
        ingress = [body]
    elif typ == "aws_vpc_security_group_ingress_rule":
        ingress = [{**body, "cidr_blocks": _as_list(body.get("cidr_ipv4")),
                    "ipv6_cidr_blocks": _as_list(body.get("cidr_ipv6")), "protocol": body.get("ip_protocol")}]
    bad_admin, bad_other = [], []

    def port_range(lo, hi):
        if lo is None:
            bad_admin.append("all ports")
            return
        admin = [f"{port}/{name}" for port, name in ADMIN_PORTS.items() if lo <= port <= hi]
        if admin:
            bad_admin.extend(admin)
        elif not all(port in cfg.policy["allowed_public_ports"] for port in range(lo, min(hi, lo + 1024) + 1)):
            bad_other.append(f"{lo}-{hi}" if lo != hi else str(lo))

    def port_spec(spec):
        spec = str(spec).strip()
        if spec in ("*", "", "all", "None"):
            port_range(None, None)
        elif re.fullmatch(r"\d+(-\d+)?", spec):
            lo, _, hi = spec.partition("-")
            port_range(int(lo), int(hi or lo))

    # GCP
    if typ == "google_compute_firewall" and str(body.get("direction", "INGRESS")).upper() != "EGRESS":
        src_ranges = _as_list(body.get("source_ranges"))
        if isinstance(body.get("source_ranges"), Expr) or any(isinstance(x, Expr) for x in src_ranges):
            unknown("source_ranges")
        elif OPEN_CIDRS & set(src_ranges):
            for allow in [a for a in _as_list(body.get("allow")) if isinstance(a, dict)]:
                ports = _as_list(allow.get("ports"))
                for spec in ports or ["*"]:
                    port_spec(spec)
    if typ in ("google_storage_bucket_iam_member", "google_storage_bucket_iam_binding",
               "google_storage_bucket_access_control"):
        who = [str(x) for k in ("member", "members", "entity") for x in _as_list(body.get(k))]
        if any(isinstance(body.get(k), Expr) for k in ("member", "members", "entity")):
            unknown("member")
        elif any(w in ("allUsers", "allAuthenticatedUsers") for w in who):
            exposure("TF-PUBLIC-STORE", f"{el.name} grants bucket access to everyone",
                     f"{[w for w in who if w.startswith('all')][0]} is granted {body.get('role', 'access')}",
                     ["Information disclosure"])
    if typ == "google_sql_database_instance":
        nets = [n for st in _as_list(body.get("settings")) if isinstance(st, dict)
                for ipc in _as_list(st.get("ip_configuration")) if isinstance(ipc, dict)
                for n in _as_list(ipc.get("authorized_networks")) if isinstance(n, dict)]
        if any(n.get("value") in OPEN_CIDRS for n in nets):
            exposure("TF-PUBLIC-DB", f"Database {el.name} accepts connections from the internet",
                     "authorized_networks includes 0.0.0.0/0", ["Information disclosure"])
    if typ in ("google_project_iam_member", "google_project_iam_binding"):
        role, who = body.get("role"), [str(x) for k in ("member", "members") for x in _as_list(body.get(k))]
        if isinstance(role, Expr):
            unknown("role")
        elif role == "roles/owner" or (role == "roles/editor" and any(w.startswith("all") for w in who)):
            ctx.add(el, "TF-IAM-ADMIN", ["Elevation of privilege"], f"{el.name} grants project Owner",
                    f"Whoever holds {', '.join(who) or 'this binding'} controls every resource in the project.",
                    "Total loss of the cloud project.", "critical", "CTL-LEAST-PRIVILEGE", "missing", "confirmed",
                    [Evidence("observed", f"role = {role}", src)], prohibited=True)
        elif role == "roles/editor":
            ctx.add(el, "TF-IAM-BROAD", ["Elevation of privilege"], f"{el.name} grants project Editor",
                    "Editor can modify almost every resource in the project.",
                    "Larger blast radius if the member is compromised.", "medium", "CTL-LEAST-PRIVILEGE",
                    "missing", "confirmed", [Evidence("observed", "role = roles/editor", src)])
    # Azure
    az_rules = [body] if typ == "azurerm_network_security_rule" else (
        [r for r in _as_list(body.get("security_rule")) if isinstance(r, dict)]
        if typ == "azurerm_network_security_group" else [])
    for rule in az_rules:
        if str(rule.get("direction", "")).lower() != "inbound" or str(rule.get("access", "")).lower() != "allow":
            continue
        sources = [str(x) for k in ("source_address_prefix", "source_address_prefixes") for x in _as_list(rule.get(k))]
        if any(isinstance(rule.get(k), Expr) for k in ("source_address_prefix", "source_address_prefixes")):
            unknown("source_address_prefix")
        elif any(x.lower() in ("*", "0.0.0.0/0", "internet", "any", "::/0") for x in sources):
            for spec in [rule.get("destination_port_range")] + _as_list(rule.get("destination_port_ranges")):
                if spec is not None:
                    port_spec(spec)
    if typ == "azurerm_storage_container" and body.get("container_access_type") in ("blob", "container"):
        exposure("TF-PUBLIC-STORE", f"Storage container {el.name} allows anonymous access",
                 f'container_access_type = "{body.get("container_access_type")}"', ["Information disclosure"])
    if typ.startswith("azurerm_") and typ.endswith("_firewall_rule") and (
            body.get("start_ip_address") == "0.0.0.0" and body.get("end_ip_address") == "255.255.255.255"):
        exposure("TF-PUBLIC-DB", f"{el.name} opens the database to every internet address",
                 "start_ip_address 0.0.0.0 to end_ip_address 255.255.255.255", ["Information disclosure"])
    if typ == "azurerm_role_assignment" and body.get("role_definition_name") in ("Owner", "User Access Administrator"):
        ctx.add(el, "TF-IAM-PRIVESC", ["Elevation of privilege"],
                f"{el.name} assigns {body['role_definition_name']}",
                f"The principal can grant itself or others any role within the assignment scope.",
                "Privilege escalation across the scope.", "high", "CTL-LEAST-PRIVILEGE", "missing", "confirmed",
                [Evidence("observed", f'role_definition_name = "{body["role_definition_name"]}"', src)],
                prohibited=True)

    for ing in ingress:
        raw = [ing.get("cidr_blocks"), ing.get("ipv6_cidr_blocks")]
        cidrs = [c for r in raw for c in _as_list(r)]
        if any(isinstance(r, Expr) for r in raw) or any(isinstance(c, Expr) for c in cidrs):
            ctx.unknowns.append((el.id, f"ingress source range on {el.name} is not statically resolvable; "
                                 "supply the effective plan with --tf-plan"))
            continue
        if not OPEN_CIDRS & set(cidrs):
            continue
        lo, hi, proto = ing.get("from_port"), ing.get("to_port"), str(ing.get("protocol", "tcp"))
        if proto in ("-1", "all") or not isinstance(lo, (int, float)) or not isinstance(hi, (int, float)):
            bad_admin.append("all ports")
            continue
        port_range(int(lo), int(hi))
    bad_admin, bad_other = sorted(set(bad_admin)), sorted(set(bad_other))
    if bad_admin:
        ctx.add(el, "TF-OPEN-ADMIN-PORT", ["Information disclosure", "Elevation of privilege"],
                f"{el.name} opens {', '.join(bad_admin)} to the internet",
                f"An attacker anywhere on the internet connects to {', '.join(bad_admin)} and attacks the "
                "service directly (credential guessing, unauthenticated protocols, exploits).",
                "Direct compromise of hosts or data stores behind this security group.",
                "critical" if "all ports" in bad_admin else "high", "CTL-NETWORK-EXPOSURE", "missing",
                "confirmed", [Evidence("observed", f"inbound from any internet address to {', '.join(bad_admin)}", src)],
                prohibited=True)
    if bad_other:
        ctx.add(el, "TF-OPEN-PORT", ["Information disclosure", "Denial of service"],
                f"{el.name} opens port {', '.join(bad_other)} to the internet",
                f"Port {', '.join(bad_other)} is reachable from anywhere and is not an approved public port.",
                "Unintended internet exposure of an internal service.", "medium", "CTL-NETWORK-EXPOSURE",
                "missing", "confirmed",
                [Evidence("observed", f"inbound from any internet address to {', '.join(bad_other)}", src)])

    # IAM
    policies = []
    if typ in ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"):
        policies.append(("policy", body.get("policy")))
    if typ == "aws_iam_role":
        policies += [("inline_policy", ip.get("policy")) for ip in _as_list(body.get("inline_policy"))
                     if isinstance(ip, dict) and ip.get("policy") is not None]
    statements = _doc_statements(body) if typ == "aws_iam_policy_document" else []
    for attr, pol in policies:
        st = _policy_statements(pol)
        if st is None:
            unknown(attr)
        else:
            statements += st
    allow = [s for s in statements if s["effect"] == "Allow" and not s["principals"]]
    star = lambda s: "*" in s["resources"]  # noqa: E731
    if any("*" in s["actions"] and star(s) for s in allow):
        ctx.add(el, "TF-IAM-ADMIN", ["Elevation of privilege"], f"{el.name} grants every action on every resource",
                f"Any workload or person holding {el.name} is a full account administrator; compromising "
                "it compromises the account.", "Total loss of the cloud account.", "critical",
                "CTL-LEAST-PRIVILEGE", "missing", "confirmed",
                [Evidence("observed", 'Allow statement with Action "*" and Resource "*"', src)], prohibited=True)
    else:
        esc = sorted({a for s in allow if star(s) for a in s["actions"] if a.lower() in PRIVESC})
        broad = sorted({a for s in allow if star(s) for a in s["actions"] if a.endswith(":*")} - set(esc))
        if esc:
            ctx.add(el, "TF-IAM-PRIVESC", ["Elevation of privilege"],
                    f"{el.name} allows permission management on all resources",
                    f"A holder of {el.name} uses {', '.join(esc)} to grant itself or another role "
                    "administrator rights.", "Privilege escalation to account administrator.", "high",
                    "CTL-LEAST-PRIVILEGE", "missing", "confirmed",
                    [Evidence("observed", f'{", ".join(esc)} allowed on Resource "*"', src)], prohibited=True)
        if broad:
            ctx.add(el, "TF-IAM-BROAD", ["Elevation of privilege"], f"{el.name} grants service-wide wildcards",
                    f"{', '.join(broad)} on every resource gives far more access than the workload needs.",
                    "Larger blast radius if the workload is compromised.", "medium", "CTL-LEAST-PRIVILEGE",
                    "missing", "confirmed",
                    [Evidence("observed", f'{", ".join(broad)} allowed on Resource "*"', src)])
    if typ == "aws_iam_role":
        trust = _policy_statements(body.get("assume_role_policy"))
        if trust is None:
            unknown("assume_role_policy")
        elif any(s["effect"] == "Allow" and "*" in s["principals"] and not s["condition"] for s in trust):
            ctx.add(el, "TF-IAM-OPEN-TRUST", ["Spoofing", "Elevation of privilege"],
                    f"{el.name} can be assumed by any AWS principal",
                    f"A principal in any AWS account calls sts:AssumeRole on {el.name} and receives its "
                    "permissions.", "An outsider operates inside the account with this role's rights.",
                    "critical", "CTL-LEAST-PRIVILEGE", "missing", "confirmed",
                    [Evidence("observed", 'trust policy allows Principal "*" with no Condition', src)],
                    prohibited=True)


# ------------------------------------------------------------------ workflows

def _line(text: str, needle: str) -> int:
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else 1


def workflow_rules(ctx: Ctx, el: Element):
    p = el.props
    text = p["text"]
    el.facts.append((f"triggers: {', '.join(p['triggers']) or 'none'}", "observed"))
    privileged_trigger = [t for t in p["triggers"] if t in ("pull_request_target", "workflow_run")]

    heads = []
    for s in p["steps"]:
        ref = str((s.get("with") or {}).get("ref", ""))
        if str(s.get("uses", "")).startswith("actions/checkout") and re.search(
                r"github\.event\.pull_request\.head|github\.head_ref|github\.event\.workflow_run\.head", ref):
            heads.append((s["job"], ref))
    if privileged_trigger and heads:
        ctx.add(el, "GHA-PWN-REQUEST", ["Elevation of privilege", "Tampering"],
                f"{el.file} runs pull-request code with privileged context",
                f"An outside contributor opens a pull request; `{privileged_trigger[0]}` runs with the base "
                f"repository's secrets and token, and job `{heads[0][0]}` checks out and runs the PR's code.",
                "Theft of repository secrets and write access to the repository and its releases.",
                "critical", "CTL-CI-INTEGRITY", "missing", "confirmed",
                [Evidence("observed", f"trigger `{privileged_trigger[0]}` + checkout of `{heads[0][1]}`",
                          f"{el.file}:{_line(text, heads[0][1])}")], prohibited=True)

    inj = []
    for s in p["steps"]:
        m = UNTRUSTED.search(str(s.get("run", "")))
        if m:
            inj.append((s["job"], m.group(0)))
    if inj:
        ctx.add(el, "GHA-SCRIPT-INJECTION", ["Tampering", "Elevation of privilege"],
                f"{el.file} interpolates attacker-controlled text into a shell script",
                f"An attacker sets the PR title, branch name or comment to shell syntax; job `{inj[0][0]}` "
                f"expands `{inj[0][1]}` inside `run:` and executes it.",
                "Arbitrary command execution in the pipeline with its token and secrets.",
                "high", "CTL-CI-INTEGRITY", "missing", "confirmed",
                [Evidence("observed", f"`{inj[0][1]}` inside a run script", f"{el.file}:{_line(text, inj[0][1])}")],
                prohibited=True)

    perms = [p["permissions"]] + list(p["job_permissions"].values())
    if "write-all" in [x for x in perms if isinstance(x, str)]:
        ctx.add(el, "GHA-WRITE-ALL", ["Elevation of privilege"], f"{el.file} grants the token every write scope",
                "Any compromised step or action in this workflow can push code, publish packages and "
                "change releases.", "Larger blast radius for any pipeline compromise.", "medium",
                "CTL-CI-INTEGRITY", "missing", "confirmed",
                [Evidence("observed", "permissions: write-all", f"{el.file}:{_line(text, 'write-all')}")])

    unpinned = sorted({str(s["uses"]) for s in p["steps"] if isinstance(s.get("uses"), str)
                       and "@" in s["uses"] and not s["uses"].startswith(("./", "docker://", "actions/", "github/"))
                       and not re.fullmatch(r"[0-9a-f]{40}", s["uses"].rsplit("@", 1)[1])})
    if unpinned:
        ctx.add(el, "GHA-UNPINNED-ACTION", ["Tampering"], f"{el.file} uses third-party actions by mutable tag",
                f"The owner of {unpinned[0].split('@')[0]} (or someone who compromises it) moves the tag; "
                "the next run executes their code in this pipeline.",
                "Supply-chain compromise of builds and secrets.", "medium", "CTL-CI-INTEGRITY", "missing",
                "confirmed", [Evidence("observed", f"not pinned to a commit SHA: {', '.join(unpinned)}",
                                       f"{el.file}:{_line(text, unpinned[0])}")])
