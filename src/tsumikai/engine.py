"""Runs the four questions over a base and a head snapshot and decides green / amber / red."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from fnmatch import fnmatch
from string import Template

import yaml

from . import (architecture, compose, detect, extract_django, extract_iac, extract_lex, extract_python, provenance,
               reconcile, rules)
from .config import DIR, Config, _route_match
from .evidence import Junit, comment_bindings, is_test
from .model import STATUS_RANK, Element, Evidence, Threat, fingerprint, sev_rank

NO_IMPACT_EXT = {".md", ".rst", ".txt", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".pdf", ".webp"}
NO_IMPACT_NAMES = {"LICENSE", "NOTICE", ".gitignore", ".gitattributes", ".editorconfig", "CODEOWNERS"}
DEPENDENCY_FILES = {"requirements.txt", "pyproject.toml", "poetry.lock", "Pipfile", "Pipfile.lock", "uv.lock",
                    "setup.cfg", "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
                    "go.mod", "go.sum", "Cargo.toml", "Cargo.lock", "pom.xml", "build.gradle",
                    "build.gradle.kts", "composer.json", "composer.lock", "Gemfile", "Gemfile.lock"}
CODEOWNERS = (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS", ".gitlab/CODEOWNERS")


class RunError(Exception):
    """The evaluator could not establish a trustworthy decision. There is no verdict: not green, not red."""


def kind_of(path: str) -> str | None:
    if path.endswith(".py"):
        return "py"
    if path.endswith(".tf"):
        return "tf"
    if re.match(r"\.github/workflows/[^/]+\.ya?ml$", path):
        return "workflow"
    if extract_lex.OPENAPI_FILE.search(path):
        return "openapi"
    if os.path.splitext(path)[1] in extract_lex.EXTRACTORS:
        return "lex"
    return None


def classify(path: str, cfg: Config) -> str:
    """Which changed files can this tool reason about? Anything it can't is a coverage gap, not a pass."""
    base = os.path.basename(path)
    if path.startswith(DIR + "/"):
        return "gate-config"
    if cfg.ignored(path):
        return "ignored"
    if kind_of(path):
        return "analysed"
    if os.path.splitext(path)[1].lower() in NO_IMPACT_EXT or base in NO_IMPACT_NAMES:
        return "no-impact"
    if base in DEPENDENCY_FILES:
        return "delegated"
    return "unmodelled"


@dataclass
class Analysis:
    elements: dict = field(default_factory=dict)
    threats: dict = field(default_factory=dict)
    matrix: dict = field(default_factory=dict)
    unknowns: list = field(default_factory=list)
    parse_errors: dict = field(default_factory=dict)
    defs: dict = field(default_factory=dict)
    bindings: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    unsupported: dict = field(default_factory=dict)   # path -> frameworks used whose routing is not extracted
    urlconfs: dict = field(default_factory=dict)      # path -> Django URL configuration: constructs, included_by
    django: dict = field(default_factory=dict)        # the Django route inventory: files, routes, unresolved
    path_guards: dict = field(default_factory=dict)   # path -> guards applied to a URL prefix (Express use)
    contract: dict = field(default_factory=dict)      # OpenAPI vs code: the reconciliation (see reconcile.py)


def _extract(kind: str, path: str, text: str):
    try:
        if kind == "py":
            return "ok", {**extract_python.extract(path, text), "unsupported": detect.unsupported(path, text)}
        if kind == "tf":
            return "ok", extract_iac.tf_resources(path, text)
        if kind == "lex":
            data = extract_lex.extract(path, text)
            return "ok", {**data, "unsupported": sorted(set(detect.unsupported(path, text)) | set(data["unresolved"]))}
        if kind == "openapi":
            return "ok", extract_lex.openapi(path, text)
        return "ok", extract_iac.workflow(path, text)
    except (SyntaxError, ValueError, yaml.YAMLError, RecursionError, AttributeError, IndexError) as e:
        return "error", f"{type(e).__name__}: {e}"


def _link_python(pyfiles: dict, notes: list) -> list:
    """Whole-repository pass over the Python files: apply router prefixes and dependencies declared in
    other files (include_router / register_blueprint), and follow each handler into the functions it
    calls (three levels), so controls applied by helpers are seen and a change to a helper marks every
    route that reaches it as changed."""
    files, mod_cache = set(pyfiles), {}

    def module(cur: str, name: str, level: int):
        key = (cur if level else "", name, level)
        if key not in mod_cache:
            parts = [x for x in name.split(".") if x]
            if level:
                base = cur.split("/")[:-1]
                base = base[:len(base) - (level - 1)] if level > 1 else base
                stem = "/".join(base + parts)
                hits = [f for f in (stem + ".py", stem + "/__init__.py") if f in files]
            else:
                stem = "/".join(parts)
                hits = [f for f in files if f in (stem + ".py", stem + "/__init__.py")] or [
                    f for f in files if f.endswith("/" + stem + ".py") or f.endswith("/" + stem + "/__init__.py")]
            mod_cache[key] = hits[0] if len(hits) == 1 else None
        return mod_cache[key]

    def resolve(cur: str, name: str):
        parts = name.split(".")
        imp = pyfiles[cur]["imports"].get(parts[0])
        if not imp:
            return cur, parts[0]
        mod, orig, level = imp
        full = [x for x in mod.split(".") if x] + ([orig] if orig else []) + parts[1:]
        for k in range(len(full), 0, -1):
            f = module(cur, ".".join(full[:k]), level)
            if f:
                return f, (full[k] if k < len(full) else None)
        return None, None

    # (file, router variable) -> every (prefix, dependencies) it is mounted under. A router included twice
    # is two sets of effective routes, and each needs its own evidence.
    mounted: dict = {}
    includes = [(p, inc) for p, d in pyfiles.items() for inc in d["includes"]]
    for _ in range(4):  # nested includes settle in a few passes
        nxt_mounted: dict = {}
        for p, inc in includes:
            tf, ts = resolve(p, inc["target"])
            if tf is None or ts is None:
                continue
            for pp, pd in mounted.get((p, inc["parent"])) or {("", frozenset())}:
                nxt_mounted.setdefault((tf, ts), set()).add((pp + inc["prefix"], frozenset(pd) | frozenset(inc["deps"])))
        mounted = nxt_mounted
    for p, inc in includes:
        if resolve(p, inc["target"])[0] is None:
            notes.append(f"{p}: could not resolve the router `{inc['target']}` passed to include/register; "
                         "its routes keep their local paths.")

    out = []
    for p, d in pyfiles.items():
        for r, (pre, deps) in ((r, m) for r in d["routes"]
                               for m in sorted(mounted.get((p, r["router"])) or {("", frozenset())},
                                               key=lambda m: (m[0], sorted(m[1])))):
            path = (pre + r["path"]) if pre else r["path"]
            depends, calls, via, digests, seen = set(r["depends"]) | set(deps), set(r["calls"]), {}, [], set()
            frontier = [(p, n) for n in sorted(calls | depends)]
            for _depth in range(3):
                nxt = []
                for cur, name in frontier:
                    f, sym = resolve(cur, name)
                    if f is None or sym is None or (f, sym) in seen or sym not in pyfiles.get(f, {}).get("funcs", {}):
                        continue
                    seen.add((f, sym))
                    fn = pyfiles[f]["funcs"][sym]
                    digests.append(fn["digest"])
                    for c in fn["calls"]:
                        if c not in calls:
                            calls.add(c)
                            via[c] = sym
                    for dep in fn["depends"]:
                        if dep not in depends:
                            depends.add(dep)
                            via[dep] = sym
                    nxt += [(f, n) for n in fn["calls"] + fn["depends"]]
                frontier = nxt
            digest = hashlib.sha256((r["digest"] + pre + "".join(sorted(digests))).encode()).hexdigest()[:16]
            out.append((p, {**r, "path": path, "params": re.findall(r"\{(\w+)", path), "depends": sorted(depends),
                            "calls": sorted(calls), "via": via, "digest": digest, "own_digest": r["digest"] + pre}))
    return out


def _link_js(jsfiles: dict, routes: list) -> list:
    """Follow each Express-style handler, and the guards registered with it, into the files that define
    them (three calls deep), so a control applied inside a handler is seen and a change to a handler in
    another file marks its route as changed."""
    out = []
    for path, r in routes:
        if not r.get("refs") or path not in jsfiles:
            out.append((path, r))
            continue
        calls, via, digests = set(r["calls"]), {}, []
        for ref in r["refs"]:
            for f, name, fn in extract_lex.js_follow(jsfiles, path, ref):
                digests.append(f"{f}:{name}:{fn['digest']}")
                for c in fn["calls"]:
                    if c not in calls:
                        calls.add(c)
                        via[c] = name
        if not digests:
            out.append((path, r))
            continue
        digest = hashlib.sha256((r["digest"] + "".join(sorted(digests))).encode()).hexdigest()[:16]
        out.append((path, {**r, "calls": sorted(calls), "via": via, "digest": digest, "own_digest": r["digest"]}))
    return out


def analyse(tree, cfg: Config, junit: Junit | None, assume_tests_pass: bool, plan: tuple | None,
            cache: dict) -> Analysis:
    """Question 1 (extract the elements) and question 2 (apply the rules) for one snapshot."""
    a = Analysis()
    resources = extract_iac.plan_resources(*plan) if plan else []
    pyfiles, jsfiles, routes, contract, documents = {}, {}, [], [], []
    for path, bid in sorted(tree.files().items()):
        if cfg.ignored(path):
            continue
        kind, test = kind_of(path), is_test(path)
        if test and kind != "py":
            if (path, bid, "bind") not in cache:
                cache[(path, bid, "bind")] = comment_bindings(path, tree.read(path))
            a.bindings += cache[(path, bid, "bind")]
        if not kind or (kind == "tf" and plan) or (test and kind in ("lex", "openapi")):
            continue
        if (path, bid) not in cache:
            text = tree.read(path)
            cache[(path, bid)] = _extract(kind, path, text)
            if kind == "py":
                cache[(path, bid, "bind")] = comment_bindings(path, text)
        state, data = cache[(path, bid)]
        if state == "error":
            a.parse_errors[path] = data
            continue
        if kind in ("py", "lex") and not test and data["unsupported"]:
            a.unsupported[path] = data["unsupported"]
        if kind == "lex" and not test and data.get("path_guards"):
            a.path_guards[path] = data["path_guards"]
        if kind == "py":
            a.bindings += data["bindings"] + cache[(path, bid, "bind")]
            if test:
                continue
            pyfiles[path] = data
            for name, digest in data["defs"].items():
                a.defs.setdefault(name, []).append(digest)
        elif kind == "lex":
            routes += [(path, r) for r in data["routes"]]
            if data.get("js"):
                jsfiles[path] = data["js"]
                for name, fn in data["js"]["funcs"].items():
                    a.defs.setdefault(name, []).append(fn["digest"])
        elif kind == "openapi":
            contract += [(path, r) for r in data["routes"]]
            documents.append({"path": path, "operations": len(data["routes"]), "unread": data.get("unread") or []})
        elif kind == "tf":
            resources += data
        else:
            eid = f"workflow:{path}"
            a.elements[eid] = Element(eid, "workflow", path, path, 1, data["digest"], data)
    # An operationId that names a Python function (`api.users.get_user`, as connexion routes them) ties
    # the declared operation to its implementation, so the handler is read like any other route.
    for cpath, r in contract:
        mod, _, fn = str(r.get("handler") or "").rpartition(".")
        stem = mod.replace(".", "/")
        hits = [f for f in pyfiles if stem and (f in (stem + ".py", stem + "/__init__.py")
                                                 or f.endswith(("/" + stem + ".py", "/" + stem + "/__init__.py")))]
        if len(hits) == 1 and fn in pyfiles[hits[0]].get("funcs", {}):
            f = pyfiles[hits[0]]["funcs"][fn]
            linked = {**{k: v for k, v in r.items() if k != "declared_only"}, "handler": fn, "router": "",
                      "framework": "openapi-handler", "depends": sorted(set(r["depends"]) | set(f["depends"])),
                      "calls": list(f["calls"]), "checks": list(f.get("checks") or []),
                      "digest": hashlib.sha256((r["digest"] + f["digest"]).encode()).hexdigest()[:16]}
            pyfiles[hits[0]] = {**pyfiles[hits[0]], "routes": pyfiles[hits[0]]["routes"] + [linked]}
    # code first: a route found only in an API contract is kept, but marked declared-only
    code = _link_python(pyfiles, a.notes) + _link_js(jsfiles, routes)
    inv = extract_django.inventory(pyfiles)
    a.urlconfs = inv["urlconfs"]
    for p in a.urlconfs:                      # one named only by another file has no Django import of its own
        if not set(a.unsupported.get(p) or []) & {"Django", "Django REST Framework"}:
            a.unsupported[p] = sorted(set(a.unsupported.get(p) or []) | {"Django"})
    for path, r in code:
        eid = f"route:{r['method']} {r['path']}"
        a.elements.setdefault(eid, Element(eid, "route", eid[6:], path, r["line"], r["digest"], r))
    state_of: dict = {}
    if documents:
        # An API contract can be incomplete or out of date, so it is reconciled with the code, not trusted.
        django_ok = all(f["complete"] for f in inv["files"].values())

        def incomplete(scope: str) -> str:
            bad = sorted(p for p in set(a.unsupported) | set(a.parse_errors)
                         if (scope == "" or p.startswith(scope + "/")) and not (
                             django_ok and set(a.unsupported.get(p) or ["?"]) <= {"Django", "Django REST Framework"}))
            if not bad:
                return ""
            what = ", ".join(a.unsupported.get(bad[0]) or ["a file that could not be parsed"])
            return f"{bad[0]}" + (f" and {len(bad) - 1} other file(s)" if len(bad) > 1 else "") + f" ({what}) not extracted"

        source = [{"method": r["method"], "path": r["path"], "file": p, "line": r["line"], "framework": r["framework"],
                   "resolved": r["framework"] != "django-ninja",
                   "reason": "Django Ninja: the prefix this API is mounted under is not read"} for p, r in code]
        source += [{"method": o["method"], "path": o["path"], "file": o["file"], "line": o["line"],
                    "framework": "django", "resolved": o["resolved"], "reason": o["reason"]} for o in inv["ops"]]
        spec = [{"method": r["method"], "path": r["path"], "document": p, "operation_id": r["handler"]}
                for p, r in contract]
        spec += [{"method": "ANY", "path": u, "document": d["path"], "operation_id": None, "resolved": False,
                  "reason": "the path item is a $ref to another file, which is not read"}
                 for d in documents for u in d["unread"]]
        rec = reconcile.reconcile(source, spec, documents, incomplete)
        fate, dj = {}, {(o["file"], o["line"], o["method"], o["path"]): o for o in inv["ops"]}
        correlated, undocumented, unimplemented = set(), set(), set()
        for o in rec["operations"]:
            s, d = o["source"], o["specification"]
            if s:
                state_of[(s["file"], s["line"], s["method"], s["path"])] = o["state"]
            if d:
                for doc in [d["document"]] + d["also_in"]:
                    fate[(doc, d["method"], d["path"])] = o
            if o["state"] == "matched":
                correlated.add(f"route:{d['method']} {d['path']}" if s["framework"] == "django"
                               else f"route:{s['method']} {s['path']}")
            elif s:
                undocumented.add(f"route:{s['method']} {s['path']}")
            elif d["method"] != "ANY":
                unimplemented.add(f"route:{d['method']} {d['path']}")
        for path, r in contract:
            eid = f"route:{r['method']} {r['path']}"
            o = fate.get((path, r["method"], r["path"]))
            if o and o["state"] == "matched":
                s = o["source"]
                if s["framework"] != "django":
                    continue        # the same operation as a route found in code: assessed there, from code
                op = dj[(s["file"], s["line"], s["method"], s["path"])]
                # Declared here and routed by Django. The view is not analysed, so it stays a declared
                # operation; its digest follows the route and the view, so a change to either shows.
                r = {**r, "digest": hashlib.sha256((r["digest"] + op["digest"]).encode()).hexdigest()[:16],
                     "source": {"file": op["file"], "line": op["line"], "view": op["view"]}}
            a.elements.setdefault(eid, Element(eid, "route", eid[6:], path, r["line"], r["digest"], r))
        a.contract = {"correlated": sorted(correlated), "undocumented": sorted(undocumented),
                      "unimplemented": sorted(unimplemented), **rec}
    if inv["urlconfs"]:
        files = {}
        for f, info in inv["files"].items():
            below, todo = {f}, [f]
            while todo:
                for c in inv["files"].get(todo.pop(), {}).get("children", ()):
                    if c not in below:
                        below.add(c)
                        todo.append(c)
            mine = [o for o in inv["ops"] if f in o["chain"]]
            unmatched = sorted({f"{o['method']} {o['path'] or '(path not known)'} is "
                                + (state_of.get((o["file"], o["line"], o["method"], o["path"])) or "unresolved").replace("_", " ")
                                for o in mine if o["resolved"]
                                and state_of.get((o["file"], o["line"], o["method"], o["path"])) != "matched"})
            reasons = [r for x in sorted(below) for r in inv["files"].get(x, {}).get("reasons", [])]
            files[f] = {"routes": len(mine), "reasons": reasons, "unmatched": unmatched,
                        "clearable": bool(documents) and not reasons and not unmatched}
        a.django = {"files": files, "routes": len(inv["ops"]),
                    "unresolved": sum(1 for o in inv["ops"] if not o["resolved"])}
    for r in resources:
        eid = f"tf:{r['address']}"
        a.elements[eid] = Element(eid, "tf", r["address"], r["file"], r["line"], r["digest"],
                                  {"type": r["type"], "body": r["body"], "source": r["source"]})

    arch = architecture.Graph(cfg.model)
    for inv in cfg.model.get("invariants") or []:
        globs = [str(g) for g in inv.get("applies_to") or []]
        members = sorted((el for el in a.elements.values() if el.kind == "route" and any(
            g.startswith("/") or " /" in g for g in globs) and any(
            _route_match(g, el.props["method"], el.props["path"]) for g in globs if g.startswith("/") or " /" in g)),
            key=lambda el: el.id)
        files = sorted(p for p in tree.files() if any(fnmatch(p, g) for g in globs if not (g.startswith("/") or " /" in g)))
        comp_ids, inv_flows = architecture.invariant_ids(cfg.model, inv, arch)
        flow_defs = [arch.flows[fid] for fid in inv_flows if fid in arch.flows]
        comp_defs = [arch.components[cid] for cid in comp_ids if cid in arch.components]
        for c in comp_defs:
            files += [p for p in tree.files() if any(fnmatch(p, str(g)) for g in c.get("paths") or [])]
        files = sorted(set(files))
        extra = [architecture.normal(flow_defs), architecture.normal(comp_defs)] if flow_defs or comp_defs else []
        digest = hashlib.sha256("|".join([el.digest for el in members] + [tree.files()[p] for p in files]
                                         + [json.dumps(inv, sort_keys=True, default=str)] + extra).encode()).hexdigest()
        eid = f"invariant:{inv['id']}"
        a.elements[eid] = Element(eid, "invariant", str(inv["id"]), f"{DIR}/model.yaml", 0, digest,
                                  {"inv": inv, "routes": [el.name for el in members], "files": files,
                                   "flows": inv_flows, "components": comp_ids,
                                   "boundaries": sorted({b for fid in inv_flows for b in arch.crossing(fid)})})

    for d in cfg.model.get("threats") or []:
        target = a.elements.get(str(d.get("element")))
        digest = hashlib.sha256("|".join([target.digest if target else "", json.dumps(d, sort_keys=True, default=str)])
                                .encode()).hexdigest()
        eid = f"threat:{d['id']}"
        a.elements[eid] = Element(eid, "threat", str(d["id"]), f"{DIR}/model.yaml", 0, digest,
                                  {"thr": d, "target": target})

    tests: dict = {}
    seen = set()
    for b in a.bindings:
        key = (b["control"], b["target"], b["file"], b["func"])
        if key in seen:
            continue
        seen.add(key)
        outcome = "passed" if assume_tests_pass else "not-run" if junit is None else junit.outcome(b)
        if outcome == "passed" and not assume_tests_pass:
            # source-level checks: a test that cannot fail on the control's behaviour earns no credit
            if b.get("xfail"):
                outcome = "expected-failure"
            elif b.get("asserts") == 0:
                outcome = "no-assertions"
        tests.setdefault((b["control"], b["target"]), []).append({**b, "outcome": outcome})
    a.bindings = [b for group in tests.values() for b in group]
    ctx = rules.Ctx(cfg, tests)
    for el in a.elements.values():
        {"route": rules.route_rules, "tf": rules.tf_rules, "workflow": rules.workflow_rules,
         "invariant": rules.invariant_rules, "threat": rules.threat_rules}[el.kind](ctx, el)
    a.threats, a.matrix, a.unknowns = ctx.threats, ctx.matrix, ctx.unknowns
    return a


def _codeowners_protects(tree) -> bool:
    for p in CODEOWNERS:
        if p in tree.files():
            for line in tree.read(p).splitlines():
                parts = line.split("#")[0].split()
                if len(parts) >= 2 and (DIR in parts[0] or parts[0] == "*"):
                    return True
    return False


def load_config(head, base, today: dt.date, environment: str | None,
                inputs_approved_by: str | None = None) -> Config:
    try:
        return _load_config(head, base, today, environment, inputs_approved_by)
    except yaml.YAMLError as e:
        raise RunError(f"a {DIR}/ file is not valid YAML, so the gate inputs cannot be trusted: "
                       f"{' '.join(str(e).split())}") from e


def _load_config(head, base, today: dt.date, environment: str | None, inputs_approved_by: str | None) -> Config:
    """Every input that can approve something (policy, model, exceptions, baseline) is read from the BASE
    revision. A change may edit them, but those edits are proposals: they are reported and take effect
    only once merged. The three cases where head is used: first adoption (nothing at base yet), a --full
    review (there is no base), and policy `inputs_from: head-if-codeowners` when CODEOWNERS on base
    covers .tsumikai/ AND the pipeline attests (--inputs-approved-by) that a code owner approved this
    revision. A CODEOWNERS pattern names reviewers; it does not show that review happened. The policy
    itself always comes from base."""
    def read(tree, name):
        p = f"{DIR}/{name}"
        return tree.read(p) if tree is not None and p in tree.files() else None

    if base is None or not any(p.startswith(DIR + "/") for p in base.files()):
        return Config(read(head, "model.yaml"), read(head, "policy.yaml"), read(head, "exceptions.yaml"),
                      read(head, "baseline.yaml"), today, environment,
                      "head revision" if base is None else f"head revision (first adoption: no {DIR}/ at base)")
    policy = read(base, "policy.yaml")
    probe = Config(None, policy, None, None, today)
    wants_head = probe.policy["gate"]["inputs_from"] == "head-if-codeowners" and _codeowners_protects(base)
    use_head = wants_head and bool(inputs_approved_by)
    src = head if use_head else base
    cfg = Config(read(src, "model.yaml"), policy, read(src, "exceptions.yaml"), read(src, "baseline.yaml"),
                 today, environment, "base revision" if policy else "built-in defaults")
    cfg.inputs_source = (f"head revision (code-owner approval attested by the pipeline: {inputs_approved_by})"
                         if use_head else "base revision")
    cfg.approval_unverified = wants_head and not use_head
    for name in ("policy.yaml", "model.yaml", "exceptions.yaml", "baseline.yaml"):
        if read(head, name) != read(base, name) and (name == "policy.yaml" or not use_head):
            cfg.pending.append(f"{DIR}/{name}")
    return cfg


def _provenance(cfg: Config, head_sha: str, junit_paths, sarif_paths, manifest_paths, provider, now,
                changed: set | None, notes: list, hypotheses_path: str | None = None) -> dict:
    """Where each evidence file came from. Under `mode: require` only verified evidence is used; a
    provider that cannot be asked is a run error, never a colour. A hypotheses file is checked against
    its own approved producers, and its scenarios are used whatever the result."""
    repo = getattr(provider, "repository", None)
    exp = provenance.Expected.from_policy(cfg.policy, head_sha, cfg.environment, changed, repo)
    if exp.mode == "off":
        return {"mode": "off", "provider": None, "evidence": [], "manifests": []}
    hyp_exp = provenance.Expected.for_hypotheses(cfg.policy, head_sha, cfg.environment, changed, repo)
    files = [(p, "junit") for p in junit_paths or []] + [(p, "sarif") for p in sarif_paths or []]
    hyp_files = [(hypotheses_path, "hypotheses")] if hypotheses_path else []
    if now is None:
        now = (dt.datetime.now(dt.timezone.utc) if cfg.today == dt.date.today()
               else dt.datetime.combine(cfg.today, dt.time(12), dt.timezone.utc))

    def both(prov_):
        ev_manifests, hyp_manifests = provenance.split_manifests(manifest_paths)
        s = provenance.assess(files, ev_manifests, exp, prov_, now)
        if hyp_files or hyp_manifests:
            h = provenance.assess(hyp_files, hyp_manifests, hyp_exp, prov_, now)
            s["evidence"] += h["evidence"]
            s["manifests"] += [m for m in h["manifests"] if m["path"] not in ev_manifests]
        return s

    must_ask = exp.mode == "require" or (cfg.policy["evidence"]["hypotheses"]["required"] and hyp_files)
    try:
        try:
            section = both(provider)
        except provenance.ProviderError as e:
            if must_ask:
                raise RunError(f"evidence provenance could not be checked: {e} Policy requires verified "
                               "evidence (evidence.provenance.mode: require, or evidence.hypotheses.required), "
                               "so there is no decision.") from e
            notes.append(f"Evidence provenance could not be checked with the CI provider ({e}); evidence is "
                         "reported as unverified.")
            section = both(None)
            section["provider"] = None
    except OSError as e:
        raise RunError(f"evidence manifest could not be read ({e}). A missing input cannot be treated as "
                       "absent.") from e
    for m in section["manifests"]:
        if m["state"] in ("unsupported", "ambiguous"):
            notes.append(f"Evidence manifest {m['path']}: {m['reason']}.")
    for r in section["evidence"]:
        if r["kind"] == "hypotheses":
            if r["state"] not in ("verified", "unverified"):
                notes.append(f"Hypotheses file {r['file']} has provenance `{r['state']}` ({r['reason']}). Its "
                             "scenarios are still used: a scenario can only ask for review.")
        elif exp.mode == "require" and r["state"] != "verified":
            what = "is not used" if r["kind"] == "junit" or r["state"] != "unverified" else \
                "cannot block without triage"
            notes.append(f"Evidence file {r['file']} {what}: provenance is `{r['state']}` ({r['reason']}). "
                         "Policy requires verified evidence (evidence.provenance.mode: require).")
        elif r["state"] not in ("verified", "unverified"):
            notes.append(f"Evidence file {r['file']} has provenance `{r['state']}` ({r['reason']}). Policy "
                         "reports provenance without enforcing it (evidence.provenance.mode: report).")
    return section


def _sarif(path: str, head_sha: str, changed: set, cfg: Config, notes: list, can_block: bool = True) -> list:
    """External scanner findings. A revision match establishes WHICH code was scanned. It does not
    establish that a finding is true: findings are reports that need triage (amber), unless policy
    lists the tool/rule under external_findings.trusted, in which case they may block. Provenance is a
    separate question: a scan whose origin is not verified under `require` can never block."""
    out = []
    trusted = cfg.policy["external_findings"]["trusted"]
    sha = (head_sha or "").split("+")[0]
    for run in json.load(open(path)).get("runs", []):
        tool = ((run.get("tool") or {}).get("driver") or {}).get("name", "external")
        rev = next((v.get("revisionId") for v in run.get("versionControlProvenance") or [] if v.get("revisionId")), None)
        if rev and sha and not (sha.startswith(rev) or rev.startswith(sha)):
            notes.append(f"{tool} findings in {path} are for revision {rev[:12]}, not {sha[:12]}: "
                         "stale, ignored.")
            continue
        if not rev:
            notes.append(f"{tool} findings in {path} do not name the revision that was scanned.")
        rule_sev = {r.get("id"): (r.get("properties") or {}).get("security-severity")
                    for r in ((run.get("tool") or {}).get("driver") or {}).get("rules") or []}
        for res in run.get("results", []):
            loc = ((res.get("locations") or [{}])[0].get("physicalLocation") or {})
            uri = (loc.get("artifactLocation") or {}).get("uri", "")
            line = (loc.get("region") or {}).get("startLine", 0)
            score = (res.get("properties") or {}).get("security-severity") or rule_sev.get(res.get("ruleId"))
            try:
                s = float(score)
                sev = "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low"
            except (TypeError, ValueError):
                sev = {"error": "high", "warning": "medium"}.get(res.get("level", "warning"), "low")
            rule = res.get("ruleId", "finding")
            rid, eid = f"EXT-{tool}-{rule}", f"file:{uri}"
            is_trusted = can_block and bool(rev) and any(fnmatch(f"{tool}/{rule}", g) for g in trusted)
            msg = ((res.get("message") or {}).get("text") or "").strip()
            ev = [Evidence("external", f"{tool} reported {rule}"
                           + (f" when scanning revision {rev[:12]}" if rev else " (scanned revision unknown)"),
                           f"{uri}:{line}"),
                  Evidence("owner-confirmed", f"policy trusts `{tool}/{rule}` to block without triage",
                           f"{DIR}/policy.yaml external_findings.trusted") if is_trusted else
                  Evidence("unknown", "whether this finding is a true positive has not been established; "
                           "it needs triage")]
            t = Threat(rid, ["Unclassified"], f"{tool}: {msg[:90] or rule}", eid, uri, line, msg,
                       "See the scanner's finding for impact.", sev, "", "finding",
                       "confirmed" if is_trusted else "unresolved", ev, fingerprint(cfg.name, eid, rid))
            t.change = "new" if uri in changed else "existing"
            out.append(t)
    return out


def _title_key(title) -> str:
    return " ".join(str(title or "").lower().split())


def _hypotheses(path: str, changed_elements: dict, cfg: Config, record: dict | None = None,
                notes: list | None = None) -> list:
    """Scenarios proposed by an AI or a person. They can ask for review; they can never fail the gate.
    `proposed_by` is what the file says about its author. `record` is the file's provenance: who
    produced it, as far as that could be checked."""
    out = []
    if record and record.get("manifest"):
        origin = Evidence("observed" if record["state"] == "verified" else "unknown",
                          f"the file was produced by job `{record['job']}` in {record['workflow']}, run "
                          f"{record['run_id']} (provenance: {record['state']}"
                          + (f", {record['reason']}" if record["reason"] else "") + ")", path)
    else:
        origin = Evidence("unknown", "where the file was produced is not established: no evidence manifest "
                          "lists it", path)
    accepted = {(str(d.get("element")), _title_key(d.get("title"))): d["id"] for d in cfg.model.get("threats") or []}
    for h in json.load(open(path)):
        eid, rid = h["element"], "HYP-" + re.sub(r"\W+", "-", h["title"].lower())[:40]
        if (eid, _title_key(h["title"])) in accepted:
            if notes is not None:
                notes.append(f"Scenario \"{provenance.clean(h['title'], 80)}\" on `{eid}` is already in the model "
                             f"as accepted threat {accepted[(eid, _title_key(h['title']))]}, so it is not raised "
                             "again as a hypothesis.")
            continue
        sev = h.get("severity") if h.get("severity") in ("low", "medium", "high", "critical") else "medium"
        who = provenance.clean(h["proposed_by"], 80) if h.get("proposed_by") else ""
        t = Threat(rid, h.get("stride") or ["Unclassified"], h["title"], eid, h.get("file", ""), h.get("line", 0),
                   h.get("scenario", ""), h.get("impact", ""), sev, h.get("control", ""),
                   "hypothesis", "hypothesis",
                   [Evidence("inferred", h.get("rationale", "proposed scenario, not verified"), h.get("source", path)),
                    Evidence("unknown", f"proposed by {who}, as the file states; this is not checked" if who
                             else "the file does not say who proposed this scenario", path),
                    origin],
                   fingerprint(cfg.name, eid, rid))
        t.change = "new" if eid in changed_elements else "existing"
        if h.get("introduced") is False:
            # the proposer says the code already allowed this before the change: an existing problem,
            # treated as policy `existing_debt` treats the others
            t.change = "existing"
            t.evidence.append(Evidence("unknown", "the proposer says the code already allowed this before the "
                                       "change, so it is listed as an existing problem; this is not checked", path))
        elif h.get("introduced") is True:
            t.evidence.append(Evidence("unknown", "the proposer says this change introduced it; this is not "
                                       "checked", path))
        out.append(t)
    return out


def _remediation(t: Threat, el: Element | None, elements: dict, cfg: Config) -> dict | None:
    """Question 3: where the control belongs, what it must enforce, and what result clears the gate."""
    c = cfg.catalog["controls"].get(t.control_id)
    if not c:
        if t.status == "finding":
            return {"control": "", "name": "triage the scanner finding", "where": f"{t.file}:{t.line}",
                    "enforce": "Decide whether the finding is real. If it is, fix it at the location given. "
                               "If it is a false positive, record that decision so it is visible and expires.",
                    "acceptance": ["The scanner no longer reports the finding on this revision, or a reviewed "
                                   "exception records why it does not apply."],
                    "clears": "The finding is gone from the scan of this revision.",
                    "exception": f"Or: an exception for `{t.fingerprint}` in {DIR}/exceptions.yaml on the base "
                                 "branch (reason: false positive / accepted), with approver, owner and expiry."}
        return None
    r = {"control": t.control_id, "name": c["name"], "where": f"{t.file}:{t.line}" if t.line else t.file,
         "enforce": c["enforce"], "acceptance": c["acceptance"], "cwe": c.get("cwe"),
         "mitigation": c.get("mitigation"), "residual": c.get("residual")}
    if el is not None and el.kind == "threat":
        target = el.props["target"]
        r["where"] = (f"{target.file}:{target.line}" if target is not None
                      else f"{DIR}/model.yaml (`{el.props['thr'].get('element')}` is not in this revision)")
        r["enforce"] = f"Against this accepted threat: {t.scenario} {c['enforce']}"
        r["test"] = (f"# tsumikai: verifies {t.control_id} on {el.id}\n"
                     "<a test that attempts the scenario above and asserts it is refused>")
        r["test_lang"] = ""
        r["clears"] = (f"A test bound to {t.control_id} on `{el.id}` passes in the JUnit evidence for this revision"
                       + (" (the failing one passes)." if t.status == "failed" else "."))
        r["exception"] = (f"Or: a time-boxed exception for `{t.fingerprint}` in {DIR}/exceptions.yaml, merged to "
                          "the base branch first, with approver, owner, reason and expiry.")
        return r
    if el is not None and el.kind == "invariant":
        inv = el.props["inv"]
        r["where"] = ", ".join((el.props["routes"] + el.props["files"])[:8]) or f"{DIR}/model.yaml"
        r["enforce"] = (f"Across the whole flow: {' '.join(str(inv.get('statement') or inv.get('description') or '').split())} "
                        f"{c['enforce']}")
        r["test"] = (f"# tsumikai: verifies {t.control_id} on {el.id}\n"
                     "<an end-to-end test that drives the flow through every component above and asserts the "
                     "invariant still holds, including the denied case>")
        r["test_lang"] = ""
        r["clears"] = (f"A test bound to {t.control_id} on `{el.id}` passes in the JUnit evidence for this revision"
                       + (" (the failing one passes)." if t.status == "failed" else "."))
        if t.alternatives:
            cat = cfg.catalog["controls"]
            r["requires"] = t.requires
            r["alternatives"] = [{"control": a, "name": cat[a]["name"], "enforce": cat[a]["enforce"],
                                  "acceptance": cat[a]["acceptance"]} for a in t.alternatives if a in cat]
            r["clears"] = (f"Passing tests bound to `{el.id}` in the JUnit evidence for this revision satisfy: "
                           f"{t.requires}. Each control counts only through its own bound test"
                           + ("; the failing test must pass or its binding be removed." if t.status == "failed" else "."))
        r["exception"] = (f"Or: a time-boxed exception for `{t.fingerprint}` in {DIR}/exceptions.yaml, merged to "
                          "the base branch first, with approver, owner, reason and expiry.")
        return r
    if el is not None and el.kind == "route":
        p, conv = el.props, cfg.conv(c["convention"])
        marker = conv["markers"][0] if conv["markers"] else None
        inline = f"if {conv['checks'][0]}:" if conv["checks"] and p.get("checks") is not None else None
        route = f"{p['method']} {p['path']}"
        subs = {"marker": marker or inline or f"<your_{c['convention']}_check>", "method": p["method"],
                "method_lower": p["method"].lower(), "path": p["path"], "handler": p["handler"], "route": route}
        template = (c.get("snippets") or {}).get(p["framework"])
        if conv["example"]:
            r["snippet"] = conv["example"]
        elif template:
            r["snippet"], r["lang"] = Template(template).safe_substitute(subs), "python"
        # the most accurate fix is the one this codebase already uses: point at a route that has the control
        for other in elements.values():
            if other.kind == "route" and other.id != el.id and other.props["framework"] == p["framework"]:
                hit = rules._marker_hit(set(other.props["decorators"]) | set(other.props["depends"])
                                        | set(other.props["calls"]), conv["markers"])
                if hit:
                    r["reference"] = (f"`{other.name}` at `{other.file}:{other.line}` already applies `{hit}`; "
                                      "follow that pattern.")
                    break
        if p["framework"] in ("fastapi", "flask"):
            r["test"], r["test_lang"] = Template(c["test"]).safe_substitute(subs), "python"
            binding = f'`@pytest.mark.tsumikai(control="{t.control_id}", route="{route}")`'
        else:
            r["test"] = (f"// tsumikai: verifies {t.control_id} on {route}\n"
                         f"<your test, in this repository's test framework, asserting: {c['acceptance'][-1]}>")
            r["test_lang"] = ""
            binding = f"the comment `tsumikai: verifies {t.control_id} on {route}` directly above it"
        if not marker and not inline:
            r["note"] = (f"No `{c['convention']}` convention is declared in {DIR}/model.yaml. Declare the "
                         "repository's real decorator, middleware or annotation there so the control is recognised.")
        if t.status == "failed":
            failing = ", ".join(e.detail.split(" ")[0] for e in t.evidence if e.state == "test-failed")
            r["clears"] = f"The failing verification test passes ({failing})."
        elif t.control_id in cfg.mandatory or p.get("declared_only"):
            r["clears"] = f"A test bound with {binding} passes in the JUnit evidence for this revision."
        else:
            where = "on the handler" if marker else "as the first statement of the handler, leaving the function"
            r["clears"] = (f"`{subs['marker']}` {where}, or a passing test bound with {binding}, or an "
                           f"owner-confirmed assumption for {t.control_id} in {DIR}/model.yaml on the base branch.")
            if t.rule_id == "TM-S-AUTHN" and cfg.public_route(p["method"], p["path"]):
                r["note"] = (f"{DIR}/model.yaml lists this route under routes.public without `approved_by`, so "
                             "it is still required to authenticate.")
                r["clears"] = (f"If the route is meant to be public: `approved_by` and `reason` on its "
                               f"routes.public entry in {DIR}/model.yaml on the base branch. Otherwise: "
                               + r["clears"])
    else:
        fix = cfg.catalog["rule_fixes"].get(t.rule_id) or {}
        r["snippet"], r["clears"] = fix.get("fix", ""), fix.get("clears", "Reviewer decision or exception.")
        r["lang"] = "yaml" if el is not None and el.kind == "workflow" else "hcl"
        if t.rule_id == "SHARED-CONTROL-CHANGED":
            r["snippet"] = ""
            r["clears"] = "Every route listed has a passing bound test for this control on this revision."
    r["exception"] = (f"Or: a time-boxed exception for `{t.fingerprint}` in {DIR}/exceptions.yaml, merged to the "
                      "base branch first, with approver, owner, reason and expiry.")
    return r


def _decide(t: Threat, cfg: Config) -> tuple[str, str]:
    """The gate rule for one threat. Red needs confirmation; missing evidence is amber."""
    gate = cfg.policy["gate"]
    if not t.open:
        return "mitigated", ""
    if t.exception:
        return "accepted", f"exception approved by {t.exception['approved_by']} until {t.exception['expires']}"
    if t.change == "existing" and gate["existing_debt"] != "gate":
        if gate["existing_debt"] == "baseline-only" and t.fingerprint not in cfg.baseline:
            return "review", ("present before this change but not in the reviewed baseline "
                              "(policy existing_debt: baseline-only)")
        return "debt", ("present before this change; in the reviewed baseline" if t.fingerprint in cfg.baseline
                        else "present before this change; not yet in a reviewed baseline")
    mandatory = t.control_id in cfg.mandatory or any(c in cfg.mandatory for c in t.alternatives)
    sev = sev_rank(t.severity)
    if t.confidence == "confirmed":
        if t.status == "failed":
            return "block", "the verification test for this control failed on this revision"
        if t.prohibited:
            return "block", "prohibited configuration verified in this revision"
        if t.status == "convention_breach":
            what = ("the model makes this marker mandatory (strict) and the handler does not carry it. That "
                    "is a convention breach, not proof the control fails; a passing bound test clears it")
            if gate["convention_breach"] == "block" and (mandatory or sev >= sev_rank(gate["block_at"])):
                return "block", what
            if mandatory or sev >= sev_rank(gate["review_at"]):
                return "review", what
            return "advisory", what
        if sev >= sev_rank(gate["block_at"]):
            return "block", f"confirmed {t.severity} residual risk (policy blocks at {gate['block_at']})"
        return "advisory", f"confirmed, but {t.severity} is below the blocking threshold"
    if t.confidence == "hypothesis":
        if cfg.reviewed_by:
            return "advisory", f"hypothesis reviewed by {cfg.reviewed_by}"
        if sev >= sev_rank(gate["review_at"]):
            return "review", f"unverified {t.severity} hypothesis needs a reviewer's judgement"
        return "advisory", "unverified hypothesis below the review threshold"
    if t.status == "finding":
        if sev >= sev_rank(gate["review_at"]):
            return "review", "scanner finding needs triage: the scan covered this revision, but the finding itself is unverified"
        return "advisory", "untriaged scanner finding below the review threshold"
    reopened = " (existing gap, reopened because this change touches the flow)" if t.change == "reopened" else ""
    if mandatory:
        withheld = getattr(cfg, "evidence_withheld", 0)
        return "review", ("mandatory control lacks passing evidence for this revision" + reopened
                          + (f" ({withheld} evidence file(s) were not used: their provenance is not verified)"
                             if withheld else ""))
    if sev >= sev_rank(gate["review_at"]):
        return "review", f"no evidence of the control for a {t.severity} threat" + reopened
    return "advisory", f"no evidence of the control; {t.severity} is below the review threshold"


def run(head, base, cfg: Config, *, head_sha: str = "", junit_paths: list | None = None,
        plan_path: str | None = None, base_plan_path: str | None = None, sarif_paths: list | None = None,
        hypotheses_path: str | None = None, reviewed_by: str | None = None,
        manifest_paths: list | None = None, provider=None, now: dt.datetime | None = None) -> dict:
    notes, gate_items, cache = [], [], {}
    cfg.reviewed_by = reviewed_by
    hf, bf = head.files(), (base.files() if base is not None else {})
    changed = sorted(p for p in set(hf) | set(bf) if hf.get(p) != bf.get(p))
    prov = _provenance(cfg, head_sha, junit_paths, sarif_paths, manifest_paths, provider, now,
                       set(changed) if base is not None else None, notes, hypotheses_path)
    counted = [p for p in junit_paths or [] if provenance.credited(prov, p)]
    cfg.evidence_withheld = len(junit_paths or []) - len(counted)
    junit = Junit(counted, head_sha, cfg.policy["evidence"]["require_revision"], notes) if junit_paths else None
    def supplied(path, what, parse=None):
        """An input the pipeline said it would supply. If it cannot be read, findings could be lost."""
        try:
            text = open(path).read()
            if parse:
                parse(text)
            return text
        except (OSError, ValueError) as e:
            raise RunError(f"{what} `{path}` could not be read ({e}). A missing input cannot be treated as "
                           "'nothing found'.") from e

    plan = (plan_path, supplied(plan_path, "Terraform plan", json.loads)) if plan_path else None
    base_plan = (base_plan_path, supplied(base_plan_path, "base Terraform plan", json.loads)) if base_plan_path else None
    for sp in sarif_paths or []:
        supplied(sp, "SARIF file", json.loads)
    if hypotheses_path:
        supplied(hypotheses_path, "hypotheses file", json.loads)
    H = analyse(head, cfg, junit, False, plan, cache)
    B = analyse(base, cfg, None, True, base_plan, cache) if base is not None else None
    notes += H.notes

    if not cfg.has_model:
        notes.append(f"No {DIR}/model.yaml in the {cfg.inputs_source}: sensitivity, tenancy and conventions are "
                     "unknown, so most controls cannot be recognised. Run `tsumikai init` and have owners review it.")
    if junit is None:
        notes.append("No JUnit evidence supplied (--junit): bound verification tests count as not run.")
    if cfg.pending:
        notes.append(f"Proposed, not applied: this change edits {', '.join(cfg.pending)}. Decision inputs are "
                     f"read from the {cfg.inputs_source}, so a change cannot approve itself; the edits take "
                     "effect once merged.")
    if getattr(cfg, "approval_unverified", False) and cfg.pending:
        notes.append("Policy allows owner-approved edits to take effect in the same change (inputs_from: "
                     "head-if-codeowners), but a CODEOWNERS pattern only names reviewers. Pass "
                     "--inputs-approved-by once the pipeline has verified a code owner approved this revision.")
    for a_ in cfg.lapsed_assumptions():
        notes.append(f"Assumption `{a_.get('id', '?')}` ({a_.get('control')}) was due for review on "
                     f"{a_.get('review_by')} and no longer counts as evidence. {a_.get('confirmed_by') or 'Its owner'} "
                     f"must re-confirm it and move the date in {DIR}/model.yaml.")
    if reviewed_by:
        notes.append(f"Reviewer attestation supplied by the pipeline: {reviewed_by}. It clears coverage gaps, "
                     "removed guard registrations, hypotheses and architecture review items only; it never "
                     "substitutes for test "
                     "evidence or an exception.")

    # ---- Q1: what are we working on? the model diff -----------------------
    diff = {}
    for eid, el in H.elements.items():
        if B is None:
            diff[eid] = "in scope"
        elif eid not in B.elements:
            diff[eid] = "added"
        elif B.elements[eid].digest != el.digest:
            diff[eid] = "changed"
    removed = sorted(set(B.elements) - set(H.elements)) if B else []

    coverage: dict = {k: [] for k in ("analysed", "no-impact", "ignored", "delegated", "gate-config")}
    gaps = []
    for p in changed:
        cat = classify(p, cfg)
        if p in H.parse_errors:
            gaps.append({"where": p, "reason": f"could not be parsed ({H.parse_errors[p]})",
                         "clears": "Fix the file so it parses."})
        elif p in H.urlconfs and (H.django["files"].get(p) or {}).get("clearable"):
            # Every route this file declares was read exactly and is declared in the API inventory, so each
            # is modelled as a declared operation: nothing here is left unseen.
            docs = ", ".join(d["path"] for d in H.contract["documents"])
            coverage["analysed"].append(p)
            notes.append(f"{p}: all {H.django['files'][p]['routes']} Django route(s) are matched to the API "
                         f"inventory ({docs}) and assessed as declared operations: each control needs a passing "
                         "bound test or an owner assumption. The views themselves are not analysed.")
        elif p in H.urlconfs:
            u, fw, dj = H.urlconfs[p], ", ".join(H.unsupported[p]), H.django["files"].get(p) or {}
            docs = ", ".join(x["path"] for x in (H.contract or {}).get("documents", []))
            if u["possible"]:
                lead = (f"assigns `urlpatterns` and may be a Django URL configuration: {u['possible']} includes "
                        "a module chosen at run time, so route extraction is incomplete")
            else:
                seen = ", ".join(u["constructs"]) or "urlpatterns"
                by = f", included by {u['included_by']}" if u["included_by"] else ""
                lead = f"Django URL configuration detected ({seen}{by}), but route extraction is incomplete"
            why = (dj.get("reasons") or [])[:3] + (dj.get("unmatched") or [])[:4]
            more = len(dj.get("reasons") or []) + len(dj.get("unmatched") or []) - len(why)
            if docs:
                reason = (f"{lead}. The API inventory ({docs}) does not account for every route here: "
                          + "; ".join(why) + (f"; and {more} more" if more > 0 else ""))
                clears = ("Declare the missing operations in the OpenAPI document and write each route so it can "
                          "be read (literal paths, views that state their HTTP methods); or a designated reviewer "
                          "confirms the change and the pipeline passes --reviewed-by; or extend framework support.")
            else:
                unread = (dj.get("reasons") or [])[:3]
                reason = (f"{lead}: {dj.get('routes', 0)} route(s) were read as an inventory, and the views and "
                          "permissions behind them are not modelled"
                          + (". Not readable: " + "; ".join(unread) if unread else ""))
                clears = ("Supply an API inventory (an OpenAPI document) that declares these routes, so each is "
                          "modelled and needs evidence; or obtain a coverage review: a designated reviewer looks "
                          "at the change and the pipeline passes --reviewed-by; or extend framework support.")
            gaps.append({"where": p, "framework": fw, "construct": "url-configuration", "reason": reason,
                         "clears": clears})
        elif p in H.unsupported:
            fw = ", ".join(H.unsupported[p])
            gaps.append({"where": p, "framework": fw, "reason": f"uses {fw}, which tsumikai does not extract: the file "
                         "was read without error, but the endpoints it defines or serves are not modelled",
                         "clears": "Describe the API with an OpenAPI document so its operations are modelled; "
                         "or a designated reviewer looks at the change and the pipeline passes --reviewed-by; or "
                         f"owners list the path under scope.ignore in {DIR}/model.yaml on the base branch."})
        elif cat == "unmodelled":
            gaps.append({"where": p, "reason": "tsumikai has no extractor for this file type, so its effect on "
                         "the threat model is unknown",
                         "clears": f"A designated reviewer looks at it and the pipeline passes --reviewed-by; or "
                         f"owners list the path under scope.ignore in {DIR}/model.yaml on the base branch."})
        else:
            coverage[cat].append(p)
    for eid, msg in H.unknowns:
        if eid in diff:
            gaps.append({"where": H.elements[eid].file, "reason": msg,
                         "clears": "Supply the effective Terraform plan (--tf-plan plan.json)."})
    for b in H.bindings:
        if b["target"] not in H.elements:
            notes.append(f"{b['file']}:{b['line']} binds a test to `{b['target']}`, which is not an element "
                         "tsumikai extracted (typo or removed route?).")
        elif junit is not None and b["outcome"] == "not-run":
            notes.append(f"{b['file']}:{b['line']} `{b['func']}` is bound to {b['control']} but no JUnit result "
                         f"matched it. Expected {junit.expected(b)}.")
        elif b["outcome"] == "ambiguous":
            ids = sorted({f"{c}::{n}" for c, n, _ in junit.matches(b)})
            notes.append(f"{b['file']}:{b['line']} `{b['func']}` matched more than one testcase "
                         f"({', '.join(ids[:4])}); no credit until the binding names one with junit=CLASSNAME::NAME.")
        elif b["outcome"] in ("errored", "skipped", "no-assertions", "expected-failure"):
            notes.append(f"{b['file']}:{b['line']} `{b['func']}` earns no credit for {b['control']}: it "
                         f"{rules.NO_CREDIT[b['outcome']]}.")
    base_bindings = {(b["control"], b["target"], b["file"], b["func"]) for b in B.bindings} if B else set()

    # ---- Q2: what can go wrong? classify each open threat against base -----
    threats = dict(H.threats)
    reopen = cfg.policy["gate"]["reopen_on_change"]
    for t in threats.values():
        if not t.open:
            continue
        b = B.threats.get(t.fingerprint) if B else None
        if B is None:
            t.change = "existing" if t.fingerprint in cfg.baseline else "new"
        elif b is None or not b.open:
            t.change = "new"
            if b is not None and t.element_id in B.elements:
                t.evidence.append(Evidence("observed", "this control had evidence at the base revision and "
                                           "lost it in this change", t.file))
        elif (STATUS_RANK[t.status] > STATUS_RANK[b.status]) or sev_rank(t.severity) > sev_rank(b.severity):
            t.change = "worsened"
        elif reopen and diff.get(t.element_id) == "changed":
            t.change = "reopened"
            t.evidence.append(Evidence("observed", "the handler or code it reaches changed in this revision, "
                                       "so this existing gap is re-evaluated", t.file))
        else:
            t.change = "existing"

    # a shared control implementation changed: every route relying on it is affected
    if B:
        for cid, c in cfg.catalog["controls"].items():
            for marker in cfg.conv(c.get("convention", ""))["markers"]:
                name = marker.split(".")[-1]
                if name not in H.defs or name not in B.defs or sorted(B.defs[name]) == sorted(H.defs[name]):
                    continue
                users = [el for el in H.elements.values() if el.kind == "route" and rules._marker_hit(
                    set(el.props["decorators"]) | set(el.props["depends"]) | set(el.props["calls"]), [marker])]
                unproven = [el.name for el in users if not any(
                    t.element_id == el.id and t.control_id == cid and t.status == "verified"
                    for t in threats.values())]
                if not unproven:
                    notes.append(f"Shared control `{name}` changed; all {len(users)} routes that rely on it "
                                 f"for {cid} have passing verification tests.")
                    continue
                eid = f"control:{name}:{cid}"
                t = Threat("SHARED-CONTROL-CHANGED", ["Spoofing", "Elevation of privilege"],
                           f"Shared control `{name}` changed; {len(unproven)} route(s) rely on it for {cid} "
                           "without a passing test", eid, "", 0,
                           f"The implementation of `{name}` ({c['name']}) changed. If it now accepts what it "
                           f"used to reject, these routes lose the control: {', '.join(unproven[:8])}"
                           f"{'…' if len(unproven) > 8 else ''}.",
                           "Every route behind the control is affected at once.", "high", cid, "not_evidenced",
                           "unresolved", [Evidence("observed", f"definition of `{name}` differs from base")],
                           fingerprint(cfg.name, eid, "SHARED-CONTROL-CHANGED"))
                t.change = "new"
                threats[t.fingerprint] = t

    for sp in sarif_paths or []:
        state = next((r["state"] for r in prov["evidence"] if r["file"] == sp), "unverified")
        if prov["mode"] == "require" and state not in ("verified", "unverified"):
            continue    # rejected: reported under evidence provenance, and its findings are not used
        for t in _sarif(sp, head_sha, set(changed) if B else set(hf), cfg, notes,
                        can_block=prov["mode"] != "require" or state == "verified"):
            threats[t.fingerprint] = t
    hyp_record = next((e for e in prov["evidence"] if e["kind"] == "hypotheses"), None)
    proposers = set()
    if hypotheses_path:
        for h in json.load(open(hypotheses_path)):
            proposers.add(provenance.clean(h.get("proposed_by"), 80) if h.get("proposed_by") else "not stated")
        for t in _hypotheses(hypotheses_path, diff, cfg, hyp_record, notes):
            threats[t.fingerprint] = t
    hyp_policy = cfg.policy["evidence"]["hypotheses"]
    hyp_state = hyp_record["state"] if hyp_record else None
    hyp_out = {"required": bool(hyp_policy["required"]), "file": hypotheses_path, "provenance": hyp_state,
               "proposed_by": sorted(proposers), "satisfied": hyp_state == "verified"}
    if hyp_policy["required"] and (diff or removed) and hyp_state != "verified":
        if not hypotheses_path:
            why = "no hypotheses file was supplied (--hypotheses)"
        elif hyp_record is None:
            why = "the origin of the hypotheses file was not checked (evidence.provenance.mode is off)"
        else:
            why = (f"the hypotheses file {hypotheses_path} has provenance `{hyp_state}`"
                   + (f" ({hyp_record['reason']})" if hyp_record["reason"] else ""))
        if reviewed_by:
            notes.append(f"Policy requires an independent scenario pass and {why}. Reviewed by {reviewed_by}, "
                         "so the change is not held for it.")
        else:
            gate_items.append({
                "level": "review", "fingerprint": "", "rule": "HYP-REQUIRED",
                "title": "No independent threat scenarios for this change",
                "reason": f"policy requires a scenario pass by an approved producer "
                          f"(evidence.hypotheses.required), and {why}",
                "clears": "The approved scenario job runs for this revision and its hypotheses file is passed "
                          "with --hypotheses, with the evidence manifest that lists it; or a designated "
                          "reviewer looks at the change and the pipeline passes --reviewed-by."})

    # ---- Q3 + Q4: remediation, exceptions, decision -------------------------
    expired = []
    for t in threats.values():
        if t.open:
            t.exception, problem = cfg.exception_for(t.fingerprint)
            if problem:
                expired.append({"fingerprint": t.fingerprint, "problem": problem})
            t.remediation = _remediation(t, H.elements.get(t.element_id), H.elements, cfg)
        t.disposition, t.gate_reason = _decide(t, cfg)
        if t.disposition == "debt":
            d = cfg.baseline.get(t.fingerprint)
            if d:
                due = d.get("due")
                t.debt = {"owner": d.get("owner"), "due": str(due), "overdue": bool(due and str(due) < str(cfg.today))}
        if t.disposition in ("block", "review"):
            gate_items.append({"level": t.disposition, "fingerprint": t.fingerprint, "control": t.control_id,
                               "rule": t.rule_id, "element": t.element_id,
                               "title": f"{t.title} [{t.severity}, {t.change}]", "reason": t.gate_reason,
                               "clears": (t.remediation or {}).get("clears", "Reviewer decision or exception.")})

    # ---- Q1b: cross-component data flows, dependencies and trust boundaries ----
    arch_out, arch_entries, arch_stride = None, [], {}
    mp = f"{DIR}/model.yaml"
    head_model = cfg.model
    if head is not None and base is not None and mp in base.files() and mp not in head.files():
        # Deleting the model removes every declaration in it, exactly as emptying the file does.
        head_model = {}
        notes.append(f"{mp} is deleted in this revision; the reviewed model still applies, and the "
                     "architecture it declared is treated as removed.")
    if head is not None and mp in head.files():
        text = head.read(mp)
        if text != (base.read(mp) if base is not None and mp in base.files() else None):
            try:
                parsed = yaml.safe_load(text) or {}
                if isinstance(parsed, dict):
                    problem = architecture.shape_problem(parsed)
                    if problem:
                        notes.append(f"The {mp} in this revision {problem}, so the architecture in it was not "
                                     "used; the reviewed model still applies.")
                    else:
                        head_model = parsed
                else:
                    notes.append(f"The {mp} in this revision is not a mapping, so its architecture was not "
                                 "used; the reviewed model still applies.")
            except yaml.YAMLError as e:
                notes.append(f"The {mp} in this revision does not parse ({' '.join(str(e).split())}), so the "
                             "architecture in it was not used; the reviewed model still applies.")
    base_graph, head_graph = architecture.Graph(cfg.model), architecture.Graph(head_model)
    if any((base_graph.components, head_graph.components, base_graph.flows, head_graph.flows,
            base_graph.boundaries, head_graph.boundaries)):
        # On a --full review there is no change to attribute components to: every file is
        # "changed", so listing every component as directly modified would be noise.
        arch_changed = changed if base is not None else []
        arch_out = architecture.analyse_change(base_graph, head_graph, arch_changed,
                                               [p for p in arch_changed if kind_of(p) and not is_test(p)])
        inv_ids = {eid[10:] for eid in diff if eid.startswith("invariant:")}
        for inv in architecture._ids(cfg.model.get("invariants")):
            comps, flows = architecture.invariant_ids(cfg.model, inv, base_graph)
            if set(comps) & set(arch_out["direct_components"]) or set(flows) & set(arch_out["flows_affected"]):
                inv_ids.add(str(inv.get("id")))
        arch_out["invariants"] = sorted(inv_ids)
        reassess = []
        for iid in inv_ids:
            inv = next((i for i in architecture._ids(cfg.model.get("invariants"))
                        if isinstance(i, dict) and str(i.get("id")) == iid), {})
            try:
                controls = sorted({c for c in compose.leaves(compose.parse(inv.get("required_controls")))})
            except ValueError:
                controls = []
            for cid in controls:
                t = next((x for x in threats.values()
                          if x.element_id == f"invariant:{iid}" and x.control_id == cid), None)
                reassess.append({"control": cid, "invariant": iid,
                                 "status": t.status if t else "no test bound",
                                 "evidence_required": (((t.remediation or {}).get("clears") or "") if t else "")
                                 or f"a passing test bound to {cid} on invariant:{iid}"})
        arch_out["controls_to_reassess"] = reassess
        for a_ in arch_out["unresolved_assumptions"]:
            notes.append(a_["detail"] + "; do not treat it as a confirmed relationship.")
        if arch_out["unmapped_files"]:
            notes.append(f"Architectural coverage: {len(arch_out['unmapped_files'])} changed source file(s) "
                         f"are not mapped to any declared component ({', '.join(arch_out['unmapped_files'][:6])}"
                         + ("…" if len(arch_out["unmapped_files"]) > 6 else "")
                         + "), so dependencies through them cannot be attributed.")
        for cycle in arch_out["cycles"]:
            notes.append(f"Dependency cycle: {' -> '.join(cycle)}. Traversal stops at components already "
                         "visited; the cycle is reported once, not expanded forever.")
        def arch_item(rule, element, title, reason, clears):
            # Like coverage gaps, an ARCH- review item is cleared by a designated reviewer
            # attested via --reviewed-by (the base revision only changes by merging this PR).
            if not reviewed_by:
                gate_items.append({"level": "review", "fingerprint": "", "control": "", "rule": rule,
                                   "element": element, "title": title, "reason": reason, "clears": clears})

        for fid in arch_out["flows_added"]:
            flow = head_graph.flows.get(fid) or {}
            arch_item("ARCH-FLOW-ADDED", f"flow:{fid}",
                      f"Data flow `{fid}` was added: {flow.get('source')} -> {flow.get('destination')}",
                      "Adding a declared data flow creates a new route by which data moves between "
                      "components; confirm the new hand-off and what it carries.",
                      f"A designated reviewer looks at the new flow `{fid}` in {mp} and the pipeline passes "
                      "--reviewed-by; or remove the flow and re-run.")
        for cid in arch_out["components_removed"]:
            arch_item("ARCH-COMPONENT-REMOVED", f"component:{cid}",
                      f"Component `{cid}` was removed",
                      "Removing a declared component takes it, its files and every flow that ends on it "
                      "out of the graph, so later changes there no longer re-open the invariants it carried.",
                      f"A designated reviewer confirms the removal of `{cid}` and the pipeline passes "
                      "--reviewed-by; or restore the component and re-run.")
        for row in arch_out["components_changed"]:
            arch_item("ARCH-COMPONENT-CHANGED", f"component:{row['id']}",
                      f"Component `{row['id']}` changed: {', '.join(row['changes'][:4])}",
                      "Changing a component's type or the paths it owns changes what it is trusted as and "
                      "which file changes are attributed to it.",
                      f"A designated reviewer looks at the new definition of `{row['id']}` in {mp} and the "
                      "pipeline passes --reviewed-by; or restore the previous definition and re-run.")
        for fid in arch_out["flows_detached"]:
            flow = base_graph.flows.get(fid) or {}
            arch_item("ARCH-FLOW-REMOVED", f"flow:{fid}",
                      f"Data flow `{fid}` no longer resolves: {flow.get('source')} -> {flow.get('destination')}",
                      "The flow is still declared but one of its endpoint components is not, so it has "
                      "dropped out of the graph as if it had been removed.",
                      f"A designated reviewer confirms that `{fid}` should leave the graph and the pipeline "
                      "passes --reviewed-by; or restore its endpoint component and re-run.")
        for fid in arch_out["flows_removed"]:
            flow = base_graph.flows.get(fid) or {}
            arch_item("ARCH-FLOW-REMOVED", f"flow:{fid}",
                      f"Data flow `{fid}` was removed: {flow.get('source')} -> {flow.get('destination')}",
                      "Removing a declared data flow removes a route by which data moved "
                      "between components; confirm it no longer exists or is replaced.",
                      f"A designated reviewer confirms the removal of `{fid}` and the pipeline passes "
                      "--reviewed-by; or restore the flow and re-run.")
        for row in arch_out["flows_changed"]:
            arch_item("ARCH-FLOW-CHANGED", f"flow:{row['id']}",
                      f"Data flow `{row['id']}` changed: {', '.join(row['changes'][:4])}",
                      "Changing a flow's endpoints, data or provenance changes which "
                      "components and trust boundaries are in scope for this revision.",
                      f"A designated reviewer looks at the new definition of `{row['id']}` in {mp} and the "
                      "pipeline passes --reviewed-by; or restore the previous definition and re-run.")
        for bid in arch_out["boundaries_added"]:
            arch_item("ARCH-BOUNDARY-ADDED", f"trust-boundary:{bid}",
                      f"Trust boundary `{bid}` was added",
                      "A new trust boundary changes which components share trust and which flows cross it; "
                      "confirm its membership and the hand-offs across it.",
                      f"A designated reviewer looks at the new trust boundary `{bid}` in {mp} and the pipeline "
                      "passes --reviewed-by; or remove the boundary and re-run.")
        for bid in arch_out["boundaries_removed"] + [r["id"] for r in arch_out["boundaries_changed"]]:
            arch_item("ARCH-BOUNDARY-CHANGED", f"trust-boundary:{bid}",
                      f"Trust boundary `{bid}` changed",
                      "Moving a component across a trust boundary changes which flows cross it "
                      "and which controls apply to the hand-off.",
                      f"A designated reviewer looks at the membership of `{bid}` in {mp} and the pipeline "
                      "passes --reviewed-by; or restore the previous membership and re-run.")
        for label, kind, word in (("components_added", "component", "added"),
                                  ("components_removed", "component", "removed"),
                                  ("flows_added", "flow", "added"), ("flows_removed", "flow", "removed"),
                                  ("boundaries_added", "trust-boundary", "added"),
                                  ("boundaries_removed", "trust-boundary", "removed")):
            for i in arch_out[label]:
                arch_entries.append({"id": f"{kind}:{i}", "kind": kind, "change": word, "file": mp,
                                     "line": 0, "facts": []})
        for label, kind in (("components_changed", "component"), ("flows_changed", "flow"),
                            ("boundaries_changed", "trust-boundary")):
            for row in arch_out[label]:
                arch_entries.append({"id": f"{kind}:{row['id']}", "kind": kind, "change": "changed", "file": mp,
                                     "line": 0, "facts": [{"fact": c, "state": "observed"} for c in row["changes"]]})
        # STRIDE is assessed on the edges in scope as well as on extracted elements. These are
        # questions a reviewer must answer, not claims that a control failed.
        for fid in arch_out["flows_affected"]:
            flow = head_graph.flows.get(fid) or base_graph.flows.get(fid) or {}
            # boundaries_crossed is keyed by boundary id; find the boundaries this flow crosses
            crossed = sorted(bid for bid, fids in arch_out["boundaries_crossed"].items() if fid in fids)
            data = ", ".join(str(d) for d in architecture._ids(flow.get("data"))) or "unspecified data"
            rows = [
                {"category": "Information disclosure", "rule": "ARCH-DATA-IN-TRANSIT", "applicable": True,
                 "reason": f"flow carries {data} from {flow.get('source')} to {flow.get('destination')}"
                           + ("; crosses " + ", ".join(crossed) if crossed else ""), "status": "unresolved"},
                {"category": "Tampering", "rule": "ARCH-HANDOFF-INTEGRITY", "applicable": True,
                 "reason": "the destination must validate data received at this hand-off", "status": "unresolved"},
            ]
            if crossed:
                rows.append({"category": "Spoofing", "rule": "ARCH-BOUNDARY-CALLER", "applicable": True,
                             "reason": "a flow crossing a trust boundary needs an authenticated caller",
                             "status": "unresolved"})
            arch_stride[f"flow:{fid}"] = rows
        for bid in arch_out["boundaries_affected"]:
            arch_stride[f"trust-boundary:{bid}"] = [
                {"category": "Elevation of privilege", "rule": "ARCH-BOUNDARY-MEMBERSHIP", "applicable": True,
                 "reason": "membership of a trust boundary determines which components share its trust",
                 "status": "unresolved"}]

    for g in gaps:
        g["reviewed_by"] = reviewed_by if "parsed" not in g["reason"] and "--tf-plan" not in g["clears"] else None
        if cfg.policy["gate"]["coverage_gaps"] == "review" and not g["reviewed_by"]:
            title = (f"Unsupported framework coverage: {g['framework']} in {g['where']}" if g.get("framework")
                     else f"Coverage gap: {g['where']}")
            gate_items.append({"level": "review", "fingerprint": "", "title": title,
                               "reason": g["reason"], "clears": g["clears"]})

    # A control can be removed without any modelled route changing, when the route it protects is served
    # elsewhere: generated at run time by a library, or registered in another file.
    #  - `app.put('/x', isAuthorized())` names no handler. Deleting it is not a route removal.
    #  - `app.use('/x', isAuthorized())` deleted while no route under /x is removed or held with it.
    markers = sorted({m for c in (cfg.model.get("conventions") or {}).values() for m in (c or {}).get("markers") or []})
    lost = []                                           # (where it applied, file, controls, why the route remains)
    for eid in removed:
        el = B.elements[eid]
        args = el.props.get("registers_only") or []
        hits = [rules._marker_hit(set(a), markers) for a in args]
        if args and all(hits):
            lost.append((el.name, el.file, sorted(set(hits)), "The registration named no handler, so the route "
                         "is served elsewhere and stays reachable without the check"))
    if B is not None:
        kept = [(g["path"], rules._marker_hit(set(g["names"]), markers))
                for gs in H.path_guards.values() for g in gs]
        for f, gs in sorted(B.path_guards.items()):
            # Skip a guard whose loss is already accounted for: a route under it was removed with it, or
            # is held by this decision in its own right.
            held = {g.get("element") for g in gate_items}
            judged = [el.props["path"] for eid, el in B.elements.items() if el.kind == "route" and el.file == f
                      and (eid in removed or (eid in diff and eid in held))]
            for g in gs:
                hit = rules._marker_hit(set(g["names"]), markers)
                if not hit or any(p.startswith(g["path"]) for p in judged):
                    continue
                if any(h == hit and g["path"].startswith(p) for p, h in kept):
                    continue                            # still applied to this path, here or after a move
                if not any(x[0] == g["path"] and x[1] == f and hit in x[2] for x in lost):
                    lost.append((g["path"], f, [hit], "No route under that path is held by this decision, "
                                 "so whatever else it protected there (other methods, routes served elsewhere) "
                                 "may now be reachable without the check"))
    for where, f, controls, why in lost:
        names = ", ".join(controls)
        if reviewed_by:
            notes.append(f"{f} no longer applies {names} to {where}; reviewed by {reviewed_by}.")
            continue
        gate_items.append({
            "level": "review", "fingerprint": "", "title": f"Control removed from {where}",
            "reason": f"{f} no longer applies {names} to {where}. {why}",
            "clears": "Restore the registration; or a designated reviewer confirms the route is gone or "
                      "protected another way and the pipeline passes --reviewed-by."})

    levels = {g["level"] for g in gate_items}
    verdict = "red" if "block" in levels else "amber" if "review" in levels else "green"

    # ---- what was understood, and how well (whole repository, not just the change) ----
    caps = []
    by_fw: dict = {}
    for el in H.elements.values():
        if el.kind == "route":
            by_fw.setdefault(el.props["framework"], []).append(el)
    for fw, els in sorted(by_fw.items()):
        if fw == "openapi":
            continue
        deep = fw in ("fastapi", "flask", "openapi-handler")
        label = "OpenAPI operations linked to Python handlers" if fw == "openapi-handler" else f"{fw} routes"
        caps.append({"component": label, "state": "supported" if deep else "partial",
                     "reason": f"{len(els)} operation(s) resolved" + ("" if deep else
                               "; one file at a time, so mounts and guards in other files are not seen")})
    if H.contract:
        c = H.contract
        caps.append({"component": "OpenAPI contract", "state": "inventory_only",
                     "reason": f"{len(c['correlated'])} operation(s) matched to code, {len(c['unimplemented'])} "
                               f"declared with no implementation found, {len(c['undocumented'])} in code but "
                               "not declared"})
    if H.django:
        d = H.django
        caps.append({"component": "Django URL inventory", "state": "inventory_only",
                     "reason": f"{d['routes']} route(s) read from {len(d['files'])} URL configuration(s), "
                               f"{d['unresolved']} not fully readable; views, permissions and middleware are "
                               "not analysed"})
    fw_files: dict = {}
    for p, names in H.unsupported.items():
        for n in names:
            fw_files.setdefault(n, []).append(p)
    for n, ps in sorted(fw_files.items()):
        urls = [p for p in ps if p in H.urlconfs] if n == "Django" else []
        caps.append({"component": n, "state": "unsupported",
                     "reason": f"used by {len(ps)} file(s) (e.g. {ps[0]}); its endpoints are not extracted"
                               + (f". URL configuration: {', '.join(urls[:4])}" + ("…" if len(urls) > 4 else "")
                                  if urls else "")})
    tfs = [el for el in H.elements.values() if el.kind == "tf"]
    if tfs:
        unk = sum(1 for eid, _ in H.unknowns if eid.startswith("tf:"))
        caps.append({"component": "Terraform", "state": "partial" if unk else "supported",
                     "reason": f"{len(tfs)} resource(s)" + (f", {unk} attribute(s) unresolved without a plan" if unk else "")})
    wfs = [el for el in H.elements.values() if el.kind == "workflow"]
    if wfs:
        caps.append({"component": "GitHub Actions workflows", "state": "supported", "reason": f"{len(wfs)} workflow(s)"})
    unread: dict = {}
    for p in hf:
        if classify(p, cfg) == "unmodelled":
            ext = os.path.splitext(p)[1].lower() or os.path.basename(p)
            unread[ext] = unread.get(ext, 0) + 1
    if unread:
        top = sorted(unread.items(), key=lambda kv: -kv[1])
        caps.append({"component": "Other files", "state": "unknown",
                     "reason": f"{sum(unread.values())} file(s) of types tsumikai does not read ("
                               + ", ".join(f"{n} {e}" for e, n in top[:6]) + ("…" if len(top) > 6 else "") + ")"})
    for p in H.parse_errors:
        caps.append({"component": p, "state": "unknown", "reason": f"could not be parsed ({H.parse_errors[p]})"})
    ignore = (cfg.model.get("scope") or {}).get("ignore") or []
    if ignore:
        n = sum(1 for p in hf if cfg.ignored(p))
        caps.append({"component": "scope.ignore", "state": "excluded",
                     "reason": f"{n} file(s) under {len(ignore)} owner-declared pattern(s)"})

    for d in (H.contract or {}).get("documents", []):
        if d["state"] != "read":
            notes.append(f"{d['path']} " + ("declares no operations, so it adds nothing to the API inventory."
                                            if d["state"] == "empty" else
                                            "keeps some path items in other files, which are not read."))
    if H.contract and H.contract["undocumented"]:
        new_undoc = [e[6:] for e in H.contract["undocumented"] if diff.get(e) == "added"]
        if new_undoc:
            notes.append("Added in code but not declared in the OpenAPI contract: " + ", ".join(new_undoc[:8])
                         + ("…" if len(new_undoc) > 8 else "") + ". The routes are assessed from code; update the contract.")

    # ---- security impact of the change: direct edits vs routes reached through changed code ----
    impact = None
    if B:
        changed_fns = sorted(n for n in set(H.defs) | set(B.defs) if sorted(H.defs.get(n, [])) != sorted(B.defs.get(n, [])))
        direct, indirect = [], []
        for eid, ch in diff.items():
            el = H.elements[eid]
            if el.kind != "route" or ch != "changed":
                continue
            own, was = el.props.get("own_digest"), B.elements[eid].props.get("own_digest")
            if own is not None and own == was:
                names = {n.split(".")[-1] for n in el.props["calls"] + el.props["depends"]}
                indirect.append({"route": el.name, "via": sorted(names & set(changed_fns))})
            else:
                direct.append(el.name)
        scoped = [t for t in threats.values() if t.element_id in diff and t.control_id]
        impact = {
            "files_changed": len(changed),
            "routes_added": sorted(H.elements[e].name for e, ch in diff.items() if ch == "added" and e.startswith("route:")),
            "routes_changed_directly": sorted(direct),
            "routes_affected_indirectly": sorted(indirect, key=lambda r: r["route"]),
            "routes_removed": [e[6:] for e in removed if e.startswith("route:")],
            "other_elements_changed": sorted(e for e in diff if not e.startswith(("route:", "invariant:", "threat:"))),
            "accepted_threats_affected": sorted(e[7:] for e in diff if e.startswith("threat:")),
            "invariants_affected": sorted(e[10:] for e in diff if e.startswith("invariant:")),
            "controls_required": len(scoped),
            "controls_verified": sum(1 for t in scoped if t.status == "verified"),
            "controls_observed": sum(1 for t in scoped if t.status == "implemented"),
            "controls_outstanding": sum(1 for t in scoped if t.disposition in ("block", "review")),
            "controls_accepted_or_debt": sum(1 for t in scoped if t.disposition in ("accepted", "debt", "advisory")),
        }
        if arch_out is not None:
            impact["architecture"] = arch_out

    touched = [el for eid, el in H.elements.items() if eid in diff]
    model_changed = f"{DIR}/model.yaml" in changed
    needs_update = bool(B) and not model_changed and (bool(removed) or any(
        diff.get(el.id) == "added" and any(s in ("inferred", "unknown") for _, s in el.facts) for el in touched))
    triggered = sorted({t.control_id for t in threats.values() if t.element_id in diff and t.control_id})
    return {
        "tool": "tsumikai", "schema_version": 2, "execution": "complete", "verdict": verdict, "service": cfg.name, "revision": head_sha or head.label,
        "base": base.label if base is not None else None, "environment": cfg.environment,
        "date": str(cfg.today), "policy": {"source": cfg.policy_source, "sha256": cfg.policy_hash,
                                           "gate": cfg.policy["gate"], "mandatory_controls": sorted(cfg.mandatory)},
        "inputs": {"read_from": cfg.inputs_source, "proposed_not_applied": cfg.pending},
        "evidence_inputs": {"junit": junit_paths or [], "tf_plan": plan_path, "sarif": sarif_paths or [],
                            "manifests": manifest_paths or [],
                            "hypotheses": hypotheses_path, "reviewed_by": reviewed_by},
        "provenance": prov,
        "hypotheses": hyp_out,
        "accepted_threats": [{"id": el.name, "element": str(el.props["thr"].get("element")),
                              "title": str(el.props["thr"].get("title")), "control": el.props["thr"].get("control"),
                              "accepted_by": el.props["thr"].get("accepted_by"),
                              "status": next((t.status for t in threats.values() if t.element_id == el.id), None)}
                             for el in H.elements.values() if el.kind == "threat"],
        "gate_items": sorted(gate_items, key=lambda g: g["level"]),
        "model_diff": [{"id": el.id, "kind": el.kind, "change": diff[el.id], "file": el.file, "line": el.line,
                        "facts": [{"fact": f, "state": s} for f, s in el.facts]} for el in touched]
                      + [{"id": eid, "kind": eid.split(":")[0], "change": "removed", "file": B.elements[eid].file,
                          "line": 0, "facts": []} for eid in removed] + arch_entries,
        "architecture": arch_out,
        "stride": {**{eid: H.matrix.get(eid, []) for eid in diff}, **arch_stride},
        "coverage": {**coverage, "gaps": gaps},
        "capabilities": caps, "impact": impact,
        "contract": H.contract or None,
        "bindings": [{"control": b["control"], "target": b["target"], "test": b["func"],
                      "where": f"{b['file']}:{b['line']}", "outcome": b["outcome"],
                      "added_in_this_change": bool(B) and (b["control"], b["target"], b["file"], b["func"])
                      not in base_bindings} for b in H.bindings],
        "threats": [t.to_dict() for t in sorted(
            threats.values(), key=lambda t: (-STATUS_RANK[t.status], -sev_rank(t.severity), t.element_id))],
        "exception_problems": expired,
        "ctm": {"tm_update_needed": needs_update,
                "checklist": [{"control": c, **cfg.catalog["controls"][c]["checklist"]} for c in triggered
                              if "checklist" in cfg.catalog["controls"].get(c, {})]},
        "notes": notes,
    }
