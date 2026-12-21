"""API inventory reconciliation: operations declared in OpenAPI documents against operations found in
source code.

An operation's identity is its scope (which service the document describes), its HTTP method and its
effective path. Parameter names are not part of the identity: `/exports/{id}` and `/exports/{export_id}`
are the same template. They are only paired when exactly one operation on each side has that method and
template, so a pairing is never a guess. Methods are never crossed.

A document describes the source files under its own directory. When that directory holds no source
operations (a `docs/` folder), the scope widens to the nearest parent that does."""
from __future__ import annotations

import os
import re

STATES = ("matched", "source_only", "specification_only", "ambiguous", "conflicting", "unresolved")


def shape(path: str) -> str:
    """The path template with parameter names removed and no trailing slash."""
    return re.sub(r"\{[^{}]*\}", "{}", path).rstrip("/") or "/"


def _same(a: str, b: str) -> bool:
    return (a.rstrip("/") or "/") == (b.rstrip("/") or "/")


def _under(path: str, scope: str) -> bool:
    return scope == "" or path.startswith(scope + "/")


def scopes(documents: list, source_files: set) -> dict:
    """document path -> the directory it describes ('' is the whole repository)."""
    out = {}
    for doc in documents:
        d = os.path.dirname(doc)
        while d and not any(_under(f, d) for f in source_files):
            d = os.path.dirname(d)
        out[doc] = d
    return out


def _show(scope):
    return scope if scope is None else scope or "."


def _label(op: dict) -> str:
    return f"{op['method']} {op['path']}"


def reconcile(source: list, spec: list, documents: list, incomplete=lambda scope: "") -> dict:
    """source: [{method, path, file, line, framework, resolved?, reason?}]
    spec:   [{method, path, document, operation_id, resolved?, reason?}]
    documents: [{path, operations}] for every document read, including empty ones.
    incomplete(scope) -> a reason when source analysis under that scope is known to be incomplete."""
    scope_of = scopes([d["path"] for d in documents], {s["file"] for s in source})
    all_scopes = sorted(set(scope_of.values()), key=len, reverse=True)
    records = []

    def rec(state, s, d, reason="", candidates=None):
        lead = s or d
        records.append({
            "state": state, "method": lead["method"], "path": lead["path"],
            "scope": _show(scope_of[d["document"]] if d else next(
                (sc for sc in all_scopes if _under(s["file"], sc)), None)),
            "source": s and {k: s.get(k) for k in ("method", "path", "file", "line", "framework")},
            "specification": d and {"method": d["method"], "path": d["path"], "document": d["document"],
                                    "operation_id": d.get("operation_id"), "also_in": d.get("also_in", [])},
            "normalised": bool(s and d and not _same(s["path"], d["path"])),
            "reason": reason, "candidates": sorted(candidates or [])})

    by_scope_src: dict = {}
    for s in source:
        sc = next((x for x in all_scopes if _under(s["file"], x)), None)
        if sc is None:
            rec("source_only", s, None, "no OpenAPI document describes this part of the repository")
        else:
            by_scope_src.setdefault(sc, []).append(s)

    for sc in sorted(set(scope_of.values())):
        # The same operation written in two documents of one scope (a YAML and a JSON copy) is one declaration.
        D, first = [], {}
        for d in spec:
            if scope_of[d["document"]] != sc:
                continue
            key = (d["method"], d["path"].rstrip("/") or "/")
            if key in first and d.get("resolved", True):
                first[key].setdefault("also_in", []).append(d["document"])
            else:
                first[key] = dict(d)
                D.append(first[key])
        S = by_scope_src.get(sc, [])
        gap = incomplete(sc)

        # What cannot be read exactly is set aside first: it is never paired.
        uncertain = set()
        for s in [x for x in S if not x.get("resolved", True) or x["method"] == "ANY" or x["path"] is None]:
            cands = [_label(d) for d in D if s["path"] and shape(d["path"]) == shape(s["path"])]
            if s["path"]:
                uncertain.add(shape(s["path"]))
            rec("unresolved", {**s, "path": s["path"] or "(path not known)"}, None,
                s.get("reason") or "the source does not state which HTTP methods this route answers", cands)
        for d in [x for x in D if not x.get("resolved", True)]:
            rec("unresolved", None, d, d.get("reason") or "the document does not define this operation here")
        S = [x for x in S if x.get("resolved", True) and x["method"] != "ANY" and x["path"] is not None]
        D = [x for x in D if x.get("resolved", True)]

        groups: dict = {}
        for side, ops in (("s", S), ("d", D)):
            for op in ops:
                groups.setdefault((op["method"], shape(op["path"])), {"s": [], "d": []})[side].append(op)
        methods: dict = {}
        for (method, sh), g in groups.items():
            m = methods.setdefault(sh, {"s": set(), "d": set()})
            m["s"] |= {method} if g["s"] else set()
            m["d"] |= {method} if g["d"] else set()

        for (method, sh), g in sorted(groups.items()):
            s, d, m = g["s"], g["d"], methods[sh]
            if s and d:
                if len(s) == 1 and len(d) == 1:
                    rec("matched", s[0], d[0], "" if _same(s[0]["path"], d[0]["path"])
                        else "same method and path template; the parameter names differ")
                    continue
                paired_s, paired_d = set(), set()
                for i, x in enumerate(s):
                    ds = [j for j, y in enumerate(d) if _same(x["path"], y["path"])]
                    ss = [k for k, y in enumerate(s) if _same(x["path"], y["path"])]
                    if len(ds) == 1 and len(ss) == 1:
                        rec("matched", x, d[ds[0]])
                        paired_s.add(i)
                        paired_d.add(ds[0])
                why = ("more than one operation has this method and path template, so which one the "
                       "other inventory means is not established")
                for i, x in enumerate(s):
                    if i not in paired_s:
                        rec("ambiguous", x, None, why, [f"{_label(y)} ({y['document']})" for y in d])
                for j, y in enumerate(d):
                    if j not in paired_d:
                        rec("ambiguous", None, y, why, [f"{_label(x)} ({x['file']})" for x in s])
                continue
            disjoint = m["s"] and m["d"] and not (m["s"] & m["d"])
            other = sorted(m["d"] if s else m["s"])
            if disjoint:
                for op in s or d:
                    rec("conflicting", op if s else None, None if s else op,
                        f"both inventories have this path, with different methods: the source answers "
                        f"{', '.join(sorted(m['s']))}, the specification declares {', '.join(sorted(m['d']))}",
                        [f"{o} {sh}" for o in other])
            elif s:
                for op in s:
                    rec("source_only", op, None, "found in source code, not declared in the specification"
                        + (f" (which declares this path for {', '.join(other)} only)" if other else ""))
            else:
                for op in d:
                    if sh in uncertain:
                        rec("unresolved", None, op, "a source route with this path exists, but the methods it "
                            "answers could not be read")
                    elif gap:
                        rec("unresolved", None, op, f"no implementation was found, but source analysis here is incomplete: {gap}")
                    else:
                        rec("specification_only", None, op, "declared in the specification, no implementation found"
                            + (f" (the source answers this path for {', '.join(other)} only)" if other else ""))

    order = {s: i for i, s in enumerate(STATES)}
    records.sort(key=lambda r: (order[r["state"]], r["path"], r["method"]))
    return {"summary": {s: sum(1 for r in records if r["state"] == s) for s in STATES},
            "operations": records,
            "documents": [{"path": d["path"], "scope": scope_of[d["path"]] or ".", "operations": d["operations"],
                           "state": "empty" if not d["operations"] else "incomplete" if d.get("unread") else "read"}
                          for d in documents]}
