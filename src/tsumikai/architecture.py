"""Owner-declared architecture: components, directed data flows and trust boundaries.

The graph is deliberately small and deterministic. A relationship is only as trustworthy as
its declaration: an inferred flow is never promoted to a confirmed one, and every traversal
keeps a visited set so a dependency cycle cannot loop forever.
"""
from __future__ import annotations

import json
from collections import deque
from fnmatch import fnmatch

COMPONENT_TYPES = {"service", "worker", "queue", "data_store", "database", "storage", "external",
                   "infrastructure"}
ORIGINS = {"declared", "observed", "inferred"}
CONFIDENCES = {"confirmed", "provisional"}


def declared(model: dict, key: str) -> list:
    if not isinstance(model, dict):
        return []
    value = model.get(key)
    if not isinstance(value, list):
        return []
    return [x for x in value if isinstance(x, dict) and x.get("id") is not None]


def _ids(value) -> list:
    """Declared id list, or [] when the value is wrongly shaped (never raise on bad input)."""
    return list(value) if isinstance(value, list) else []


def shape_problem(model) -> str | None:
    """Why a model cannot be read as an architecture graph, or None when it can.

    Used for the head revision's model, which is a proposal: a wrongly shaped one is
    reported and ignored (the reviewed model still applies) rather than crashing the run.
    """
    if not isinstance(model, dict):
        return "is not a mapping"
    nested = {"components": ("paths",), "flows": ("data",), "trust_boundaries": ("components",)}
    for key, list_fields in nested.items():
        if key not in model or model.get(key) is None:
            continue
        value = model[key]
        if not isinstance(value, list):
            return f"has a wrongly shaped `{key}` (expected a list of declarations)"
        for entry in value:
            if not isinstance(entry, dict):
                return f"has a wrongly shaped `{key}` (expected a list of declarations)"
            for field in list_fields:
                if field in entry and entry[field] is not None and not isinstance(entry[field], list):
                    return f"has a wrongly shaped `{key}[].{field}` (expected a list)"
    return None


def normal(value) -> str:
    return json.dumps(value, sort_keys=True, default=str)


def confidence(flow: dict) -> str:
    """An inferred relationship cannot be a confirmed one, whatever its author wrote."""
    if str(flow.get("origin") or "declared") == "inferred":
        return "provisional"
    return str(flow.get("confidence") or "confirmed")


class Graph:
    """A directed graph built from one model revision. Invalid references are skipped here so a
    graph can always be built; `validate` is what turns them into a clear input error."""

    def __init__(self, model: dict | None):
        model = model or {}
        self.components = {str(c["id"]): c for c in declared(model, "components")}
        self.flows = {str(f["id"]): f for f in declared(model, "flows")}
        self.boundaries = {str(b["id"]): b for b in declared(model, "trust_boundaries")}
        self.forward: dict = {}
        self.reverse: dict = {}
        for fid, flow in self.flows.items():
            source, dest = str(flow.get("source") or ""), str(flow.get("destination") or "")
            if source in self.components and dest in self.components:
                self.forward.setdefault(source, []).append((fid, dest))
                self.reverse.setdefault(dest, []).append((fid, source))

    def matching(self, paths) -> set:
        """Components whose declared path globs match any of the changed repository paths."""
        hits = set()
        for cid, component in self.components.items():
            globs = [str(g) for g in _ids(component.get("paths"))]
            if any(fnmatch(p, g) for g in globs for p in paths):
                hits.add(cid)
        return hits

    def resolved(self, flow_id: str) -> bool:
        """A flow takes part in the graph only when both of its endpoints are declared components."""
        flow = self.flows.get(str(flow_id)) or {}
        return (str(flow.get("source") or "") in self.components
                and str(flow.get("destination") or "") in self.components)

    def describe(self) -> dict:
        """The declared graph itself, for a reader who wants to see it rather than a change to it."""
        return {
            "components": [{"id": cid, "type": str(c.get("type") or "service"),
                            "paths": [str(g) for g in _ids(c.get("paths"))]}
                           for cid, c in sorted(self.components.items())],
            "flows": [{"id": fid, "source": str(f.get("source") or ""),
                       "destination": str(f.get("destination") or ""),
                       "data": [str(d) for d in _ids(f.get("data"))], "confidence": confidence(f),
                       "crosses": self.crossing(fid)} for fid, f in sorted(self.flows.items())],
            "boundaries": [{"id": bid, "components": sorted(str(c) for c in _ids(b.get("components")))}
                           for bid, b in sorted(self.boundaries.items())],
        }

    def edges(self, cid: str, direction: str) -> list:
        return self.forward.get(cid, []) if direction == "downstream" else self.reverse.get(cid, [])

    def reachable(self, seeds, direction: str) -> dict:
        """Breadth-first walk from the seeds. Returns {id: {hops, via}} for other components;
        a visited set makes cycles harmless and the shortest path wins."""
        out, queued, queue = {}, set(seeds), deque()
        for seed in seeds:
            for fid, nxt in self.edges(seed, direction):
                if nxt not in queued:
                    queued.add(nxt)
                    queue.append((nxt, 1, [fid]))
        while queue:
            cid, hops, via = queue.popleft()
            prior = out.get(cid)
            if prior is None or (hops, via) < (prior["hops"], prior["via"]):
                out[cid] = {"hops": hops, "via": via}
            for fid, nxt in self.edges(cid, direction):
                if nxt not in queued:
                    queued.add(nxt)
                    queue.append((nxt, hops + 1, via + [fid]))
        return out

    def cycles(self) -> list:
        """Every distinct directed cycle, as a list of component ids ending where it started."""
        found, seen, state, path, stack = [], set(), {}, [], []
        for start in sorted(self.components):
            if state.get(start):
                continue
            state[start], path = 1, [start]
            stack = [(start, iter(self.forward.get(start, [])))]
            while stack:
                node, edges = stack[-1]
                try:
                    _, nxt = next(edges)
                except StopIteration:
                    state[node] = 2
                    path.pop()
                    stack.pop()
                    continue
                if state.get(nxt) == 1:
                    cycle = path[path.index(nxt):] + [nxt]
                    key = frozenset(cycle)
                    if key not in seen:
                        seen.add(key)
                        found.append(cycle)
                elif not state.get(nxt):
                    state[nxt] = 1
                    path.append(nxt)
                    stack.append((nxt, iter(self.forward.get(nxt, []))))
        return found

    def crossing(self, flow_id: str) -> list:
        """Boundaries a flow crosses: exactly one endpoint is declared inside the boundary."""
        flow = self.flows.get(str(flow_id))
        if not flow:
            return []
        source, dest = str(flow.get("source") or ""), str(flow.get("destination") or "")
        out = []
        for bid, boundary in sorted(self.boundaries.items()):
            inside = {str(c) for c in _ids(boundary.get("components"))}
            if (source in inside) != (dest in inside):
                out.append(bid)
        return out


def invariant_ids(model: dict, inv: dict, graph: Graph | None = None) -> tuple:
    """Components and flows an invariant spans, from its declared flows/components."""
    if not isinstance(inv, dict):
        return [], []
    graph = graph or Graph(model)
    comps = {str(c) for c in _ids(inv.get("components"))}
    flows = sorted({str(f) for f in _ids(inv.get("flows"))})
    for fid in flows:
        flow = graph.flows.get(fid)
        if flow:
            comps.add(str(flow.get("source") or ""))
            comps.add(str(flow.get("destination") or ""))
    comps.discard("")
    return sorted(comps), flows


def _field_changes(before: dict, after: dict) -> list:
    return [f"{k}: {before.get(k)!r} -> {after.get(k)!r}"
            for k in sorted(set(before) | set(after)) if before.get(k) != after.get(k)]


def diff(base: Graph, head: Graph) -> dict:
    """Compare added, modified and removed declarations between two revisions."""
    out = {}
    for name, key in (("components", "components"), ("flows", "flows"),
                      ("boundaries", "boundaries")):
        before, after = getattr(base, key), getattr(head, key)
        out[f"{name}_added"] = sorted(set(after) - set(before))
        out[f"{name}_removed"] = sorted(set(before) - set(after))
        out[f"{name}_changed"] = [{"id": i, "changes": _field_changes(before[i], after[i])}
                                  for i in sorted(set(before) & set(after))
                                  if normal(before[i]) != normal(after[i])]
    return out


def analyse_change(base: Graph, head: Graph, changed_paths, source_paths=None) -> dict:
    """Security impact of an architecture change plus the dependencies of what changed."""
    changes = diff(base, head)
    # A flow that is still declared but whose endpoint component is gone has left the graph
    # just as surely as a deleted one; report it rather than let it drop out silently.
    changes["flows_detached"] = sorted(fid for fid in set(base.flows) & set(head.flows)
                                       if base.resolved(fid) and not head.resolved(fid))
    source_paths = list(source_paths or [])
    matched = base.matching(changed_paths) | head.matching(changed_paths)
    touched_flows = set()
    for label in ("flows_added", "flows_removed", "flows_detached"):
        for fid in changes[label]:
            touched_flows.add(fid)
    for row in changes["flows_changed"]:
        touched_flows.add(row["id"])
    for fid in touched_flows:
        for graph in (base, head):
            flow = graph.flows.get(fid)
            if flow:
                matched.update({str(flow.get("source") or ""), str(flow.get("destination") or "")})
    for label in ("boundaries_added", "boundaries_removed"):
        for bid in changes[label]:
            for graph in (base, head):
                boundary = graph.boundaries.get(bid)
                if boundary:
                    matched.update({str(c) for c in _ids(boundary.get("components"))})
    for row in changes["boundaries_changed"]:
        for graph in (base, head):
            boundary = graph.boundaries.get(row["id"])
            if boundary:
                matched.update({str(c) for c in _ids(boundary.get("components"))})
    for label in ("components_added", "components_removed"):
        matched.update(changes[label])
    matched.update(row["id"] for row in changes["components_changed"])
    matched.discard("")

    direct = sorted(matched)
    upstream, downstream = {}, {}
    for graph in (base, head):
        for direction, into in (("upstream", upstream), ("downstream", downstream)):
            for cid, info in graph.reachable(direct, direction).items():
                if cid not in into or (info["hops"], info["via"]) < (into[cid]["hops"], into[cid]["via"]):
                    into[cid] = info
    affected = set(direct) | set(upstream) | set(downstream)
    indirect = []
    for cid in sorted(affected - set(direct)):
        directions = [d for d, info in (("upstream", upstream), ("downstream", downstream)) if cid in info]
        info = upstream.get(cid) or downstream[cid]
        indirect.append({"id": cid, "direction": "+".join(directions), "hops": info["hops"],
                         "via": info["via"]})

    flows_affected = []
    for fid in sorted(set(base.flows) | set(head.flows)):
        for graph in (base, head):
            flow = graph.flows.get(fid)
            if flow and ({str(flow.get("source") or ""), str(flow.get("destination") or "")} & affected):
                flows_affected.append(fid)
                break
    boundaries = set()
    for bid in sorted(set(base.boundaries) | set(head.boundaries)):
        for graph in (base, head):
            boundary = graph.boundaries.get(bid)
            if not boundary:
                continue
            members = {str(c) for c in _ids(boundary.get("components"))}
            crossed = any(bid in graph.crossing(fid) for fid in flows_affected)
            if members & affected or crossed:
                boundaries.add(bid)
                break
    boundaries = sorted(boundaries | set(changes["boundaries_added"])
                        | set(changes["boundaries_removed"])
                        | {row["id"] for row in changes["boundaries_changed"]})

    unresolved = []
    for fid, flow in sorted(head.flows.items()):
        origin, conf = str(flow.get("origin") or "declared"), confidence(flow)
        if origin == "inferred" or conf == "provisional":
            unresolved.append({"id": fid, "origin": origin, "confidence": conf,
                               "detail": f"flow `{fid}` ({flow.get('source')} -> {flow.get('destination')}) "
                                         f"is {origin}, confidence {conf}; it is not evidence that the "
                                         "relationship exists"})
    base_cycles, head_cycles = base.cycles(), head.cycles()
    cycles = base_cycles + [c for c in head_cycles if c not in base_cycles]
    # a path is covered when any declared component maps it, in either revision
    covered = set()
    for graph in (base, head):
        for p in source_paths:
            if graph.matching([p]):
                covered.add(p)
    unmapped = [p for p in source_paths if p not in covered]

    return {
        "components_declared": len(head.components), "flows_declared": len(head.flows),
        "boundaries_declared": len(head.boundaries),
        "direct_components": direct,
        "upstream_components": sorted(upstream), "downstream_components": sorted(downstream),
        "indirect_components": indirect,
        "flows_affected": sorted(set(flows_affected)) or [],
        "boundaries_affected": boundaries,
        "boundaries_crossed": {bid: sorted({fid for fid in flows_affected if bid in head.crossing(fid)
                                            or bid in base.crossing(fid)}) for bid in boundaries},
        "unresolved_assumptions": unresolved, "cycles": cycles,
        "unmapped_files": unmapped, "declared": head.describe(), **changes,
    }
