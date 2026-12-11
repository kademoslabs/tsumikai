"""Control composition: a requirement can be several controls together (all_of) or one of several
alternatives (any_of), nested with explicit grouping.

Accepted forms, as written in `required_controls`:
    CTL-A                                  one control
    [CTL-A, CTL-B]                         all of them (the original form)
    {all_of: [CTL-A, {any_of: [CTL-B, CTL-C]}]}

There is no implicit precedence: a group is always spelt out as all_of or any_of."""
from __future__ import annotations

GROUPS = ("all_of", "any_of")


def parse(expr) -> tuple:
    """Returns a tree of ("ctl", id) | ("all_of", [tree]) | ("any_of", [tree]). Raises ValueError."""
    if isinstance(expr, str) and expr.strip():
        return ("ctl", expr.strip())
    if isinstance(expr, list):
        expr = {"all_of": expr}
    if isinstance(expr, dict):
        if len(expr) != 1 or next(iter(expr)) not in GROUPS:
            raise ValueError(f"a group has exactly one key, all_of or any_of (found: {', '.join(map(str, expr)) or 'none'})")
        kind, items = next(iter(expr.items()))
        if not isinstance(items, list) or not items:
            raise ValueError(f"{kind} needs a non-empty list")
        return (kind, [parse(i) for i in items])
    raise ValueError(f"`{expr}` is not a control ID or an all_of / any_of group")


def leaves(node: tuple) -> list:
    """Control IDs in the order written, without repeats."""
    if node[0] == "ctl":
        return [node[1]]
    out: list = []
    for child in node[1]:
        out += [c for c in leaves(child) if c not in out]
    return out


def obligations(node: tuple) -> list:
    """The parts that must each hold: the members of the outer all_of, flattened. Each becomes one threat."""
    if node[0] != "all_of":
        return [node]
    return [o for child in node[1] for o in obligations(child)]


def key(node: tuple) -> str:
    """Canonical text, independent of the order written: the identity of an obligation."""
    if node[0] == "ctl":
        return node[1]
    return f"{node[0]}({','.join(sorted(key(c) for c in node[1]))})"


def words(node: tuple, top: bool = True) -> str:
    """The requirement in plain words, in the order written."""
    if node[0] == "ctl":
        return node[1]
    s = ("any one of " if node[0] == "any_of" else "all of ") + ", ".join(words(c, False) for c in node[1])
    return s if top else f"({s})"


def evaluate(node: tuple, leaf) -> str:
    """leaf(control) -> "verified" | "failed" | "not_evidenced".
    A failed test anywhere fails the requirement: evidence that a control does not work is never
    outvoted by an alternative. Otherwise all_of needs every member, any_of needs one."""
    if node[0] == "ctl":
        return leaf(node[1])
    states = [evaluate(c, leaf) for c in node[1]]
    if "failed" in states:
        return "failed"
    ok = [s == "verified" for s in states]
    return "verified" if (all(ok) if node[0] == "all_of" else any(ok)) else "not_evidenced"
