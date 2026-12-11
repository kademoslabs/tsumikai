"""Terraform (HCL source or `terraform show -json` plan) and GitHub Actions workflow extraction."""
from __future__ import annotations

import hashlib
import json
import re

import yaml


class Expr(str):
    """A value we could not resolve statically (variable, reference, function call)."""


_IDENT = re.compile(r"[A-Za-z_][\w\-]*")
_LITERAL = re.compile(r"(true|false|null)\b|-?\d+(\.\d+)?\b")


class _Parser:
    def __init__(self, text: str):
        self.t, self.i, self.n = text, 0, len(text)

    def line(self) -> int:
        return self.t.count("\n", 0, self.i) + 1

    def ws(self, newlines: bool = True):
        t = self.t
        while self.i < self.n:
            c = t[self.i]
            if c in " \t\r" or (newlines and c == "\n"):
                self.i += 1
            elif c == "#" or t.startswith("//", self.i):
                j = t.find("\n", self.i)
                self.i = self.n if j < 0 else j
            elif t.startswith("/*", self.i):
                j = t.find("*/", self.i)
                self.i = self.n if j < 0 else j + 2
            else:
                break

    def peek(self) -> str:
        return self.t[self.i] if self.i < self.n else ""

    def ident(self) -> str:
        m = _IDENT.match(self.t, self.i)
        if not m:
            raise ValueError(f"unexpected {self.peek()!r} at line {self.line()}")
        self.i = m.end()
        return m.group()

    def string(self):
        self.i += 1
        out, interp = [], False
        while self.i < self.n and self.t[self.i] != '"':
            c = self.t[self.i]
            if c == "\\":
                out.append({"n": "\n", "t": "\t"}.get(self.t[self.i + 1], self.t[self.i + 1]))
                self.i += 2
            elif self.t.startswith("${", self.i):
                interp, depth, j = True, 0, self.i
                while j < self.n:
                    depth += {"{": 1, "}": -1}.get(self.t[j], 0)
                    if self.t[j] == "}" and depth == 0:
                        break
                    j += 1
                out.append(self.t[self.i:j + 1])
                self.i = j + 1
            else:
                out.append(c)
                self.i += 1
        self.i += 1
        s = "".join(out)
        return Expr(s) if interp else s

    def expr(self):
        start, depth = self.i, 0
        while self.i < self.n:
            c = self.t[self.i]
            if c == '"':
                self.string()
                continue
            if c in "([{":
                depth += 1
            elif c in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and c in ",\n":
                break
            self.i += 1
        text = self.t[start:self.i].strip()
        if text.startswith("jsonencode(") and text.endswith(")"):
            try:
                inner = _Parser(text[len("jsonencode("):-1])
                v = inner.value()
                inner.ws()
                if inner.i >= inner.n:
                    return v
            except (ValueError, IndexError):
                pass
        return Expr(text)

    def value(self):
        self.ws(newlines=False)
        start = self.i
        try:
            v = self._literal()
            self.ws(newlines=False)
            if self.peek() in ("", "\n", ",", "]", "}", ")"):
                return v
        except (ValueError, IndexError):
            pass
        self.i = start
        return self.expr()

    def _literal(self):
        c = self.peek()
        if c == '"':
            return self.string()
        if self.t.startswith("<<", self.i):
            m = re.compile(r"<<-?(\w+)[ \t]*\n").match(self.t, self.i)
            end = re.compile(r"\n[ \t]*" + m.group(1) + r"[ \t]*(?=\n|$)").search(self.t, m.end() - 1)
            body = self.t[m.end():end.start() + 1]
            self.i = end.end()
            return Expr(body) if "${" in body else body
        if c == "[":
            self.i += 1
            self.ws()
            if self.t.startswith("for ", self.i):
                raise ValueError("for-expression")
            out = []
            while True:
                self.ws()
                if self.peek() == "]":
                    self.i += 1
                    return out
                if self.peek() == ",":
                    self.i += 1
                    continue
                if self.i >= self.n:
                    raise ValueError("unterminated list")
                out.append(self.value())
        if c == "{":
            self.i += 1
            self.ws()
            if self.t.startswith("for ", self.i):
                raise ValueError("for-expression")
            return self.body()
        m = _LITERAL.match(self.t, self.i)
        if not m:
            raise ValueError("not a literal")
        self.i = m.end()
        g = m.group()
        return {"true": True, "false": False, "null": None}[g] if g in ("true", "false", "null") else (
            float(g) if "." in g else int(g))

    def body(self, top: bool = False) -> dict:
        out: dict = {}
        while True:
            self.ws()
            if self.i >= self.n:
                if top:
                    return out
                raise ValueError("unterminated block")
            if self.peek() == "}":
                self.i += 1
                return out
            if self.peek() == ",":
                self.i += 1
                continue
            line = self.line()
            key = self.string() if self.peek() == '"' else self.ident()
            self.ws(newlines=False)
            c = self.peek()
            if (c == "=" and self.t[self.i + 1:self.i + 2] != "=") or c == ":":
                self.i += 1
                out[str(key)] = self.value()
            else:
                labels = []
                while self.peek() != "{":
                    labels.append(str(self.string() if self.peek() == '"' else self.ident()))
                    self.ws(newlines=False)
                self.i += 1
                b = self.body()
                b["__labels__"], b["__line__"] = labels, line
                out.setdefault(str(key), []).append(b)


def parse_hcl(text: str) -> dict:
    return _Parser(text).body(top=True)


def _digest(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:16]


def tf_resources(path: str, text: str) -> list:
    """Raises ValueError on unparseable HCL (recorded as a coverage gap)."""
    try:
        top = parse_hcl(text)
    except IndexError as e:
        raise ValueError(str(e))
    out = []
    for kind in ("resource", "data"):
        for b in top.get(kind, []) if isinstance(top.get(kind), list) else []:
            if len(b.get("__labels__", [])) != 2:
                continue
            typ, name = b["__labels__"]
            if kind == "data" and typ != "aws_iam_policy_document":
                continue
            body = {k: v for k, v in b.items() if not k.startswith("__")}
            addr = f"{typ}.{name}" if kind == "resource" else f"data.{typ}.{name}"
            out.append({"address": addr, "type": typ, "name": name, "body": body, "file": path,
                        "line": b["__line__"], "digest": _digest(body), "source": "hcl"})
    return out


def plan_resources(path: str, text: str) -> list:
    """Effective configuration from `terraform show -json plan.out`: variables are already resolved."""
    out = []
    changes = json.loads(text).get("resource_changes", [])
    short = lambda rc: re.sub(r"\[.*?\]", "", f"{rc['type']}.{rc['name']}")  # noqa: E731
    counts: dict = {}
    for rc in changes:
        counts[short(rc)] = counts.get(short(rc), 0) + 1
    for rc in changes:
        change = rc.get("change") or {}
        if rc.get("mode") != "managed" or change.get("actions") == ["delete"] or not change.get("after"):
            continue
        body = dict(change["after"])
        for k, v in (change.get("after_unknown") or {}).items():
            if v is True:
                body[k] = Expr("(known after apply)")
        # a module-scoped address is shortened to type.name when that is unambiguous, so it lines up
        # with the same resource as written in HCL at the base revision
        addr = short(rc) if counts[short(rc)] == 1 else rc["address"]
        out.append({"address": addr, "type": rc["type"], "name": rc["name"], "body": body,
                    "file": path, "line": 0, "digest": _digest(body), "source": "plan"})
    return out


def workflow(path: str, text: str) -> dict:
    """Raises yaml.YAMLError / ValueError on bad input."""
    wf = yaml.safe_load(text)
    if not isinstance(wf, dict):
        raise ValueError("workflow is not a mapping")
    on = wf.get("on", wf.get(True))  # PyYAML reads the bare key `on` as boolean True
    triggers = [on] if isinstance(on, str) else list(on or [])
    jobs = wf.get("jobs") if isinstance(wf.get("jobs"), dict) else {}
    steps = []
    for jname, job in jobs.items():
        for s in (job or {}).get("steps") or []:
            if isinstance(s, dict):
                steps.append({"job": jname, **s})
    return {"triggers": [str(t) for t in triggers], "permissions": wf.get("permissions"),
            "job_permissions": {j: (b or {}).get("permissions") for j, b in jobs.items()},
            "steps": steps, "text": text, "digest": hashlib.sha256(text.encode()).hexdigest()[:16]}
