"""Python extraction via the AST: FastAPI/Flask routes, control markers, imports, router includes,
function call edges (for following a handler into the code it calls), and pytest bindings."""
from __future__ import annotations

import ast
import hashlib
import re

from . import extract_django
from .evidence import norm_target

HTTP = {"get", "post", "put", "patch", "delete", "head", "options"}
ROUTE_ATTRS = HTTP | {"route", "api_route"}
PRIMITIVES = {"str", "int", "float", "bool", "bytes", "dict", "list", "Any", "Request", "Response",
              "UploadFile", "BackgroundTasks", "WebSocket"}


def dotted(n) -> str:
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        b = dotted(n.value)
        return f"{b}.{n.attr}" if b else n.attr
    if isinstance(n, ast.Call):
        return dotted(n.func)
    return ""


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()[:16]


def _str(n):
    return n.value if isinstance(n, ast.Constant) and isinstance(n.value, str) else None


def _kw(call: ast.Call, name: str):
    return next((k.value for k in call.keywords if k.arg == name), None)


def _deps(node) -> set:
    """Targets of Depends(x)/Security(x) anywhere under node."""
    out = set()
    if node is None:
        return out
    for c in ast.walk(node):
        if isinstance(c, ast.Call) and dotted(c.func).split(".")[-1] in ("Depends", "Security") and c.args:
            out.add(dotted(c.args[0]))
    return out - {""}


def _calls(node) -> set:
    return {dotted(c.func) for c in ast.walk(node) if isinstance(c, ast.Call)} - {""}


_EXITS = {"abort", "flask.abort"}


def _leaves(body: list) -> bool:
    """True when this block always leaves the function: it ends in return, raise or abort()."""
    last = body[-1]
    if isinstance(last, (ast.Return, ast.Raise)):
        return True
    if isinstance(last, ast.Expr) and isinstance(last.value, ast.Call):
        return dotted(last.value.func) in _EXITS
    return isinstance(last, ast.If) and bool(last.orelse) and _leaves(last.body) and _leaves(last.orelse)


def checks(fn) -> list:
    """Inline checks a handler opens with: the tests of the `if` statements at the very start of the
    function whose branch always leaves it. Nothing else runs before them, so a check placed after
    the work, inside another block, or in a branch that can fall through is not listed. The caller
    decides which of them count: see rules._inline_hit."""
    body = fn.body
    if body and isinstance(body[0], ast.Expr) and _str(body[0].value) is not None:
        body = body[1:]                                # docstring
    out = []
    for stmt in body:
        if not (isinstance(stmt, ast.If) and not stmt.orelse and _leaves(stmt.body)):
            break
        out.append(ast.unparse(stmt.test))
    return out


def check_text(expr) -> str | None:
    """A check from the model in the form `checks` reports it, or None when it is not a Python expression."""
    try:
        return ast.unparse(ast.parse(str(expr).strip(), mode="eval").body)
    except (SyntaxError, ValueError):
        return None


def extract(path: str, src: str) -> dict:
    """Raises SyntaxError when the file can't be parsed: the caller records that as a coverage gap."""
    tree = ast.parse(src)
    default_fw = "fastapi" if re.search(r"^\s*(from|import)\s+fastapi", src, re.M) else "flask"
    ninja = bool(re.search(r"^\s*(from|import)\s+ninja(_extra)?\b", src, re.M))
    routers, defs, funcs, imports, includes = {}, {}, {}, {}, []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                imports[a.asname or a.name.split(".")[0]] = (a.name if a.asname else a.name.split(".")[0], None, 0)
        elif isinstance(node, ast.ImportFrom):
            for a in node.names:
                imports[a.asname or a.name] = (node.module or "", a.name, node.level)
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
              and node.func.attr in ("include_router", "register_blueprint") and node.args):
            includes.append({"parent": dotted(node.func.value), "target": dotted(node.args[0]),
                             "prefix": _str(_kw(node, "prefix") or _kw(node, "url_prefix")) or "",
                             "deps": sorted(_deps(_kw(node, "dependencies")))})
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            defs[node.name] = _sha(ast.dump(node))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            funcs[node.name] = {"calls": sorted(_calls(node)), "depends": sorted(_deps(node)),
                                "checks": checks(node), "digest": defs[node.name]}
        if (isinstance(node, ast.Assign) and isinstance(node.value, ast.Call)
                and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)):
            ctor = dotted(node.value.func).split(".")[-1]
            if ctor in ("FastAPI", "APIRouter"):
                routers[node.targets[0].id] = ("fastapi", _str(_kw(node.value, "prefix")) or "",
                                               _deps(_kw(node.value, "dependencies")))
            elif ctor in ("NinjaAPI", "Router", "NinjaExtraAPI") and ninja:
                routers[node.targets[0].id] = ("django-ninja", "", set())
            elif ctor in ("Flask", "Blueprint"):
                routers[node.targets[0].id] = ("flask", _str(_kw(node.value, "url_prefix")) or "", set())

    routes, bindings = [], []
    for fn in ast.walk(tree):
        if isinstance(fn, ast.ClassDef):
            for sub in fn.body:  # class-level test markers apply to each test method
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    bindings += _bindings(path, sub, fn.decorator_list + sub.decorator_list, fn.name)
            continue
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        bindings += _bindings(path, fn, fn.decorator_list)
        for dec in fn.decorator_list:
            if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)
                    and dec.func.attr in ROUTE_ATTRS):
                continue
            p = _str(dec.args[0]) if dec.args else _str(_kw(dec, "path") or _kw(dec, "rule"))
            if p is None or not (p == "" or p.startswith("/")):
                continue
            if dec.func.attr in HTTP:
                methods = [dec.func.attr.upper()]
            else:
                m = _kw(dec, "methods")
                methods = [_str(e).upper() for e in m.elts if _str(e)] if isinstance(m, (ast.List, ast.Tuple)) else ["GET"]
            owner = dotted(dec.func.value)
            fw, prefix, rdeps = routers.get(owner, (default_fw, "", set()))
            full = re.sub(r"<(?:[^:<>]+:)?([^<>]+)>", r"{\1}", prefix + p) or "/"
            params = re.findall(r"\{(\w+)", full)
            typed_body = any(
                isinstance(a.annotation, ast.Name) and a.annotation.id not in PRIMITIVES and a.arg not in params
                for a in fn.args.args + fn.args.kwonlyargs)
            calls = set().union(*[_calls(stmt) for stmt in fn.body]) if fn.body else set()
            for method in methods:
                routes.append({
                    "method": method, "path": full, "handler": fn.name, "line": fn.lineno, "framework": fw,
                    "params": params, "typed_body": typed_body, "router": owner,
                    "decorators": sorted({dotted(d) for d in fn.decorator_list if d is not dec} - {""}),
                    "depends": sorted(_deps(fn.args) | _deps(_kw(dec, "dependencies")) | rdeps),
                    "calls": sorted(calls), "checks": checks(fn),
                    "digest": _sha(ast.dump(fn) + prefix + ",".join(sorted(rdeps))),
                })
    return {"routes": routes, "defs": defs, "funcs": funcs, "imports": imports, "includes": includes,
            "bindings": bindings, "urlconf": extract_django.scan(tree),
            "djviews": extract_django.views(tree)}


def _asserts(fn) -> int:
    """How many things in the test can actually fail it on the control's behaviour."""
    n = 0
    for node in ast.walk(fn):
        if isinstance(node, ast.Assert):
            n += 1
        elif isinstance(node, ast.Call):
            name = dotted(node.func)
            last = name.split(".")[-1]
            if name in ("pytest.raises", "pytest.fail", "pytest.warns") or last.startswith("assert") or last == "raise_for_status":
                n += 1
    return n


def _bindings(path: str, fn, decorators: list, cls: str | None = None) -> list:
    """@pytest.mark.tsumikai(control="CTL-X", route="GET /path") binds a test to a control on an element."""
    out = []
    if not fn.name.startswith("test"):
        return out
    for dec in decorators:
        if not (isinstance(dec, ast.Call) and dotted(dec.func).endswith("mark.tsumikai")):
            continue
        args = [_str(a) for a in dec.args]
        control = _str(_kw(dec, "control")) or (args[0] if args else None)
        target = _str(_kw(dec, "route")) or _str(_kw(dec, "element")) or (args[1] if len(args) > 1 else None)
        if control and target:
            marks = {dotted(d).split("mark.")[-1] for d in decorators if "mark." in dotted(d)}
            out.append({"control": control, "target": norm_target(target), "file": path, "func": fn.name,
                        "line": fn.lineno, "junit": _str(_kw(dec, "junit")), "cls": cls,
                        "asserts": _asserts(fn), "xfail": bool(marks & {"xfail", "skip"})})
    return out
