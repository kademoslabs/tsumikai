"""Tells 'this file parsed' apart from 'this file was understood'.

A source file in a language tsumikai reads can use a web framework whose routing it does not extract.
Such a file parses cleanly and yields no routes, which would otherwise look like 'nothing to assess'.
Each pattern below names a framework (or protocol) with entry points tsumikai cannot see."""
from __future__ import annotations

import ast
import os
import re

_PY = r"^\s*(?:from|import)\s+(?:%s)(?:[.\s]|$)"
_JS = r"""(?:from\s+|require\(\s*)['"](?:%s)(?:/[^'"]*)?['"]"""
_GO = r'"(?:%s)(?:/[^"]*)?"'

UNSUPPORTED = {
    ".py": [(n, re.compile(_PY % p, re.M)) for n, p in (
        ("Django", r"django"), ("Django REST Framework", r"rest_framework"), ("aiohttp", r"aiohttp"),
        ("Tornado", r"tornado"), ("Sanic", r"sanic"), ("Falcon", r"falcon"), ("Bottle", r"bottle"),
        ("Pyramid", r"pyramid"), ("Litestar", r"litestar"), ("Starlette routing", r"starlette\.routing"),
        ("gRPC", r"grpc"), ("GraphQL", r"graphene|strawberry|ariadne"))],
    ".go": [(n, re.compile(_GO % p)) for n, p in (
        ("gRPC", r"google\.golang\.org/grpc"), ("GraphQL", r"github\.com/99designs/gqlgen|github\.com/graphql-go/graphql"),
        ("Beego", r"github\.com/beego/beego"), ("go-restful", r"github\.com/emicklei/go-restful"))],
    ".java": [(n, re.compile(p, re.M)) for n, p in (
        ("JAX-RS", r"^\s*import\s+(?:javax|jakarta)\.ws\.rs\b"), ("Micronaut", r"^\s*import\s+io\.micronaut\.http\b"),
        ("gRPC", r"^\s*import\s+io\.grpc\b"), ("Vert.x", r"^\s*import\s+io\.vertx\.ext\.web\b"),
        ("Spring WebFlux router functions", r"\bRouterFunctions?\b"))],
    ".cs": [(n, re.compile(p, re.M)) for n, p in (
        ("gRPC", r"^\s*using\s+Grpc\."), ("GraphQL", r"^\s*using\s+(?:HotChocolate|GraphQL)\b"))],
    ".php": [(n, re.compile(p, re.M)) for n, p in (
        ("Symfony routing", r"Symfony\\Component\\Routing|#\[Route\("), ("Slim", r"\bSlim\\"))],
}
_js = [(n, re.compile(_JS % p)) for n, p in (
    ("hapi", r"@hapi/hapi|hapi"), ("restify", r"restify"), ("Hono", r"hono"), ("Elysia", r"elysia"),
    ("tRPC", r"@trpc/server"), ("GraphQL", r"apollo-server[\w-]*|@apollo/server|graphql-yoga|type-graphql|graphql"),
    ("gRPC", r"@grpc/grpc-js|grpc"))]
for _ext in (".js", ".mjs", ".cjs", ".ts"):
    UNSUPPORTED[_ext] = _js
UNSUPPORTED[".kt"] = UNSUPPORTED[".java"] + [("Ktor", re.compile(r"^\s*import\s+io\.ktor\.server\b", re.M))]


def unsupported(path: str, text: str) -> list:
    """Names of frameworks used by this file whose entry points tsumikai does not extract."""
    return sorted({name for name, rx in UNSUPPORTED.get(os.path.splitext(path)[1].lower(), []) if rx.search(text)})


# ---- Django URL configurations ----
# A URLconf is where a Django service declares its routes. tsumikai does not extract them, so a changed
# URLconf is named as one, with the constructs it uses. A file name is never enough: `urlpatterns` must
# come with a Django import, a Django routing call, or an include() from a file already established.

_URL_MODULES = ("django.urls", "django.urls.conf", "django.conf.urls", "django.conf.urls.i18n")
_URL_CALLS = {"path": "path()", "re_path": "re_path()", "url": "url()", "include": "include()",
              "i18n_patterns": "i18n_patterns()"}
DRF_ROUTER = "Django REST Framework router registration"


def _dotted(node) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    return ".".join([node.id] + parts[::-1]) if isinstance(node, ast.Name) else ""


def urlconf(tree: ast.Module):
    """What a parsed Python file says about Django routing, or None when it says nothing.

    `confirmed` is true when the file itself shows it is a URL configuration. A file that only assigns
    `urlpatterns` is returned unconfirmed, so the caller can confirm it when another URLconf includes it."""
    names, modules, star, django = {}, {}, set(), False
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and not node.level and node.module:
            django = django or node.module.split(".")[0] in ("django", "rest_framework")
            for a in node.names:
                if a.name == "*":
                    star.add(node.module)
                else:
                    names[a.asname or a.name] = f"{node.module}.{a.name}"
        elif isinstance(node, ast.Import):
            for a in node.names:
                django = django or a.name.split(".")[0] in ("django", "rest_framework")
                modules[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]

    def full(node) -> str:
        head, _, rest = _dotted(node).partition(".")
        if head in names:
            return names[head] + ("." + rest if rest else "")
        if head in modules:
            return modules[head] + ("." + rest if rest else "")
        if head and not rest:
            for m in star:
                if m in _URL_MODULES and head in _URL_CALLS:
                    return f"{m}.{head}"
        return ""

    def is_router(name: str) -> bool:
        return name.split(".")[0].startswith("rest_framework") and name.endswith("Router")

    router_classes = {n.name for n in ast.walk(tree) if isinstance(n, ast.ClassDef)
                      and any(is_router(full(b)) for b in n.bases)}
    routers, patterns, root = set(), False, []
    for node in ast.walk(tree):
        targets = (node.targets if isinstance(node, ast.Assign)
                   else [node.target] if isinstance(node, (ast.AugAssign, ast.AnnAssign)) else [])
        ids = {t.id for t in targets if isinstance(t, ast.Name)}
        patterns = patterns or "urlpatterns" in ids
        value = getattr(node, "value", None)
        if "ROOT_URLCONF" in ids and isinstance(value, ast.Constant) and isinstance(value.value, str):
            root.append(value.value)
        if ids and isinstance(value, ast.Call) and (is_router(full(value.func)) or _dotted(value.func) in router_classes):
            routers |= ids

    constructs, includes = set(), []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = full(node.func)
        mod, _, fn = name.rpartition(".")
        if mod in _URL_MODULES and fn in _URL_CALLS:
            constructs.add(_URL_CALLS[fn])
            if fn == "include" and node.args:
                arg = node.args[0].elts[0] if isinstance(node.args[0], ast.Tuple) and node.args[0].elts else node.args[0]
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    includes.append({"module": arg.value})
                elif _dotted(arg):
                    includes.append({"name": _dotted(arg)})
        elif (isinstance(node.func, ast.Attribute) and node.func.attr == "register"
              and isinstance(node.func.value, ast.Name) and node.func.value.id in routers):
            constructs.add(DRF_ROUTER)
        elif name.startswith("rest_framework") and fn == "format_suffix_patterns":
            constructs.add("format_suffix_patterns()")
    if not (patterns or constructs or root):
        return None
    return {"confirmed": bool(constructs) or (patterns and django), "urlpatterns": patterns,
            "constructs": sorted(constructs), "includes": includes, "root": root}
