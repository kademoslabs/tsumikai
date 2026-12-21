"""Tells 'this file parsed' apart from 'this file was understood'.

A source file in a language tsumikai reads can use a web framework whose routing it does not extract.
Such a file parses cleanly and yields no routes, which would otherwise look like 'nothing to assess'.
Each pattern below names a framework (or protocol) with entry points tsumikai cannot see."""
from __future__ import annotations

import os
import re

_PY = r"^\s*(?:from|import)\s+(?:%s)(?:[.\s]|$)"
_JS = r"""(?:from\s+|require\(\s*)['"](?:%s)(?:/[^'"]*)?['"]"""
_GO = r'"(?:%s)(?:/[^"]*)?"'

UNSUPPORTED = {
    ".py": [(n, re.compile(_PY % p, re.M)) for n, p in (
        ("Django", r"django"), ("Django REST Framework", r"rest_framework"),
        ("Django Ninja", r"ninja|ninja_extra"), ("aiohttp", r"aiohttp"),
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

