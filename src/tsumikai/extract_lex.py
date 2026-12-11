"""Pattern-based route extraction for stacks without an AST here, plus OpenAPI contracts.

Covers: Express / Fastify / Koa-style routers and Next.js route files (JS/TS), NestJS, Go (gin, echo, chi,
fiber, gorilla, net/http), Spring (Java/Kotlin), ASP.NET (controllers and minimal APIs), Laravel.

These are lexical matches, not parses. They read the route registration, the middleware/annotations on
it, and the names called in the handler body when the handler is in the same file.
"""
from __future__ import annotations

import hashlib
import os
import re

import yaml

KEYWORDS = {"if", "for", "while", "switch", "return", "function", "catch", "func", "new", "await", "typeof",
            "foreach", "using", "lock", "when", "else", "try", "super", "throw", "async", "true", "false",
            "null", "nil", "undefined", "req", "res", "next", "ctx", "c", "w", "r", "request", "response"}
IDENT = r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*"
VERBS = "get|post|put|patch|delete"


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()[:16]


def _line(text: str, i: int) -> int:
    return text.count("\n", 0, i) + 1


def _norm(path: str) -> str:
    path = re.sub(r"\{(\w+)[:?][^}]*\}", r"{\1}", path)
    path = re.sub(r"(?<=/):(\w+)\??", r"{\1}", "/" + path.lstrip("/"))
    path = re.sub(r"\*(\w+)", r"{\1}", path)
    return re.sub(r"/+", "/", "/" + path.strip("/"))


def _match(text: str, i: int, open_: str, close: str) -> int:
    """Index of the bracket closing the one at i, skipping string literals. Bounded, so a stray quote
    in a comment cannot swallow the file."""
    depth, q, end = 0, None, min(len(text), i + 20000)
    while i < end:
        c = text[i]
        if q:
            if c == "\\":
                i += 2
                continue
            if c == q or (c == "\n" and q != "`"):
                q = None
        elif c in "\"'`":
            q = c
        elif c == open_:
            depth += 1
        elif c == close:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return end - 1


def _split_args(s: str) -> list:
    out, depth, q, cur = [], 0, None, []
    for c in s:
        if q:
            cur.append(c)
            if c == q:
                q = None
            continue
        if c in "\"'`":
            q = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
            continue
        cur.append(c)
    if "".join(cur).strip():
        out.append("".join(cur).strip())
    return out


def _names(s: str) -> set:
    s = re.sub(r"(['\"`])(?:\\.|(?!\1).)*\1", " ", s)
    return {n for n in re.findall(IDENT, s)} - KEYWORDS


def _calls(s: str) -> set:
    s = re.sub(r"(['\"`])(?:\\.|(?!\1).)*\1", " ", s)
    return set(re.findall(rf"({IDENT})\s*\(", s)) - KEYWORDS


def _block(text: str, i: int) -> str:
    j = text.find("{", i)
    return text[j:_match(text, j, "{", "}") + 1] if 0 <= j < i + 600 else ""


def _def_body(text: str, name: str) -> str:
    n = re.escape(name.split(".")[-1])
    m = re.search(rf"(?:function\s+{n}\s*\(|(?:const|let|var)\s+{n}\s*=|\bfunc\s+(?:\([^)]*\)\s*)?{n}\s*\()", text)
    return _block(text, m.end()) if m else ""


def _route(method, path, handler, line, fw, decorators, depends, calls, src) -> dict:
    path = _norm(path)
    return {"method": method.upper(), "path": path, "handler": handler, "line": line, "framework": fw,
            "params": re.findall(r"\{(\w+)", path), "typed_body": False, "router": "",
            "decorators": sorted(decorators), "depends": sorted(depends), "calls": sorted(calls),
            "digest": _sha(src + path + ",".join(sorted(depends)))}


# ------------------------------------------------------------------ JS / TS

def _express(path: str, text: str) -> list:
    recv = set(re.findall(
        r"\b(?:const|let|var)\s+([\w$]+)\s*=\s*(?:await\s+)?(?:express\s*\(|express\.Router\s*\(|Router\s*\(|"
        r"new\s+(?:Router|Hono|Koa|KoaRouter)\s*\(|[Ff]astify\s*\(|require\(['\"]fastify['\"]\)\s*\()", text))
    if re.search(r"\b(express|fastify|koa|hono|restify)\b", text):
        recv |= {"app", "router", "fastify", "server"}
    if not recv:
        return []
    uses, mounts = [], {}  # (receiver, names, position, path prefix) ; child -> (parent, prefix, position)
    for m in re.finditer(r"\b([\w$]+)\.use\(", text):
        if m.group(1) not in recv:
            continue
        args = _split_args(text[m.end():_match(text, m.end() - 1, "(", ")")])
        prefix = ""
        if args and re.fullmatch(r"(['\"`])/[^'\"`]*\1", args[0]):
            prefix, args = args[0][1:-1], args[1:]
        for a in args:
            if a in recv and prefix:
                mounts[a] = (m.group(1), prefix, m.start())
            else:
                uses.append((m.group(1), _names(a) | _calls(a), m.start(), prefix))
    out = []
    for m in re.finditer(rf"\b([\w$]+)\.({VERBS}|all)\(\s*(['\"`])(/[^'\"`]*)\3", text):
        r = m.group(1)
        if r not in recv:
            continue
        paren = text.index("(", m.start())
        end = _match(text, paren, "(", ")")
        args = _split_args(text[paren + 1:end])[1:]
        depends, calls, handler = set(), set(), "anonymous"
        for k, a in enumerate(args):
            if re.match(r"(async\s+)?(function\b|\(?[\w$,\s{}:.]*\)?\s*=>)", a):
                calls |= _calls(a)
            else:
                depends |= _names(a) | _calls(a)
                if k == len(args) - 1 and re.fullmatch(IDENT, a):
                    handler = a
                    calls |= _calls(_def_body(text, a))
        p = m.group(4)
        scope = [(r, m.start())]
        if r in mounts:
            parent, prefix, pos = mounts[r]
            p = prefix + p
            scope.append((parent, pos))
        for recv_name, before in scope:
            for u_r, names, pos, pfx in uses:
                if u_r == recv_name and pos < before and (not pfx or p.startswith(pfx)):
                    depends |= names
        method = "ANY" if m.group(2) == "all" else m.group(2)
        out.append(_route(method, p, handler, _line(text, m.start()), "express", set(), depends, calls,
                          text[m.start():end]))
    return out


def _nextjs(path: str, text: str) -> list:
    m = re.search(r"(?:^|/)app/((?:.*/)?)route\.[jt]s$", path)
    out = []
    if m:
        p = re.sub(r"\[\.{0,3}(\w+)\]", r"{\1}", re.sub(r"\([^)/]*\)/", "", m.group(1)))
        for f in re.finditer(rf"export\s+(?:async\s+)?(?:function|const)\s+({VERBS.upper()})\b", text):
            body = _block(text, f.end())
            out.append(_route(f.group(1), p, f.group(1), _line(text, f.start()), "nextjs", set(), set(),
                              _calls(body), body))
    m = re.search(r"(?:^|/)pages/(api/.*?)(?:/index)?\.[jt]s$", path)
    if m and re.search(r"export\s+default", text):
        p = re.sub(r"\[\.{0,3}(\w+)\]", r"{\1}", m.group(1))
        out.append(_route("ANY", p, "handler", 1, "nextjs", set(), set(), _calls(text), text))
    return out


# -------------------------------------------- annotation frameworks (Nest, Spring, ASP.NET)

def _anno_block(text: str, pos: int, mark: str) -> tuple:
    """The contiguous run of annotation lines around pos. Returns (start, end) offsets."""
    start = text.rfind("\n", 0, pos) + 1
    while start > 0:
        prev = text.rfind("\n", 0, start - 1) + 1
        if not text[prev:start].strip().startswith(mark):
            break
        start = prev
    end = text.find("\n", pos)
    end = len(text) if end < 0 else end
    while end < len(text):
        nxt = text.find("\n", end + 1)
        nxt = len(text) if nxt < 0 else nxt
        if not text[end:nxt].strip().startswith(mark):
            break
        end = nxt
    return start, end


def _annos(region: str, mark: str) -> set:
    pat = r"@(\w+)(?:\(([^)]*)\))?" if mark == "@" else r"\[(\w+)(?:\(([^)]*)\))?"
    out = set()
    for name, args in re.findall(pat, region):
        out.add(name)
        out |= _names(args)
    return out


def _class_ctx(text: str, pos: int, mark: str) -> tuple:
    cls = None
    for m in re.finditer(r"^[^\n/*]*\bclass\s+(\w+)", text, re.M):
        if m.start() < pos:
            cls = m
    if not cls:
        return "", ""
    start = cls.start()
    while start > 0:
        prev = text.rfind("\n", 0, start - 1) + 1
        if not text[prev:start].strip().startswith(mark):
            break
        start = prev
    return cls.group(1), text[start:cls.end()]


def _annotated(text: str, m, mark: str) -> tuple:
    """(annotation names, handler name, body, end of annotations) for the method under an annotation match."""
    start, end = _anno_block(text, m.start(), mark)
    brace = text.find("{", end)
    sig = text[end:brace if 0 <= brace < end + 800 else end + 300]
    hm = re.search(r"([A-Za-z_$][\w$]*)\s*\(", sig)
    body = _block(text, end)
    return _annos(text[start:end], mark) | _annos(sig, mark), hm.group(1) if hm else "handler", body, end


def _nest(path: str, text: str) -> list:
    if "@Controller" not in text:
        return []
    out = []
    for m in re.finditer(r"@(Get|Post|Put|Patch|Delete|All)\(\s*(?:['\"`]([^'\"`]*)['\"`])?\s*\)", text):
        annos, handler, body, _ = _annotated(text, m, "@")
        _, cregion = _class_ctx(text, m.start(), "@")
        cm = re.search(r"@Controller\(\s*(?:['\"`]([^'\"`]*)['\"`])?", cregion)
        prefix = (cm.group(1) or "") if cm else ""
        method = "ANY" if m.group(1) == "All" else m.group(1)
        out.append(_route(method, f"{prefix}/{m.group(2) or ''}", handler, _line(text, m.start()), "nestjs",
                          annos | _annos(cregion, "@"), set(), _calls(body), text[m.start():m.end()] + body))
    return out


def _spring(path: str, text: str) -> list:
    out = []
    for m in re.finditer(r"@(Get|Post|Put|Patch|Delete|Request)Mapping\b(?:\s*\(([^)]*)\))?", text):
        _, end = _anno_block(text, m.start(), "@")
        if re.match(r"\s*(?:(?:public|abstract|final|open|data|internal)\s+)*class\b", text[end:end + 200]):
            continue  # class-level mapping: handled as the prefix below
        annos, handler, body, _ = _annotated(text, m, "@")
        args = m.group(2) or ""
        pm = re.search(r"\"([^\"]*)\"", args)
        if m.group(1) == "Request":
            rm = re.search(r"RequestMethod\.(\w+)", args)
            method = rm.group(1) if rm else "ANY"
        else:
            method = m.group(1)
        _, cregion = _class_ctx(text, m.start(), "@")
        cp = re.search(r"@RequestMapping\s*\(\s*(?:\w+\s*=\s*)?\{?\s*\"([^\"]*)\"", cregion)
        out.append(_route(method, f"{cp.group(1) if cp else ''}/{pm.group(1) if pm else ''}", handler,
                          _line(text, m.start()), "spring", annos | _annos(cregion, "@"), set(), _calls(body),
                          text[m.start():m.end()] + body))
    return out


def _aspnet(path: str, text: str) -> list:
    out = []
    for m in re.finditer(r"\[Http(Get|Post|Put|Patch|Delete)(?:\(\s*\"([^\"]*)\"[^)]*\))?\s*\]", text):
        annos, handler, body, _ = _annotated(text, m, "[")
        cname, cregion = _class_ctx(text, m.start(), "[")
        start, end = _anno_block(text, m.start(), "[")
        rp = re.search(r"\[Route\(\s*\"([^\"]*)\"", cregion)
        mp = re.search(r"\[Route\(\s*\"([^\"]*)\"", text[start:end])
        p = "/".join(x for x in ((rp.group(1) if rp else ""), (mp.group(1) if mp else ""), m.group(2) or "") if x)
        p = p.replace("[controller]", re.sub(r"Controller$", "", cname).lower()).replace("[action]", handler)
        out.append(_route(m.group(1), p, handler, _line(text, m.start()), "aspnet",
                          annos | _annos(cregion, "["), set(), _calls(body), text[m.start():m.end()] + body))
    for m in re.finditer(r"\b(\w+)\.Map(Get|Post|Put|Patch|Delete)\(\s*\"([^\"]*)\"", text):
        paren = text.index("(", m.start())
        end = _match(text, paren, "(", ")")
        semi = text.find(";", end)
        chain = text[end:semi if semi >= 0 else end]
        out.append(_route(m.group(2), m.group(3), "lambda", _line(text, m.start()), "aspnet", set(),
                          set(re.findall(r"\.(\w+)\(", chain)), _calls(text[paren:end]), text[m.start():semi]))
    return out


# ----------------------------------------------------------------------- Go

def _go(path: str, text: str) -> list:
    groups = {m.group(1): (m.group(2), m.group(3), _names(m.group(4)))
              for m in re.finditer(r"\b(\w+)\s*:?=\s*(\w+)\.Group\(\s*\"([^\"]*)\"([^)\n]*)\)", text)}
    uses = [(m.group(1), _names(m.group(2)), m.start()) for m in re.finditer(r"\b(\w+)\.Use\(([^\n]*)\)", text)]
    found = []
    for m in re.finditer(r"\b(\w+)\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete)\(\s*\"(/[^\"]*)\"\s*,", text):
        found.append((m, m.group(1), m.group(2), m.group(3)))
    for m in re.finditer(r"\b(\w+)\.(?:HandleFunc|Handle)\(\s*\"(?:(GET|POST|PUT|PATCH|DELETE|HEAD)\s+)?(/[^\"]*)\"\s*,", text):
        found.append((m, m.group(1), m.group(2), m.group(3)))
    out = []
    for m, recv, method, p in found:
        paren = text.index("(", m.start())
        end = _match(text, paren, "(", ")")
        args = _split_args(text[paren + 1:end])[1:]
        if not method:
            mm = re.match(r"\s*\.Methods\(\s*\"(\w+)\"", text[end + 1:end + 60])
            method = mm.group(1) if mm else "ANY"
        depends = set().union(*[_names(a) | _calls(a) for a in args]) if args else set()
        last = re.findall(IDENT, args[-1])[-1] if args and re.findall(IDENT, args[-1]) else "handler"
        calls = _calls(_def_body(text, last)) | _calls(" ".join(a for a in args if "func(" in a))
        chain, cur = [recv], recv
        while cur in groups and len(chain) < 6:
            parent, prefix, mw = groups[cur]
            p, depends, cur = prefix + p, depends | mw, parent
            chain.append(cur)
        for u_r, names, pos in uses:
            if u_r in chain and pos < m.start():
                depends |= names
        out.append(_route(method, p, last, _line(text, m.start()), "go", set(), depends, calls,
                          text[m.start():end] + _def_body(text, last)))
    return out


# ------------------------------------------------------------------ Laravel

def _lv_mw(chain: str) -> set:
    out = set()
    for mm in re.finditer(r"(?<!without)[mM]iddleware\(((?:[^()]|\([^()]*\))*)\)", chain):
        for s in re.findall(r"['\"]([^'\"]+)['\"]", mm.group(1)):
            out |= {s, s.split(":")[0]}
    if "->can(" in chain:
        out.add("can")
    return out


def _laravel(path: str, text: str) -> list:
    if "Route::" not in text:
        return []
    groups = []
    for m in re.finditer(r"Route::((?:\w+\((?:[^()]|\([^()]*\))*\)\s*->\s*)+)group\(\s*(?:static\s+)?function"
                         r"\s*\([^)]*\)\s*(?:use\s*\([^)]*\)\s*)?\{", text):
        pm = re.search(r"prefix\(\s*['\"]([^'\"]*)", m.group(1))
        groups.append((m.end() - 1, _match(text, m.end() - 1, "{", "}"), pm.group(1) if pm else "", _lv_mw(m.group(1))))
    out = []
    for m in re.finditer(rf"Route::({VERBS}|any)\(\s*['\"]([^'\"]*)['\"]\s*,", text):
        paren = text.index("(", m.start())
        end = _match(text, paren, "(", ")")
        semi = text.find(";", end)
        chain, args = text[end:semi if semi >= 0 else end], text[m.end():end]
        p, depends = m.group(2), _lv_mw(chain)
        for gs, ge, prefix, mw in sorted(groups, reverse=True):
            if gs < m.start() < ge:
                p, depends = f"{prefix}/{p}", depends | mw
        hm = re.search(r"['\"](\w+)['\"]\s*\]", args)
        out.append(_route(m.group(1), p, hm.group(1) if hm else "closure", _line(text, m.start()), "laravel",
                          set(), depends, _calls(args), text[m.start():semi]))
    return out


EXTRACTORS = {".js": [_express, _nextjs], ".mjs": [_express], ".cjs": [_express], ".ts": [_express, _nextjs, _nest],
              ".go": [_go], ".java": [_spring], ".kt": [_spring], ".cs": [_aspnet], ".php": [_laravel]}


def extract(path: str, text: str) -> dict:
    routes = []
    for fn in EXTRACTORS.get(os.path.splitext(path)[1], []):
        routes += fn(path, text)
    return {"routes": routes}


# ------------------------------------------------------------------ OpenAPI

OPENAPI_FILE = re.compile(r"(^|/)[^/]*(openapi|swagger)[^/]*\.(ya?ml|json)$", re.I)


def openapi(path: str, text: str) -> dict:
    """An API contract says what is declared, not what is enforced: routes found only here are marked
    declared_only and every control on them needs a passing test or an owner assumption."""
    doc = yaml.safe_load(text)
    if not isinstance(doc, dict) or not isinstance(doc.get("paths"), dict):
        raise ValueError("not an OpenAPI document (no `paths`)")
    default = doc.get("security")
    routes = []
    for p, item in doc["paths"].items():
        for method, op in (item or {}).items():
            if method.lower() not in ("get", "post", "put", "patch", "delete") or not isinstance(op, dict):
                continue
            sec = op.get("security", default) or []
            schemes = {k for req in sec if isinstance(req, dict) for k in req}
            r = _route(method, p, op.get("operationId") or "operation", 1, "openapi", set(), schemes, set(),
                       f"{method}{p}{sorted(schemes)}{sorted((op.get('requestBody') or {}))}")
            r["declared_only"] = True
            routes.append(r)
    return {"routes": routes}
