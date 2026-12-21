"""Pattern-based route extraction for stacks without an AST here, plus OpenAPI contracts.

Covers: Express / Fastify / Koa-style routers and Next.js route files (JS/TS), NestJS, Go (gin, echo, chi,
fiber, gorilla, net/http), Spring (Java/Kotlin), ASP.NET (controllers and minimal APIs), Laravel.

These are lexical matches, not parses. They read the route registration, the middleware/annotations on
it, and the names called in the handler body. For JavaScript and TypeScript a named handler is followed
into the file that defines it (js_module / js_follow); elsewhere the handler must be in the same file.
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


def strip_comments(text: str) -> str:
    """Blank out `//` and `/* */` comments, keeping every offset and line number. A route or a guard
    that has been commented out is not part of the program, and must not be read as if it were."""
    out, i, n, q = list(text), 0, len(text), None
    while i < n:
        c = text[i]
        if q:
            if c == "\\":
                i += 2
                continue
            if c == q or (c == "\n" and q != "`"):
                q = None
        elif c in "\"'`":
            q = c
        elif c == "/" and i + 1 < n and text[i + 1] == "/" and (i == 0 or text[i - 1] not in "\\:"):
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
            continue
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            for k in range(i, end):
                if text[k] != "\n":
                    out[k] = " "
            i = end
            continue
        i += 1
    return "".join(out)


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

INLINE_FN = r"(async\s+)?(function\b|\(?[\w$,\s{}:.]*\)?\s*=>)"


def _receivers(text: str) -> set:
    """Names that hold an Express-style application or router in this file."""
    recv = set(re.findall(
        r"\b(?:const|let|var)\s+([\w$]+)\s*=\s*(?:await\s+)?(?:express\s*\(|express\.Router\s*\(|Router\s*\(|"
        r"new\s+(?:Router|Hono|Koa|KoaRouter)\s*\(|[Ff]astify\s*\(|require\(['\"]fastify['\"]\)\s*\()", text))
    if re.search(r"\b(express|fastify|koa|hono|restify)\b", text):
        recv |= {"app", "router", "fastify", "server"}
    # A routes module is often handed its router as an argument and never names the framework.
    # `app` and `router` registering a path with a handler are accepted by name.
    return recv | set(re.findall(rf"\b(app|router)\.(?:{VERBS}|all|use|route)\(\s*['\"`]/", text))


def _express(path: str, text: str) -> list:
    recv = _receivers(text)
    if not recv:
        return []
    uses, mounts = [], {}  # (receiver, names, position, path prefix) ; child -> (parent, prefix, position)
    served_at = []          # (receiver, path, start, end, serving call): mounts that serve content
    for m in re.finditer(r"\b([\w$]+)\.use\(", text):
        if m.group(1) not in recv:
            continue
        args = _split_args(text[m.end():_match(text, m.end() - 1, "(", ")")])
        prefix = ""
        if args and re.fullmatch(r"(['\"`])/[^'\"`]*\1", args[0]):
            prefix, args = args[0][1:-1], args[1:]
        served = bool(prefix and args and SERVES.match(args[-1]))
        for a in (args[:-1] if served else args):
            if a in recv and prefix:
                mounts[a] = (m.group(1), prefix, m.start())
            else:
                uses.append((m.group(1), _names(a) | _calls(a), m.start(), prefix))
        if served:
            # `app.use('/files', serveIndex(...))` answers requests: it is an endpoint, not only a guard
            served_at.append((m.group(1), prefix, m.start(), _match(text, m.end() - 1, "(", ")"), args[-1]))
    out = []
    for r, p, start, end, how in served_at:
        depends = set()
        for u_r, names, pos, pfx in uses:
            if u_r == r and pos < start and (not pfx or p.startswith(pfx)):
                depends |= names
        out.append(_route("ANY", p, "anonymous", _line(text, start), "express", set(), depends, _calls(how),
                          text[start:end]))
    regs = []   # (receiver, verb, path, handler arguments, start, end)
    for m in re.finditer(rf"\b([\w$]+)\.({VERBS}|all)\(\s*(['\"`])(/[^'\"`]*)\3", text):
        if m.group(1) not in recv or "${" in m.group(4):   # a path built at run time is reported by unresolved()
            continue
        paren = text.index("(", m.start())
        end = _match(text, paren, "(", ")")
        regs.append((m.group(1), m.group(2), m.group(4), _split_args(text[paren + 1:end])[1:], m.start(), end))
    # `router.route('/notes').get(guard, list).post(guard, create)`: one path, a verb per link of the chain
    for m in re.finditer(r"\b([\w$]+)\.route\(\s*(['\"`])(/[^'\"`]*)\2\s*\)", text):
        if m.group(1) not in recv or "${" in m.group(3):
            continue
        for verb, args, start, end in _route_chain(text, m.end()):
            regs.append((m.group(1), verb, m.group(3), args, start, end))
    for r, verb, raw_path, args, reg_start, end in sorted(regs, key=lambda x: x[4]):
        depends, calls, handler, refs = set(), set(), "anonymous", []
        for k, a in enumerate(args):
            if re.match(INLINE_FN, a):
                calls |= _calls(a)
            else:
                depends |= _names(a) | _calls(a)
                # every name in the argument, so a wrapped handler (`wrap(handler())`) is found too;
                # resolved across files by the engine (js_follow)
                refs += sorted(_names(a))
                if k == len(args) - 1 and re.fullmatch(IDENT, a):
                    handler = a
                    calls |= _calls(_def_body(text, a))
        p = raw_path
        scope = [(r, reg_start)]
        if r in mounts:
            parent, prefix, pos = mounts[r]
            p = prefix + p
            scope.append((parent, pos))
        for recv_name, before in scope:
            for u_r, names, pos, pfx in uses:
                if u_r == recv_name and pos < before and (not pfx or p.startswith(pfx)):
                    depends |= names
        method = "ANY" if verb == "all" else verb
        route = _route(method, p, handler, _line(text, reg_start), "express", set(), depends, calls,
                       text[reg_start:end])
        route["refs"] = refs
        if args and handler == "anonymous" and not any(re.match(INLINE_FN, a) for a in args):
            # `app.put('/x', guard())` names no handler of its own. Whether it only guards a route served
            # elsewhere is for the engine to judge against the model's control markers.
            route["registers_only"] = [sorted(_names(a) | _calls(a)) for a in args]
        out.append(route)
    return out


def _route_chain(text: str, i: int) -> list:
    """The verb calls chained after `.route('/path')` ending at i: [(verb, arguments, start, end)]."""
    out = []
    while True:
        m = re.compile(rf"\s*\.({VERBS}|all)\s*\(").match(text, i)
        if not m:
            return out
        end = _match(text, m.end() - 1, "(", ")")
        out.append((m.group(1), _split_args(text[m.end():end]), m.start(1), end))
        i = end + 1


def _express_path_guards(text: str) -> list:
    """`app.use('/prefix', guard)`: what is applied to every request under a path. The routes it covers
    may be registered in another file or generated at run time, so the engine tracks these on their own."""
    recv, out = _receivers(text), []
    for m in re.finditer(r"\b([\w$]+)\.use\(", text):
        if m.group(1) not in recv:
            continue
        args = _split_args(text[m.end():_match(text, m.end() - 1, "(", ")")])
        if len(args) < 2 or not re.fullmatch(r"(['\"`])/[^'\"`$]*\1", args[0]):
            continue
        for a in args[1:]:
            if a not in recv and not SERVES.match(a) and not re.match(INLINE_FN, a):
                out.append({"path": _norm(args[0][1:-1]), "names": sorted(_names(a) | _calls(a)),
                            "line": _line(text, m.start())})
    return out


# ---- following a handler into the file that defines it ----
#
# Lexical, like the rest of this module: imports are read by pattern, and a function is found by its
# name in the file an import points to. It is enough to see that a handler's body changed and which
# names it calls; it is not a call graph.

_JS_EXT = (".ts", ".js", ".mjs", ".cjs")
_NOT_A_METHOD = {"if", "for", "while", "switch", "catch", "function", "return", "constructor", "else", "do",
                 "try", "with", "super"}
_FN_HEAD = r"(?:async\s+)?(?:function\b[^(]*\([^)]*\)|\([^()]*\)(?:\s*:\s*[\w$<>\[\]., |]+)?\s*=>|[\w$]+\s*=>)"


def _fn_body(text: str, i: int) -> str:
    """The body of the function whose definition ends near i: a block, or an arrow's expression."""
    arrow = re.compile(r"\s*(?:async\s+)?(?:\([^()]*\)(?:\s*:\s*[\w$<>\[\]., |]+)?|[\w$]+)\s*=>\s*").match(text, i)
    if arrow and text[arrow.end():arrow.end() + 1] != "{":
        j = arrow.end()
        if text[j:j + 1] == "(":
            return text[j:_match(text, j, "(", ")") + 1]
        end = text.find("\n", j)
        return text[j:end if end >= 0 else len(text)]
    j = text.find("(", i) if not arrow else -1
    k = text.find("{", i)
    if 0 <= j < k:                      # skip the parameter list, which may hold `{ destructured }` names
        k = text.find("{", _match(text, j, "(", ")"))
    return text[k:_match(text, k, "{", "}") + 1] if 0 <= k < i + 800 else ""


def js_module(text: str) -> dict:
    """What another file needs to follow a handler here: imports, `new` instances, function bodies."""
    imports, instances, funcs, default = {}, {}, {}, None

    def named(spec, inner, sep):
        for part in inner.split(","):
            part = part.strip()
            if not part or part.startswith("type "):       # a type has no body to follow
                continue
            orig, _, local = (x.strip() for x in part.partition(sep))
            if re.fullmatch(r"[\w$]+", orig) and re.fullmatch(r"[\w$]*", local):
                imports[local or orig] = (spec, orig)

    for m in re.finditer(r"\bimport\s+(?:type\s+)?([^;'\"`]*?)\s+from\s+(['\"])([^'\"]+)\2", text):
        clause, spec = m.group(1), m.group(3)
        brace = re.search(r"\{([^}]*)\}", clause)
        if brace:
            named(spec, brace.group(1), " as ")
            clause = clause[:brace.start()] + clause[brace.end():]
        star = re.search(r"\*\s+as\s+([\w$]+)", clause)
        if star:
            imports[star.group(1)] = (spec, "*")
            clause = clause[:star.start()] + clause[star.end():]
        first = re.match(r"\s*([\w$]+)", clause)
        if first:
            imports[first.group(1)] = (spec, "default")
    for m in re.finditer(r"\b(?:const|let|var|import)\s+([\w$]+)\s*=\s*require\(\s*(['\"])([^'\"]+)\2\s*\)(\.[\w$]+)?",
                         text):
        imports[m.group(1)] = (m.group(3), m.group(4)[1:] if m.group(4) else "*")
    for m in re.finditer(r"\b(?:const|let|var)\s+\{([^}]*)\}\s*=\s*require\(\s*(['\"])([^'\"]+)\2\s*\)", text):
        named(m.group(3), m.group(1), ":")
    for m in re.finditer(r"\b(?:const|let|var)\s+([\w$]+)\s*=\s*(?:await\s+)?new\s+([\w$]+)\s*\(", text):
        instances[m.group(1)] = m.group(2)

    def add(name, start):
        body = _fn_body(text, start)
        if body and name not in funcs:
            funcs[name] = {"digest": _sha(" ".join(body.split())), "calls": sorted(_calls(body))}

    for m in re.finditer(r"\bfunction\s*\*?\s*([\w$]+)\s*(?=\()", text):
        add(m.group(1), m.end())
    for m in re.finditer(rf"(?:\b(?:const|let|var)\s+|\bthis\.|\bexports\.|\.prototype\.)([\w$]+)\s*(?::[^=\n]+)?=\s*(?={_FN_HEAD})",
                         text):
        add(m.group(1), m.end())
    for m in re.finditer(rf"(?:^|[,{{\n])\s*([\w$]+)\s*:\s*(?={_FN_HEAD})", text):
        add(m.group(1), m.end())
    for m in re.finditer(r"^[ \t]*(?:(?:public|private|protected|static|async)\s+)*([\w$]+)\s*(?=\([^()]*\)\s*(?::[^{\n]+)?\{)",
                         text, re.M):
        if m.group(1) not in _NOT_A_METHOD:
            add(m.group(1), m.end())
    m = re.search(r"\bmodule\.exports\s*=\s*([\w$]+)\s*(?:;|$)|\bexport\s+default\s+(?:async\s+)?(?:function\s+|class\s+)?([\w$]+)\s*(?:;|$|\(|\{)",
                  text, re.M)
    if m and (m.group(1) or m.group(2)) not in ("function", "async", "class", None):
        default = m.group(1) or m.group(2)
    anon = re.search(rf"(?:\bmodule\.exports\s*=|\bexport\s+default)\s*(?={_FN_HEAD})", text)
    if anon and not default:
        add("default", anon.end())
        default = "default" if "default" in funcs else None
    return {"imports": imports, "instances": instances, "funcs": funcs, "default": default}


def _js_file(files: dict, cur: str, spec: str) -> str | None:
    if not spec.startswith("."):
        return None                      # a package, not a file in this repository
    stem = os.path.normpath(os.path.join(os.path.dirname(cur), spec)).replace(os.sep, "/")
    stems = [stem] + ([os.path.splitext(stem)[0]] if stem.endswith(_JS_EXT) else [])
    for s in stems:
        for cand in [s] + [s + e for e in _JS_EXT] + [f"{s}/index{e}" for e in _JS_EXT]:
            if cand in files:
                return cand
    return None


def js_follow(files: dict, cur: str, ref: str, depth: int = 3) -> list:
    """Functions reached from `ref` as written in file `cur`: [(file, name, function)], handler first.
    `files` maps a path to its js_module(). Follows imports, `new` instances and calls, `depth` deep."""
    out, seen, frontier = [], set(), [(cur, ref)]
    for _ in range(depth):
        nxt = []
        for f, name in frontier:
            hit = _js_resolve(files, f, name)
            if not hit or hit in seen:
                continue
            seen.add(hit)
            fn = files[hit[0]]["funcs"][hit[1]]
            out.append((hit[0], hit[1], fn))
            nxt += [(hit[0], c) for c in fn["calls"]]
        frontier = nxt
    return out


def _js_resolve(files: dict, cur: str, ref: str):
    mod = files.get(cur)
    if not mod:
        return None
    parts = ref.split(".")
    if parts[0] == "this":
        parts = parts[1:]
        if len(parts) != 1:
            return None
    root, target, name = parts[0], cur, parts[-1]
    if len(parts) > 1 and root in mod["instances"]:
        root = mod["instances"][root]               # `const h = new Handler()` then `h.method`
        parts = [root, name]
    if root in mod["imports"]:
        spec, orig = mod["imports"][root]
        target = _js_file(files, cur, spec)
        if target is None:
            return None
        if len(parts) == 1:
            there = files[target]
            name = orig if orig not in ("default", "*") else (there["default"] or root)
    elif len(parts) > 1 and root not in mod["funcs"]:
        return None                                  # `res.json`, `Model.findOne`: not ours to follow
    return (target, name) if name in files[target]["funcs"] else None


SERVES = re.compile(r"(?:[\w$]+\.)*(?:static|(?:serve|send|download)(?:[A-Z_][\w$]*)?)\s*\(")
_INLINE = r"(?:async\s+)?(?:function\s*\w*\s*)?\(\s*_?(?:req|request|ctx)\b[^)]*\)"


def _express_unresolved(text: str) -> list:
    """Route registrations this extractor can see but cannot model. Each one is a reason the file's
    endpoints are not fully known, so the file is reported as a coverage gap instead of passing as read."""
    known = set(re.findall(
        r"\b(?:const|let|var)\s+([\w$]+)\s*=\s*(?:await\s+)?(?:express\s*\(|express\.Router\s*\(|Router\s*\(|"
        r"new\s+(?:Router|Hono|Koa|KoaRouter)\s*\(|[Ff]astify\s*\(|require\(['\"]fastify['\"]\)\s*\()", text))
    if re.search(r"\b(express|fastify|koa|hono|restify)\b", text):
        known |= {"app", "router", "fastify", "server"}
    known |= {"app", "router"}
    out = set()
    for m in re.finditer(rf"\b([\w$]+)\.(?:{VERBS}|all)\(\s*(['\"`])(/[^'\"`]*)\2", text):
        r, p = m.group(1), m.group(3)
        if r in known and "${" in p:
            out.add("Express route paths built at run time")
        elif r not in known:
            paren = text.index("(", m.start())
            args = _split_args(text[paren + 1:_match(text, paren, "(", ")")])[1:]
            if args and re.match(_INLINE, args[-1]):
                out.add(f"Express-style routes on `{r}` (not a recognised router)")
    # `.route(…)` whose verbs cannot be tied to it: a path built at run time, or the route object kept in
    # a variable and its verbs added somewhere else
    for m in re.finditer(r"\b([\w$]+)\.route\(\s*([^)]*)\)", text):
        if m.group(1) not in known:
            continue
        arg = m.group(2).strip()
        if not re.fullmatch(r"(['\"`])/[^'\"`]*\1", arg) or "${" in arg:
            if arg[:1] in "'\"`" or re.match(r"[\w$.]+\s*(\+|$)", arg):
                out.add("Express route paths built at run time")
        elif not _route_chain(text, m.end()):
            out.add("Express routes added to a stored `route()` object")
    return sorted(out)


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
    ext = os.path.splitext(path)[1]
    text = strip_comments(text)
    routes = []
    for fn in EXTRACTORS.get(ext, []):
        routes += fn(path, text)
    js = ext in (".js", ".mjs", ".cjs", ".ts")
    return {"routes": routes, "unresolved": _express_unresolved(text) if js else [],
            "path_guards": _express_path_guards(text) if js else [],
            "js": js_module(text) if js else None}


# ------------------------------------------------------------------ OpenAPI

OPENAPI_FILE = re.compile(r"(^|/)[^/]*(openapi|swagger)[^/]*\.(ya?ml|json)$", re.I)


def openapi(path: str, text: str) -> dict:
    """An API contract says what is declared, not what is enforced: routes found only here are marked
    declared_only and every control on them needs a passing test or an owner assumption."""
    doc = yaml.safe_load(text)
    if not isinstance(doc, dict) or not isinstance(doc.get("paths"), dict):
        raise ValueError("not an OpenAPI document (no `paths`)")
    default = doc.get("security")
    # Every server URL that shares one path prefix puts the whole API under it (`/b2b/v2/orders`).
    bases = {re.sub(r"^[a-z][\w+.-]*://[^/]*", "", str(sv.get("url") or "")).rstrip("/")
             for sv in doc.get("servers") or [] if isinstance(sv, dict)}
    if not bases and isinstance(doc.get("basePath"), str):                      # Swagger 2
        bases = {doc["basePath"].rstrip("/")}
    base = bases.pop() if len(bases) == 1 else ""
    base = base if base.startswith("/") and "{" not in base else ""
    routes, unread = [], []
    for p, item in doc["paths"].items():
        if isinstance(item, dict) and "$ref" in item:       # a path item kept in another file is not read
            unread.append(_norm(base + str(p)))
        for method, op in (item or {}).items():
            if method.lower() not in ("get", "post", "put", "patch", "delete") or not isinstance(op, dict):
                continue
            sec = op.get("security", default) or []
            schemes = {k for req in sec if isinstance(req, dict) for k in req}
            r = _route(method, base + p, op.get("operationId") or "operation", 1, "openapi", set(), schemes,
                       set(), f"{method}{p}{sorted(schemes)}{sorted((op.get('requestBody') or {}))}")
            r["declared_only"] = True
            controller = op.get("x-openapi-router-controller") or item.get("x-openapi-router-controller")
            if controller and op.get("operationId") and "." not in str(op["operationId"]):
                r["handler"] = f"{controller}.{op['operationId']}"
            routes.append(r)
    return {"routes": routes, "unread": unread}
