"""Django: URL configurations read as a source inventory of operations.

tsumikai does not analyse Django views: permission classes, decorators and middleware are not read. What
it can read is which operations a URL configuration declares, so they can be compared with an API
inventory. Anything it cannot read exactly (a path built at run time, a view whose HTTP methods are not
stated, an include of a module outside the repository) is recorded as unresolved, never guessed.

A file name is never enough to call a file a URL configuration: `urlpatterns` must come with a Django
import, a Django routing call, or an include() from a file already established."""
from __future__ import annotations

import ast
import hashlib
import re

_URL_MODULES = ("django.urls", "django.urls.conf", "django.conf.urls", "django.conf.urls.i18n")
_URL_CALLS = {"path": "path()", "re_path": "re_path()", "url": "url()", "include": "include()",
              "i18n_patterns": "i18n_patterns()"}
DRF_ROUTER = "Django REST Framework router registration"
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")

# HTTP methods a class-based view answers because of a base class. A base not listed here, and not
# defined in the repository, makes the methods unknown.
_VIEW_BASES = {
    "View": (), "APIView": (), "GenericAPIView": (), "LoginRequiredMixin": (), "PermissionRequiredMixin": (),
    "UserPassesTestMixin": (), "AccessMixin": (), "ContextMixin": (), "TemplateResponseMixin": (),
    "TemplateView": ("GET",), "ListView": ("GET",), "DetailView": ("GET",),
    "FormView": ("GET", "POST", "PUT"), "CreateView": ("GET", "POST", "PUT"), "UpdateView": ("GET", "POST", "PUT"),
    "DeleteView": ("GET", "POST", "DELETE"),
    "ListAPIView": ("GET",), "CreateAPIView": ("POST",), "RetrieveAPIView": ("GET",),
    "DestroyAPIView": ("DELETE",), "UpdateAPIView": ("PUT", "PATCH"), "ListCreateAPIView": ("GET", "POST"),
    "RetrieveUpdateAPIView": ("GET", "PUT", "PATCH"), "RetrieveDestroyAPIView": ("GET", "DELETE"),
    "RetrieveUpdateDestroyAPIView": ("GET", "PUT", "PATCH", "DELETE"),
}
_ACTION_BASES = {
    "ViewSet": (), "GenericViewSet": (), "ViewSetMixin": (), "GenericAPIView": (), "APIView": (),
    "ModelViewSet": ("list", "create", "retrieve", "update", "partial_update", "destroy"),
    "ReadOnlyModelViewSet": ("list", "retrieve"),
    "ListModelMixin": ("list",), "CreateModelMixin": ("create",), "RetrieveModelMixin": ("retrieve",),
    "UpdateModelMixin": ("update", "partial_update"), "DestroyModelMixin": ("destroy",),
}
# Wrappers around a view in a URL pattern that leave its HTTP methods as they are. Any other wrapper may
# change them, so the methods are then unknown.
_SAFE_WRAPPERS = {"login_required", "permission_required", "staff_member_required", "user_passes_test",
                  "csrf_exempt", "csrf_protect", "ensure_csrf_cookie", "never_cache", "cache_page", "cache_control",
                  "vary_on_headers", "vary_on_cookie", "xframe_options_exempt", "xframe_options_deny",
                  "xframe_options_sameorigin", "sensitive_post_parameters", "gzip_page", "condition", "etag",
                  "last_modified"}
_ACTIONS = {"list": ("GET", False), "create": ("POST", False), "retrieve": ("GET", True),
            "update": ("PUT", True), "partial_update": ("PATCH", True), "destroy": ("DELETE", True)}


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()[:16]


def _dotted(node) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    return ".".join([node.id] + parts[::-1]) if isinstance(node, ast.Name) else ""


def _strs(node):
    """A literal list or tuple of strings, or None."""
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)) and all(
            isinstance(e, ast.Constant) and isinstance(e.value, str) for e in node.elts):
        return [e.value for e in node.elts]
    return None


def _kw(call: ast.Call, name: str):
    return next((k.value for k in call.keywords if k.arg == name), None)


def _arg(call: ast.Call, i: int, name: str):
    return call.args[i] if len(call.args) > i else _kw(call, name)


# ------------------------------------------------------------------ one file

def _viewref(node):
    """The view a pattern names: `views.export`, `ExportView.as_view()`, or either inside wrapper calls
    such as `login_required(...)`. None when it is not a name (a lambda, a string, a partial)."""
    wrappers = []
    while isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and node.func.attr == "as_view":
            name = _dotted(node.func.value)
            return {"name": name, "as_view": True, "wrappers": wrappers} if name else None
        if not node.args:
            return None
        wrappers.append(_dotted(node.func) or "call")
        node = node.args[0]
    name = _dotted(node)
    return {"name": name, "as_view": False, "wrappers": wrappers} if name else None


def scan(tree: ast.Module):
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

    def kind(node) -> str | None:
        mod, _, fn = full(node.func).rpartition(".")
        return fn if mod in _URL_MODULES and fn in _URL_CALLS else None

    def is_router(name: str) -> bool:
        return name.split(".")[0].startswith("rest_framework") and name.endswith("Router")

    router_classes = {n.name for n in ast.walk(tree) if isinstance(n, ast.ClassDef)
                      and any(is_router(full(b)) for b in n.bases)}
    routers, patterns, root, root_dynamic = {}, False, [], False
    for node in ast.walk(tree):
        targets = (node.targets if isinstance(node, ast.Assign)
                   else [node.target] if isinstance(node, (ast.AugAssign, ast.AnnAssign)) else [])
        ids = {t.id for t in targets if isinstance(t, ast.Name)}
        patterns = patterns or "urlpatterns" in ids
        value = getattr(node, "value", None)
        if "ROOT_URLCONF" in ids:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                root.append(value.value)
            else:
                root_dynamic = True
        if ids and isinstance(value, ast.Call):
            name = full(value.func)
            if is_router(name) or _dotted(value.func) in router_classes:
                slash = _kw(value, "trailing_slash")
                cls = name.rpartition(".")[2] if name.startswith("rest_framework.routers.") else None
                for i in ids:
                    routers[i] = {"cls": cls if cls in ("DefaultRouter", "SimpleRouter") else None,
                                  "slash": not (isinstance(slash, ast.Constant) and slash.value is False),
                                  "regs": [], "line": node.lineno}

    constructs, includes, pats, mounts, opaque = set(), [], [], [], []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and any(a.name == "*" for a in node.names) and (
                node.level or node.module not in _URL_MODULES):
            opaque.append("a star import may bring in routes that are not written out in this file")
        elif (isinstance(node, ast.Attribute) and node.attr == "registry"
              and isinstance(node.value, ast.Name) and node.value.id in routers):
            opaque.append(f"the registry of `{node.value.id}` is changed directly")

    def router_urls(node):
        return (node.value.id if isinstance(node, ast.Attribute) and node.attr == "urls"
                and isinstance(node.value, ast.Name) and node.value.id in routers else None)

    def visit(node, prefix):
        if isinstance(node, ast.Call):
            k = kind(node)
            if k in ("path", "re_path", "url"):
                constructs.add(_URL_CALLS[k])
                a0, a1 = _arg(node, 0, "route" if k == "path" else "regex"), _arg(node, 1, "view")
                raw = a0.value if isinstance(a0, ast.Constant) and isinstance(a0.value, str) else None
                here = prefix + [(raw, k != "path")]
                base = {"prefix": here, "line": node.lineno, "digest": _sha(ast.dump(node))}
                if isinstance(a1, ast.Call) and kind(a1) == "include":
                    constructs.add("include()")
                    inc = a1.args[0] if a1.args else None
                    if isinstance(inc, ast.Tuple) and inc.elts:
                        inc = inc.elts[0]
                    if isinstance(inc, (ast.List, ast.Tuple)):
                        for e in inc.elts:
                            visit(e, here)
                    elif isinstance(inc, ast.Constant) and isinstance(inc.value, str):
                        includes.append({"module": inc.value})
                        pats.append({**base, "include": {"module": inc.value}})
                    elif router_urls(inc):
                        mounts.append({"router": router_urls(inc), "prefix": here, "line": node.lineno})
                    elif _dotted(inc):
                        includes.append({"name": _dotted(inc)})
                        pats.append({**base, "include": {"name": _dotted(inc)}})
                    else:
                        pats.append({**base, "include": {"dynamic": True}})
                elif router_urls(a1):
                    mounts.append({"router": router_urls(a1), "prefix": here, "line": node.lineno})
                else:
                    pats.append({**base, "view": _viewref(a1), "shown": ast.unparse(a1) if a1 is not None else "?"})
                return
            if k == "include":                      # an include() that is not the view of a path()
                constructs.add("include()")
                inc = node.args[0] if node.args else None
                if isinstance(inc, ast.Constant) and isinstance(inc.value, str):
                    includes.append({"module": inc.value})
                elif _dotted(inc):
                    includes.append({"name": _dotted(inc)})
                opaque.append("include() is used outside path(), so its prefix is not known")
            elif k == "i18n_patterns":
                constructs.add(_URL_CALLS[k])
                opaque.append("i18n_patterns() adds a language prefix chosen at run time")
            elif (isinstance(node.func, ast.Attribute) and node.func.attr == "register"
                  and isinstance(node.func.value, ast.Name) and node.func.value.id in routers):
                constructs.add(DRF_ROUTER)
                p, v = _arg(node, 0, "prefix"), _arg(node, 1, "viewset")
                routers[node.func.value.id]["regs"].append({
                    "prefix": p.value if isinstance(p, ast.Constant) and isinstance(p.value, str) else None,
                    "view": _dotted(v), "line": node.lineno, "digest": _sha(ast.dump(node))})
                return
            elif full(node.func).startswith("rest_framework") and full(node.func).endswith(".format_suffix_patterns"):
                constructs.add("format_suffix_patterns()")
                opaque.append("format_suffix_patterns() adds a format suffix to each route")
        r = router_urls(node)
        if r:
            mounts.append({"router": r, "prefix": prefix, "line": node.lineno})
            return
        for child in ast.iter_child_nodes(node):
            visit(child, prefix)

    visit(tree, [])

    def readable(v) -> bool:
        """Is this value of `urlpatterns` written out in full, so that no route is hidden?"""
        if isinstance(v, (ast.List, ast.Tuple)):
            return all(readable(e.value) if isinstance(e, ast.Starred)
                       else isinstance(e, ast.Call) and kind(e) in ("path", "re_path", "url") for e in v.elts)
        if isinstance(v, ast.BinOp) and isinstance(v.op, ast.Add):
            return readable(v.left) and readable(v.right)
        if isinstance(v, ast.Call) and (kind(v) == "i18n_patterns" or full(v.func).endswith(".format_suffix_patterns")):
            return all(readable(a) or (isinstance(a, ast.Call) and kind(a) in ("path", "re_path", "url"))
                       for a in v.args)
        return bool(router_urls(v)) or (isinstance(v, ast.Name) and v.id == "urlpatterns")

    for node in ast.walk(tree):
        value = None
        if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(t, ast.Name) and t.id == "urlpatterns" for t in targets):
                value = node.value
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
              and _dotted(node.func.value) == "urlpatterns" and node.args):
            value = node.args[0] if node.func.attr == "extend" else ast.List(elts=[node.args[-1]])
        if value is not None and not readable(value):
            opaque.append("urlpatterns is built from values that are not written out in this file")

    if not (patterns or constructs or root or root_dynamic):
        return None
    return {"confirmed": bool(constructs) or (patterns and django), "urlpatterns": patterns,
            "constructs": sorted(constructs), "includes": includes, "root": root, "root_dynamic": root_dynamic,
            "patterns": pats, "mounts": mounts, "routers": routers, "opaque": sorted(set(opaque))}


def views(tree: ast.Module) -> dict:
    """Top-level functions and classes, with what each states about the HTTP methods it answers."""
    funcs, classes = {}, {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            funcs[node.name] = {"methods": _decorated_methods(node.decorator_list), "digest": _sha(ast.dump(node))}
        elif isinstance(node, ast.ClassDef):
            c = {"bases": [_dotted(b) for b in node.bases], "methods": [], "actions": [], "extra": [],
                 "restrict": None, "lookup": None, "kwarg": None, "digest": _sha(ast.dump(node))}
            for sub in node.body:
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if sub.name.upper() in METHODS:
                        c["methods"].append(sub.name.upper())
                    if sub.name in _ACTIONS:
                        c["actions"].append(sub.name)
                    for dec in sub.decorator_list:
                        if ".mapping." in "." + _dotted(dec.func if isinstance(dec, ast.Call) else dec) + ".":
                            c["extra"].append({"detail": None, "methods": None, "path": None})   # adds a method
                        if isinstance(dec, ast.Call) and _dotted(dec.func).split(".")[-1] == "action":
                            detail, methods, url = _kw(dec, "detail"), _kw(dec, "methods"), _kw(dec, "url_path")
                            c["extra"].append({
                                "detail": detail.value if isinstance(detail, ast.Constant) else None,
                                "methods": ([m.upper() for m in _strs(methods) or []] or None) if methods is not None else ["GET"],
                                "path": (url.value if isinstance(url, ast.Constant) and isinstance(url.value, str)
                                         else None) if url is not None else sub.name})
                elif isinstance(sub, ast.Assign) and len(sub.targets) == 1 and isinstance(sub.targets[0], ast.Name):
                    name, v = sub.targets[0].id, sub.value
                    if name == "http_method_names":
                        c["restrict"] = [m.upper() for m in _strs(v) or []] or "unknown"
                    elif name in ("lookup_field", "lookup_url_kwarg") and isinstance(v, ast.Constant):
                        c["lookup" if name == "lookup_field" else "kwarg"] = str(v.value)
            classes[node.name] = c
    return {"funcs": funcs, "classes": classes}


def _decorated_methods(decorators: list):
    """The methods a function view is restricted to by its decorators. None when it states none: a plain
    Django function view answers every method."""
    for dec in decorators:
        name = _dotted(dec.func if isinstance(dec, ast.Call) else dec).split(".")[-1]
        if name == "require_GET" or name == "require_safe":
            return ["GET"]
        if name == "require_POST":
            return ["POST"]
        if name in ("require_http_methods", "api_view") and isinstance(dec, ast.Call):
            listed = _strs(dec.args[0]) if dec.args else (["GET"] if name == "api_view" else None)
            return [m.upper() for m in listed] if listed is not None else None
        if name == "api_view":
            return ["GET"]
    return None


# ------------------------------------------------------------------ whole repository

def _piece(raw, regex: bool):
    """One route argument as a path fragment with `{name}` parameters, or None when it cannot be read."""
    if raw is None:
        return None
    if not regex:
        return re.sub(r"<(?:[^:<>]+:)?([^<>]+)>", r"{\1}", raw)
    s = raw[1:] if raw.startswith("^") else raw
    s = s[:-1] if s.endswith("$") and not s.endswith("\\$") else s
    out, i = "", 0
    while i < len(s):
        if s.startswith("(?P<", i) and ">" in s[i:]:
            j, depth = s.index(">", i), 1
            k = j + 1
            while k < len(s) and depth:
                if s[k] == "\\":
                    k += 1
                elif s[k] == "(":
                    depth += 1
                elif s[k] == ")":
                    depth -= 1
                k += 1
            if depth:
                return None
            out, i = out + "{" + s[i + 4:j] + "}", k
        elif s[i] == "\\" and i + 1 < len(s) and s[i + 1] in "./-_":
            out, i = out + s[i + 1], i + 2
        elif s.startswith("/?", i) and i + 2 == len(s):
            out, i = out + "/", i + 2
        elif re.match(r"[\w\-/~]", s[i]):
            out, i = out + s[i], i + 1
        else:
            return None
    return out


def _join(pieces):
    parts = [_piece(raw, regex) for raw, regex in pieces]
    return None if any(p is None for p in parts) else "/" + "".join(parts).lstrip("/")


class _Repo:
    def __init__(self, pyfiles: dict):
        self.files, self._mod = pyfiles, {}

    def module(self, cur: str, name: str, level: int = 0):
        key = (cur if level else "", name, level)
        if key not in self._mod:
            parts = [x for x in name.split(".") if x]
            if level:
                base = cur.split("/")[:-1]
                base = base[:len(base) - (level - 1)] if level > 1 else base
                stem = "/".join(base + parts)
                hits = [f for f in (stem + ".py", stem + "/__init__.py") if f in self.files]
            else:
                stem = "/".join(parts)
                hits = [f for f in self.files if f in (stem + ".py", stem + "/__init__.py")] or [
                    f for f in self.files if f.endswith(("/" + stem + ".py", "/" + stem + "/__init__.py"))]
            self._mod[key] = hits[0] if len(hits) == 1 else None
        return self._mod[key]

    def defined(self, f: str, name: str) -> bool:
        d = self.files[f]
        v, u = d.get("djviews") or {"funcs": {}, "classes": {}}, d.get("urlconf") or {}
        return name in v["funcs"] or name in v["classes"] or name in (u.get("routers") or {})

    def symbol(self, cur: str, dotted: str, depth: int = 0):
        """(file, name) of what a dotted name in `cur` refers to; (file, None) for a module; else (None, None)."""
        parts = dotted.split(".")
        imp = self.files[cur]["imports"].get(parts[0])
        if not imp or (len(parts) == 1 and self.defined(cur, parts[0])):
            return (cur, parts[0]) if len(parts) == 1 else (None, None)
        mod, orig, level = imp
        full = [x for x in mod.split(".") if x] + ([orig] if orig else []) + parts[1:]
        for k in range(len(full), 0, -1):
            f = self.module(cur, ".".join(full[:k]), level)
            if f:
                rest = full[k:]
                if not rest:
                    return f, None
                if len(rest) > 1:
                    return None, None
                if not self.defined(f, rest[0]) and rest[0] in self.files[f]["imports"] and depth < 3:
                    return self.symbol(f, rest[0], depth + 1)      # re-exported from another module
                return f, rest[0]
        if level and not [x for x in mod.split(".") if x] and orig:          # `from . import views`
            f = self.module(cur, orig, level)
            if f:
                rest = parts[1:]
                return (f, rest[0]) if len(rest) == 1 else (f, None) if not rest else (None, None)
        return None, None

    def _cls(self, f, name):
        return ((self.files[f].get("djviews") or {}).get("classes") or {}).get(name) if f and name else None

    def _inherit(self, f, name, table, own, depth=0):
        """Union of `own` over a class and its bases; None when a base is outside the repository and
        not a known Django or Django REST Framework class."""
        c = self._cls(f, name)
        if c is None or depth > 5:
            return None
        got = set(c[own])
        for base in c["bases"]:
            bf, bn = self.symbol(f, base) if base else (None, None)
            if self._cls(bf, bn) is not None:
                sub = self._inherit(bf, bn, table, own, depth + 1)
            else:
                sub = table.get(base.split(".")[-1]) if base else None
            if sub is None:
                return None
            got |= set(sub)
        return got

    def _extras(self, f, name, depth=0) -> list:
        """@action routes of a class and of its bases defined in the repository."""
        c = self._cls(f, name)
        if c is None or depth > 5:
            return []
        out = list(c["extra"])
        for base in c["bases"]:
            bf, bn = self.symbol(f, base) if base else (None, None)
            out += self._extras(bf, bn, depth + 1)
        return out

    def _attr(self, f, name, key, depth=0):
        c = self._cls(f, name)
        if c is None or depth > 5:
            return None
        if c[key] is not None:
            return c[key]
        for base in c["bases"]:
            bf, bn = self.symbol(f, base) if base else (None, None)
            v = self._attr(bf, bn, key, depth + 1)
            if v is not None:
                return v
        return None

    def view(self, cur: str, ref):
        """(methods or None, digest, why-not) for the view a pattern names."""
        if not ref:
            return None, "", "the view is not a name that can be followed"
        f, name = self.symbol(cur, ref["name"])
        v = (self.files[f].get("djviews") if f else None) or {"funcs": {}, "classes": {}}
        odd = [w for w in ref["wrappers"] if w.split(".")[-1] not in _SAFE_WRAPPERS]
        if odd:
            digest = (v["classes"].get(name) or v["funcs"].get(name) or {}).get("digest", "")
            return None, digest, f"the view is wrapped in `{odd[0]}`, which may change the HTTP methods it answers"
        if ref["as_view"]:
            c = v["classes"].get(name)
            if c is None:
                return None, "", f"the view class `{ref['name']}` is not defined in this repository"
            methods, restrict = self._inherit(f, name, _VIEW_BASES, "methods"), self._attr(f, name, "restrict")
            if methods is None or restrict == "unknown":
                return None, c["digest"], f"the HTTP methods of `{ref['name']}` depend on a base class that is not known"
            if restrict:
                methods &= set(restrict)
            return sorted(methods), c["digest"], ""
        fn = v["funcs"].get(name)
        if fn is None:
            return None, "", f"the view `{ref['name']}` is not defined in this repository"
        if fn["methods"] is None:
            return None, fn["digest"], (f"the view `{ref['name']}` does not state its HTTP methods "
                                        "(for example with @require_http_methods or @api_view)")
        return fn["methods"], fn["digest"], ""

    def viewset(self, cur: str, dotted: str):
        """[(method, detail, extra path or None)] for a registered viewset, its lookup name and digest; or a reason."""
        f, name = self.symbol(cur, dotted) if dotted else (None, None)
        c = self._cls(f, name)
        if c is None:
            return None, None, "", f"the viewset `{dotted or '?'}` is not defined in this repository"
        actions, restrict = self._inherit(f, name, _ACTION_BASES, "actions"), self._attr(f, name, "restrict")
        if actions is None or restrict == "unknown":
            return None, None, c["digest"], f"the actions of `{dotted}` depend on a base class that is not known"
        routes = [(*_ACTIONS[a], None) for a in sorted(actions)]
        for e in self._extras(f, name):
            if e["detail"] is None or e["methods"] is None or e["path"] is None:
                return None, None, c["digest"], f"an @action on `{dotted}` is not written out in full"
            routes += [(m, e["detail"], e["path"]) for m in e["methods"]]
        if restrict:
            routes = [r for r in routes if r[0] in restrict]
        lookup = self._attr(f, name, "kwarg") or self._attr(f, name, "lookup") or "pk"
        return routes, lookup, c["digest"], ""


def inventory(pyfiles: dict) -> dict:
    """Django URL configurations in the repository, and the operations they declare.

    Returns {"urlconfs": {file: {constructs, included_by, possible}},
             "files": {file: {complete, reasons, children}},
             "ops": [{method, path, file, line, view, chain, digest, resolved, reason}]}."""
    repo = _Repo(pyfiles)
    info = {p: d["urlconf"] for p, d in pyfiles.items() if d.get("urlconf")}
    urlconfs = {p: {"constructs": u["constructs"], "included_by": None, "possible": None}
                for p, u in info.items() if u["confirmed"]}

    def target(cur: str, inc: dict):
        """The file an include() names, and the router variable when it is `router.urls` of another file."""
        if "module" in inc:
            return repo.module(cur, inc["module"]), None
        if "name" not in inc:
            return None, None
        name = inc["name"]
        if name.endswith(".urls"):
            f, sym = repo.symbol(cur, name[:-5])
            if f and sym and sym in ((info.get(f) or {}).get("routers") or {}):
                return f, sym
        f, sym = repo.symbol(cur, name)
        return (f, None) if f and sym is None else (None, None)

    # A file that only assigns `urlpatterns` is a URL configuration once an established one names it.
    queue = [(p, {"module": m}) for p, u in info.items() for m in u["root"]]
    queue += [(p, inc) for p in urlconfs for inc in info[p]["includes"]]
    included = set()
    while queue:
        cur, inc = queue.pop()
        t, router = target(cur, inc)
        if not t or t == cur or t not in info:
            continue
        included.add(t)
        if not (info[t]["urlpatterns"] or router):
            continue
        if t in urlconfs:
            urlconfs[t]["included_by"] = urlconfs[t]["included_by"] or cur
            continue
        urlconfs[t] = {"constructs": info[t]["constructs"], "included_by": cur, "possible": None}
        queue += [(t, i) for i in info[t]["includes"]]

    files = {p: {"complete": True, "reasons": [], "children": set()} for p in urlconfs}
    ops, mounted, seen = [], set(), set()
    for p in urlconfs:
        v = pyfiles[p].get("djviews") or {}
        if v.get("funcs") or v.get("classes"):
            files[p]["complete"] = False
            files[p]["reasons"].append("this file also defines functions or classes, which are not analysed")

    def fail(f: str, why: str):
        if f in files and why not in files[f]["reasons"]:
            files[f]["complete"] = False
            files[f]["reasons"].append(why)

    def emit(f, chain, method, path, line, view, digest, why=""):
        if why:
            fail(f, why if path is None else f"{path}: {why}")
        ops.append({"method": method, "path": path, "file": f, "line": line, "view": view,
                    "chain": chain + [f], "digest": digest, "resolved": not why, "reason": why})

    def router_ops(f, var, pieces, chain, known):
        r = info[f]["routers"][var]
        mounted.add((f, var))
        base = _join(pieces) if known else None
        lost = "" if known else "where this router is mounted is not known"
        if known and base is None:
            lost = "the prefix it is mounted under could not be read"
        if r["cls"] is None:
            fail(f, f"`{var}` is not a plain SimpleRouter or DefaultRouter, so its routes are not known")
        if r["cls"] == "DefaultRouter":
            emit(f, chain, "GET", base, r["line"], "DefaultRouter API root", _sha(f"{var}{pieces}"), lost)
        slash = "/" if r["slash"] else ""
        for reg in r["regs"]:
            routes, lookup, vdigest, why = repo.viewset(f, reg["view"])
            digest = _sha(reg["digest"] + repr(pieces) + vdigest)
            pre = reg["prefix"]
            if pre is None or not re.fullmatch(r"[\w\-/]*", pre):
                why, pre = why or "the prefix passed to register() could not be read", None
            why = why or lost or ("" if r["cls"] else "the router class is not known")
            if routes is None or pre is None or base is None:
                emit(f, chain, "ANY", None if pre is None or base is None else base + pre + slash,
                     reg["line"], reg["view"], digest, why or "the routes of this registration could not be read")
                continue
            stem = base + pre + ("/" if pre else "")
            for method, detail, extra in routes:
                p = (stem + ("{" + lookup + "}/" if detail else "") + (extra + "/" if extra else "")).rstrip("/") + slash
                emit(f, chain, method, p or "/", reg["line"], reg["view"], digest, why)

    def walk(f, pieces, chain, known=True):
        key = (f, repr(pieces), known)
        if key in seen or len(chain) > 8:
            return
        seen.add(key)
        u = info[f]
        for why in u["opaque"]:
            fail(f, why)
        lost = "" if known else "where this URL configuration is mounted is not known"
        for pat in u["patterns"]:
            here = pieces + pat["prefix"]
            path = _join(here) if known else None
            if "include" in pat:
                t, router = target(f, pat["include"])
                if "dynamic" in pat["include"] or not t or t not in info:
                    what = pat["include"].get("module") or pat["include"].get("name") or "a value chosen at run time"
                    fail(f, f"include({what}) names routes outside this repository or chosen at run time")
                    continue
                files[f]["children"].add(t)
                if router:
                    router_ops(t, router, here, chain + [f], known)
                elif t in urlconfs:
                    walk(t, here, chain + [f], known)
                continue
            methods, vdigest, why = repo.view(f, pat["view"])
            if pat["view"] is None and pat["shown"].endswith(".urls"):
                why = f"`{pat['shown']}` generates its own routes"
            if known and path is None:
                why = why or "the route could not be read as a path"
            digest = _sha(pat["digest"] + repr(pieces) + vdigest)
            for m in methods or ["ANY"]:
                emit(f, chain, m, path, pat["line"], pat["shown"], digest, why or lost)
        for m in u["mounts"]:
            router_ops(f, m["router"], pieces + m["prefix"], chain, known)

    roots = {t for p, u in info.items() for m in u["root"] for t in [repo.module(p, m)] if t in urlconfs}
    if not roots:
        loose = [p for p in urlconfs if p not in included and info[p]["urlpatterns"]]
        roots = set(loose) if len(loose) == 1 else set()
    for f in sorted(roots):
        walk(f, [], [])
    visited = {f for f, _, _ in seen}
    for f in sorted(urlconfs):
        if f not in visited:                       # not reachable from a known root: paths are not known
            fail(f, "where this URL configuration is mounted is not known")
            walk(f, [], [], known=False)
    for f in sorted(urlconfs):
        for var in info[f]["routers"]:
            if (f, var) not in mounted:
                fail(f, f"where the router `{var}` is mounted is not known")
                router_ops(f, var, [], [], False)

    # A module chosen at run time can be any file that assigns `urlpatterns`.
    dynamic = sorted(p for p, u in info.items() if u["root_dynamic"] or any(
        "dynamic" in pat.get("include", {}) for pat in u["patterns"]))
    if dynamic and urlconfs:
        for p, u in info.items():
            if p not in urlconfs and u["urlpatterns"]:
                urlconfs[p] = {"constructs": [], "included_by": None, "possible": dynamic[0]}
                files[p] = {"complete": False, "children": set(),
                            "reasons": [f"{dynamic[0]} includes a module chosen at run time, and this may be it"]}
    return {"urlconfs": urlconfs, "files": files, "ops": ops}
