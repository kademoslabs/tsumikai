"""API inventory reconciliation (issue 7) and the Django route inventory that feeds it."""
import json

import pytest

from test_gate import DJANGO_URLS, JUNIT, NEW_ROUTE, append, check, pr  # noqa: F401  (pr is a fixture)
from tsumikai import report
from tsumikai.cli import main
from tsumikai.reconcile import reconcile, scopes, shape


def src(method, path, file="app/main.py", **kw):
    return {"method": method, "path": path, "file": file, "line": 1, "framework": "fastapi", **kw}


def doc(method, path, document="openapi.yaml", **kw):
    return {"method": method, "path": path, "document": document, "operation_id": None, **kw}


def run(source, spec, documents=None, **kw):
    documents = documents or sorted({d["document"] for d in spec}) or ["openapi.yaml"]
    r = reconcile(source, spec, [{"path": p, "operations": sum(1 for d in spec if d["document"] == p)}
                                 for p in documents], **kw)
    return r, {(o["state"], o["method"], o["path"]) for o in r["operations"]}


# ---------------------------------------------------------------- the eight required scenarios

def test_matching_source_and_specification():
    r, got = run([src("GET", "/exports"), src("POST", "/exports")], [doc("GET", "/exports"), doc("POST", "/exports")])
    assert got == {("matched", "GET", "/exports"), ("matched", "POST", "/exports")}
    assert r["summary"]["matched"] == 2 and not any(o["normalised"] for o in r["operations"])


def test_equivalent_path_parameters_with_different_names_keep_both_identities():
    r, got = run([src("GET", "/exports/{export_id}"), src("GET", "/exports/{export_id}/download")],
                 [doc("GET", "/exports/{id}"), doc("POST", "/exports")])                # the issue's example
    assert got == {("matched", "GET", "/exports/{export_id}"),
                   ("source_only", "GET", "/exports/{export_id}/download"),
                   ("specification_only", "POST", "/exports")}
    m = next(o for o in r["operations"] if o["state"] == "matched")
    assert m["normalised"] and m["source"]["path"] == "/exports/{export_id}"
    assert m["specification"]["path"] == "/exports/{id}" and "parameter names differ" in m["reason"]


def test_missing_source_operation_is_specification_only():
    _, got = run([src("GET", "/exports")], [doc("GET", "/exports"), doc("GET", "/reports")])
    assert ("specification_only", "GET", "/reports") in got


def test_missing_specification_operation_is_source_only():
    _, got = run([src("GET", "/exports"), src("GET", "/health")], [doc("GET", "/exports")])
    assert ("source_only", "GET", "/health") in got


def test_conflicting_http_methods_are_never_paired():
    r, got = run([src("GET", "/exports/{id}")], [doc("DELETE", "/exports/{id}")])
    assert got == {("conflicting", "GET", "/exports/{id}"), ("conflicting", "DELETE", "/exports/{id}")}
    assert "source answers GET" in r["operations"][0]["reason"] and "declares DELETE" in r["operations"][0]["reason"]
    # one method in common: the shared one matches, the others stay on their own side
    _, got = run([src("GET", "/x"), src("POST", "/x")], [doc("GET", "/x"), doc("PUT", "/x")])
    assert got == {("matched", "GET", "/x"), ("source_only", "POST", "/x"), ("specification_only", "PUT", "/x")}


def test_ambiguous_route_templates_get_no_pairing():
    r, got = run([src("GET", "/items/{item_id}")], [doc("GET", "/items/{id}"), doc("GET", "/items/{slug}")])
    assert got == {("ambiguous", "GET", "/items/{item_id}"), ("ambiguous", "GET", "/items/{id}"),
                   ("ambiguous", "GET", "/items/{slug}")}
    assert r["summary"]["matched"] == 0
    assert next(o for o in r["operations"] if o["source"])["candidates"] == [
        "GET /items/{id} (openapi.yaml)", "GET /items/{slug} (openapi.yaml)"]
    # an identical spelling settles one of them; the leftover is still not guessed
    _, got = run([src("GET", "/items/{id}")], [doc("GET", "/items/{id}"), doc("GET", "/items/{slug}")])
    assert got == {("matched", "GET", "/items/{id}"), ("ambiguous", "GET", "/items/{slug}")}
    # a literal segment is a different template, not an ambiguity
    _, got = run([src("GET", "/users/me"), src("GET", "/users/{id}")], [doc("GET", "/users/{user}"), doc("GET", "/users/me")])
    assert got == {("matched", "GET", "/users/me"), ("matched", "GET", "/users/{id}")}


def test_multiple_services_with_similar_paths_stay_apart():
    source = [src("GET", "/health", "services/a/app.py"), src("GET", "/health", "services/b/app.py"),
              src("GET", "/orders", "services/b/app.py")]
    spec = [doc("GET", "/health", "services/a/openapi.yaml"), doc("GET", "/orders", "services/a/openapi.yaml")]
    r, _ = run(source, spec)
    by = {(o["state"], (o["source"] or {}).get("file"), o["method"], o["path"]) for o in r["operations"]}
    assert ("matched", "services/a/app.py", "GET", "/health") in by
    assert ("source_only", "services/b/app.py", "GET", "/health") in by          # not credited to service a's document
    assert ("source_only", "services/b/app.py", "GET", "/orders") in by
    assert ("specification_only", None, "GET", "/orders") in by                  # b's route does not satisfy a's document
    assert "no OpenAPI document describes" in next(
        o for o in r["operations"] if o["state"] == "source_only" and o["path"] == "/orders")["reason"]
    # one document for the whole repository cannot tell two services' identical routes apart
    _, got = run(source[:2], [doc("GET", "/health", "docs/openapi.yaml")])
    assert got == {("ambiguous", "GET", "/health")}
    assert scopes(["services/a/docs/openapi.yaml"], {"services/a/app.py"}) == {"services/a/docs/openapi.yaml": "services/a"}


def test_empty_or_incomplete_openapi_inventory():
    r, got = run([src("GET", "/exports")], [], documents=["openapi.yaml"])
    assert got == {("source_only", "GET", "/exports")} and r["documents"][0]["state"] == "empty"
    # source analysis known to be incomplete: a declared operation with no route is not called unimplemented
    _, got = run([], [doc("GET", "/reports")], incomplete=lambda scope: "grpc/server.py (gRPC) not extracted")
    assert got == {("unresolved", "GET", "/reports")}
    # a source route whose methods are not known is never paired
    r, got = run([src("ANY", "/hook", resolved=False, reason="methods not stated")], [doc("POST", "/hook")])
    assert got == {("unresolved", "ANY", "/hook"), ("unresolved", "POST", "/hook")} and r["summary"]["matched"] == 0


def test_identity_details():
    assert shape("/exports/{export_id}/") == shape("/exports/{id}") == "/exports/{}"
    _, got = run([src("GET", "/v1/exports")], [doc("GET", "/v2/exports")])       # the API version is part of the path
    assert got == {("source_only", "GET", "/v1/exports"), ("specification_only", "GET", "/v2/exports")}
    r, got = run([src("GET", "/exports")], [doc("GET", "/exports", "openapi.yaml"), doc("GET", "/exports", "openapi.json")])
    assert got == {("matched", "GET", "/exports")}                               # two copies of one document
    assert r["operations"][0]["specification"]["also_in"] == ["openapi.json"]


# ---------------------------------------------------------------- through the gate and the reports

SPEC = ("openapi: 3.0.0\npaths:\n  /exports/{id}:\n    get: {operationId: getExport, security: [{bearer: []}]}\n"
        "  /exports:\n    post: {operationId: create}\n  /reports:\n    get: {operationId: reports}\n")


def test_reconciliation_is_in_every_report_and_old_fields_remain(pr, capsys):
    base, head = pr
    for d in (base, head):
        (d / "openapi.yaml").write_text(SPEC)
    append(head / "app/main.py", NEW_ROUTE)
    r = check(base, head)
    c = r["contract"]
    assert c["summary"] == {"matched": 2, "source_only": 3, "specification_only": 1, "ambiguous": 0,
                            "conflicting": 0, "unresolved": 0}
    assert c["correlated"] == ["route:GET /exports/{export_id}", "route:POST /exports"]       # existing fields
    assert c["unimplemented"] == ["route:GET /reports"] and "route:GET /health" in c["undocumented"]
    assert c["documents"] == [{"path": "openapi.yaml", "scope": ".", "operations": 3, "state": "read"}]
    # the differently named parameter is one operation, assessed from code: no second, declared-only element
    ids = {t["element_id"] for t in r["threats"]}
    assert "route:GET /exports/{export_id}" in ids and "route:GET /exports/{id}" not in ids
    md, con = report.markdown(r), report.console(r)
    assert "API inventory: source code and OpenAPI compared (2 matched, 3 source only, 1 specification only)" in md
    assert "| matched | GET /exports/{export_id} (app/main.py) | GET /exports/{id} (openapi.yaml) |" in md
    assert "| specification only | — | GET /reports (openapi.yaml) |" in md
    assert "api inventory: 2 matched, 3 source only, 1 specification only" in con
    scope = ["--repo", str(head), "--base-dir", str(base), "--junit", str(JUNIT)]
    assert main(["coverage"] + scope) == 0
    out = capsys.readouterr().out
    assert "source only        source: GET /exports/{export_id}/download (app/main.py)" in out
    main(["check"] + scope + ["--format", "json"])
    assert json.loads(capsys.readouterr().out)["contract"]["operations"][0]["state"] == "matched"


def test_an_openapi_declaration_never_establishes_a_control(pr):
    base, head = pr
    (head / "openapi.yaml").write_text("openapi: 3.0.0\npaths:\n  /reports:\n    get:\n      operationId: reports\n"
                                       "      security: [{bearer: []}]\n")
    r = check(base, head)
    t = [t for t in r["threats"] if t["element_id"] == "route:GET /reports"]
    assert t and all(x["status"] not in ("verified", "implemented") for x in t if x["control_id"] == "CTL-AUTHN")
    assert r["verdict"] == "amber"


def test_an_empty_document_is_reported(pr):
    base, head = pr
    (head / "openapi.yaml").write_text("openapi: 3.0.0\npaths: {}\n")
    r = check(base, head)
    assert r["contract"]["documents"][0]["state"] == "empty" and r["contract"]["summary"]["source_only"] == 4
    assert any("declares no operations" in n for n in r["notes"])
    (head / "openapi.yaml").write_text("openapi: 3.0.0\npaths:\n  /exports:\n    $ref: './paths/exports.yaml'\n")
    r = check(base, head)
    assert r["contract"]["documents"][0]["state"] == "empty"
    assert [(o["state"], o["path"]) for o in r["contract"]["operations"] if o["specification"]] == [("unresolved", "/exports")]


# ---------------------------------------------------------------- Django: routes read as an inventory

VIEWS = '''from django.views.decorators.http import require_http_methods
from rest_framework import viewsets
from rest_framework.decorators import action
from rest_framework.views import APIView


@require_http_methods(["GET", "DELETE"])
def export(request, pk):
    ...


def legacy(request):
    ...


class ReportView(APIView):
    def get(self, request, year):
        ...


class InvoiceViewSet(viewsets.ReadOnlyModelViewSet):
    lookup_field = "number"

    @action(detail=True, methods=["post"])
    def void(self, request, number=None):
        ...
'''
URLS = '''from django.urls import path, re_path
from rest_framework.routers import SimpleRouter

from . import views

router = SimpleRouter()
router.register(r"invoices", views.InvoiceViewSet)

urlpatterns = [
    path("exports/<int:pk>/", views.export),
    re_path(r"^reports/(?P<year>\\d{4})/$", views.ReportView.as_view()),
] + router.urls
'''
ROOT = 'from django.urls import include, path\n\nurlpatterns = [path("billing/", include("billing.urls"))]\n'
DJ_SPEC = '''openapi: 3.0.0
paths:
  /billing/exports/{id}:
    get: {operationId: getExport}
    delete: {operationId: deleteExport}
  /billing/reports/{year}:
    get: {operationId: report}
  /billing/invoices:
    get: {operationId: listInvoices}
  /billing/invoices/{number}:
    get: {operationId: getInvoice}
'''
VOID = "  /billing/invoices/{number}/void:\n    post: {operationId: voidInvoice}\n"


def django(root, spec=None, urls=URLS, views=VIEWS):
    for name, text in {"proj/settings.py": 'ROOT_URLCONF = "proj.urls"\n', "proj/urls.py": ROOT,
                       "billing/urls.py": urls, "billing/views.py": views}.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    if spec:
        (root / "openapi.yaml").write_text(spec)


def gaps_of(r):
    return {g["where"]: g for g in r["coverage"]["gaps"]}


def test_django_routes_are_read_and_compared_with_the_document(pr):
    base, head = pr
    django(head, DJ_SPEC)
    r = check(base, head)
    ops = {(o["state"], o["method"], o["path"]) for o in r["contract"]["operations"] if (o["source"] or {}).get("framework") == "django"}
    assert ops == {("matched", "GET", "/billing/exports/{pk}/"), ("matched", "DELETE", "/billing/exports/{pk}/"),
                   ("matched", "GET", "/billing/reports/{year}/"), ("matched", "GET", "/billing/invoices/"),
                   ("matched", "GET", "/billing/invoices/{number}/"),
                   ("source_only", "POST", "/billing/invoices/{number}/void/")}
    g = gaps_of(r)
    assert set(g) == {"billing/urls.py", "billing/views.py", "proj/urls.py"}       # one undocumented route: gap stays
    assert "POST /billing/invoices/{number}/void/ is source only" in g["billing/urls.py"]["reason"]
    assert "Declare the missing operations" in g["billing/urls.py"]["clears"]
    cap = next(c for c in r["capabilities"] if c["component"] == "Django URL inventory")
    assert cap["state"] == "inventory_only" and "6 route(s)" in cap["reason"]
    assert next(c for c in r["capabilities"] if c["component"] == "OpenAPI contract")["state"] == "inventory_only"


def test_a_complete_document_clears_the_urlconf_gap_without_crediting_any_control(pr):
    base, head = pr
    django(head, DJ_SPEC + VOID)
    r = check(base, head)
    assert set(gaps_of(r)) == {"billing/views.py"} and "billing/urls.py" in r["coverage"]["analysed"]
    assert any("billing/urls.py: all 6 Django route(s) are matched" in n for n in r["notes"])
    # every route is now a declared operation whose controls still need proof: the change is not green
    assert r["verdict"] == "amber"
    open_ = {g["element"] for g in r["gate_items"] if g.get("element")}
    assert "route:POST /billing/invoices/{number}/void" in open_ and "route:GET /billing/exports/{id}" in open_
    # the views file is still a gap; with it reviewed, the unproven controls alone keep the change amber
    assert check(base, head, reviewed_by="@acme/appsec")["verdict"] == "amber"


def test_a_changed_view_behind_a_matched_route_shows_as_a_changed_operation(pr):
    base, head = pr
    for d in (base, head):
        django(d, DJ_SPEC + VOID)
    (head / "billing/urls.py").write_text(URLS.replace("views.export)", "views.ReportView.as_view())"))
    r = check(base, head)
    changed = {e["id"]: e["change"] for e in r["model_diff"]}
    assert changed.get("route:GET /billing/exports/{id}") == "changed"       # same path, another view behind it
    # DELETE is still declared and no longer routed: a stale document, shown, and not a route left unseen
    assert ("specification_only", "DELETE", "/billing/exports/{id}") in {
        (o["state"], o["method"], o["path"]) for o in r["contract"]["operations"]}
    assert "| specification only | — | DELETE /billing/exports/{id} (openapi.yaml) |" in report.markdown(r)


def test_what_django_cannot_state_exactly_is_unresolved_and_keeps_the_gap(pr):
    base, head = pr
    urls = URLS.replace('    path("exports/<int:pk>/", views.export),',
                        '    path("exports/<int:pk>/", views.export),\n    path("legacy/", views.legacy),\n'
                        '    path("auth/", include("django.contrib.auth.urls")),').replace(
                            "import path, re_path", "import include, path, re_path")
    django(head, DJ_SPEC + VOID + "  /billing/legacy:\n    get: {operationId: legacy}\n", urls=urls)
    r = check(base, head)
    g = gaps_of(r)["billing/urls.py"]["reason"]
    assert "does not state its HTTP methods" in g and "include(django.contrib.auth.urls)" in g
    states = {(o["state"], o["method"], o["path"]) for o in r["contract"]["operations"]}
    assert ("unresolved", "ANY", "/billing/legacy/") in states and ("unresolved", "GET", "/billing/legacy") in states
    assert "proj/urls.py" in gaps_of(r)                                      # the root includes it, so it is not clear either


def test_default_router_root_and_unknown_viewset_bases(pr):
    base, head = pr
    urls = ("from rest_framework.routers import DefaultRouter\nfrom . import views\nfrom thirdparty import BaseSet\n\n"
            "class Odd(BaseSet):\n    pass\n\n"
            "router = DefaultRouter(trailing_slash=False)\nrouter.register('invoices', views.InvoiceViewSet)\n"
            "router.register('odd', Odd)\nurlpatterns = router.urls\n")
    django(head, DJ_SPEC, urls=urls)
    r = check(base, head)
    ops = {(o["state"], o["method"], o["path"]) for o in r["contract"]["operations"] if (o["source"] or {}).get("framework") == "django"}
    assert ("source_only", "GET", "/billing/") in ops                        # DefaultRouter's API root is a real route
    assert ("matched", "GET", "/billing/invoices/{number}") in ops and ("unresolved", "ANY", "/billing/odd") in ops
    assert "depend on a base class that is not known" in gaps_of(r)["billing/urls.py"]["reason"]


def test_a_module_included_at_run_time_makes_candidate_files_a_gap(pr):
    base, head = pr
    plain = "from .routes import api_patterns\n\nurlpatterns = list(api_patterns)\n"
    (head / "plugins").mkdir()
    (head / "plugins/urls.py").write_text(plain)
    r = check(base, head)
    assert not gaps_of(r)                                                    # no Django in sight: ordinary Python
    (head / "proj").mkdir()
    (head / "proj/urls.py").write_text("from django.urls import include, path\nfrom .conf import PLUGIN\n\n"
                                       "urlpatterns = [path('p/', include(f'{PLUGIN}.urls'))]\n")
    g = gaps_of(check(base, head))
    assert "may be a Django URL configuration: proj/urls.py includes a module chosen at run time" in g["plugins/urls.py"]["reason"]
    assert "chosen at run time" in g["proj/urls.py"]["reason"]


def test_django_ninja_is_named_and_its_routes_are_not_paired(pr):
    base, head = pr
    (head / "api.py").write_text("from ninja import NinjaAPI\n\napi = NinjaAPI()\n\n\n@api.get('/items/{item_id}')\n"
                                 "def item(request, item_id: int):\n    return {}\n")
    (head / "openapi.yaml").write_text("openapi: 3.0.0\npaths:\n  /items/{id}:\n    get: {operationId: item}\n")
    r = check(base, head)
    assert gaps_of(r)["api.py"]["framework"] == "Django Ninja"
    caps = {c["component"]: c["state"] for c in r["capabilities"]}
    assert caps["django-ninja routes"] == "partial" and caps["Django Ninja"] == "unsupported"
    states = {(o["state"], o["method"], o["path"]) for o in r["contract"]["operations"]}
    assert ("unresolved", "GET", "/items/{item_id}") in states and ("unresolved", "GET", "/items/{id}") in states


@pytest.mark.parametrize("edit, why", [
    (lambda u, v: (u.replace("views.export)", "require_POST(views.export))"), v), "may change the HTTP methods"),
    (lambda u, v: (u.replace("from . import views", "from . import views\nfrom .extra_urls import *"), v), "star import"),
    (lambda u, v: (u + "\nrouter.registry.extend(other.registry)\n", v), "registry of `router` is changed directly"),
    (lambda u, v: (u + "\n\ndef ping(request):\n    ...\n", v), "also defines functions or classes"),
    (lambda u, v: (u, v + "\n    @void.mapping.delete\n    def unvoid(self, request, number=None):\n        ...\n"),
     "@action on `views.InvoiceViewSet` is not written out in full"),
    (lambda u, v: (u.replace("] + router.urls", "] + router.urls + extra"), v), "not written out in this file"),
])
def test_anything_that_could_hide_a_route_keeps_the_gap(pr, edit, why):
    """Each of these could add a route or a method the inventory would not show, so none may clear the gap."""
    base, head = pr
    urls, views = edit(URLS, VIEWS)
    django(head, DJ_SPEC + VOID, urls=urls, views=views)
    g = gaps_of(check(base, head))
    assert "billing/urls.py" in g and why in g["billing/urls.py"]["reason"]


def test_actions_of_a_base_viewset_in_the_repository_are_routes_too(pr):
    base, head = pr
    views = VIEWS.replace("class InvoiceViewSet(viewsets.ReadOnlyModelViewSet):", (
        "class Exportable(viewsets.GenericViewSet):\n    @action(detail=False, methods=['get'], url_path='export')\n"
        "    def export_all(self, request):\n        ...\n\n\n"
        "class InvoiceViewSet(Exportable, viewsets.ReadOnlyModelViewSet):"))
    django(head, DJ_SPEC + VOID, views=views)
    r = check(base, head)
    assert ("source_only", "GET", "/billing/invoices/export/") in {
        (o["state"], o["method"], o["path"]) for o in r["contract"]["operations"]}
    assert "billing/urls.py" in gaps_of(r)
