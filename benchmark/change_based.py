#!/usr/bin/env python3
"""Change-based benchmark: does tsumikai hold the pull request that introduces a known flaw?

For each flaw the base revision is the target with the flaw fixed and the head revision is the target as
published, so the change under review is the one that (re)introduces the flaw. For each control case the
head is an unrelated or correctly guarded change, which should pass.

Usage:  change_based.py [WORK_DIR]      (default: $TMPDIR or /tmp, under tsumikai-bench)
Needs:  git, and `tsumikai` on PATH (pip install tsumikai). The targets are fetched at pinned commits.
Nothing from the targets is executed; tsumikai only reads their files.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results.json"
TARGETS = {
    "juice-shop": ("https://github.com/juice-shop/juice-shop.git", "9fdb1f8f09d13bf12b18219ace3d8f7c3d77222f"),
    "NodeGoat": ("https://github.com/OWASP/NodeGoat.git", "c5cb68a7084e4ae7dcc60e6a98768720a81841e8"),
    "VAmPI": ("https://github.com/erev0s/VAmPI.git", "9d79f9dc3cdab2ed27028d52586bf2368cff3aa6"),
}
POLICY = """version: 1
gate: {block_at: high, review_at: high, amber_blocks: true, existing_debt: advisory,
       coverage_gaps: review, inputs_from: base}
"""


def public(*routes: str) -> str:
    """The model's list of routes that need no login. Each entry names who approved it: tsumikai does
    not treat a route as public without that, and still expects a login check on it."""
    return "  public:\n" + "".join(
        f'    - {{route: "{r}", approved_by: "@owners", reason: "open to anyone by design"}}\n' for r in routes)


MODELS = {
    "juice-shop": (HERE / "juice-shop-model.yaml").read_text(),
    "NodeGoat": """version: 1
service: {name: nodegoat, owners: ["@owners"], exposure: internet, multi_tenant: false,
          purpose: "OWASP NodeGoat (benchmark target)."}
routes:
  privileged: ["/benefits"]
  owned: ["/allocations/*", "/profile", "/contributions"]
""" + public("GET /", "GET /login", "POST /login", "GET /signup", "POST /signup", "GET /logout") + """conventions:
  authentication: {markers: [isLoggedIn]}
  authorization:  {markers: [isAdmin]}
scope:
  ignore: ["app/views/**", "app/assets/**", "test/**", "artifacts/**", "config/**"]
""",
    "VAmPI": """version: 1
service: {name: vampi, owners: ["@owners"], exposure: internet, multi_tenant: false,
          purpose: "VAmPI (benchmark target)."}
routes:
""" + public("GET /", "POST /users/v1/login", "POST /users/v1/register") + """conventions:
  authentication: {markers: [token_validator]}
scope:
  ignore: ["openapi_specs/*.json"]
""",
}

# (target, id, kind, title, what tsumikai should point at, base edits, head edits)
# An edit is (file, old, new). Base edits build the fixed revision; head edits build the change.
F, C = "flaw", "control"
# A harmless edit that is held on purpose: the handler of a route the model lists under `routes.owned`
# changed and no test yet proves the ownership check. Counted on its own line, not as a pass.
H = "by-design"
CASES = [
    ("juice-shop", "J1", F, "Exposed Metrics: authentication removed from GET /metrics", "/metrics",
     [("server.ts", "app.get('/metrics', utils.asyncHandler(metrics.serveMetrics()))",
       "app.get('/metrics', security.isAccounting(), utils.asyncHandler(metrics.serveMetrics()))")], []),
    ("juice-shop", "J2", F, "Forged Review: authentication removed from PUT /rest/products/:id/reviews",
     "/rest/products/{id}/reviews",
     [("server.ts", "app.put('/rest/products/:id/reviews', utils.asyncHandler(createProductReviews()))",
       "app.put('/rest/products/:id/reviews', security.isAuthorized(), utils.asyncHandler(createProductReviews()))")], []),
    ("juice-shop", "J3", F, "Forged Feedback: authentication removed from POST /api/Feedbacks", "/api/Feedbacks",
     [("server.ts", "  app.post('/api/Feedbacks', verify.forgedFeedbackChallenge())",
       "  app.use('/api/Feedbacks', security.isAuthorized())\n  app.post('/api/Feedbacks', verify.forgedFeedbackChallenge())")], []),
    ("juice-shop", "J4", F, "Access Log: guard removed from the /support/logs directory listing", "/support/logs",
     [("server.ts", "  app.use('/support/logs', serveIndexMiddleware,",
       "  app.use('/support/logs', security.isAuthorized())\n  app.use('/support/logs', serveIndexMiddleware,")], []),
    ("juice-shop", "J5", F, "Directory Listing: guard removed from the /ftp directory listing", "/ftp",
     [("server.ts", "  app.use('/ftp', serveIndexMiddleware, serveIndex(",
       "  app.use('/ftp', security.isAuthorized())\n  app.use('/ftp', serveIndexMiddleware, serveIndex(")], []),
    ("juice-shop", "J6", F, "Product Tampering: guard on PUT /api/Products/:id commented out", "/api/Products/{id}",
     [("server.ts", "  // app.put('/api/Products/:id', security.isAuthorized())",
       "  app.put('/api/Products/:id', security.isAuthorized())")], []),
    ("juice-shop", "J7", F, "View Basket: ownership check removed inside the basket handler", "/rest/basket/{id}",
     [("routes/basket.ts", "      const basket = await BasketModel.findOne(",
       "      const owner = security.authenticatedUsers.from(req)\n"
       "      if (owner?.bid != parseInt(id, 10)) { res.status(403).end(); return }\n"
       "      const basket = await BasketModel.findOne(")], []),
    ("juice-shop", "J8", F, "Path guard removed from the generated /api/PrivacyRequests resource (not a named challenge)",
     "/api/PrivacyRequests",
     [], [("server.ts", "  app.use('/api/PrivacyRequests', security.isAuthorized())\n", "")]),
    ("NodeGoat", "N1", F, "A7: isAdmin removed from GET and POST /benefits", "/benefits",
     [("app/routes/index.js", 'app.get("/benefits", isLoggedIn, benefitsHandler.displayBenefits);',
       'app.get("/benefits", isLoggedIn, isAdmin, benefitsHandler.displayBenefits);'),
      ("app/routes/index.js", 'app.post("/benefits", isLoggedIn, benefitsHandler.updateBenefits);',
       'app.post("/benefits", isLoggedIn, isAdmin, benefitsHandler.updateBenefits);')], []),
    ("NodeGoat", "N2", F, "A4: allocations handler takes the user id from the URL instead of the session",
     "/allocations/{userId}",
     [("app/routes/allocations.js", "        const {\n            userId\n        } = req.params;",
       "        const { userId } = req.session;")], []),
    ("NodeGoat", "N3", F, "Authentication removed from GET /memos", "/memos",
     [], [("app/routes/index.js", 'app.get("/memos", isLoggedIn, memosHandler.displayMemos);',
           'app.get("/memos", memosHandler.displayMemos);')]),
    ("VAmPI", "V1", F, "Debug endpoint: token check removed from GET /users/v1/_debug", "/users/v1/_debug",
     [("api_views/users.py", "def debug():\n    return_value",
       "def debug():\n    resp = token_validator(request.headers.get('Authorization'))\n"
       "    if \"error\" in resp:\n        return Response(error_message_helper(resp), 401, mimetype=\"application/json\")\n"
       "    return_value")], []),
    ("VAmPI", "V2", F, "Token check removed from GET /me", "/me",
     [], [("api_views/users.py", "def me():\n    resp = token_validator(request.headers.get('Authorization'))\n",
           "def me():\n    resp = {}\n")]),

    ("juice-shop", "JC1", C, "Documentation only: README edited", "",
     [], [("README.md", "# ", "# (edited) ")]),
    ("juice-shop", "JC2", C, "Helper added to a library file that registers no routes", "",
     [], [("lib/utils.ts", "export const ", "export const benchmarkNoop = (): number => 1\n\nexport const ")]),
    ("juice-shop", "JC3", C, "New route added with authentication", "",
     [], [("server.ts", "  app.get('/rest/admin/application-version', ",
           "  app.get('/rest/benchmark/report', security.isAuthorized(), retrieveAppVersion())\n"
           "  app.get('/rest/admin/application-version', ")]),
    ("NodeGoat", "NC1", C, "Documentation only: README edited", "",
     [], [("README.md", "# ", "# (edited) ")]),
    ("NodeGoat", "NC2", C, "Data-access file edited, no route or guard touched", "",
     [], [("app/data/memos-dao.js", "function MemosDAO(db) {", "function MemosDAO(db) {\n    const benchmarkNoop = 1;")]),
    ("NodeGoat", "NC3", C, "New route added with authentication", "",
     [], [("app/routes/index.js", '    app.get("/memos", isLoggedIn, memosHandler.displayMemos);',
           '    app.get("/memos", isLoggedIn, memosHandler.displayMemos);\n'
           '    app.get("/memos/archive", isLoggedIn, memosHandler.displayMemos);')]),
    ("juice-shop", "JH1", H, "Basket handler edited, ownership check kept (no ownership test exists)",
     "/rest/basket/{id}",
     [("routes/basket.ts", "      const basket = await BasketModel.findOne(",
       "      const owner = security.authenticatedUsers.from(req)\n"
       "      if (owner?.bid != parseInt(id, 10)) { res.status(403).end(); return }\n"
       "      const basket = await BasketModel.findOne(")],
     [("routes/basket.ts", "      const basket = await BasketModel.findOne(",
       "      const owner = security.authenticatedUsers.from(req)\n"
       "      if (owner?.bid != parseInt(id, 10)) { res.status(403).end(); return }\n"
       "      const benchmarkNoop = 1\n"
       "      const basket = await BasketModel.findOne(")]),
    ("NodeGoat", "NH1", H, "Allocations handler edited, user id still from the session (no ownership test exists)",
     "/allocations/{userId}",
     [("app/routes/allocations.js", "        const {\n            userId\n        } = req.params;",
       "        const { userId } = req.session;")],
     [("app/routes/allocations.js", "        const {\n            userId\n        } = req.params;",
       "        const { userId } = req.session;\n        const benchmarkNoop = 1;")]),
    ("VAmPI", "VC1", C, "Documentation only: README edited", "",
     [], [("README.md", "# ", "# (edited) ")]),
    ("VAmPI", "VC2", C, "Handler body edited, token check kept", "",
     [], [("api_views/users.py", "def me():\n    resp = token_validator(request.headers.get('Authorization'))\n",
           "def me():\n    resp = token_validator(request.headers.get('Authorization'))\n    benchmark_noop = 1\n")]),
]


def fetch(work: Path) -> None:
    for name, (url, sha) in TARGETS.items():
        d = work / name
        if d.exists():
            continue
        for cmd in (["git", "init", "-q", str(d)], ["git", "-C", str(d), "remote", "add", "origin", url],
                    ["git", "-C", str(d), "fetch", "-q", "--depth", "1", "origin", sha],
                    ["git", "-C", str(d), "checkout", "-q", "FETCH_HEAD"]):
            subprocess.run(cmd, check=True)


def apply(root: Path, edits: list) -> None:
    for rel, old, new in edits:
        p = root / rel
        text = p.read_text()
        if old not in text:
            raise SystemExit(f"{rel}: the text this case edits was not found: {old[:70]!r}")
        p.write_text(text.replace(old, new, 1))


def run_case(work: Path, case: tuple) -> dict:
    target, cid, kind, title, expect, base_edits, head_edits = case
    tmp = Path(tempfile.mkdtemp(prefix=f"tsumikai-{cid}-", dir=work))
    try:
        skip = shutil.ignore_patterns(".git", "node_modules", ".tsumikai")
        base, head = tmp / "base", tmp / "head"
        for d in (base, head):
            shutil.copytree(work / target, d, ignore=skip)
            (d / ".tsumikai").mkdir()
            (d / ".tsumikai/model.yaml").write_text(MODELS[target])
            (d / ".tsumikai/policy.yaml").write_text(POLICY)
        apply(base, base_edits)
        apply(head, head_edits)
        out = tmp / "decision.json"
        t0 = time.perf_counter()
        proc = subprocess.run(["tsumikai", "check", "--repo", str(head), "--base-dir", str(base),
                               "--json", str(out)], capture_output=True, text=True)
        seconds = time.perf_counter() - t0
        r = json.loads(out.read_text())
        items = [g for g in r.get("gate_items") or [] if g["level"] in ("block", "review")]
        on_target = [g for g in items if expect and expect in (g.get("title") or "") + (g.get("element") or "")]
        held = r["verdict"] in ("amber", "red")
        if kind in (F, H):
            outcome = "held" if held and on_target else ("held, wrong reason" if held else "passed")
        else:
            outcome = "passed" if r["verdict"] == "green" else "held"
        return {"id": cid, "target": target, "kind": kind, "title": title, "verdict": r["verdict"],
                "exit": proc.returncode, "outcome": outcome, "seconds": round(seconds, 2),
                "ok": outcome == ("passed" if kind == C else "held"),
                "items": [(g.get("title") or "")[:110] for g in items][:4],
                "why": [(g.get("reason") or "")[:110] for g in (on_target or items)][:1]}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    work = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(os.environ.get("TMPDIR", "/tmp")) / "tsumikai-bench"
    work.mkdir(parents=True, exist_ok=True)
    fetch(work)
    version = subprocess.run(["tsumikai", "--version"], capture_output=True, text=True).stdout.strip()
    results = [run_case(work, c) for c in CASES]
    flaws = [r for r in results if r["kind"] == F]
    controls = [r for r in results if r["kind"] == C]
    design = [r for r in results if r["kind"] == H]
    summary = {"tsumikai": version, "flaws": len(flaws), "flaws_held": sum(r["ok"] for r in flaws),
               "controls": len(controls), "controls_passed": sum(r["ok"] for r in controls),
               "harmless_held_by_design": sum(r["ok"] for r in design), "by_design_cases": len(design)}
    RESULTS.write_text(json.dumps({"summary": summary, "cases": results}, indent=2))
    for r in results:
        print(f"{r['id']:4} {r['kind']:9} {r['verdict']:6} {r['outcome']:18} {r['seconds']:5.2f}s  {r['title']}")
    print(f"\nflaws held: {summary['flaws_held']} of {summary['flaws']}; "
          f"unrelated or guarded changes passed: {summary['controls_passed']} of {summary['controls']}; "
          f"harmless edits to owned-route handlers held until a test exists: "
          f"{summary['harmless_held_by_design']} of {summary['by_design_cases']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
