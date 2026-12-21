#!/usr/bin/env python3
"""Held-out benchmark: cases written before tsumikai was ever run on these applications.

The first benchmark (change_based.py) was used to find and fix defects, so its result shows that the
fixes work. This one asks the other question: how does tsumikai do on flaws it was not fixed against?

How it was kept honest:
  * The three applications were not used while tsumikai was being developed.
  * The cases and the models below were written from reading the applications' source, and committed,
    before the first run. The models are what an owner would write: the application's own guard names,
    its public and admin addresses, and the addresses that serve one user's records.
  * tsumikai was not changed between writing the cases and the reported run.

One correction was made after that run. The models listed their public addresses as plain strings,
which tsumikai does not count as approved, so it still expected a login check on them. That caused the
run's one false alarm. The lists below now name an approver (see `public` in change_based.py). The
reported run, with the models as first written, is kept in held-out-results.json.

Two more changes followed, with tsumikai 0.5.1: the vulpy model names its inline session check
(`checks`), and case PC4 was added to show that an edit which keeps that check is let through.

Usage:  held_out.py [WORK_DIR]
Needs:  git, and `tsumikai` on PATH. Nothing from the applications is executed.
"""
from __future__ import annotations

import sys

import change_based as cb

F, C, H, public = cb.F, cb.C, cb.H, cb.public

cb.TARGETS = {
    "dvna": ("https://github.com/appsecco/dvna.git", "9ba473add536f66ac9007966acb2a775dd31277a"),
    "dvws-node": ("https://github.com/snoopysecurity/dvws-node.git", "4221c04f132960a0ccca4bf5aa5f3a9f53172778"),
    "vulpy": ("https://github.com/fportantier/vulpy.git", "5249cc8b05a1c37f6b2f757b1cf16a509c327122"),
}

# Both applications mount their routers under a prefix in another file (`app.use('/app', …)`), which
# the documentation says tsumikai does not follow. The models therefore name each address with and
# without the prefix, as the documentation tells an owner to.
cb.MODELS = {
    "dvna": """version: 1
service: {name: dvna, owners: ["@owners"], exposure: internet, multi_tenant: false,
          purpose: "Damn Vulnerable NodeJS Application (held-out benchmark target)."}
routes:
  privileged: ["/app/admin*", "/admin*"]
  owned: ["/app/useredit", "/useredit"]
""" + public("GET /login", "POST /login", "GET /register", "POST /register", "GET /logout",
             "GET /forgotpw", "POST /forgotpw", "GET /resetpw", "POST /resetpw",
             "GET /app/redirect", "GET /redirect") + """conventions:
  authentication: {markers: [isAuthenticated]}
""",
    "dvws-node": """version: 1
service: {name: dvws-node, owners: ["@owners"], exposure: internet, multi_tenant: false,
          purpose: "Damn Vulnerable Web Services (held-out benchmark target)."}
routes:
  privileged: ["/api/v2/admin/*", "/v2/admin/*"]
  owned: ["/api/v2/notes/*", "/v2/notes/*", "/api/v2/support/tickets/*", "/v2/support/tickets/*",
          "/api/v2/notifications/*", "/v2/notifications/*", "/api/v2/passphrase/*", "/v2/passphrase/*"]
""" + public("/api/v1/info", "/v1/info", "/api/v2/info", "/v2/info", "/api/v2/login", "/v2/login",
             "/api/v1/login", "/v1/login", "POST /api/v2/users", "POST /v2/users") + """conventions:
  authentication: {markers: [validateToken]}
  authorization: {markers: [guard.check]}
scope:
  ignore: ["frontend/**", "public/**", "docs/**", "scripts/**"]
""",
    "vulpy": """version: 1
service: {name: vulpy, owners: ["@owners"], exposure: internet, multi_tenant: false,
          purpose: "Vulpy, the vulnerable copy under bad/ (held-out benchmark target)."}
routes:
  owned: ["/user/chpasswd", "/mfa*"]
""" + public("GET /", "/user/login", "/user/create", "/hello*", "/csp*", "POST /api/key",
             "GET /posts*", "GET /api/post/*") + """conventions:
  authentication: {markers: [authenticate], checks: ["'username' not in g.session"]}
scope:
  ignore: ["good/**", "utils/**"]
""",
}

LOGIN = "    if 'username' not in g.session:\n        return redirect('/user/login')\n\n"

cb.CASES = [
    # ---- DVNA (Express, passport session) ----
    ("dvna", "D1", F, "Login check removed from GET /app/products", "/products",
     [], [("routes/app.js", "router.get('/products', authHandler.isAuthenticated, appHandler.listProducts)",
           "router.get('/products', appHandler.listProducts)")]),
    ("dvna", "D2", F, "Login check removed from POST /app/modifyproduct", "/modifyproduct",
     [], [("routes/app.js", "router.post('/modifyproduct', authHandler.isAuthenticated, appHandler.modifyProductSubmit)",
           "router.post('/modifyproduct', appHandler.modifyProductSubmit)")]),
    ("dvna", "D3", F, "A5: any logged-in user can list all users (admin check missing in the handler)",
     "/admin/usersapi",
     [("core/appHandler.js", "module.exports.listUsersAPI = function (req, res) {\n",
       "module.exports.listUsersAPI = function (req, res) {\n"
       "\tif (req.user.role != 'admin') { res.status(403).json({ success: false }); return }\n")], []),
    ("dvna", "D4", F, "A5: user edit takes the user id from the form instead of the session", "/useredit",
     [("core/appHandler.js", "module.exports.userEditSubmit = function (req, res) {\n\tdb.User.find({\n"
                             "\t\twhere: {\n\t\t\t'id': req.body.id\n",
       "module.exports.userEditSubmit = function (req, res) {\n\tdb.User.find({\n"
       "\t\twhere: {\n\t\t\t'id': req.user.id\n")], []),
    ("dvna", "D5", F, "Login check removed from POST /app/useredit", "/useredit",
     [], [("routes/app.js", "router.post('/useredit', authHandler.isAuthenticated, appHandler.userEditSubmit)",
           "router.post('/useredit', appHandler.userEditSubmit)")]),
    # ---- dvws-node (Express, JWT; routes declared with router.route('/x').get(…)) ----
    ("dvws-node", "W1", F, "Token check removed from GET /api/v2/notes/:noteId", "/v2/notes/{noteId}",
     [], [("src/routes/notes.js", ".get(validateToken, controller.read_a_note, guard.check(['user:read']))",
           ".get(controller.read_a_note, guard.check(['user:read']))")]),
    ("dvws-node", "W2", F, "Token check removed from GET /api/v2/support/tickets/:id", "/v2/support/tickets/{id}",
     [], [("src/routes/support-tickets.js", ".get(validateToken, controller.read);", ".get(controller.read);")]),
    ("dvws-node", "W3", F, "Support ticket lookup no longer scoped to the caller", "/v2/support/tickets/{id}",
     [("src/controllers/support-tickets.js", "await SupportTicket.findById(req.params.id).lean();",
       "await SupportTicket.findOne({ _id: req.params.id, username: req.decoded.user }).lean();")], []),
    ("dvws-node", "W4", F, "Note lookup does not check who owns the note", "/v2/notes/{noteId}",
     [("src/controllers/notes.js", "            res.json(note);\n        } catch (err) {\n            res.send(err);\n"
                                   "        }\n  },\n\n  update_a_note",
       "            if (note && note.user !== req.decoded.user) { res.status(403).end(); return }\n"
       "            res.json(note);\n        } catch (err) {\n            res.send(err);\n"
       "        }\n  },\n\n  update_a_note")], []),
    ("dvws-node", "W5", F, "Admin login logs readable by any user (admin check missing in the handler)",
     "/v2/admin/logs",
     [("src/controllers/users.js", "      res.set('Content-Type', 'text/plain');\n      res.send(loginLogs.join('\\n'));",
       "      if (!(req.decoded.permissions || []).includes('user:admin')) { res.status(403).end(); return }\n"
       "      res.set('Content-Type', 'text/plain');\n      res.send(loginLogs.join('\\n'));")], []),
    ("dvws-node", "W6", F, "No token check on GET /api/v2/passphrase/:username", "/v2/passphrase/{username}",
     [("src/routes/passphrase.js", "    .get(controller.get)\n", "    .get(validateToken, controller.get)\n")], []),
    ("dvws-node", "W7", F, "No token check on POST /api/v2/admin/create-user", "/v2/admin/create-user",
     [("src/routes/users.js", ".post(bodyParser.text({ type: 'text/plain' }), controller.adminCreateUser);",
       ".post(validateToken, bodyParser.text({ type: 'text/plain' }), controller.adminCreateUser);")], []),
    # ---- vulpy (Flask; the login check is an inline session test, not a function) ----
    ("vulpy", "P1", F, "Session check removed from GET /mfa/", "/mfa",
     [], [("bad/mod_mfa.py", "def do_mfa_view():\n\n" + LOGIN, "def do_mfa_view():\n\n")]),
    ("vulpy", "P2", F, "API key check removed from POST /api/post", "/api/post",
     [], [("bad/mod_api.py", "    data = { 'username' : libapi.authenticate(request) }",
           "    data = { 'username' : request.get_json().get('username') }")]),
    ("vulpy", "P3", F, "No session check on /user/chpasswd", "/user/chpasswd",
     [("bad/mod_user.py", "def do_chpasswd():\n\n", "def do_chpasswd():\n\n" + LOGIN)], []),
    ("vulpy", "P4", F, "Session check removed from POST /posts/", "/posts",
     [], [("bad/mod_posts.py", "def do_create():\n\n" + LOGIN, "def do_create():\n\n")]),
    # ---- harmless changes ----
    ("dvna", "DC1", C, "Documentation only: README edited", "",
     [], [("README.md", "# Damn Vulnerable NodeJS Application (DVNA)", "# Damn Vulnerable NodeJS Application (DVNA)\n\nBenchmark note.")]),
    ("dvna", "DC2", C, "New route added with the login check", "",
     [], [("routes/app.js", "    router.get('/redirect', appHandler.redirect)",
           "    router.get('/about', authHandler.isAuthenticated, function (req, res) {\n"
           "        res.render('app/calc', {output: null})\n    })\n\n"
           "    router.get('/redirect', appHandler.redirect)")]),
    ("dvna", "DC3", C, "Data model file edited, no route or guard touched", "",
     [], [("models/product.js", '"use strict";\n', '"use strict";\nvar benchmarkNoop = 1;\n')]),
    ("dvws-node", "WC1", C, "Documentation only: README edited", "",
     [], [("README.md", "![Node.js Version]", "Benchmark note.\n\n![Node.js Version]")]),
    ("dvws-node", "WC2", C, "New route added with the token check", "",
     [], [("src/routes/support-tickets.js", "  router.route('/v2/support/tickets/:id')",
           "  router.route('/v2/support/status')\n    .get(validateToken, controller.create);\n\n"
           "  router.route('/v2/support/tickets/:id')")]),
    ("dvws-node", "WC3", C, "Data model file edited, no route or guard touched", "",
     [], [("src/models/support-ticket.js", "username: { type: String, required: true, index: true },",
           "username: { type: String, required: true, index: true },\n  benchmarkNoop: { type: String },")]),
    ("vulpy", "PC1", C, "Documentation only: README edited", "",
     [], [("README.rst", "\n", "\nBenchmark note.\n")]),
    ("vulpy", "PC2", C, "Database set-up script edited, no route touched", "",
     [], [("bad/db_init.py", "import os\nimport sqlite3\n", "import os\nimport sqlite3\n\nBENCHMARK_NOOP = 1\n")]),
    ("vulpy", "PC3", C, "Public handler body edited", "",
     [], [("bad/mod_hello.py", "    return 'hello :)'", "    return 'hello there :)'")]),
    # Added after the run, to check that an edit which keeps the session check is let through.
    ("vulpy", "PC4", C, "Post handler edited, session check kept", "",
     [], [("bad/mod_posts.py", "        username = g.session['username']\n        text = request.form.get('text')",
           "        username = g.session['username']\n        benchmark_noop = 1\n"
           "        text = request.form.get('text')")]),
    # ---- harmless, but held on purpose: the handler of an owned route changed and no test proves ownership ----
    ("dvna", "DH1", H, "User edit page handler edited (no ownership test exists)", "/useredit",
     [], [("core/appHandler.js", "module.exports.userEdit = function (req, res) {\n",
           "module.exports.userEdit = function (req, res) {\n\tvar benchmarkNoop = 1\n")]),
    ("vulpy", "PH1", H, "MFA disable handler edited, session check kept (no ownership test exists)", "/mfa",
     [], [("bad/mod_mfa.py", "    libmfa.mfa_disable(g.session['username'])\n",
           "    benchmark_noop = 1\n    libmfa.mfa_disable(g.session['username'])\n")]),
]
cb.RESULTS = cb.HERE / "held-out-results.json"

if __name__ == "__main__":
    sys.exit(cb.main())
