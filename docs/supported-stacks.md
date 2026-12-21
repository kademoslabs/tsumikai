# Supported stacks and limits

What tsumikai reads, how deeply, and what it does not do. A file it cannot read is reported as a coverage
gap, never passed silently.

[← Documentation index](README.md)

## Application code

| Stack | Method | What is read |
|---|---|---|
| **Python**: FastAPI, Flask | Syntax tree | Routes, decorators, dependencies. Router prefixes and dependencies applied in other files (`include_router`, `register_blueprint`), including a router mounted more than once. Each handler is followed three calls deep into the repository's own functions, so a control applied by a helper is seen, and a change to a helper marks every route that reaches it as changed. |
| **JavaScript / TypeScript**: Express, Fastify, Koa-style routers, Next.js route files, NestJS | Patterns | Routes, middleware in registration order, router mounts and guards, mounts that serve content (`app.use('/files', express.static(…))`), calls in the handler body. A named Express-style handler or guard is followed into the file that defines it, three calls deep, through `import`, `require` and `new` instances. Router mounts are same file only. |
| **Go**: gin, echo, chi, fiber, gorilla, `net/http` | Patterns | Routes, groups, `Use` middleware in order, handler body. Same file only. |
| **Java / Kotlin**: Spring MVC | Patterns | Mapping annotations, class-level prefix and annotations, parameter annotations, handler body. |
| **C#**: ASP.NET controllers and minimal APIs | Patterns | Attributes, class-level route and attributes, chained `Require…` calls. |
| **PHP**: Laravel route files | Patterns | Routes, group prefix and middleware, chained middleware. |
| **Any stack**: OpenAPI / Swagger documents | Parsed | Operations and declared security. A route known only from the contract is *declared-only*: every control on it needs a passing bound test or an owner assumption, because a contract says what is declared, not what is enforced. |

### Coverage states

Reading a file without error is not the same as understanding it. `tsumikai coverage`, `tsumikai doctor`
and every report list what was recognised in the repository, each with one of these states:

| State | Meaning |
|---|---|
| `supported` | The framework's routing and controls are read, across files. |
| `partial` | Read one file at a time, or some values are unresolved. |
| `inventory only` | Operations are known from an API contract; the implementation was not analysed. |
| `UNSUPPORTED` | The framework is used, and its endpoints are not extracted. |
| `unknown` | Files of a type tsumikai does not read, or files that failed to parse. |
| `excluded` | Paths the owners placed out of scope in the model. |

### Frameworks that are detected but not analysed

A changed file that uses one of these is a **coverage gap** (amber), with the framework named. It clears
the same way as any gap: a designated reviewer (`--reviewed-by`), or the owners scoping the path out.

| Language | Detected |
|---|---|
| Python | Django, Django REST Framework, Django Ninja, aiohttp, Tornado, Sanic, Falcon, Bottle, Pyramid, Litestar, Starlette routing, gRPC, GraphQL (graphene, strawberry, ariadne) |
| JavaScript / TypeScript | hapi, restify, Hono, Elysia, tRPC, GraphQL servers, gRPC |
| Go | gRPC, GraphQL (gqlgen, graphql-go), Beego, go-restful |
| Java / Kotlin | JAX-RS, Micronaut, Vert.x, Spring WebFlux router functions, gRPC, Ktor |
| C# | gRPC, GraphQL (Hot Chocolate, GraphQL.NET) |
| PHP | Symfony routing, Slim |

Detection is by import. In a Django service that means most changed Python files are gaps, including
models and migrations. Scope out what the owners agree carries no endpoints, for example
`scope.ignore: ["**/migrations/**"]`. A framework not on this list, in a language tsumikai reads, still
yields no routes and no gap: check `tsumikai coverage` when onboarding.

### Django URL configurations

A Django URL configuration (URLconf) is where a service declares its routes. tsumikai reads the routes
as an **inventory**: which paths exist and which HTTP methods each answers. It does not analyse the views
behind them, so permission classes, decorators and middleware are not read.

A changed URLconf is reported by name:

```
🟡 Unsupported framework coverage: Django in billing/urls.py
     why:    Django URL configuration detected (path(), include()), but route extraction is incomplete:
             3 route(s) were read as an inventory, and the views and permissions behind them are not modelled
     clears: Supply an API inventory (an OpenAPI document) that declares these routes ... or obtain a
             coverage review ... or extend framework support.
```

**What makes a file a URLconf.** One of these must be true. The file name is never used.

| Signal | Example |
|---|---|
| It calls a Django routing function it imported | `path()`, `re_path()`, `url()`, `include()`, `i18n_patterns()` from `django.urls` or `django.conf.urls` |
| It registers on a Django REST Framework router | `router = DefaultRouter()` then `router.register(...)`, including router subclasses and `rest_framework_nested` |
| It assigns `urlpatterns` and imports Django or Django REST Framework | `urlpatterns = router.urls` |
| It assigns `urlpatterns` and an established URLconf names it | `include("billing.urls")` in another URLconf, or `ROOT_URLCONF = "billing.urls"` |
| It assigns `urlpatterns`, and a URLconf in the repository includes a module chosen at run time | `include(f"{PLUGIN}.urls")` somewhere else: this file may be the one |

A Python file that only happens to have a variable called `urlpatterns`, or its own functions called
`path` or `include`, gets no Django warning, unless the last row applies.

**What is read.**

| Construct | Read as |
|---|---|
| `path("exports/<int:pk>/", view)` | `/exports/{pk}/` |
| `re_path(r"^reports/(?P<year>\d{4})/$", view)` | `/reports/{year}/`. A pattern with anything beyond named groups and literal text is unresolved. |
| `include("app.urls")`, `include([...])`, an imported module | The included routes, under the prefix. Nesting is followed from `ROOT_URLCONF`. |
| A function view | Its methods, from `@require_http_methods`, `@require_GET`, `@require_POST`, `@require_safe` or `@api_view`. A function with none of these answers every method, so its methods are unresolved. |
| `SomeView.as_view()` | The `get`, `post`, `put`, `patch` and `delete` methods the class defines, plus those of known Django and Django REST Framework base classes and base classes in the repository. `http_method_names` is applied. |
| `router.register("invoices", InvoiceViewSet)` on a `SimpleRouter` or `DefaultRouter` | The list and detail routes for the viewset's actions, each `@action`, `lookup_field`, and `trailing_slash=False`. `DefaultRouter` also serves an API root, which is listed as a route. |

**When an OpenAPI document clears the gap.** The gap clears, with no reviewer, only when all of this is
true:

1. Every route in the file, and in every URLconf it includes, was read exactly: a literal path, known
   methods, a known place in the URL tree.
2. Each of those routes is *matched* to an operation in an OpenAPI document (see the next section).
3. The file holds nothing else: no functions or classes of its own.

Each matched route is then a **declared operation**. The document never counts as proof: every control
on it needs a passing bound test or an owner assumption, so a new route is still amber until it has
evidence. A change to the route or to the view behind it marks the operation as changed.

If any route is missing from the document, or cannot be read exactly, the gap stays and names the route
and the reason.

**What keeps the gap, because a route could otherwise go unseen.**

- A view that does not state its methods, or is not defined in the repository.
- A view wrapped in a call that may change its methods, such as `require_POST(view)`. Wrappers that only
  add checks or caching (`login_required`, `csrf_exempt`, `cache_page` and similar) are followed.
- A class or viewset with a base class tsumikai does not know.
- `include()` of a module outside the repository (`django.contrib.auth.urls`), `admin.site.urls`, or a
  module chosen at run time.
- `urlpatterns` built from values not written out in the file, a star import, `i18n_patterns()`,
  `format_suffix_patterns()`, a router whose registry is changed directly, an `@action` that adds methods
  through `.mapping`, or a router that is not a plain `SimpleRouter` or `DefaultRouter`.
- A URLconf whose place in the URL tree is not known: no `ROOT_URLCONF` reaches it, and it is not the
  only root candidate.

**Remaining limits.**

- **Views are not analysed.** Permission classes, authentication, decorators and middleware are not
  read. A changed `views.py` is still a gap by import, cleared by a reviewer.
- **`DefaultRouter` format suffixes** (`/invoices.json`) are treated as the same operations as the routes
  they repeat.
- **Routes added outside the URLconf** are not seen: another module appending to `urlpatterns`, a
  middleware that answers requests, or `request.urlconf`.
- **Django Ninja** is detected and named, and a file using it is a gap. Its decorators are read as
  routes, but the prefix the API is mounted under is not, so its routes are never matched to a document.
- The gap follows `gate.coverage_gaps`: amber with `review`, listed without holding the change with
  `advisory`.

### OpenAPI is reconciled, not trusted

A document can be incomplete or out of date, so tsumikai compares each OpenAPI document with the
operations it finds in source code. Every operation gets one state:

| State | Meaning | How it is assessed |
|---|---|---|
| `matched` | The operation is in both. | From code. For a Django route, as a declared operation. |
| `source_only` | In source code, not in the document. | From code. A note is added when the change introduces it. |
| `specification_only` | In the document, no implementation found. | *Declared-only*: every control needs a passing bound test or an owner assumption. |
| `ambiguous` | More than one operation could be the other's counterpart. | Nothing is paired. Each side is assessed on its own. |
| `conflicting` | Both have the path, with no HTTP method in common. | Nothing is paired. |
| `unresolved` | There is not enough information: a route whose methods are not known, a path item kept in another file, or a declared operation in a part of the repository tsumikai cannot fully read. | Nothing is paired. |

A declaration in OpenAPI is never proof that a control is implemented. `security` in the document does
not satisfy an authentication control. Only `matched` operations are treated as one operation.

**How two operations are judged to be the same.**

| Part of the identity | Rule |
|---|---|
| Service | A document describes the source files under its own directory. If that directory holds no source operations (a `docs/` folder), the nearest parent that does. Operations in different scopes are never paired. Source code no document describes is `source_only`. |
| HTTP method | Must be equal. Methods are never crossed. |
| Effective path | Compared after router prefixes, mounts and includes are applied in code, and after the document's server base path is applied (below). A trailing slash is ignored. |
| Path parameters | Position matters, names do not: `/exports/{id}` and `/exports/{export_id}` are the same template. They are paired only when exactly one operation on each side has that method and template. Otherwise the identical spelling is paired and the rest are `ambiguous`. |
| API version | Part of the path: `/v1/exports` and `/v2/exports` are different operations. |
| Deployment scope | The document's `servers` base path. Hosts and environments are not compared. |

Both original identities are kept. A matched pair with different parameter names is shown with both
spellings in the report and in the JSON decision.

The same operation written in two documents of one scope (a YAML and a JSON copy) is one declaration.
One document for a repository with two services that both serve `GET /health` cannot tell them apart:
both are `ambiguous`. Give each service its own document in its own directory.

**Where it is shown.** The pull-request report has an "API inventory" section listing every operation
that is not a plain match. `tsumikai coverage` prints the same list, and the console prints the counts.
The JSON decision has every operation under `contract.operations`.

Two details of how a document is read:

- **Server base path.** When every `servers` URL shares one path (`/b2b/v2`), or a Swagger 2 document sets
  `basePath`, that prefix is part of each operation, so the document matches the route in code.
- **Handlers named by `operationId`.** When an `operationId` is the dotted path of a Python function in the
  repository (`api_views.users.me`, as connexion routes them), or `x-openapi-router-controller` names the
  module, the operation is tied to that function. It is then assessed from code like any other route,
  including checks made inside the handler, and is no longer declared-only.

Limits: a path item that is a `$ref` to another file is not read and is reported as `unresolved`. A
document with no operations is reported as empty. Two services in one repository that serve the same
method and path share one model element, whatever the documents say.

## Infrastructure and pipelines

| Source | What is checked |
|---|---|
| **Terraform** (HCL, or `terraform show -json` plans): AWS, Google Cloud, Azure | Public storage and databases, internet-open administrative and database ports, wildcard and owner-level IAM, open role trust. A value that depends on a variable is a gap until the plan is supplied. |
| **GitHub Actions** workflows | Privileged triggers running pull-request code, script injection, `write-all` permissions, unpinned third-party actions. |

## Tests and evidence

| Source | Notes |
|---|---|
| pytest | Bindings read from `@pytest.mark.tsumikai`. Extra checks: assertions present, not `xfail` or `skip`. |
| Any test framework | Bindings read from a `tsumikai: verifies …` comment above the test. |
| JUnit XML | From any runner. See the [matching rule](evidence.md#the-matching-rule). |
| SARIF | From any scanner. |

## How other files are treated

| Class | Files | Effect |
|---|---|---|
| No impact | Markdown, text, images, licence and editor files | Green, stated in the report. |
| Delegated | Dependency manifests and lock files | Left to your dependency scanner; not judged. |
| Gate config | `.tsumikai/` | Reported as "proposed, not applied". |
| Ignored | Paths under `scope.ignore` in the model | Listed as ignored. |
| Coverage gap | Everything else | Amber until a reviewer clears it (`--reviewed-by`) or owners scope the path out. |

## Limits

**Analysis**

- **Static analysis shows that a control is applied, not that its logic is right.** A marker on a handler
  does not prove the query underneath is scoped correctly. That is why mandatory controls require a
  passing bound test.
- **Pattern-based extractors read one file at a time.** For the non-Python stacks, a router mounted or
  protected in another file, a handler defined in another file (except JavaScript and TypeScript, below),
  chi's nested `Route(func…)` blocks and
  Laravel middleware set in a controller constructor are not seen. The usual effect is a missing-evidence
  amber, cleared by a bound test or an assumption. Routes registered dynamically can be missed entirely,
  and so can a chi route registered through a chained `With(…).Get(…)`.
- **Comments are not code.** `//` and `/* */` comments are removed before the pattern-based extractors
  run, so a route or a guard that has been commented out is not counted.
- **Express registrations that cannot be modelled are coverage gaps, not silence.** A route whose path is
  built at run time (`` router.get(`/${page}`, …) ``), or routes registered on a receiver that is not a
  recognised router, mark the file as not analysed. `app` and `router` are accepted by name, so a routes
  module that is handed its router as an argument is read. Resources generated at run time by a library
  (for example `finale-rest` or an admin framework) are still not seen at all.
- **A guard registered on a route that is served elsewhere is tracked.** `app.put('/api/items/:id', isAuthorized())`
  names no handler: it guards a route that something else serves, often one generated at run time. When
  every argument is one of the model's control markers and a change removes the line, the result is amber
  ("Control removed from PUT /api/items/{id}"), not a route removal.
- **A path guard is tracked on its own.** `app.use('/api/items', isAuthorized())` applies to every request
  under the path, including routes registered in another file or generated at run time. When a change
  removes a guard that is one of the model's control markers, the result is amber ("Control removed from
  /api/items") unless the guard still applies through the same or a parent path, a route under the path
  was removed with it, or a route under the path is already held by the same decision. Both rules need
  the control markers to be named in the model; with none, a guard cannot be told from other middleware.
- **A mount that serves content is listed as an endpoint.** `app.use('/ftp', serveIndex(…))` is reported
  as `ANY /ftp`, with the guards registered before it. A static mount with no path prefix is not listed.
  An OpenAPI document that lists them narrows that, as far as the document is complete.
  The [go-chi fixture](../examples/go-chi/README.md) records the expected and the extracted routes for a
  chi router split across files.
- **Laravel's `/api` prefix is not applied.** Laravel serves `routes/api.php` under `/api`, but the routes
  are extracted as written in the file, so `/api/exports/{export}` is `GET /exports/{export}` to tsumikai.
  Write model routes and test bindings without the prefix. The
  [laravel-api fixture](../examples/laravel-api/README.md) records this, along with what is and is not
  seen of route, group and controller middleware.
- **Express route objects kept in a variable.** `router.route('/notes').get(…).post(…)` is read, one
  route per verb. When the route object is stored and its verbs are added elsewhere
  (`const r = router.route('/notes'); r.get(…)`), or its path is built at run time, the routes are not
  extracted and the file is reported as a coverage gap.
- **JavaScript and TypeScript handler following** is by name, not by parsing. An imported function is
  looked up by its name in the file the import points to, so two functions with the same name in one
  file are not told apart. Only relative imports are followed: packages, path aliases from
  `tsconfig.json`, re-exports through an index file and handlers stored under another name
  (`const h = handlers.show`) are not. A change to comments or indentation is not a change.
- **Python call following** resolves the repository's own functions by import. It does not follow method
  calls on objects.
- **No data-flow graph.** tsumikai models routes, cloud resources, workflows and declared invariants. It
  does not derive queues, workers or trust boundaries from code. An invariant covers a cross-component
  flow only as far as its `applies_to` list and its end-to-end test go.
- **Each built-in route, cloud and workflow rule maps to one control.** Alternatives there are expressed
  by listing several markers under one convention, or by a passing bound test. Composition
  (`all_of` / `any_of`) and repository-defined controls apply to [invariants](model.md#combining-controls),
  where evidence is a bound test. There are no conditional requirements and no OWASP ASVS mappings.

**Not extracted**

- Django and the other frameworks in the table above. Files that use them are flagged as coverage gaps.
- Rails, Rust, Elixir, Scala and other languages. Their source files are coverage gaps.
- CloudFormation, Pulumi, Kubernetes manifests, Helm, Dockerfiles, and pipeline definitions other than
  GitHub Actions. tsumikai *runs* in any pipeline; it *analyses* only GitHub Actions workflow files.

**Evidence and approvals**

- **Evidence identity stops at the revision unless a manifest is supplied.** A JUnit or SARIF file can
  name its commit. With an [evidence manifest](provenance.md) on GitHub Actions, the repository,
  workflow, job and run that produced it are checked too. On other CI systems, and locally, a manifest
  is reported as `unverified`.
- **Approvals are attested, not verified.** `--reviewed-by` and `--inputs-approved-by` record what the
  pipeline says. tsumikai does not call the Git host.
- **Assertion checks are shallow and pytest-only.** A test with no assertion earns no credit, but a test
  that asserts the wrong thing still passes.
- **Retries** count as failures only when the runner records them in the XML.
- **Go tests in a module's root package** have no directory to match on; bind them with `junit=`
  ([worked example](../examples/go-root-package), [guide](go-root-package.md)).
- **Deployment identity**, that the artefact deployed is the one reviewed, is not checked.

**Operation**

- **Only tracked files are evaluated** when the head is a working tree. Uncommitted edits to tracked
  files and staged new files are included; untracked files are not. Every output format says how many
  untracked files tsumikai would otherwise read were skipped, and `tsumikai doctor` lists them. Stage
  them with `git add` to include them. [Details](getting-started.md#which-files-a-local-assessment-reads).
- **No monorepo mode.** One `.tsumikai/` describes one service.
- **No ticketing integration.** The JSON output carries stable threat IDs for you to build one.

**Not yet exercised**

- The optional AI pass has been tested against a stand-in client, not the live API.
- The GitHub Action's script has been run against a local git history, not on GitHub.
- Accuracy has not been measured on a labelled set of real changes. The test suite shows the gate does
  what it specifies, not how often its rules are right on real code.
