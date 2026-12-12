# Supported stacks and limits

What tsumikai reads, how deeply, and what it does not do. A file it cannot read is reported as a coverage
gap, never passed silently.

[← Documentation index](README.md)

## Application code

| Stack | Method | What is read |
|---|---|---|
| **Python**: FastAPI, Flask | Syntax tree | Routes, decorators, dependencies. Router prefixes and dependencies applied in other files (`include_router`, `register_blueprint`), including a router mounted more than once. Each handler is followed three calls deep into the repository's own functions, so a control applied by a helper is seen, and a change to a helper marks every route that reaches it as changed. |
| **JavaScript / TypeScript**: Express, Fastify, Koa-style routers, Next.js route files, NestJS | Patterns | Routes, middleware in registration order, router mounts and guards, calls in the handler body. Same file only. |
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
| Python | Django, Django REST Framework, aiohttp, Tornado, Sanic, Falcon, Bottle, Pyramid, Litestar, Starlette routing, gRPC, GraphQL (graphene, strawberry, ariadne) |
| JavaScript / TypeScript | hapi, restify, Hono, Elysia, tRPC, GraphQL servers, gRPC |
| Go | gRPC, GraphQL (gqlgen, graphql-go), Beego, go-restful |
| Java / Kotlin | JAX-RS, Micronaut, Vert.x, Spring WebFlux router functions, gRPC, Ktor |
| C# | gRPC, GraphQL (Hot Chocolate, GraphQL.NET) |
| PHP | Symfony routing, Slim |

Detection is by import. In a Django service that means most changed Python files are gaps, including
models and migrations. Scope out what the owners agree carries no endpoints, for example
`scope.ignore: ["**/migrations/**"]`. A framework not on this list, in a language tsumikai reads, still
yields no routes and no gap: check `tsumikai coverage` when onboarding.

### OpenAPI is reconciled, not trusted

A contract can be incomplete or out of date, so tsumikai compares it with the routes it finds in code.

| In code | In the contract | Result |
|---|---|---|
| Yes | Yes | Correlated. Assessed from code. |
| Yes | No | Assessed from code. Reported as undocumented; a note is added when the change introduces it. |
| No | Yes | *Declared-only*: every control needs a passing bound test or an owner assumption. |

An operation missing from both is not seen. An OpenAPI document narrows the gap for an unsupported
framework; it does not close it.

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
  protected in another file, a handler defined in another file, chi's nested `Route(func…)` blocks and
  Laravel middleware set in a controller constructor are not seen. The usual effect is a missing-evidence
  amber, cleared by a bound test or an assumption. Routes registered dynamically can be missed entirely,
  and so can a chi route registered through a chained `With(…).Get(…)`.
  An OpenAPI document that lists them narrows that, as far as the document is complete.
  The [go-chi fixture](../examples/go-chi/README.md) records the expected and the extracted routes for a
  chi router split across files.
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

- **Evidence identity is the revision only.** A JUnit or SARIF file can name its commit. tsumikai cannot
  verify which repository, workflow or job produced it.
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
