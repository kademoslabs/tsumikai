# Changelog

Notable changes to tsumikai, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html); while the version is below 1.0, a minor
release may change a decision or an output format, and the entry will say so.

## [0.6.0] - 2026-12-23

Threat scenarios record who proposed them, and policy can require that they come from an approved,
independent job. `tsumikai hypothesize` is now an agent that reads the repository. A scenario a
reviewer accepts can be promoted into the model. Decisions change only for a policy that sets
`evidence.hypotheses.required`, or a model that lists `threats`.

### Added

- **Accepted threats.** The model has a `threats:` section for scenarios a reviewer agreed are real.
  Each names an element, a control and who accepted it. It is raised on every run (`TM-ACCEPTED`),
  cleared by a passing test bound to the control on the threat itself (`element="threat:THR-001"`),
  and turns the result red when that test fails. Without a test it holds a change that touches its
  element, and is otherwise listed as existing debt.
- **`tsumikai promote`** writes a scenario from a hypotheses file into `threats:`. It needs
  `--control` and `--accepted-by`, edits only `.tsumikai/model.yaml` in the working tree, and keeps
  the rest of the file as it was. The entry takes effect once the model change is merged.
- A hypothesis with the same element and title as an accepted threat is not raised again. The agent
  is told which threats are already accepted.
- The JSON decision has `accepted_threats`, and `impact.accepted_threats_affected`.
- **A benchmark for the agent** (`benchmark/agent_bench.py`): 12 flawed changes the rules cannot
  see and 6 harmless ones, on a small service written for the purpose, scored from the agent's
  output. First run: 10 of 12 flawed changes found, and a false alarm on 5 of 6 harmless ones,
  each about a real weakness that was already in the code. Showing the agent the change and
  marking scenarios as new or already there was added in answer; the test has not been re-run
  since, so treat the agent as advisory.
- The agent's trace counts input tokens served from the API's cache.

- **`tsumikai hypothesize` is an agent.** It is shown what the change did, then lists, reads and
  searches files in the revision under review to follow the code, and can compare with the code
  before the change. It has no tool that writes, runs a command or reaches the network.
- **Any model provider.** `--provider openai` and `--provider gemini` (with `--model`), or any
  service or local server with an OpenAI-style API through `--base-url`. Anthropic stays the default.
  The other providers need no extra package. They are tested against a stand-in server, not the real
  services.
- **New or already there.** The agent says whether each scenario was introduced by the change. One
  marked as introduced must cite changed code. One the code already allowed is listed as an existing
  problem and does not hold the change. In a hypotheses file this is `"introduced": true|false`.
- Each scenario from the agent names a `file` and `line`. A scenario citing a line the agent did not
  read is rejected.
- Files that commonly hold credentials (`.env`, `*.pem`, `*.tfstate` and similar) are never shown to
  the agent. `--exclude GLOB` withholds more.
- `--trace FILE` records what the agent did: tool calls, files read, scenarios recorded and rejected,
  and token use. It holds no file contents.
- `--max-steps`, `--effort` and `--verbose` for `hypothesize`.

- **A hypotheses file can be listed in an evidence manifest** (`tsumikai evidence manifest
  --hypotheses FILE`), so the report shows which workflow and job produced it. It is checked against
  its own list of approved producers, `evidence.hypotheses.producers`. A job approved to produce test
  results is not thereby approved to propose scenarios.
- **`evidence.hypotheses.required`.** When `true`, a change that touches the model is held for review
  unless a hypotheses file from an approved job is supplied and its origin is verified. A designated
  reviewer (`--reviewed-by`) can stand in for it. The rule shows as `HYP-REQUIRED`.
- Each scenario can carry `proposed_by`. It is shown with the scenario and marked as a claim, because
  nothing checks it. `tsumikai hypothesize` fills it in.
- The JSON decision has a `hypotheses` object: `required`, `file`, `provenance`, `proposed_by` and
  `satisfied`.
- The GitHub Action has a `hypotheses` input.

### Changed

- `tsumikai hypothesize` sends the source its agent reads to the provider you choose, where it used
  to send only excerpts around the changed lines to the Claude API. It makes several requests per
  run, not one.
- A failed `hypothesize` run (no SDK, no credentials, API error, declined request) exits with `3` and writes no file.
  It used to exit with `1`.

### Unchanged

- A scenario can still only ask for review. It never turns a result red and never counts as evidence.
- Scenarios are used whatever the origin of their file. An unverified file cannot hide a scenario.

## [0.5.1] - 2026-12-21

Inline checks in Python handlers can be declared, and a route listed as public without an approver is
now reported. Decisions change only for a model that declares `checks`.

### Added

- **Inline checks.** Some code checks the login with a line at the top of each handler, such as
  `if 'username' not in g.session: return redirect('/login')`, with no named function to recognise.
  List the condition under `conventions.<name>.checks` and it counts like a marker. Removing the
  check is then reported as a control that was lost, and an edit that keeps it is let through. Python
  handlers only. The check must open the handler and its branch must always leave the function. See
  [Inline checks](docs/model.md#inline-checks).

### Fixed

- A `routes.public` entry written as a plain string, such as `public: ["/health"]`, has never counted
  as approved, and nothing said so. `tsumikai validate` and `tsumikai check` now warn about every
  public entry without `approved_by`, and show the form to write.
- When such a route is held, the report says the route is listed as public without an approver, and
  that adding `approved_by` and `reason` clears it. Before, it only asked for a login check.

## [0.5.0] - 2026-12-21

API inventory reconciliation, and Django routes read as an inventory. Some decisions and one report
title change: see **Changed** and **Fixed**. (0.4.1 was not released; its changes are part of this
version.)

### Added

- **API inventory reconciliation.** Each OpenAPI document is compared with the operations found in
  source code. Every operation gets one state: `matched`, `source_only`, `specification_only`,
  `ambiguous`, `conflicting` or `unresolved`. Parameter names are not part of an operation's identity,
  HTTP methods are never crossed, and a document only describes the source under its own directory. See
  [OpenAPI is reconciled, not trusted](docs/supported-stacks.md#openapi-is-reconciled-not-trusted).
- The reconciliation is in the pull-request report ("API inventory"), in `tsumikai coverage`, on the
  console, and in the JSON decision under `contract`: `summary`, `operations[]` and `documents[]`. The
  earlier `correlated`, `undocumented` and `unimplemented` lists remain.
- **Django routes are read as an inventory.** `path()`, `re_path()`, `url()`, nested `include()`,
  function and class-based views, and Django REST Framework routers, viewsets and `@action` routes are
  read for their paths and HTTP methods. Views, permissions and middleware are still not analysed. See
  [Django URL configurations](docs/supported-stacks.md#django-url-configurations).
- Django Ninja is detected and named. A file that uses it is a coverage gap.
- An empty OpenAPI document, and a path item kept in another file, are reported.

### Changed

- A changed Django URL configuration is reported as "Unsupported framework coverage", with the file,
  the framework, the constructs found and what clears it. Detection reads the syntax tree and imports,
  never the file name.
- **An OpenAPI document can now clear a Django URL configuration gap,** when every route in the file is
  read exactly and matched to a declared operation. Each such operation is declared-only: its controls
  still need a passing bound test or an owner assumption. If any route is missing from the document or
  cannot be read exactly, the gap stays and names it.
- **A route and a declared operation that differ only in parameter names are now one operation.**
  Before, `GET /exports/{export_id}` in code and `GET /exports/{id}` in the document were two elements,
  and the declared one needed its own evidence. Such a change could be amber and is now assessed once,
  from code.
- The title of a gap for any framework tsumikai does not extract is now
  "Unsupported framework coverage: <framework> in <file>" (was "Coverage gap: <file>"). Each such gap
  in the JSON decision has a `framework` field.
- A declared operation with no implementation is `unresolved`, not `specification_only`, where the
  repository uses a framework tsumikai does not extract.
- Routes from Django Ninja decorators are labelled `django-ninja` (they were labelled `flask`).

### Fixed

- A nested URL configuration that imports nothing from Django (for example `urlpatterns` built from
  another module) parsed cleanly and passed with no gap. It is now a gap when another URL
  configuration includes it or `ROOT_URLCONF` names it. Such a change was green and is now amber.
- When a URL configuration includes a module chosen at run time, files that assign `urlpatterns` are
  reported as possible URL configurations.
- Routers from `rest_framework_nested` and subclasses of Django REST Framework routers are recognised.

## [0.4.0] - 2026-12-21

Evidence provenance. No decision changes on upgrade: the default mode only reports. Reports and the
JSON decision gain a provenance section.

### Added

- **Evidence provenance.** tsumikai can now check where a JUnit or SARIF file came from: the
  repository, workflow, job and run that produced it, whether the file is the one that run uploaded,
  whether the run finished, and how old it is. Each file gets one state: `verified`, `unverified`,
  `revision_mismatch`, `repository_mismatch`, `producer_mismatch`, `integrity_failure`, `incomplete`,
  `expired`, `unsupported` or `ambiguous`. See [Evidence provenance](docs/provenance.md).
- A versioned evidence manifest (`schema_version: 1`), written in the producing job by
  `tsumikai evidence manifest` and passed to the gate with `--evidence-manifest` or the Action's
  `evidence-manifest` input.
- `tsumikai evidence verify` checks evidence against its manifest without running the gate.
- A GitHub Actions provider confirms a manifest against the run, its jobs and its artifact through the
  GitHub API. It needs `permissions: actions: read`. On other CI systems, and locally, a manifest is
  reported as `unverified`.
- Policy `evidence.provenance`: `mode` (`off`, `report`, `require`), `repository`, `producers` and
  `max_age_hours`. With `require`, only verified evidence is used: anything else gives no credit, so a
  mandatory control stays amber. Rejected evidence never turns the gate red, and a provider that cannot
  be reached is exit 3.
- `tsumikai doctor` shows the provenance mode.

### Changed

- The JSON decision has a new `provenance` object and `evidence_inputs.manifests`. `schema_version`
  stays `2`; nothing was removed.

## [0.3.1] - 2026-12-19

This fix can turn a change that passed under 0.3.0 amber, for Express applications that declare
routes with `router.route(…)`.

### Fixed

- Routes declared as a chain, `router.route('/notes').get(guard, list).post(guard, create)`, were not
  read, and the file was not reported as unread, so a change to them passed unseen. Each verb in the
  chain is now a route with its own guards. Found by the
  [held-out benchmark](benchmark/README.md#the-held-out-test).
- A route object kept in a variable with its verbs added elsewhere, or a `route()` path built at run
  time, is reported as a coverage gap instead of being skipped silently.

## [0.3.0] - 2026-12-18

Handlers in other files, and proof of ownership. This release can turn a change that passed under
0.2.0 amber for Express-style JavaScript and TypeScript applications: an edit inside a handler in
another file now counts as a change to its route, so an existing gap on that route is looked at again.

### Added

- JavaScript and TypeScript handlers are followed into the file that defines them, three calls deep,
  through `import`, `require` and `new` instances. A control applied inside the handler is seen, a change
  to the handler marks its route as changed, and `tsumikai impact` lists the route as affected
  indirectly. See [Supported stacks and limits](docs/supported-stacks.md) for what is not followed.
- `CTL-OBJECT-OWNERSHIP` and the rule `TM-I-OWNER`: a route listed under the new `routes.owned` key in
  `model.yaml` needs a passing test showing that another user is refused. The rule applies to every
  stack and does not exist for a model that has no `routes.owned`.
- The `object_ownership` convention, for naming the ownership check in code.

### Changed

- `CTL-OBJECT-OWNERSHIP` is in the default `mandatory_controls`, so a marker in code is not enough: it
  needs a bound test. A `policy.yaml` that sets its own list is unaffected.
- A changed guard function in a JavaScript or TypeScript file is now reported as a shared control
  change for the routes that use it, as it already was for Python.
- Benchmark: all 12 flawed changes are stopped, up from 10. The
  [write-up](benchmark/README.md) explains why that number is not a prediction, and what the new rule
  costs.

## [0.2.0] - 2026-12-12

Components, data flows and trust boundaries. A model can now describe how data moves between the parts
of a system, so a change to a worker or a queue is traced to the routes and business rules that depend
on it. Nothing changes for a model that does not declare components: decisions and threat IDs are the
same as under 0.1.1.

### Added

- `components`, `flows` and `trust_boundaries` in `model.yaml`. Every relationship is declared by the
  service owner; tsumikai does not infer them from code. A flow marked `inferred` is always reported as
  provisional and never counts as evidence. See [Cross-component architecture](docs/architecture.md).
- Impact through the graph. A change to a file owned by a component names that component, the
  components upstream and downstream of it, the flows and trust boundaries involved, and any dependency
  cycle. Changed source files that belong to no component are listed.
- Invariants can name `flows` and `components` as well as `applies_to`. A change to either end of a
  named flow re-opens the invariant, even when no route was edited.
- Review items for changes to the declared architecture: an added, removed or changed flow or trust
  boundary, and a removed or changed component, turn the change amber. A flow whose endpoint component
  was removed counts as a removed flow, and deleting `model.yaml` counts as removing what it declared.
- STRIDE questions for each flow in scope, with a caller check for flows that cross a trust boundary.
- `tsumikai architecture`: the declared components, flows and trust boundaries, and what a change
  touches. `--format json` prints the same data.
- `architecture` in the JSON decision, and `impact.architecture` for a change review. The schema
  version stays at 2; no existing field changed.
- `tsumikai validate` checks the new keys: unknown fields, duplicate ids, references to undeclared
  components or flows, and an inferred flow marked confirmed.

### Changed

- `--reviewed-by` also clears architecture review items. It still never clears missing test evidence, a
  failed test or a prohibited configuration.
- `tsumikai init` writes the three new keys, empty, with commented examples.

Thanks to Flávio Martil for contributing this feature
([#22](https://github.com/kademoslabs/tsumikai/pull/22)).

## [0.1.1] - 2026-12-12

Both fixes can turn a change that passed under 0.1.0 amber. They apply to Express applications whose
model names its control markers under `conventions`.

### Fixed

- Removing a route registration that carried only a guard and no handler, such as
  `app.put('/api/items/:id', isAuthorized())`, was treated as a route removal and passed. It is now
  reported as "Control removed from PUT /api/items/{id}" and needs review.
- Removing a path guard, such as `app.use('/api/items', isAuthorized())`, passed when no route in the
  same file depended on it. It is now reported as "Control removed from /api/items" and needs review,
  unless the guard still applies through the same or a parent path.

### Changed

- `--reviewed-by` also clears a "Control removed" item. It still never clears missing test evidence, a
  failed test or a prohibited configuration.

## [0.1.0] - 2026-12-12

First release on PyPI.

### Added

- `tsumikai check`: threat-models a change, or the whole repository with `--full`, applies STRIDE and
  returns green, amber or red with exit codes 0, 2 and 1 (3 for a run error).
- `impact`, `explain`, `coverage`, `doctor`, `validate`, `controls`, `story`, `baseline`, `init` and the
  optional `hypothesize` commands.
- Route extraction for FastAPI and Flask (followed into the functions a handler calls), Express, NestJS,
  Next.js, Spring, ASP.NET, Go routers and Laravel, plus OpenAPI documents, Terraform and GitHub Actions
  workflows. See [Supported stacks and limits](docs/supported-stacks.md).
- Evidence from JUnit results bound to a control and a route, SARIF findings, Terraform plans, owner
  assumptions, dated exceptions and baseline debt.
- Coverage gaps: a changed file that cannot be analysed is amber, not a silent pass.
- A composite GitHub Action (`action.yml`) and ready-to-copy CircleCI and GitHub Actions configurations.

[0.6.0]: https://github.com/kademoslabs/tsumikai/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/kademoslabs/tsumikai/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/kademoslabs/tsumikai/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/kademoslabs/tsumikai/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/kademoslabs/tsumikai/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/kademoslabs/tsumikai/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/kademoslabs/tsumikai/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/kademoslabs/tsumikai/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/kademoslabs/tsumikai/releases/tag/v0.1.0
