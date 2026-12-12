# Changelog

Notable changes to tsumikai, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html); while the version is below 1.0, a minor
release may change a decision or an output format, and the entry will say so.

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

[0.2.0]: https://github.com/kademoslabs/tsumikai/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/kademoslabs/tsumikai/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/kademoslabs/tsumikai/releases/tag/v0.1.0
