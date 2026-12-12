# Laravel API: middleware outside the route declaration

A small, synthetic Laravel example showing how authentication and authorisation applied through
route groups and controller configuration appear (or do not appear) to a static control assessment.
It is a documentation fixture, not a runnable service: there are no credentials, no network calls
and no private infrastructure.

## Versions and mechanisms

| Item | Version / mechanism |
|---|---|
| PHP | `^8.2` (declared in [`composer.json`](composer.json)) |
| Laravel | `^11.0` (`laravel/framework`) |
| Sanctum | `^4.0` (`laravel/sanctum`, `auth:sanctum` guard) |
| PHPUnit | `^10.5` (via `php artisan test`) |
| tsumikai used for the results below | `0.1.0`, Python 3.10.12 |

The usual Laravel 11 skeleton files (`bootstrap/`, service providers, `App\Models\User`, migrations,
factories and the default `Tests\TestCase` parent) are assumed and are not reproduced here; this
fixture contains only the files that carry middleware or evidence.

Four registration mechanisms are used:

1. **Route-level** — `->middleware('auth:sanctum')` on one route declaration in `routes/api.php`.
2. **Group-level** — `Route::prefix('admin')->middleware(['auth:sanctum'])->group(...)`.
3. **Controller-level** — `$this->middleware('auth:sanctum')->except('publicSummary')` in
   `ExportController::__construct()`. The controller extends `Illuminate\Routing\Controller`
   directly, because the Laravel 11 skeleton's own base controller is empty and has no
   `middleware()` method.
4. **Authorisation at runtime** — `->middleware('can:delete,export')` on the privileged route plus
   `Gate::authorize('delete', $export)` in the controller action; the policy that decides `delete`
   is not part of this fixture.

## Route paths and the `/api` prefix

Laravel 11 serves the routes in `routes/api.php` under `/api`, so the application answers at
`/api/health`, `/api/exports/mine` and so on, and the Feature tests request those paths.

tsumikai reads `routes/api.php` on its own and does not apply that prefix. It extracts
`GET /health`, `GET /exports/mine` and so on. Everything that must match an extracted route is
therefore written **without** `/api`: the routes in `.tsumikai/model.yaml`, the
`tsumikai: verifies …` binding comments, and the tables below. A binding or a public-route approval
written with `/api` matches nothing: `tsumikai validate` warns that the binding names an element
that was not extracted, and the approval is silently unused.

## Fixture layout

    examples/laravel-api/
      .tsumikai/model.yaml                       owners, assets, public-route approvals, conventions
      .tsumikai/policy.yaml                      gate policy (CTL-AUTHZ mandatory)
      app/Http/Controllers/ExportController.php  controller middleware, exclusions, Gate check
      composer.json                              public package versions only
      routes/api.php                             six operations, route and group middleware
      tests/Feature/ExportTest.php               Feature tests with tsumikai bindings
      tests/TestCase.php                         Laravel test base class
      README.md                                  this file

## Operation and control reference

`Status` is the current tsumikai assessment (`coverage` vocabulary): `implemented` means the control
marker was seen in the route file; `not_evidenced` means no marker was found; `unverified` means a
marker was found but a passing bound test is still required; `n/a` means the control does not apply.
`Source` is where a human reader must look to confirm the control actually holds. Operations are named
as tsumikai extracts them, without the `/api` prefix.

| Operation | Control | Source of the control | Status today | Needs runtime verification? |
|---|---|---|---|---|
| `GET /health` | CTL-AUTHN | None — public liveness route, approved in `model.yaml` | `n/a` (approved public) | No data; rate limit is an advisory note |
| `GET /exports/public-summary` | CTL-AUTHN | None — `publicSummary` is excluded from controller middleware | `n/a` (approved public) | No; aggregate count only. The exclusion is **not** understood by tsumikai |
| `GET /exports/mine` | CTL-AUTHN | Controller constructor only (`$this->middleware(...)`); no route or group middleware | `not_evidenced` / `review` | Yes — the registration is outside the route file and is invisible to extraction |
| `GET /exports/{export}` | CTL-AUTHN | **Explicit on the route**: `->middleware('auth:sanctum')` | `implemented` / `mitigated` | No for presence of auth |
| `GET /exports/{export}` | CTL-TENANT-ISOLATION | `scopeToTenant()` in the controller | `not_evidenced` / `review` | Yes — a passing cross-tenant test is required |
| `GET /admin/exports` | CTL-AUTHN | **Inherited from the group**: `Route::prefix('admin')->middleware(...)` | `implemented` / `mitigated` | No for presence of auth |
| `GET /admin/exports` | CTL-AUTHZ | Expected because the route is in the privileged group | `not_evidenced` / `review` | Yes — no policy marker on the route |
| `GET /admin/exports` | CTL-TENANT-ISOLATION | `scopeToTenant()` in the controller | `not_evidenced` / `review` | Yes |
| `DELETE /admin/exports/{export}` | CTL-AUTHN | Inherited from the group | `implemented` / `mitigated` | No for presence of auth |
| `DELETE /admin/exports/{export}` | CTL-AUTHZ | **Explicit on the route** (`can:delete,export`) and `Gate::authorize` in the controller | `unverified` / `review` | **Yes** — a marker does not show the Gate policy denies a normal user; a bound Feature test must prove it |
| `DELETE /admin/exports/{export}` | CTL-TENANT-ISOLATION | `scopeToTenant()` in the controller | `not_evidenced` / `review` | Yes |

Summary of the distinction the fixture exists to demonstrate:

- Explicit route middleware (`auth:sanctum`, `can:delete,export`) is extracted and credited.
- Group middleware is extracted and credited on the routes inside the group.
- Controller middleware (`$this->middleware(...)`) is **not** extracted; `GET /exports/mine` looks
  unauthenticated to tsumikai even though Laravel enforces auth on it.
- The exclusion (`except('publicSummary')`) is **not** extracted; the model's public-route approval,
  not the code, is what makes the excluded operation acceptable in the report.
- Authorization decisions made by a Gate/policy and tenant scoping in a controller are runtime
  questions. They can only be closed with a passing bound test, never by the marker alone.

## Current tsumikai extraction results

tsumikai reads tracked/staged files only. The files in this fixture were staged with
`git add examples/laravel-api` (not committed) before these commands were run.

```
$ tsumikai validate --repo examples/laravel-api
0 error(s), 0 warning(s). Inputs are usable.   [exit 0]

$ tsumikai coverage --repo examples/laravel-api --full
laravel-api @ aafff6fe92365a08d4b8082fffc5b89ba6029d96+uncommitted (full review)

Files: 4 analysed, 1 no-impact, 0 ignored, 1 delegated, 2 gate-config, 0 gap(s)

Analysis coverage (whole repository)
  partial         laravel routes: 6 operation(s) resolved; one file at a time, so mounts and guards in other files are not seen
  excluded        scope.ignore: 0 file(s) under 1 owner-declared pattern(s)

Elements in scope: 6
  status: verified = passing bound test; implemented = seen in code or owner-confirmed; anything else is open
  route:GET /health  [in scope]  routes/api.php
      CTL-RATE-LIMIT           not_evidenced      advisory
      Spoofing                 not applicable     approved public route (@example/appsec: liveness probe, returns no data)
      Tampering                not applicable     GET carries no request body to validate
      Repudiation              not applicable     not privileged and does not change sensitive data
      Information disclosure   not applicable     no object reference and no tenant-scoped asset mapped
      Elevation of privilege   not applicable     not classified as a privileged operation
  route:GET /exports/public-summary  [in scope]  routes/api.php
      CTL-RATE-LIMIT           not_evidenced      advisory
      Spoofing                 not applicable     approved public route (@example/appsec: aggregate count only; deliberately excluded from controller auth)
      Tampering                not applicable     GET carries no request body to validate
      Repudiation              not applicable     not privileged and does not change sensitive data
      Information disclosure   not applicable     no object reference and no tenant-scoped asset mapped
      Elevation of privilege   not applicable     not classified as a privileged operation
  route:GET /exports/mine  [in scope]  routes/api.php
      CTL-AUTHN                not_evidenced      review
      Tampering                not applicable     GET carries no request body to validate
      Repudiation              not applicable     not privileged and does not change sensitive data
      Information disclosure   not applicable     no object reference and no tenant-scoped asset mapped
      Denial of service        not applicable     not public, not declared expensive, not an authentication endpoint
      Elevation of privilege   not applicable     not classified as a privileged operation
  route:GET /exports/{export}  [in scope]  routes/api.php
      CTL-AUTHN                implemented        mitigated
      CTL-TENANT-ISOLATION     not_evidenced      review
      Tampering                not applicable     GET carries no request body to validate
      Repudiation              not applicable     not privileged and does not change sensitive data
      Denial of service        not applicable     not public, not declared expensive, not an authentication endpoint
      Elevation of privilege   not applicable     not classified as a privileged operation
  route:GET /admin/exports  [in scope]  routes/api.php
      CTL-AUDIT                not_evidenced      advisory
      CTL-AUTHN                implemented        mitigated
      CTL-AUTHZ                not_evidenced      review
      CTL-TENANT-ISOLATION     not_evidenced      review
      Tampering                not applicable     GET carries no request body to validate
      Denial of service        not applicable     not public, not declared expensive, not an authentication endpoint
  route:DELETE /admin/exports/{export}  [in scope]  routes/api.php
      CTL-AUDIT                not_evidenced      advisory
      CTL-AUTHN                implemented        mitigated
      CTL-AUTHZ                unverified         review
      CTL-TENANT-ISOLATION     not_evidenced      review
      Tampering                not applicable     DELETE carries no request body to validate
      Denial of service        not applicable     not public, not declared expensive, not an authentication endpoint

Bound tests: 6
  not-run           CTL-AUTHN on route:GET /exports/mine  <- test_mine_rejects_anonymous_callers (tests/Feature/ExportTest.php:28)
  not-run           CTL-AUTHN on route:GET /exports/{export}  <- test_show_rejects_anonymous_callers (tests/Feature/ExportTest.php:41)
  not-run           CTL-AUTHN on route:GET /admin/exports  <- test_group_route_rejects_anonymous_callers (tests/Feature/ExportTest.php:47)
  not-run           CTL-AUTHN on route:DELETE /admin/exports/{export}  <- test_destroy_rejects_anonymous_callers (tests/Feature/ExportTest.php:53)
  not-run           CTL-AUTHZ on route:DELETE /admin/exports/{export}  <- test_destroy_denies_an_authenticated_user_without_permission (tests/Feature/ExportTest.php:59)
  not-run           CTL-TENANT-ISOLATION on route:GET /exports/{export}  <- test_show_denies_another_tenants_export (tests/Feature/ExportTest.php:70)

Not analysed at all: anything without an extractor (see the README's support table). Rules that did not fire are not proof of absence.
                                                                                        [exit 0]
```

`tsumikai check --repo examples/laravel-api --full --format json` completed with verdict `amber`
(exit 2): 13 threats, of which 3 have status `implemented`/`mitigated` (the route-level and
group-level `auth` markers), 1 is `unverified` (`can:delete,export`, mandatory CTL-AUTHZ), 5 are
`not_evidenced` under review, and 4 are `not_evidenced` advisory notes (two rate-limit, two audit).
The amber verdict is the expected result here: controller-applied controls and runtime authorisation cannot be proved
statically, and no JUnit evidence was supplied with this fixture.

## Application tests and evidence

`tests/Feature/ExportTest.php` contains the Feature tests that would close the runtime questions:

- anonymous calls to the controller-only, route-level and group-level protected routes, including
  the privileged DELETE, get 401;
- the excluded summary and the health probe work without a credential;
- an authenticated user without the `delete` permission gets 403 and the export is unchanged;
- a user cannot read another tenant's export.

Each test that proves a control carries a `tsumikai: verifies …` binding comment above the method, so
with a JUnit file from a real run the bound controls can move from `not-run` to `verified`. In a
complete Laravel 11 application containing these files:

```bash
composer install
php artisan test --log-junit junit.xml
tsumikai check --full --junit junit.xml
```

The verdict would still be amber after that: nothing here tests tenant isolation on the two admin
routes or authorisation on `GET /admin/exports`.

The versions in `composer.json` are constraints, not vendored packages. PHP and Composer are not
installed in the checkout used to prepare this fixture, so the Laravel tests could not be executed
here (`php: command not found`, `composer: command not found`); consequently no JUnit file is
included and every binding above is reported as `not-run`. This is recorded rather than hidden:
the fixture deliberately shows the missing-evidence state that a reviewer must close with a
real test run or an owner-approved assumption.

There are no API keys, tokens, real tenant identifiers or internal hostnames in the fixture; all
tenants and exports are synthetic.
