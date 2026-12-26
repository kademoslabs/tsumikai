# Go chi multi-file routing fixture

This is a synthetic Go application for issue #4. It shows how a chi router is commonly split across
several files so that route prefixes and middleware are not all visible in one place. It is a coverage
fixture, not a complete service.

## Layout

| File | Purpose |
|---|---|
| `main.go` | Starts an HTTP server with the router from `routes`. |
| `routes/routes.go` | Registers the public health probe and creates the protected API group. |
| `routes/exports.go` | Mounts the nested export routes and route-specific middleware. |
| `middleware/auth.go` | Shared authentication and the route-specific export read scope. |
| `handlers/exports.go` | Export handlers using synthetic in-memory data. |
| `handlers/health.go` | Public health handler. |
| `routes/routes_test.go` | Checks the effective route inventory and middleware boundaries. |

The module declares Go 1.23, which chi v5.3.0 requires, and was verified with Go 1.27.5.

## Build and test

```sh
cd examples/go-chi
go test ./...
go run .
```

## Expected effective route inventory

`routes.NewRouter` registers `GET /health` directly, outside the protected group. The `r.Group` applies
`middleware.Authenticate` to everything inside it. Inside that group, `r.Route("/api", ...)` calls
`mountExportRoutes`, which adds another nested `r.Route("/exports", ...)`. The download route adds its
own middleware with `r.With(middleware.RequireExportRead)`.

| Operation | Authentication | Additional middleware | Registered in |
|---|---|---|---|
| `GET /health` | Public | None | `routes/routes.go` |
| `GET /api/exports` | Required | Shared `Authenticate` | `routes/exports.go` (nested under `/api`) |
| `GET /api/exports/{id}` | Required | Shared `Authenticate` | `routes/exports.go` (nested under `/api`) |
| `GET /api/exports/{id}/download` | Required | Shared `Authenticate` + route-specific `RequireExportRead` | `routes/exports.go` (nested under `/api`) |

`routes/routes_test.go` asserts these boundaries with `httptest`: the health route returns `200` without
credentials, the API routes return `401` without credentials, the download route returns `403` without
the read scope, and all protected routes return `200` with the expected synthetic credentials.

## Current extraction results

The current release does not perform cross-file Go analysis. Its lexical extractor reads one file at a
time and does not resolve chi `Group` or nested `Route` prefixes, or chained `With(...).Get(...)`
middleware. Running the bundled assessment:

```sh
tsumikai coverage --repo examples/go-chi --full
```

reports `partial` Go coverage and only these three operations:

| Observed operation | Extracted from |
|---|---|
| `GET /health` | `routes/routes.go` |
| `GET /` | `routes/exports.go` |
| `GET /{id}` | `routes/exports.go` |

The current result differs from the effective inventory in these ways:

- The `/api` and `/exports` prefixes from nested `r.Route` calls are lost, so the export routes appear as
  `/` and `/{id}` instead of `/api/exports` and `/api/exports/{id}`.
- `mountExportRoutes(r)` is not followed across files, so registration performed in `routes/exports.go` is
  not connected to the group in `routes/routes.go`.
- `r.With(middleware.RequireExportRead).Get(...)` is not recognised as a route registration, so
  `GET /api/exports/{id}/download` is missing entirely.
- The shared `r.Use(middleware.Authenticate)` and the route-specific middleware are not attached to the
  extracted operations. Their dependencies only name the handler symbols.

This is the current-release behaviour recorded by
`tests/test_gate.py::test_go_chi_example_records_current_cross_file_extraction_limits`. Future extractor
work can update that assertion and this table together. Implementing a cross-file Go analysis engine is
out of scope for this fixture.

All routes, users and exports in this example are synthetic.
