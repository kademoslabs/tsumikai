# Go root-package tests: bind them with `junit=`

**For:** Go developers whose test lives in a module's root package. **Covers:** why the default
name-and-directory match cannot resolve such a test, how to name the JUnit testcase explicitly, and
how to read the report when the identity does not match.

[← Documentation index](README.md)

A runnable example is in [`examples/go-root-package`](../examples/go-root-package).

## Why the root package is ambiguous

tsumikai normally finds the JUnit result for a binding by two things: the test's name and where the
test lives. For a Go test with no `file` attribute in the XML, "where it lives" comes from the
testcase `classname`, which is the package's import path. A subpackage supplies a useful last
segment:

| Test file | Typical `classname` | Last segment |
|---|---|---|
| `internal/api/exports_test.go` | `example.com/svc/internal/api` | `api` — matches the directory `internal/api` |
| `main_test.go` (module root) | `example.com/svc` | `svc` — no directory segment to compare |

The root-package classname is just the module path. There is no `api` or `exports` segment for
tsumikai to compare with the test file, so the default location check fails and the result is
`not-run` even when the testcase is present and passing. Name the exact testcase instead.

## The example

```text
examples/go-root-package/
├── .tsumikai/
│   ├── model.yaml
│   └── policy.yaml
├── evidence/
│   ├── junit.xml               # the matched result (green)
│   └── unmatched-junit.xml     # same name, different identity (amber)
├── go.mod                      # module example.com/exportsvc
├── main.go                     # registers GET /api/exports/:id
└── main_test.go                # root-package test with an explicit junit= binding
```

`main.go` registers a tenant-scoped route. The router is a small stand-in so the example needs no
third-party Go modules:

```go
package main

type router struct{}

func (r *router) Group(prefix string, middleware ...any) *router { return &router{} }
func (r *router) GET(path string, handlers ...any)               {}

func AuthRequired() any { return nil }
func TenantScope() any  { return nil }
func getExport() any    { return nil }

func main() {
	r := &router{}
	api := r.Group("/api", AuthRequired())
	api.GET("/exports/:id", TenantScope(), getExport())
}
```

The test is in the same (root) package. The comment directly above it carries the binding:

```go
// tsumikai: verifies CTL-TENANT-ISOLATION on GET /api/exports/{id} junit=example.com/exportsvc::TestExportDeniesOtherTenant
func TestExportDeniesOtherTenant(t *testing.T) {
	if canRead("tenant-a", export{tenant: "tenant-b"}) {
		t.Fatal("tenant-a could read an export owned by tenant-b")
	}
}
```

## The explicit `junit=` binding

```text
// tsumikai: verifies <CONTROL-ID> on <METHOD /path> junit=<CLASSNAME>::<NAME>
```

| Part | Value in the example | Where it comes from |
|---|---|---|
| `CONTROL-ID` | `CTL-TENANT-ISOLATION` | A control in the [catalogue](controls.md#the-catalogue). |
| `METHOD /path` | `GET /api/exports/{id}` | Must match the route tsumikai extracts. Go's `:id` is normalised to `{id}`. |
| `CLASSNAME` | `example.com/exportsvc` | The module path in `go.mod`. For a root-package test this is the whole classname. |
| `NAME` | `TestExportDeniesOtherTenant` | The test function name as reported in the XML. |

The pytest form takes the same value as a string:
`@pytest.mark.tsumikai(control="CTL-TENANT-ISOLATION", route="GET /api/exports/{id}", junit="example.com/exportsvc::TestExportDeniesOtherTenant")`.

With `junit=` present, the only match is the testcase whose `classname` **and** `name` are exactly
those strings. Nothing else can satisfy the binding. Find the actual strings by generating the XML;
do not guess them.

## Generate the JUnit XML

```bash
cd examples/go-root-package
go install github.com/jstemmer/go-junit-report/v2@latest
go test -v ./... | go-junit-report > evidence/junit.xml
```

A root-package test is reported with the module path as its classname (suite attributes omitted here
for brevity):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="example.com/exportsvc" tests="1" failures="0" errors="0" skipped="0" time="0.01">
    <testcase classname="example.com/exportsvc" name="TestExportDeniesOtherTenant" time="0.00"/>
  </testsuite>
</testsuites>
```

`evidence/junit.xml` in the example is that file. If your runner appends a suffix to the name (for
example `TestExportDeniesOtherTenant/tenant_b` for a subtest), copy the name exactly as reported
into the binding; do not use the bare function name.

To bind the results to a revision, add a suite property
`<property name="tsumikai.revision" value="<commit sha>"/>` — see
[Bind JUnit to the revision](ci.md#bind-junit-to-the-revision). The example's policy leaves
`evidence.require_revision: false`, so the sample file is accepted without it.

## How tsumikai associates the test with the control

1. `main.go` is read as a Go route. `GET /api/exports/:id` becomes `GET /api/exports/{id}`; the group
   supplies `AuthRequired` and the registration supplies `TenantScope`.
2. `main_test.go` is recognised as a test file. The comment above `TestExportDeniesOtherTenant` yields
   a binding to `CTL-TENANT-ISOLATION` on `route:GET /api/exports/{id}` with the explicit
   `junit=example.com/exportsvc::TestExportDeniesOtherTenant`.
3. The model marks the service multi-tenant and the `exports` asset tenant-scoped over
   `/api/exports*`, so rule `TM-I-TENANT` raises a critical cross-tenant access finding. The control
   is in `mandatory_controls`, so a marker in code alone is not enough: it needs a passing bound test
   on this revision ([three rules](evidence.md#how-a-control-earns-credit)).
4. The JUnit testcase whose `classname::name` equals the explicit ID has no `<failure>`, `<error>` or
   `<skipped/>`, so its outcome is `passed`. The binding is attached to the route and the control;
   the threat becomes `verified` and the gate is green.
5. If no testcase has that ID, the outcome is `not-run`. The control is unverified, the finding stays
   unresolved, and the gate is amber (or red if the matched testcase failed).

## Run it from a clean checkout

From the repository root, install tsumikai from the checkout and run the check:

```bash
python -m pip install -e .
tsumikai check --repo examples/go-root-package --full \
  --junit examples/go-root-package/evidence/junit.xml
```

The matched, passing result (the label after `@` is your checkout revision, or its path outside git):

```text
🟢 GREEN — pass  (go-root-package @ <revision>)
  threats: 0 blocking, 0 need review, 0 advisory, 0 accepted, 0 baseline debt, 2 mitigated; 0 coverage gap(s)
```

Now use the same test name under a different package identity:

```bash
tsumikai check --repo examples/go-root-package --full \
  --junit examples/go-root-package/evidence/unmatched-junit.xml
```

The unmatched identity earns no evidence:

```text
🟡 AMBER — review required  (go-root-package @ <revision>)
  🟡 Cross-tenant access via GET /api/exports/{id} [critical, new]
       why:    mandatory control lacks passing evidence for this revision
       clears: A test bound with the comment `tsumikai: verifies CTL-TENANT-ISOLATION on GET /api/exports/{id}` directly above it passes in the JUnit evidence for this revision.
  threats: 0 blocking, 1 need review, 0 advisory, 0 accepted, 0 baseline debt, 1 mitigated; 0 coverage gap(s)
```

The full reason, with the exact ID that was expected, is in the notes of the Markdown report
(`--report report.md`) and the JSON report (`--json report.json`):

```text
main_test.go:9 `TestExportDeniesOtherTenant` is bound to CTL-TENANT-ISOLATION but no JUnit result
matched it. Expected example.com/exportsvc::TestExportDeniesOtherTenant.
```

`tsumikai explain TSM-…` names the test and its outcome, but not the expected ID:

```text
[test-not-run] TestExportDeniesOtherTenant is bound to this control but has no matching JUnit result for this revision  (main_test.go:9)
```

Both commands are checked automatically by `tests/test_gate.py`.

## Troubleshooting unmatched test identities

| What you see | Cause | Fix |
|---|---|---|
| `no JUnit result matched it. Expected …` | The `classname::name` in the XML differs from `junit=`. | Copy both strings from the XML into the binding exactly. For a root package the classname is the module path, with no directory suffix. |
| Same message after removing `junit=` | Default matching has no directory segment to compare for a root-package test. | Put `junit=` back; this is the case the binding exists for. |
| `no credit until the binding names one with junit=CLASSNAME::NAME` (`ambiguous`) | Several testcases with the name matched in different packages. | Add the explicit `junit=` ID to select one. |
| `not-run` but the ID looks right | The XML was written before the test, or the result came from another revision and was ignored as stale. | Regenerate the XML after the test run; check the `tsumikai.revision` property against the revision under review. |
| `errored` or `skipped` | A fixture broke, or the test was skipped. | No credit. Fix the run; a skipped test never proves a control. |
| `failed` | A matching testcase contains `<failure>`. | Red. Fix the control or the test; a passing retry does not erase the failure. |
| `binds a test to … which is not an element tsumikai extracted` | The route in the comment does not match the extracted route. | Write the route as the report lists it. Parameters use braces: a route registered as `/exports/:id` is bound as `/exports/{id}`. A binding written with `:id` earns no credit. |
| Files are not evaluated at all | The example was copied as untracked files into a git working tree. | Stage them with `git add` so they are read, or run the check outside a git repository. |

**Next:** [Evidence rules](evidence.md) · [Control cookbook](controls.md)
