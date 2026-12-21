# Control cookbook

**For:** developers implementing a control. **You will:** follow one feature from threat to verified
control, and write a test the gate accepts.

[← Documentation index](README.md)

## The catalogue

`tsumikai controls` lists it. `tsumikai controls CTL-TENANT-ISOLATION` shows one control in full. A
repository can add its own controls and require several together, or one of several alternatives, on an
invariant: see [Combining controls](model.md#combining-controls).

| Control | What it requires | Weakness | STRIDE |
|---|---|---|---|
| `CTL-AUTHN` | Authenticate every non-public caller | CWE-306 | Spoofing |
| `CTL-AUTHZ` | Authorise privileged operations | CWE-862 | Elevation of privilege |
| `CTL-TENANT-ISOLATION` | Enforce tenant scope on every object lookup | CWE-639 | Information disclosure |
| `CTL-OBJECT-OWNERSHIP` | Check that the caller owns the record (only for routes the model lists under `routes.owned`) | CWE-639 | Information disclosure |
| `CTL-INPUT-VALIDATION` | Validate input against a schema at the boundary | CWE-20 | Tampering |
| `CTL-AUDIT` | Record security-relevant actions | CWE-778 | Repudiation |
| `CTL-RATE-LIMIT` | Bound resource consumption per caller | CWE-770 | Denial of service |
| `CTL-DATA-EXPOSURE` | Sensitive data stores are private unless exposure is approved | CWE-732 | Information disclosure |
| `CTL-NETWORK-EXPOSURE` | No administrative or data ports open to the internet | CWE-284 | Elevation of privilege |
| `CTL-LEAST-PRIVILEGE` | IAM grants name specific actions on specific resources | CWE-269 | Elevation of privilege |
| `CTL-CI-INTEGRITY` | The pipeline never runs untrusted input with privileges | CWE-829 | Tampering, Elevation of privilege |

Every finding carries the control's permanent fix, a temporary mitigation, acceptance criteria, a test
template, and the residual risk the control does not cover.

## Three levels of evidence

| Level | Evidence | Enough for |
|---|---|---|
| **Declared** | An owner-confirmed assumption in the model, within its review date. | Non-mandatory controls enforced outside the repository. |
| **Observed** | A marker the model lists under `conventions`, on the handler or in a function it reaches. Or an [inline check](model.md#inline-checks) the model lists, at the start of a Python handler. | Non-mandatory controls. |
| **Behaviourally verified** | A passing test bound to the control and the element, in this revision's JUnit results. | Everything. Required for the controls in policy `mandatory_controls` and for invariants. |

The mandatory list defaults to `CTL-TENANT-ISOLATION`, `CTL-AUTHZ` and `CTL-DATA-EXPOSURE`. A route
known only from an API contract needs a passing test or an owner assumption for every control.

## Worked example · tenant-scoped export download

**Business rule.** An active tenant member may download an export belonging to that tenant if their role
permits downloads. The example API returns `404` for an inaccessible export and streams authorised
content directly. Adapt the assertions to the documented behaviour of your own endpoint.

**Flow.** A member authenticates to the API. The API resolves membership and permission, looks up export
metadata within that tenant and requests the private object. A worker may have produced the export
earlier. Each hand-off should preserve the same tenant and export identity.

**What can go wrong?**

| Scenario | Category | Where tsumikai covers it |
|---|---|---|
| A lookup that ignores tenant membership discloses another tenant's data. | Information disclosure | The route rule `TM-I-TENANT`, raised for this route. |
| A worker using a different ownership check attaches the wrong file to a valid export. | Tampering | Not derived from code. Record an [invariant](model.md#invariants) that spans the API, the worker and storage. |
| A link issuer grants access after the caller lost permission. | Elevation of privilege | Not derived from code. Record an invariant, and test link scope and expiry. |

### Where to implement the fix

1. Resolve the active tenant from a verified identity and current membership. Check the caller's export
   permission for that tenant.
2. Constrain the lookup to both the authorised tenant and the requested export. Include any lifecycle
   constraints, such as completed status, in the service's normal data-access layer.
3. Use only the resulting authorised object reference for storage access. For asynchronous work, scope
   the worker operation and verify the association before publishing the result.
4. Deny access using the service's documented response. Log the decision, actor, resource reference and
   correlation ID under the project's data-handling policy.
5. If downloads use signed links, verify link scope and expiry in separate tests. Ensure denied responses
   never issue a usable link.

When another route in the repository already applies the control, the report points at it: follow that
pattern rather than the generic snippet.

**Temporary mitigation.** When the feature can be disabled, disable its public route and any alternative
link-issuance path until the control is fixed. Test that the disabled path is unreachable in the target
environment. Give the mitigation an owner and a removal date. Rate limiting can reduce volume while
access control still needs correction.

### Bind and run the test

Merge this entry into the existing pytest marker configuration. Preserve any markers already registered.

```ini
[pytest]
markers =
    tsumikai(control, route, element, junit): binds a test to a control on a route or other element
```

The example assumes a synchronous test client, valid headers for two members with identical roles, and
one completed export per tenant. The fixture values `export_a.content` and `export_b.content` are
distinct synthetic bytes. Adapt these fixtures before running.

```python
import pytest


@pytest.mark.tsumikai(
    control="CTL-TENANT-ISOLATION",
    route="GET /exports/{export_id}/download",
)
def test_download_respects_tenant(
    client, tenant_a_headers, tenant_b_headers, export_a, export_b
):
    url_a = f"/exports/{export_a.id}/download"
    url_b = f"/exports/{export_b.id}/download"
    assert export_a.content != export_b.content

    own_a = client.get(url_a, headers=tenant_a_headers, follow_redirects=False)
    own_b = client.get(url_b, headers=tenant_b_headers, follow_redirects=False)
    assert own_a.status_code == own_b.status_code == 200
    assert own_a.content == export_a.content
    assert own_b.content == export_b.content

    denied = client.get(url_b, headers=tenant_a_headers, follow_redirects=False)
    assert denied.status_code == 404
    assert denied.json() == {"detail": "Not found"}
    assert "location" not in denied.headers
```

The two successful requests demonstrate that both identities work and that the requested object exists.
This prevents a blanket denial or a broken fixture from satisfying the isolation check. For a
redirect-based API, use a dedicated contract for the allowed redirect and inspect the destination safely
in the test environment.

Run from the application checkout with a fresh output path. The example uses `origin/main` as the
comparison target.

```bash
python -m pytest --collect-only -q
python -m pytest --strict-markers --junitxml=junit.xml
tsumikai check --base origin/main --junit junit.xml
```

In any other language, put a comment directly above the test:

```go
// tsumikai: verifies CTL-TENANT-ISOLATION on GET /exports/{id}/download
func TestDownloadRespectsTenant(t *testing.T) { ... }
```

### Check the binding

Registering a marker gives pytest a name and a description, and nothing more. pytest does not export the
marker's arguments to the XML. tsumikai reads the marker from the test's source and links it to a JUnit
testcase by name and location. The exact rule is in [Evidence rules](evidence.md).

Confirm it on one real run: the report's "Verification evidence" table lists each bound test, the element
it covers and its outcome. Then check that these earn **no** credit:

| Test | Result |
|---|---|
| Fails for any parameter, or failed and then passed on a retry | Red. |
| Errors in a fixture before reaching the assertion | No credit. |
| Skipped, or marked `xfail` or `skip` | No credit. |
| Contains no assertion, such as a body of only `...` | No credit (pytest only). |
| Bound to a different route, such as the metadata endpoint | No credit for this route. |
| Shares its name with a test in another matching file | No credit until the binding names one with `junit="CLASSNAME::NAME"`. |

tsumikai checks that the test can fail and that it passed. It does not judge whether the assertions are
the right ones. Bindings added by a change are flagged in the report so a reviewer reads them.

See [pytest custom markers](https://docs.pytest.org/en/stable/example/markers.html) and
[JUnit properties](https://docs.pytest.org/en/stable/how-to/output.html#record-property).

### Review other controls on this feature

| Concern | Control | Implementation target | Evidence to request |
|---|---|---|---|
| Spoofing | `CTL-AUTHN` | Validate the caller before resolving their tenant. | Missing or invalid identity is denied. Valid identity reaches the access decision. |
| Tampering | `CTL-INPUT-VALIDATION` | Enforce allowed export fields and preserve tenant ownership when queueing work. | Invalid fields fail validation. The created job and stored object retain the expected owner. |
| Repudiation | `CTL-AUDIT` | Record a useful, access-controlled audit trail for sensitive operations. | The event has actor, decision and resource reference. Sensitive export content and tokens are absent. |
| Information disclosure | `CTL-TENANT-ISOLATION` | Scope the lookup and object delivery end to end. | Authorised and cross-tenant cases above, plus a review of worker and link delivery. |
| Denial of service | `CTL-RATE-LIMIT` | Bound export size, concurrency and per-tenant request rate. | A deterministic test at the configured limit shows the agreed response, with normal use still allowed. |
| Elevation of privilege | `CTL-AUTHZ` | Enforce the export permission independently of basic tenant membership. | A valid member without the required permission is denied. An authorised member succeeds. |

Which of these tsumikai raises for a route depends on the model: see the rule table in the
[reference](reference.md#threat-rules).

## Approved alternatives

A control can be implemented in more than one way. Two routes to credit:

- List every accepted marker under the convention in the model, for example
  `authentication: {markers: [get_current_user, require_role]}`.
- Bind a passing test. A test verifies the control whatever the implementation looks like, including when
  the convention is `strict`.

When tsumikai cannot find your convention, it says so and gives the acceptance criteria. The code snippet
in the report is then a template to adapt, not a statement about your framework version.

**Next:** [Evidence rules](evidence.md) · [Service model and risk ownership](model.md)
