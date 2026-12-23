# Evidence rules

**For:** anyone who needs to know exactly why a control did or did not earn credit. **Covers:** the
evidence ladder, how a test is linked to its JUnit result, scanner findings, and AI hypotheses.

[← Documentation index](README.md)

## Severity and confidence are separate

**Severity** comes from the rule, the sensitivity of the asset and the service's exposure.
**Confidence** says how sure tsumikai is:

| Confidence | Meaning | Strongest result |
|---|---|---|
| `confirmed` | An observed configuration or a test result. | Red |
| `unresolved` | No evidence of the control. That is not proof it is missing. | Amber |
| `hypothesis` | A scenario someone or something proposed. | Amber |

Every fact in the report also carries where it came from: *observed* in code, *owner-confirmed* in the
model, *inferred*, or *unknown*.

## How a control earns credit

| Order | Evidence | Status |
|---|---|---|
| 1 | **A passing bound test.** Required for mandatory controls and invariants. | `verified` |
| 2 | **A marker observed in code** that the model lists under `conventions`: a decorator, middleware, annotation or call on the handler, or in a function it reaches. Or an [inline check](model.md#inline-checks) at the start of a Python handler. | `implemented` (or `unverified` for a mandatory control) |
| 3 | **An owner-confirmed assumption** in the model, within its `review_by` date, for a control enforced elsewhere. | `implemented` |
| — | None of the above. | `not_evidenced`, or `convention_breach` when the convention is strict |

A failing bound test overrides everything: status `failed`, red.

## Binding a test to a control

In pytest, a marker:

```python
@pytest.mark.tsumikai(control="CTL-TENANT-ISOLATION", route="GET /exports/{export_id}")
def test_get_export_denies_other_tenant(client, tenant_a_token, tenant_b_token, tenant_b_export): ...
```

| Argument | Meaning |
|---|---|
| `control` | A control ID from the catalogue. |
| `route` | `METHOD /path`, as tsumikai extracts it. |
| `element` | Instead of `route`, any element ID: `invariant:INV-TENANT-001`, `threat:THR-001`, `tf:aws_s3_bucket.exports`. |
| `junit` | Optional. The exact JUnit testcase, as `CLASSNAME::NAME`. |

In any language, a comment directly above the test:

```go
// tsumikai: verifies CTL-TENANT-ISOLATION on GET /api/exports/{id}
func TestExportDeniesOtherTenant(t *testing.T) { ... }
```

Add `junit=CLASSNAME::NAME` at the end of the comment to name the exact JUnit testcase.

Registering the pytest marker only stops pytest warning about it. pytest does not write marker arguments
to the XML. tsumikai reads the binding from the test's source and links it to a result with the rule
below.

## The matching rule

| Step | Rule |
|---|---|
| Explicit ID | If the binding gives `junit=CLASSNAME::NAME`, only the testcase with exactly that `classname` and `name` matches. Use this whenever your runner's naming differs from the defaults below. |
| Name | Otherwise the testcase `name` must equal the test's name, or equal it once a trailing `[params]` or `(params)` suffix is removed, or end with a space plus the name (runners that prefix the suite title). |
| Location | And the testcase must come from the same file. Its `file` attribute is the test's path; or, with no `file` attribute, its `classname` contains the test file's stem as a segment, or ends with the test file's directory (Go packages). |
| Location, pytest | For a pytest marker, `classname` must be the test's module path, plus the class for a test method. A same-named method on another class is a different test. |

Go tests in a module's root package have no directory to match on. Bind them with `junit=` — see the
[worked Go root-package example](go-root-package.md).

## Outcomes

Only `passed` is evidence. The outcome is decided in this order:

| Outcome | When | Effect |
|---|---|---|
| `failed` | Any matching testcase has a `<failure>`. That includes one parameter of several, and a failure recorded before a passing retry (`flakyFailure`, `rerunFailure`). | **Red.** The control demonstrably fails. |
| `errored` | Any has an `<error>`: a fixture or setup broke before the test could judge the control. | No credit. |
| `ambiguous` | Testcases from more than one class or file match, and the binding has no `junit=`. | No credit. The report lists the colliding IDs. |
| `passed` | At least one passed. | Verified. |
| `skipped` | Only skipped. pytest reports an expected failure this way. | No credit. |
| `not-run` | Nothing matched, no JUnit file was supplied, or the file could not be read. | No credit. The report says which ID it expected. |
| `no-assertions` | pytest only. The test passed but contains no `assert`, `pytest.raises` or assert-style call, so it cannot fail on the control's behaviour. | No credit. |
| `expected-failure` | pytest only. The test is marked `xfail` or `skip`. | No credit. |

"No credit" means the control is unverified: amber where a test is required.

Every binding and its outcome is listed in the report under "Verification evidence". Bindings added by
the change are flagged, because a pass shows the test passed, not that it is a meaningful test of the
control. That part is a reviewer's judgement.

## Which revision the results belong to

JUnit XML has no standard field for the commit.

| The file… | Result |
|---|---|
| carries a suite property `tsumikai.revision` (also read: `revision`, `commit`, `commit_sha`, `git.commit`, `git_sha`, `sha`) that differs from the revision under review | Ignored as stale. |
| carries none | Accepted on the pipeline's word, and the report says so. With `evidence.require_revision: true` in policy, refused. |
| cannot be read | The run completes; bound tests count as not run. |

The [CI runbook](ci.md#bind-junit-to-the-revision) shows how to add the property. The property says
which commit the results claim to be for. It does not authenticate who produced the file, so keep test
execution and the gate in one job you control.

To check who produced a file as well, see [Evidence provenance](provenance.md).

## Scanner findings

`--findings scan.sarif` reads findings from any scanner that emits SARIF.

- **A revision match** (`versionControlProvenance.revisionId`) establishes *which code was scanned*. A run
  for another revision is ignored and reported as stale.
- It does **not** establish that a finding is true. A finding is a report that needs triage. At or above
  the review threshold it is **amber**, with the reason "the scan covered this revision, but the finding
  itself is unverified".
- A finding can turn the gate **red** only if policy lists its rule under `external_findings.trusted`
  (`"tool/rule"` globs) and the run names the revision. That is your statement that the rule is precise
  enough to block without a person looking.
- A false positive is recorded as an exception on the finding's threat ID, with reason, approver and
  expiry, so the decision is visible and gets revisited.
- An absent finding is not evidence that a control works.

## Hypotheses

`--hypotheses h.json` takes scenarios proposed by a reviewer or by the optional AI pass. A hypothesis can
raise amber. It can never raise red, and it can never satisfy a control. A designated reviewer clears it
through `--reviewed-by`.

The file is a JSON list:

```json
[{"element": "route:GET /exports/{export_id}/download",
  "title": "Signed link outlives the caller's permission",
  "stride": ["Elevation of privilege"], "severity": "high",
  "scenario": "…", "impact": "…", "rationale": "…",
  "file": "app/main.py", "line": 47}]
```

`file` and `line` are optional and say where the scenario applies. `tsumikai hypothesize` always fills
them in, with a line its agent read.

`element` and `title` are required. `severity` defaults to `medium`.

Add `"introduced": false` to say the code already allowed the scenario before this change. It is then
listed as an existing problem and treated as policy `existing_debt` treats the others, which by
default means it does not hold the change. `true`, or leaving it out, means it can. Like `proposed_by`
this is the proposer's claim. `tsumikai hypothesize` fills it in.

A hypothesis lasts for one run. When a reviewer agrees a scenario is real, `tsumikai promote` writes it
into the model as an [accepted threat](model.md#accepted-threats), which a bound test must then clear.

Add `"proposed_by": "name of the agent or person"` to say who wrote a scenario. It is shown with the
scenario and marked as a claim: nothing checks it. To record which job actually produced the file, and
to require that it was not the change's own author, see
[Independent scenarios](provenance.md#independent-scenarios).

## What evidence cannot show

- Static analysis shows that a control is **applied**, not that its logic is right. That is what the
  bound tests are for.
- A test that asserts the wrong thing still passes. The assertion check only catches tests that cannot
  fail at all, and only in pytest.
- Without an [evidence manifest](provenance.md), evidence identity stops at the revision. With one, and
  on GitHub Actions, the repository, workflow, job and run are checked too. Either way, where a result
  came from says nothing about whether the test is a good one.

**Next:** [Control cookbook](controls.md) · [Reference](reference.md)
