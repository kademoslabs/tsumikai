# Reading and clearing a decision

**For:** anyone looking at a result that is not green. **You will:** check the run completed, find the
reason, and learn who can clear it.

Start with the affected element and the evidence reason. The headline colour applies to the whole check,
so fixing one issue can reveal another.

[← Documentation index](README.md)

## First check whether the run completed

Find the tested commit, the comparison base, the target environment and the report. Check that the test
runner and tsumikai both actually ran.

| Exit code | Meaning |
|---|---|
| `0` | Green, or any completed decision in advisory mode. |
| `1` | Red. |
| `2` | Amber. |
| `3` | No verdict. The run failed. Repair it and repeat it. |

A status code by itself can be ambiguous. pytest uses exit 2 for an interrupted run and exit 1 for failed
tests, while a completed tsumikai check uses 2 for amber and 1 for red. Read the report or the JSON
instead. The JSON keeps three things apart:

| Field | Values |
|---|---|
| `execution` | `complete` or `error` |
| `verdict` | `green`, `amber`, `red`, or `null` on error |
| `enforcement` | `enforcing` or `advisory` |

Exit 3 always states its reason:

| Reason | Fix |
|---|---|
| The comparison base could not be resolved | Fetch the target branch with full history (`fetch-depth: 0`, `GIT_DEPTH: 0`), or pass `--base`. |
| Could not tell what to compare against | Pass `--base`, `--base-dir` or `--full`, or set `TSUMIKAI_BASE`. |
| The gate inputs are invalid | Run `tsumikai validate` against the target branch's `.tsumikai/` and fix the file and field it names. |
| A SARIF, plan or hypotheses file could not be read | The step that produces it failed. A missing scanner report is not "nothing found". |

A missing or truncated JUnit file is different. The run completes, bound tests count as not run, and the
report says the file could not be read.

## Follow the result

| Reported result | Immediate action | Who can clear it |
|---|---|---|
| **Green**, including accepted risk | Check the scope line and environment, confirm any exception applies, and look at the debt listed separately. | The normal reviewer under project policy. |
| **Amber** for missing evidence | Look up the control and route. Run its tests with fresh evidence, or supply the missing plan file. | The author or CI owner. |
| **Amber** for a design decision | A coverage gap, scanner finding, hypothesis or unclassified data store. Explain the business rule or boundary, record it in the model with an owner, then rerun. | The service owner or model curator. |
| **Red** for failed verification | Read the failed assertion. Correct the control, or demonstrate and review a test defect. Rerun the full required set. | The author and reviewer. |
| **Red** for a prohibited configuration | Inspect the exact policy and the observed configuration. Change the value or the design to meet the requirement. | The service or platform owner. |
| **Red** for a convention breach | Apply the marker the model requires, or bind a passing test that verifies the control. | The author. |

Use the [control cookbook](controls.md) when writing the missing test. Use the [model guide](model.md)
for risk acceptance. Changing to advisory mode changes enforcement only.

For any single item, ask tsumikai:

```bash
tsumikai explain TSM-1A2B3C4D5E6F --base origin/main --junit junit.xml
```

It prints the rule, the element and whether this change touched it, every piece of evidence considered,
the tests bound to that control with their outcomes, the fix, a temporary mitigation, and what clears it.

## Troubleshooting

| Symptom | First checks | Resolution |
|---|---|---|
| Marked test passed locally but the gate asks for evidence | Compare method, route template and prefix in the binding with the route tsumikai extracted. The report's notes give the JUnit ID it expected. | Correct the route in the binding, or add `junit="CLASSNAME::NAME"`. The matching rule is in [Evidence rules](evidence.md). |
| "matched more than one testcase" | Two tests share the name in files that both match. | Add `junit="CLASSNAME::NAME"` to the binding. |
| Test was skipped, expected to fail or never collected | Check the collection list, selection options, fixtures and outcome. | Restore a normal required execution. A skip or an `xfail` marker earns no credit. |
| "contains no assertion" | The test body cannot fail. | Assert both the allowed and the denied behaviour. |
| Test fails in CI before the gate runs | Inspect the job order and whether XML was produced. | Run tsumikai after the test attempt and keep the test failure. A fixture error ("errored before it could judge the control") is amber; a failed assertion is red. |
| Green CI job contains amber or red text | Check `--advisory` and the action's `advisory` input. | Treat the report as the decision. Turn advisory off once ready to enforce. |
| An unchanged route needs review | Look for a changed function it calls, a changed shared control, lost evidence or an expired assumption. The evidence lines say which. | Retest the affected routes and explain the scope in the pull request. |
| Route appears without its public prefix | Inspect registration across files and mounts. Outside Python, a mount in another file is not seen. | Bind tests to the route as extracted, or describe the API with an OpenAPI document. |
| A Terraform value "is not statically resolvable" | It depends on a variable or another resource. | Supply the plan: `--tf-plan plan.json`. |
| Terraform shows a large unrelated diff | Compare the plan's module addresses and environment with the comparison source. | Compare plan with plan: pass `--base-tf-plan` as well. |
| A scanner report was ignored | Its `revisionId` differs from the revision under review. | Scan the same checkout the gate evaluates, and check the scanner completed. |
| My exception or baseline entry is "proposed, not applied" | Gate inputs are read from the target branch. | Merge the `.tsumikai/` edit first, in its own reviewed change. |
| An old item keeps returning | `tsumikai explain` shows its change state: `reopened`, `worsened` or `new`. | Update the existing issue if it is the same risk; the threat ID is stable. Reassess changed risk before carrying an acceptance forward. |
| Several routes appear as one line | They lack the same control for the same reason. | Fix the shared cause, or bind a test per route. `tsumikai impact` lists them; each keeps its own threat ID. |
| "Unsupported framework coverage: Django in `app/urls.py`" | A Django URL configuration changed. Its routes are read as an inventory; the views and permissions behind them are not modelled. See [Django URL configurations](supported-stacks.md#django-url-configurations). | Declare every route in an OpenAPI document: when each route is read exactly and matched, the gap clears and each operation needs evidence. Otherwise a designated reviewer confirms the change (`--reviewed-by`). |
| A file "uses Django, which tsumikai does not extract" | The file was read, but its endpoints are not modelled. The same applies to gRPC, GraphQL and the other frameworks in [Supported stacks](supported-stacks.md#frameworks-that-are-detected-but-not-analysed). | A designated reviewer looks (`--reviewed-by`), or owners scope out paths with no endpoints. An OpenAPI document adds the operations it lists. |
| "untracked file(s) were not evaluated", or a newly created file is absent | The file is not tracked by Git, so it is not part of the working-tree snapshot. With `--head <ref>`, it is not in that commit. | Confirm with `git status --short` (`??` means untracked). Run `git add <path>` and repeat the check; for `--head <ref>`, commit it too. If it is still absent, see [Which files a local assessment reads](getting-started.md#which-files-a-local-assessment-reads). |
| "Control removed from PUT /api/items/{id}" or "from /api/items" | An Express registration that carried only control markers and no handler was removed, or a path guard (`app.use('/api/items', guard)`) was. What it protected is served elsewhere, so it may stay reachable without the check. | Restore the registration, or a designated reviewer confirms the route is gone or protected another way (`--reviewed-by`). |
| A file is marked as a gap | tsumikai has no extractor for it. | A designated reviewer looks (`--reviewed-by`), or owners add the path to `scope.ignore` on the target branch with a reason. |

## Example resolution

An export download gets amber because the tenant-isolation check lacks passing evidence. The author finds
an existing test bound to `GET /exports/{export_id}`. The new route ends in `/download`. Those are
different operations, so the existing test earns nothing for the new route.

Keep the original test and add a test that calls the download endpoint. Verify a successful authorised
response and a denied cross-tenant response. Bind the test to the exact download route, run it with the
rest of the required suite, and regenerate the XML. Check that the report's "Verification evidence" table
now credits the intended test. An unrelated red finding can still block the pull request.

If the mapping remains unclear, open an issue with a sanitised excerpt of the report, the threat ID, the
test ID, `tsumikai --version`, the base and head revisions, the environment and the expected result.
Remove credentials, payloads and real customer identifiers.

**Next:** [Control cookbook](controls.md) · [Evidence rules](evidence.md)
