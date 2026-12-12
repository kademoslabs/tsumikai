# Contributing to tsumikai

A useful first contribution can be a tiny example of a framework pattern, a clearer explanation of an
amber decision, or a test that records the expected outcome of a change. You do not need to understand
the whole codebase: the table under [Where things live](#where-things-live) points to the one file each
kind of change touches.

## Choose a starting point

- **Used the tool and got stuck?** Open the
  [decision feedback form](https://github.com/kademoslabs/tsumikai/issues/new?template=decision.yml).
  Include the step where the next action became unclear, and the output of `tsumikai explain TSM-…` for
  the item.
- **Know a framework?** Use the
  [framework example form](https://github.com/kademoslabs/tsumikai/issues/new?template=framework.yml).
  Show how a route is mounted, where the control is applied and which operation should appear in the
  report. An example alone is a contribution.
- **Want to change code?** Choose a scoped issue and share your proposed approach. For a new extractor
  or report format, agree the expected input and output before a large implementation.

Use small, synthetic public examples. Report security problems privately: see [SECURITY.md](SECURITY.md).

## Run the development suite

Python 3.10 or later, in a virtual environment. Change reviews and several tests need git.

```bash
git clone https://github.com/kademoslabs/tsumikai.git && cd tsumikai
python -m venv .venv && source .venv/bin/activate
python -m pip install -e ".[dev]"
python -m pytest
```

Try a change against the example service:

```bash
tsumikai check    --repo examples/exports-api --full --junit examples/exports-api/evidence/junit.xml
tsumikai coverage --repo examples/exports-api --full --junit examples/exports-api/evidence/junit.xml
```

CircleCI runs the suite on Python 3.10 to 3.13 and the example end to end
([`.circleci/config.yml`](.circleci/config.yml)). GitHub Actions runs the composite Action integration
suite in [`.github/workflows/integration.yml`](.github/workflows/integration.yml); run it locally with
`python integration/run_scenarios.py --all`. When reporting a result, include the command and the version
or commit.

## Where things live

| To change | Edit | Test it in |
|---|---|---|
| A route pattern in JS/TS, Go, Java/Kotlin, C# or PHP | one function in `src/tsumikai/extract_lex.py`, registered in `EXTRACTORS` | `tests/test_gate.py` |
| Python route extraction (FastAPI, Flask) | `src/tsumikai/extract_python.py` | `tests/test_gate.py` |
| A framework that should be flagged as not analysed | one line in `src/tsumikai/detect.py` | `tests/test_gate.py` |
| Terraform or workflow parsing | `src/tsumikai/extract_iac.py` | `tests/test_gate.py` |
| A threat rule | `src/tsumikai/rules.py` | `tests/test_gate.py` |
| A control's fix, acceptance criteria or test template | `src/tsumikai/data/controls.yaml` | `tsumikai controls <ID>` |
| How tests are matched to JUnit results | `src/tsumikai/evidence.py` | `tests/test_gate.py` |
| The gate decision | `_decide` in `src/tsumikai/engine.py` | `tests/test_gate.py` |
| Report wording and layout | `src/tsumikai/report.py` | `tests/test_gate.py` |
| Checks on `.tsumikai/` files | `src/tsumikai/validate.py` | `tests/test_gate.py` |

`tests/test_gate.py` is the specification. Each test is one scenario and the result it must produce. The
`pr` fixture gives you a base and a head copy of the example service: edit the head, call `check(base,
head)`, and assert on the decision.

## Describe a regression in three cases

For a change to extraction or decision logic, include the smallest case that needs the change, a similar
case that should behave differently, and a case where evidence is incomplete. Keep the examples
independent of live accounts and external APIs.

For example, consider a download operation and a metadata operation that share a resource identifier.

| Case | Expected property |
|---|---|
| The required download test passes on the reviewed revision. | Credit the matching download control. |
| Only the metadata test passes. | Keep the download obligation open. |
| The download result is missing or ambiguous. | Explain what evidence is required. |

Assert the reason and the affected operation as well as the colour. An unrelated finding can decide the
overall colour.

## Rules that do not bend

A change that weakens one of these needs a discussion first, not a pull request:

- Red needs confirmation. Missing evidence is amber, never red and never green.
- Only a passing test bound to the control and the element is behavioural evidence.
- A change cannot supply the model, policy, exceptions or baseline that judge it.
- What tsumikai could not analyse is reported, never passed silently.
- A run that could not complete exits 3. It is never reported as a colour.

## Submit the change

Keep each pull request to one user-visible improvement. Link the issue, include the verification steps,
and describe any effect on existing model files, exceptions, threat IDs or CI results. Threat IDs are
stable identifiers that teams record in tickets and exceptions: a change that alters them needs a note.

Update the relevant page under [`docs/`](docs/README.md) when behaviour changes. For a documentation-only
change, check the instructions from a clean checkout where possible.

By contributing you agree that your contribution is licensed under the project's
[licence](LICENSE).
