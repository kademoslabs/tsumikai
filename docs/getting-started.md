# First run and service onboarding

**For:** a developer or service owner adopting tsumikai. **You will:** install it, read an example
report, describe your service, record existing risk, and review a change.

Use one small service whose maintainers can explain its access rules. A good first change is an endpoint
with an explicit permission check and a test that exercises it.

[← Documentation index](README.md)

## 1. Install from a trusted checkout

**You need:** Python 3.10 or later, and git for change reviews.

Keep the tool checkout separate from the application. This example assumes sibling directories named
`tsumikai` and `exports-api`, and a shell starting in their parent.

```bash
git clone https://github.com/kademoslabs/tsumikai.git
python -m venv .venv
source .venv/bin/activate          # PowerShell: .venv\Scripts\Activate.ps1
python -m pip install ./tsumikai
tsumikai --version
tsumikai check --help
```

tsumikai has one dependency (PyYAML). Install the application's own test dependencies the way that
project normally does. If versions conflict, keep a dedicated virtual environment for tsumikai.

## 2. Read one example report

From the tool checkout, run the bundled example.

```bash
cd tsumikai
tsumikai check --repo examples/exports-api --full \
  --junit examples/exports-api/evidence/junit.xml --format markdown
```

The result is **green**: 11 threats mitigated, 3 of them proven by a passing bound test. In the report,
find the service, a route with its HTTP method, a threat, its severity and its control, and which
evidence earned credit.

Now run the same command without the test results.

```bash
tsumikai check --repo examples/exports-api --full
```

The result is **amber** (exit code 2). Three controls lost their evidence and each line says which test
would clear it. The other eight keep their credit, because they are seen in code and policy does not
require a test for them. The bundled XML is a sample that belongs to the example. Generate fresh results
for your own service on every run.

To see exactly what was credited and why:

```bash
tsumikai coverage --repo examples/exports-api --junit examples/exports-api/evidence/junit.xml
```

> **Checkpoint.** You can explain which test the tool counted, which control it supports, and what would
> clear an unresolved result. If the link between a test and its result is unclear, read
> [Evidence rules](evidence.md) before enabling enforcement.

## 3. Create the service model

Switch to the application checkout. Start from a clean branch and check for an existing `.tsumikai/`
first. Run `init` only when onboarding a new service; it keeps any file that already exists.

```bash
cd ../exports-api
git status --short
tsumikai init
tsumikai story
```

Review the generated files with the service owner. Record:

- tenant boundaries and the sensitive data being protected
- approved public routes and privileged operations
- how this codebase implements each control (`conventions`)
- controls supplied by other systems (`assumptions`)
- business rules that span components (`invariants`)
- exclusions (`scope.ignore`)

Name a curator for model updates. Then check the files:

```bash
git add .tsumikai          # only tracked files are read
tsumikai validate
```

`validate` reports unknown keys, invalid values, references to controls that do not exist, and bad dates,
each with its file and field.

Then ask what tsumikai will and will not see in this repository:

```bash
tsumikai doctor
```

It lists each framework it recognised with a coverage state. Anything marked `UNSUPPORTED` or `unknown`
(a Django app, a gRPC service, files in a language it does not read) will show as a coverage gap when
changed, never as a pass. Decide now who reviews those changes. See the [model guide](model.md) and the [story template](templates.md).

## 4. Review existing risk before setting a baseline

Run an inventory with fresh test results. Use a clean results location so a previous run cannot supply
the XML: confirm `junit.xml` is absent before starting.

```bash
python -m pytest --junitxml=junit.xml
tsumikai check --full --junit junit.xml --advisory
```

Inspect uncovered files, failed verifications, public exposure and control assumptions with the team.
Resolve urgent problems first. Agree which remaining items qualify as debt, and give each a named owner
and a due date.

Only then, on the agreed starting revision, generate the proposed baseline.

```bash
tsumikai baseline --junit junit.xml
git status --short
```

Pass the same `--junit` file. Without it, controls that need a passing test are recorded as debt even
where the test exists. Inspect every entry in `.tsumikai/baseline.yaml` and compare it with the reviewed
inventory. The owner on each entry defaults to the first service owner in the model; correct it.

**Submit the baseline separately from any feature whose decision it could affect.** The gate reads
`.tsumikai/` from the target branch, so a feature change cannot bring its own baseline, exception or
policy. Add `/.tsumikai/ @your-security-owners` to CODEOWNERS and require code-owner review in your Git
host.

## 5. Review a pull request locally

This example assumes `main` is the target branch and the remote is `origin`. Substitute the actual
target. Record the resolved commits so a reviewer can reproduce the comparison.

```bash
git fetch origin main
git rev-parse origin/main
git rev-parse HEAD
git add -A                                  # new files must be tracked to be seen
python -m pytest --junitxml=junit.xml
tsumikai check --base origin/main --junit junit.xml
```

The comparison is against the merge base with `origin/main`, so unrelated changes on the target branch
are not attributed to yours. Use a fresh results path for every run.

### Which files a local assessment reads

When the head is a working tree (the default, without `--head`), tsumikai reads the files Git tracks.
`--full` changes how much of that snapshot is reviewed, not which files are visible: it reviews the
whole tracked working tree instead of the diff against a base.

| State | What it means | Included in a local assessment? |
|---|---|---|
| **Tracked** | Git knows the path in the index or `HEAD`. | Yes. tsumikai reads its current working-tree content, so uncommitted edits are included. |
| **Modified** | A tracked file with edits that are not staged yet. | Yes, at the edited content. |
| **Staged** | A change recorded in the index with `git add`. | Yes. Staging a new file is what makes it tracked and visible. |
| **Untracked** | A file on disk that has never been added to Git. | No. tsumikai skips it and says so in every output format. The count covers files tsumikai would read (source code, Terraform, workflows, API contracts and `.tsumikai/`); other untracked files and ignored files are not listed. |

A new file therefore enters the assessment only after `git add`. Staging does not approve the file; it
only makes it part of what tsumikai can inspect. If you use `--head <ref>` instead of the working tree,
only files in that commit are read, so a new file must be committed as well as staged.

#### Example: a new file before and after staging

Create a new FastAPI route in `example.py` beside the application code:

```python
from fastapi import FastAPI

app = FastAPI()


@app.get("/example")
def example():
    return {"ok": True}
```

Check the working tree before staging. `git status --short` shows `??` for an untracked file, and the
new route is absent from the report:

```bash
$ git status --short
?? example.py
$ tsumikai check --full
...
  not evaluated: 1 untracked file(s) (example.py). Stage them with `git add` to include them.
  threats: 0 blocking, 3 need review, ... 0 coverage gap(s)
```

The `not evaluated` line says why the file is missing. The Markdown report carries the same note, the
JSON output lists the paths under `untracked`, and `tsumikai doctor` shows them before a check.

Now stage the file and repeat the check. The working tree is unchanged, but the file is now part of the
snapshot, so the new route appears and adds its own finding:

```bash
$ git add example.py
$ git status --short
A  example.py
$ tsumikai check --full
...
  🟡 Unauthenticated access to GET /example [high, new]
       why:    no evidence of the control for a high threat
       clears: `get_current_user` on the handler, or a passing test bound with
               `@pytest.mark.tsumikai(control="CTL-AUTHN", route="GET /example")` ...
  threats: 0 blocking, 4 need review, ... 0 coverage gap(s)
```

The exact threat depends on your model and code. The change in scope is the point: before staging, the
route did not exist as far as the assessment was concerned; after staging, it is reviewed and can raise
or worsen a finding.

If a recently created file is still missing from the report:

1. Run `git status --short`. A leading `??` means the file is untracked; ` M` means a tracked file has
   unstaged edits (it is included); `M ` or `A ` means the change is staged (also included).
2. Run `git add <path>` and repeat the check. For a check with `--head <ref>`, commit the file too.
3. Run `tsumikai doctor`. It lists untracked source files that will not be evaluated.
4. Check whether the file is ignored with `git check-ignore -v <path>`. Ignored files are neither
   evaluated nor listed as untracked. Nor are untracked files of a type tsumikai does not read.
5. If the file is included but unsupported, the report shows a coverage gap rather than omitting it.
   See [Supported stacks and limits](supported-stacks.md).

To see what the change reaches, including routes it did not edit:

```bash
tsumikai impact --base origin/main --junit junit.xml
```

If the result is not green, ask about any one item:

```bash
tsumikai explain TSM-1A2B3C4D5E6F --base origin/main --junit junit.xml
```

When reproducing a CI result, match its recorded base and head commits. GitHub's `pull_request` event
tests a merge commit, not your branch tip. See the [CI runbook](ci.md).

## 6. Decide whether the check is ready to enforce

Run in advisory mode on representative changes. Have reviewers independently predict the affected
elements and the expected outcome, then compare. Investigate missed blocking cases, unclear results and
repeated false alarms.

Practise these four before making the check required:

| Practise | Expected |
|---|---|
| A missing JUnit file | Amber: bound tests count as not run. |
| A failed control test | Red. |
| A normal code change | Green, or amber with a specific test to write. |
| An expired exception | The underlying result returns. |

Move to a required check once the team can predict, reproduce and resolve those outcomes.

A developer should be able to answer these from the report, or from `tsumikai explain`:

- What is affected, including code reached from the changed handler?
- Which risk or policy rule triggered the decision?
- What evidence was accepted, rejected or missing?
- What exact change or review lets the pull request proceed?

**Next:** [Reading and clearing a decision](decisions.md) · [Control cookbook](controls.md)
