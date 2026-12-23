# Evidence provenance

**Use this when** tsumikai is a required check and you want it to accept test and scanner results only
from the workflow you approved.

A JUnit or SARIF file is only a file. A revision label inside it says which commit it claims to be for.
It does not say who wrote it. Provenance adds that: which repository, workflow, job and run produced the
file, whether the file is the one that run uploaded, and whether the run finished.

## How it works

Three things are compared. Only two of them are trusted.

| | Where it comes from | Trusted? |
|---|---|---|
| **Expected** | `evidence.provenance` in `.tsumikai/policy.yaml` | Yes. Policy is read from the target branch, so a pull request cannot change it. |
| **Observed** | The CI provider, asked about the run | Yes. The change under review does not write it. |
| **Claimed** | The evidence manifest that travels with the files | No. It tells tsumikai which run to look up. |

A manifest on its own never makes evidence `verified`. Without a provider to confirm it, the best
state is `unverified`.

## Set it up on GitHub Actions

**1. In the job that runs the tests**, write the manifest and upload it with the results. Run these
steps even when tests fail.

```yaml
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: python -m pip install -r requirements.txt "tsumikai==<version>"
      - run: python -m pytest --junitxml=junit.xml
      - if: ${{ !cancelled() }}
        run: tsumikai evidence manifest --junit junit.xml --artifact test-evidence --producer pytest
      - if: ${{ !cancelled() }}
        uses: actions/upload-artifact@v4
        with:
          name: test-evidence
          path: |
            junit.xml
            tsumikai-evidence.json
```

`--job` must be the job's name as GitHub shows it. The default is the job key (`test` here), which is
right unless the job has a `name:` or a matrix. For a matrix, pass it:
`--job "test (${{ matrix.python }})"`.

**2. In the gate job**, download the artifact and pass the manifest. The job needs `actions: read`.

```yaml
  threat-model:
    needs: test
    if: ${{ !cancelled() }}
    runs-on: ubuntu-latest
    permissions:
      contents: read
      actions: read
    steps:
      - uses: actions/checkout@v4
        with: {fetch-depth: 0}
      - uses: actions/download-artifact@v4
        with: {name: test-evidence}
      - uses: kademoslabs/tsumikai@<version>
        with:
          junit: junit.xml
          evidence-manifest: tsumikai-evidence.json
```

With the CLI instead of the Action, pass `--evidence-manifest tsumikai-evidence.json` and set
`GITHUB_TOKEN: ${{ github.token }}` on the step.

**3. In policy**, name the approved producer. Start with `report`, read a few reports, then switch to
`require`.

```yaml
evidence:
  provenance:
    mode: report                 # off | report | require
    repository: acme/exports-api
    producers:
      - workflow: .github/workflows/ci.yml
        jobs: [test]             # every job listed must have produced complete evidence
    max_age_hours: 24
```

| Mode | Effect |
|---|---|
| `off` | Nothing is checked. |
| `report` (default) | Each file's state is reported. The decision does not change. |
| `require` | Only `verified` files are used. Anything else gives no credit, so a mandatory control stays amber. |

Job names may use `*`, for example `test (*)`. Each name listed must be matched by a job that produced
complete evidence, so a missing matrix leg is caught.

## The states

Each evidence file gets one state. The checks run in this order and the first failure decides.

| State | Meaning | What to do |
|---|---|---|
| `unsupported` | The manifest is not version 1, or is not a valid manifest. | Write it with the same tsumikai release the gate runs. |
| `integrity_failure` | The file is not the one the manifest records, or not one the run uploaded. | Download the artifact again. Do not edit results between jobs. |
| `repository_mismatch` | Produced in another repository. | Use evidence from this repository's own run. |
| `revision_mismatch` | Produced from another commit. | Rerun the tests on this commit. |
| `producer_mismatch` | Not an approved workflow and job; the run does not exist; this change edits the workflow file; or the evidence is for another environment. | Check `producers` in policy and the `--job` name. A change to the workflow file needs review and merge first. |
| `incomplete` | The producing job was cancelled or did not finish, or a required job produced nothing. | Rerun the missing jobs. |
| `expired` | Older than `max_age_hours`, or the job ran again in a later attempt. | Use the latest attempt's evidence. |
| `ambiguous` | More than one manifest claims the same file or the same job. | Pass one manifest per producing job. |
| `unverified` | Everything claimed is consistent, but no CI provider confirmed it. | Run the gate in a supported CI with a manifest and a token. |
| `verified` | The provider confirmed every check. | Nothing. |

Rules that follow from this:

- **Rejected evidence never turns the gate red.** It gives no credit. A failing test in a file of
  unknown origin holds the change as amber, like missing evidence. Red still needs a demonstrated
  failure from a verified file.
- **A failing test run is still complete evidence.** `complete` means the test runner finished and wrote
  its results, not that the tests passed.
- **A provider that cannot be reached is exit 3** when policy says `require`: there is no verdict. In
  `report` mode it becomes a note.
- **Scanner findings** from a file that is `unverified` under `require` still appear for triage, but a
  trusted rule cannot block on them. A rejected scan is not used.

## Check a manifest without running the gate

```console
$ tsumikai evidence verify --manifest tsumikai-evidence.json --junit junit.xml
evidence provenance (policy mode: require; checked with: github-actions)
  verified            junit.xml  [test in .github/workflows/ci.yml, run 9001 attempt 1]  confirmed by github-actions
```

It reads the approved producers from `.tsumikai/policy.yaml`, or from `--repository`, `--workflow` and
`--job`. Exit 0 means every file is verified, 1 means at least one is not, 3 means the provider could
not be asked.

## Local runs and other CI systems

- **On a laptop** nothing changes with the default `report` mode. `tsumikai evidence manifest` works
  locally and the result is `unverified`, with the reason. Under `require`, local evidence gets no
  credit: use `--advisory` to see the full report without failing.
- **CircleCI and other systems.** `tsumikai evidence manifest` reads CircleCI's environment, and the
  claimed checks (repository, revision, workflow, job, digest, age) all run. No provider confirms them
  yet, so the state stops at `unverified`. Keep `mode: report` there. GitHub Actions is the only
  provider in this release.

## Moving from revision binding

Nothing breaks. The `tsumikai.revision` suite property and `evidence.require_revision` work as before,
and SARIF `versionControlProvenance` is still read. A file with no manifest is reported `unverified`.

| Step | Change | Effect |
|---|---|---|
| 1 | Upgrade. | Reports gain a provenance list. No decision changes. |
| 2 | Add the manifest step and the `evidence-manifest` input. | Files show as `verified` or with a reason. |
| 3 | Add `producers` to policy, in `report` mode. | Mismatches appear as notes. |
| 4 | Set `mode: require`. | Unverified evidence stops counting. |

## Independent scenarios

A hypotheses file holds threat scenarios proposed by an agent or a person
([format](evidence.md#hypotheses)). The same manifest can record where it came from. This matters when
a coding agent writes the change: the scenarios should come from somewhere else.

**1. Produce the scenarios in their own job.** The job must not run the change's code, only read it.

```yaml
# .github/workflows/scenarios.yml
jobs:
  scenarios:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: your-scenario-agent --out hypotheses.json      # or: tsumikai hypothesize --out hypotheses.json
      - run: tsumikai evidence manifest --hypotheses hypotheses.json --artifact scenarios
      - uses: actions/upload-artifact@v4
        with:
          name: scenarios
          path: |
            hypotheses.json
            tsumikai-evidence.json
```

**2. Approve that job in policy**, on the target branch:

```yaml
evidence:
  provenance:
    mode: report            # or require
  hypotheses:
    required: true
    producers:
      - workflow: .github/workflows/scenarios.yml
        jobs: [scenarios]
```

**3. Pass both files to the gate:** `--hypotheses hypotheses.json --evidence-manifest tsumikai-evidence.json`.

What happens:

| Situation | Result |
|---|---|
| The file's origin is `verified` against `evidence.hypotheses.producers` | The requirement is met. Each scenario is then judged as usual. |
| No file, or any other state | Amber: "No independent threat scenarios for this change" (`HYP-REQUIRED`). |
| The change touches nothing in the model (documentation only) | Nothing is required. |
| A designated reviewer approved the change (`--reviewed-by`) | The requirement is met by the reviewer. |

Rules that do not change:

- **Scenarios are always used.** A file whose origin is not verified still has its scenarios read. A
  scenario can only ask for review, so ignoring one would be the unsafe choice.
- **The producers are separate.** `evidence.provenance.producers` approves jobs to produce test results.
  It does not approve them to propose scenarios. The test job runs the change's own code, so the change
  could make it write any file. `tsumikai validate` warns when one job is in both lists.
- **`proposed_by` is a claim.** Each scenario may say who wrote it. tsumikai shows that and does not
  check it. What it checks is the job that produced the file.
- **"Independent" means a different job, confirmed by the CI provider.** It does not mean a different
  model or vendor, and it says nothing about how good the scenarios are. An approved job that returns
  an empty list meets the requirement.

## What is in the report

The JSON decision has a `provenance` object, and the markdown report a table: file, state, reason,
repository, workflow, job, run, attempt and the first 12 characters of the digest. Nothing else from a
manifest is copied. Tokens, runner details and user identities are never included, and manifest values
are reduced to plain characters before they are shown.

## The manifest format

`schema_version` is `1`. A release that meets a version it does not know reports `unsupported`.

| Field | Meaning |
|---|---|
| `schema_version` | `1`. |
| `provider` | `github-actions`, `circleci` or `local`. |
| `repository_id` | `owner/name`. |
| `revision` | The commit the evidence was produced from. |
| `workflow_id` | Path of the workflow file, for example `.github/workflows/ci.yml`. |
| `workflow_revision` | Commit the workflow definition was loaded from. Informational. |
| `job_id` | The producing job, as the CI provider names it. |
| `run_id`, `run_attempt` | The workflow run and its attempt (1 for the first). |
| `producer`, `producer_version` | The tool that wrote the evidence. Informational. |
| `generated_at` | RFC 3339 timestamp. |
| `subjects[]` | One entry per file: `path`, `kind` (`junit`, `sarif` or `hypotheses`), `sha256`. |
| `artifact` | Name of the CI artifact the files were uploaded in. Needed for `verified`. |
| `environment` | Optional. The environment the evidence applies to. |
| `completion_status` | `complete`, `partial`, `failed` or `cancelled`. |

## Limits

- **It does not judge the test.** Provenance shows where a result came from. A test that asserts the
  wrong thing still passes, and tests are part of the change under review.
- **The gate job must be protected.** Someone who can edit the gate job can remove the check. Keep it
  in a required workflow or behind branch protection, as the [CI runbook](ci.md) describes.
- **Only the workflow file is compared with the target branch.** Scripts and actions it calls from the
  repository are not.
- **A branch that is behind its target** can show `producer_mismatch` when the workflow file changed on
  the target. Update the branch.
- **Evidence from an earlier run of a pull request** is `revision_mismatch`: GitHub records the branch
  commit for that run, and the gate evaluates the merge commit. Produce the evidence in the same run as
  the gate.
- **Signed attestations are not read yet.** The provider interface has room for them.

**Next:** [Evidence rules](evidence.md) · [CI and deployment runbook](ci.md) · [Reference](reference.md)
