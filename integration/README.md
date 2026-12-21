# GitHub Action integration suite

This directory holds the reproducible end-to-end tests for the composite Action in
[`action.yml`](../action.yml). The suite runs on GitHub-hosted runners in
[`action integration`](../.github/workflows/integration.yml) and locally with the same scenario definitions.

Two layers are exercised:

| Layer | What it proves | Entry point |
|---|---|---|
| Scenario contract | Every decision path, in enforcement and advisory mode, against a disposable copy of the synthetic consumer | [`run_scenarios.py`](run_scenarios.py) |
| Composite Action | The checked-out `action.yml` installs, evaluates the actual checkout revision, writes outputs, the job summary and artefacts, and fails or passes as documented | [`prepare_action_repo.py`](prepare_action_repo.py), [`assert_action.py`](assert_action.py) |

The synthetic consumer is [`examples/exports-api`](../examples/exports-api). It has API routes, mandatory
tenant and authorisation controls, bound verification tests, deterministic JUnit evidence and a reviewed
policy. Scenarios apply one representative change to a disposable copy; the example itself is untouched.
Reusable mutations live in [`fixtures/`](fixtures/).

## Run it locally

```bash
python -m venv .venv && source .venv/bin/activate
python -m pip install -e ".[dev]"
python integration/run_scenarios.py --list
python integration/run_scenarios.py --all
```

The runner needs Python 3.10+ and `git`.
It writes decisions and reports only under temporary directories. Use `--keep` to inspect one.

The consumer workflow is [`examples/ci/github-actions.yml`](../examples/ci/github-actions.yml). It is the file a
service repository copies to `.github/workflows/threat-model.yml`; it pins the published Action and uses
`pull_request` plus `merge_group` with `contents: read`.

## Scenario contract

Each scenario asserts the exit code, `execution`, `verdict`, the markdown report, and then repeats the run
with `--advisory`. Complete decisions must exit 0 under advisory but keep the real verdict; a run error
must remain exit 3.

| Scenario | Expected assessment | Enforcement job | Advisory job |
|---|---|---|---|
| `verified-controls` | Green | passes | passes, verdict green |
| `missing-evidence` | Amber | fails (exit 2) | passes, verdict amber |
| `failed-verification` | Red | fails (exit 1) | passes, verdict red |
| `skipped-test` | Amber | fails (exit 2) | passes, verdict amber |
| `stale-evidence` | Amber | fails (exit 2) | passes, verdict amber |
| `approved-debt` | Green, debt visible | passes | passes, verdict green |
| `expired-exception` | Red, underlying risk reassessed | fails (exit 1) | passes, verdict red |
| `unsupported-construct` | Amber, coverage review | fails (exit 2) | passes, verdict amber |
| `docs-only` | Green, explicitly classified | passes | passes, verdict green |
| `missing-base` | Operational failure, no verdict | fails (exit 3) | fails (exit 3) |
| `invalid-config` | Operational failure, no verdict | fails (exit 3) | fails (exit 3) |
| `interrupted-evaluator` | No valid verdict | fails | not applicable |

`approved-debt` uses `existing_debt: baseline-only` and a baseline recorded on the base revision. The
change is a documentation edit, so the pre-existing gap stays informational debt rather than blocking the
change.

`expired-exception` first proves that an in-date exception is green, then evaluates the same revision after
the expiry date and requires red. The underlying risk is reassessed rather than the exception silently
disappearing.

`stale-evidence` sets `evidence.require_revision: true` and supplies JUnit for `deadbeef0000` while the
evaluated revision is `abc1234`. The evidence is ignored and the mandatory control is amber.

`interrupted-evaluator` kills the evaluator after the analysis has finished and before anything is
published, then requires that neither a decision nor a report exists. The absence of a verdict is
the expected result. The workflow's final `action integration required` job also fails when an evaluator
job is cancelled or skipped, because GitHub otherwise treats a skipped required check as successful.

## Action matrix and expected conclusions

The workflow runs the composite Action against a fresh consumer repository for each row. The Action step
uses `continue-on-error: true` so the assertion step can inspect what happened; the final required job is
what protects the branch.

| Consumer scenario | Action inputs | Expected step outcome | Expected outputs |
|---|---|---|---|
| Verified controls plus a docs change | base `integration-base`, advisory `false` | success | `execution=complete`, `verdict=green` |
| Missing mandatory evidence | advisory `false` | failure (exit 2) | `execution=complete`, `verdict=amber` |
| Missing mandatory evidence | advisory `true` | success | `execution=complete`, `verdict=amber` |
| Prohibited public bucket | advisory `false` | failure (exit 1) | `execution=complete`, `verdict=red` |
| Prohibited public bucket | advisory `true` | success | `execution=complete`, `verdict=red` |
| Evidence from another revision | advisory `true` | success | `execution=complete`, `verdict=amber` |
| Synthetic pull-request merge commit | advisory `false` | success | `execution=complete`, `verdict=green` |
| Invalid required policy | advisory `true` | failure (exit 3) | `execution=error`, `verdict=error` |

The prepared consumer policy requires the revision in JUnit. [`prepare_action_repo.py`](prepare_action_repo.py)
writes the actual `HEAD` SHA into the test suite property, so a green result validates the checked-out
revision rather than trusting an unbound file. The `merge` scenario evaluates a synthetic `--no-ff` pull
request merge commit, matching the checkout GitHub produces for `pull_request` events. The `action/` checkout is ignored by the consumer
repository, keeping the evaluator source out of the application scan.

Reports are appended to the GitHub job summary and uploaded as artefacts named
`tsumikai-<scenario>-<advisory>`. Only `tsumikai-report.md` and `tsumikai-decision.json` are uploaded; no
Terraform plans, credentials or raw evidence are published. Because `GITHUB_STEP_SUMMARY` is isolated per
step, the Action exposes a copy of the markdown it wrote through its `summary` output and the assertion
reads that copy.

## Evidence provenance jobs

`provenance / produce` writes a JUnit file and its [evidence manifest](../docs/provenance.md) and uploads
both as one artifact. `provenance / verify` downloads them and asks the GitHub API about the run. It
asserts three things: the evidence is `verified`; the same evidence claimed for another job is
`producer_mismatch`; and the file, once changed after upload, is `integrity_failure`.

## Permissions, forks and merge queues

- The workflow triggers on `pull_request` and `merge_group`, never `pull_request_target`, and requests
  only `contents: read`. One job, `provenance / verify`, adds `actions: read` so it can read its own run,
  jobs and artifact. It uses no repository secrets, so fork pull requests run the same way as branches
  from the repository itself.
- The application checkout is unprivileged. There is no privileged follow-up job that executes candidate
  code, and the Action does not receive deployment credentials.
- Policy, model, exceptions and baseline are read from the base revision, so a candidate cannot approve
  itself. `.tsumikai/`, `.github/workflows/` and the Action revision should be protected by CODEOWNERS in a
  real consumer repository.
- `merge_group` is handled in both this workflow and the consumer template. In the consumer template the
  `base` input uses `github.event.merge_group.base_sha`; pull requests fall back to `GITHUB_BASE_REF`.
- The suite intentionally has no path filters. Every pull request reruns it, so a change to `action.yml`,
  the source, the consumer example or the fixtures cannot merge with a skipped integration check.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `missing-base` exits 0 | The checkout contains a `origin/does-not-exist`-like ref. The scenario needs a git repository whose base ref is absent; do not stub it out. |
| `stale-evidence` is green | Revision binding was removed. Keep `evidence.require_revision: true` and name the revision in the suite properties. |
| The Action step says `execution=error` | Read `tsumikai-report.md`. An invalid policy, unreadable evidence, missing comparison base and interrupted evaluator are operational failures, not security decisions. |
| A matrix scenario failed but the required check passed | The required job is `action integration required`. Do not require individual matrix jobs in branch protection. |
| The consumer scan sees `action/` or `junit.xml` | Confirm `.gitignore` contains the Action checkout path and that the consumer has an initial git commit. In a git repository tsumikai reads tracked files only. |
| Fork pull requests cannot upload artefacts | `actions/upload-artifact` works with the read-only token; if a repository disables it, keep the job conditions and remove only the upload step. |
| Advisory run fails | Advisory does not hide a run error (exit 3). Check `execution`, not `verdict`, first. |

## What this does not cover

- GitHub Marketplace publication, which is out of scope for the Action integration issue.
- Evidence provenance on CI systems other than GitHub Actions. The `provenance` jobs below cover GitHub;
  elsewhere a manifest is reported as `unverified`. See [Evidence provenance](../docs/provenance.md).
- Merge queue behaviour of a specific repository's branch protection settings. The workflow handles the
  `merge_group` event; platform configuration remains a repository-owner step.
