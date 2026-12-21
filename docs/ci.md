# CI and deployment runbook

**For:** DevOps and platform engineers. **You will:** wire tsumikai into a pull-request pipeline, a
deployment gate and a scheduled review, on any CI system.

tsumikai is a command-line program. Nothing in it is specific to one CI product. Ready-to-copy
configurations are in [`examples/ci/`](../examples/ci): [CircleCI](../examples/ci/circleci.yml) and
[GitHub Actions](../examples/ci/github-actions.yml), which uses the composite action in
[`action.yml`](../action.yml). The Action's own reproducible scenarios, advisory/enforcement checks,
expected job conclusions and troubleshooting are in
[Action integration](../integration/README.md).

[← Documentation index](README.md)

## At a glance

| The pipeline provides | Why |
|---|---|
| A full clone | The merge base with the target branch must be reachable. If it is not, the run exits 3 instead of comparing against nothing. |
| The comparison target | Detected from the CI system's own variables (table below). Elsewhere, set `TSUMIKAI_BASE` or pass `--base`. |
| Evidence from the same job and checkout | JUnit XML, the Terraform plan JSON if infrastructure changed, SARIF from scanners. |
| A step that acts on the exit code | `0` green, `1` red, `2` amber, `3` no verdict. |
| The test step's own result, preserved | tsumikai judges only tests bound to controls. Any other test failure must still fail the job. |

| CI system | Variable read for the target |
|---|---|
| Any | `TSUMIKAI_BASE` (takes precedence) |
| CircleCI | None: CircleCI does not tell a job its pull request's target branch. Set `TSUMIKAI_BASE`, for example `origin/main`. |
| GitHub Actions | `GITHUB_BASE_REF` |
| GitLab CI | `CI_MERGE_REQUEST_DIFF_BASE_SHA`, `CI_MERGE_REQUEST_TARGET_BRANCH_NAME` |
| Azure Pipelines | `SYSTEM_PULLREQUEST_TARGETBRANCH` |
| Bitbucket Pipelines | `BITBUCKET_PR_DESTINATION_BRANCH` |
| Jenkins multibranch | `CHANGE_TARGET` |
| Buildkite | `BUILDKITE_PULL_REQUEST_BASE_BRANCH` |
| Drone | `DRONE_TARGET_BRANCH` |
| Woodpecker | `CI_COMMIT_TARGET_BRANCH` |

Branch names are resolved as `origin/<branch>`, and the merge base with it is used.

## Pull requests

1. **Choose an immutable candidate.** Record the actual checkout SHA and the resolved target SHA. Use the
   same candidate for tests, external reports and the decision. The default GitHub `pull_request`
   checkout is a synthetic merge commit, so a scanner run against the branch head covers a different
   revision and its report is ignored as stale.
2. **Make the comparison reproducible.** Fetch enough history for the intended comparison. Use the actual
   target, including release branches. tsumikai compares against the **merge base**, not the tip of the
   target. An unavailable base is an incomplete run (exit 3).
3. **Use a trusted evaluator.** Pin the tsumikai release or commit, and the action revision,
   independently of the candidate. Keep the workflow, `.tsumikai/`, owners and approval path protected.
   Do not run candidate scripts with deployment credentials or write permissions: use `pull_request`,
   never `pull_request_target`.
4. **Generate fresh evidence.** Start with an empty result location and do not restore `junit.xml` from a
   cache. Bind the results to the revision (below).
5. **Collect results after a failed test attempt.** Let tsumikai run when tests fail, and keep the test
   failure. A fixture error, a missing report and a failed security assertion have different causes and
   tsumikai reports them differently.
6. **Publish one final check.** Publish the report even when evidence is incomplete. In enforcement,
   amber or red holds the merge and exit 3 fails the job as a run error.
7. **Re-evaluate the actual merge candidate.** If a merge queue is enabled, handle `merge_group` as well
   as `pull_request`.

GitHub treats a skipped required check as successful. Do not put path filters or a job-level `if:` on
the gate job. tsumikai classifies an editorial-only change as green itself, with the reason, so the job
can run on every change.

Only tracked files are evaluated, so files the pipeline writes into the workspace (the JUnit XML, the
report) are not mistaken for part of the change.

See GitHub's documentation on
[events and merge commits](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows),
[protected branches](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches)
and [secure use of Actions](https://docs.github.com/en/actions/reference/security/secure-use).

### Recipes

Each recipe captures both exit codes with `|| var=$?`, which works in shells that stop on the first
error, then fails for the gate first and the tests second.

**CircleCI**

```yaml
version: 2.1
jobs:
  threat-model:
    docker:
      - image: cimg/python:3.12
    environment:
      TSUMIKAI_BASE: origin/main          # the branch pull requests target
    steps:
      - checkout
      - run: git fetch origin main
      - run: python -m pip install -r requirements.txt "tsumikai==<version>"
      - run:
          name: Tests
          command: |
            mkdir -p test-results
            tests=0; python -m pytest --junitxml=test-results/junit.xml || tests=$?
            echo "export TESTS_EXIT=$tests" >> "$BASH_ENV"
      - run:
          name: Threat model
          command: |
            gate=0
            tsumikai check --junit test-results/junit.xml --report tsumikai-report.md --json tsumikai-decision.json || gate=$?
            echo "export GATE_EXIT=$gate" >> "$BASH_ENV"
      - store_test_results: {path: test-results}
      - store_artifacts: {path: tsumikai-report.md}
      - store_artifacts: {path: tsumikai-decision.json}
      - run:
          name: Enforce the decision, then the tests
          command: |
            if [ "$GATE_EXIT" -ne 0 ]; then exit "$GATE_EXIT"; fi
            exit "$TESTS_EXIT"
workflows:
  pull-request:
    jobs:
      - threat-model:
          filters: {branches: {ignore: main}}
```

The test and gate steps record their exit codes instead of failing, so the report and test results are
stored on every run; the last step fails the job. `TSUMIKAI_BASE` names the target because CircleCI
does not provide it: use the real target for release branches. The job is skipped on `main` itself,
where there is nothing to compare; run a scheduled `--full` review there instead. Require the
`threat-model` status in the Git host's branch rules. The same file is in
[`examples/ci/circleci.yml`](../examples/ci/circleci.yml).

**GitLab CI**

```yaml
threat-model:
  stage: test
  rules: [{if: $CI_PIPELINE_SOURCE == "merge_request_event"}]
  variables: {GIT_DEPTH: "0"}
  script:
    - pip install "tsumikai==<version>"
    - tests=0; pytest --junitxml=junit.xml || tests=$?
    - gate=0; tsumikai check --junit junit.xml --report tsumikai-report.md --json tsumikai-decision.json || gate=$?
    - if [ "$gate" -ne 0 ]; then exit "$gate"; fi
    - exit "$tests"
  artifacts:
    when: always
    paths: [tsumikai-report.md, tsumikai-decision.json]
```

**Azure Pipelines**

```yaml
steps:
  - checkout: self
    fetchDepth: 0
  - script: pip install "tsumikai==<version>" && pytest --junitxml=junit.xml
    continueOnError: true
  - script: tsumikai check --junit junit.xml --report $(Build.ArtifactStagingDirectory)/tsumikai-report.md
```

`continueOnError` marks the run as partially succeeded when tests fail, so the failure stays visible.

**Jenkins (multibranch)**

```groovy
stage('Threat model') {
  when { changeRequest() }
  steps {
    sh 'git fetch origin "$CHANGE_TARGET"'
    sh '''
      pip install "tsumikai==<version>"
      tests=0; pytest --junitxml=junit.xml || tests=$?
      gate=0; tsumikai check --junit junit.xml --report tsumikai-report.md || gate=$?
      if [ "$gate" -ne 0 ]; then exit "$gate"; fi
      exit "$tests"
    '''
  }
  post { always { archiveArtifacts artifacts: 'tsumikai-report.md', allowEmptyArchive: true } }
}
```

**Anything else**

```sh
git fetch origin main
tests=0; pytest --junitxml=junit.xml || tests=$?
gate=0; TSUMIKAI_BASE=origin/main tsumikai check --junit junit.xml --report tsumikai-report.md || gate=$?
if [ "$gate" -ne 0 ]; then exit "$gate"; fi
exit "$tests"
```

**GitHub Actions** uses the composite action. Its outputs are `execution` (`complete` or `error`),
`verdict` and `tm_update_needed`. The integration suite exercises the composite Action on GitHub-hosted
runners in both advisory and enforcement modes; see [Action integration](../integration/README.md).

## Ownership and approvals

Adapt the paths and team to the repository. Review later matching patterns for unintended overrides.

```text
/.tsumikai/              @your-org/security-owners
/.github/CODEOWNERS      @your-org/security-owners
/.github/workflows/      @your-org/security-owners
```

A pattern identifies reviewers. Configure required code-owner approval in the hosting platform. A local
checkout can show the pattern; only the platform holds branch rules and the actual review state, and
tsumikai does not query it. Two flags let the pipeline pass on what it has verified:

| Flag | The pipeline is saying | Effect |
|---|---|---|
| `--reviewed-by <identity>` | A designated reviewer approved this change (an approval rule, a label only that group can set). | Clears coverage gaps, removed guard registrations, hypotheses and architecture review items. Never clears missing test evidence, a failed test or a prohibited configuration. |
| `--inputs-approved-by <identity>` | The Git host confirms a code owner approved this revision's `.tsumikai/` edits. | With policy `inputs_from: head-if-codeowners` and CODEOWNERS covering `.tsumikai/` on the target branch, the change's own model, exceptions and baseline are used. Without the flag they stay proposals. |

Both are recorded in the decision. Pass them only from a step that has checked.

See [GitHub code owners](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners).

## Test and scanner inputs

| Input | Use | If it is missing or unreadable | Still the pipeline's job |
|---|---|---|---|
| `--junit junit.xml` | Results for tests bound to controls and routes. | The run completes. Bound tests count as not run: amber where a test is required. | Confirm the producer and that collection was complete. |
| `--findings scan.sarif` | Scanner findings. A matching revision shows which code was scanned, not that a finding is true: amber for triage, red only for rules policy trusts. | Exit 3. A missing report is not "nothing found". | Confirm the scanner completed and covered the intended scope. |
| `--hypotheses h.json` | Reviewer or AI scenarios. Amber at most; a hypothesis never satisfies a test or fails a control. | Exit 3. | — |
| `--tf-plan plan.json` | The effective configuration, with variables resolved. | Exit 3. | Check the producing job, workspace and environment. Limit retention: a plan can hold sensitive values. |

Keep the JSON decision as a restricted artefact and publish the markdown summary. Never publish plan
JSON.

By default tsumikai checks the revision an evidence file names, and reports that its origin is
unverified. To accept results only from the workflow and job you approved, add an evidence manifest and
set `evidence.provenance.mode: require`: see [Evidence provenance](provenance.md). GitHub Actions is
the provider that can confirm a manifest in this release; on other systems the state stays
`unverified`, so keep `mode: report` there.

### Bind JUnit to the revision

JUnit XML has no standard field for the commit. Add a suite property named `tsumikai.revision` and set
`evidence.require_revision: true` in policy. Files from another revision are then ignored as stale, and
files that name none are refused.

```python
# conftest.py
import subprocess
import pytest

@pytest.fixture(scope="session", autouse=True)
def _revision(record_testsuite_property):
    sha = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    record_testsuite_property("tsumikai.revision", sha)
```

Reading the checkout's own `HEAD` matches what tsumikai evaluates on every CI system, including GitHub's
merge commits. For other runners, add `<property name="tsumikai.revision" value="…"/>` inside the suite's
`<properties>`, or post-process the file in the pipeline.

### Test advisory mode on a broken run

`--advisory` exits 0 for any completed decision, and the report still says amber or red. It does not
hide a run error: exit 3 stays exit 3. Check this once on a deliberately incomplete run, for example
with an unreachable base.

## Deployment

1. Identify the release revision, the target environment and the associated infrastructure plan. Verify
   their relationship using the deployment system.
2. In the approved planning job, render the saved plan. Keep plan files and their JSON out of public
   logs, comments and source control.

   ```bash
   terraform show -json tfplan > plan.json
   ```

3. Run the gate for the environment, with the fresh test evidence your policy requires for this revision.

   ```bash
   tsumikai check --base "$LAST_DEPLOYED_SHA" --environment prod --tf-plan plan.json --junit junit.xml
   ```

4. Review unresolved fields, inherited access settings and production-specific assumptions.
   `--environment` applies only exceptions valid for that environment.
5. Confirm the deployment uses the exact approved build and saved plan. If either changes, repeat the
   checks.

A saved plan expresses intended changes. Values unknown until apply are reported as gaps, and runtime
effect, such as whether objects in a bucket are actually readable, is not established by a plan. tsumikai
does not check that the artefact deployed is the build reviewed, or that the plan applied is the plan
evaluated. Enforce both in the deployment system.

See [Terraform plan representation](https://developer.hashicorp.com/terraform/internals/json-format) and
[sensitive values in JSON output](https://developer.hashicorp.com/terraform/cli/commands/show).

## Scheduled review and recovery

Run a full review on the default branch on a schedule, with fresh evidence.

```bash
tsumikai validate
tsumikai check --full --junit junit.xml
```

It surfaces what a change review leaves alone: expired exceptions, assumptions past their review date,
overdue debt, elements with no evidence, and stale exception or baseline entries. Assign the curator to
review them, and link repeat issues to their existing tickets. Schedule a separate architecture review
after major design changes.

If the gate itself fails (exit 3), read the stated reason, repair the input or the checkout, and rerun
against the same candidate with fresh evidence. For an exceptional deployment while the gate is broken,
follow the organisation's release exception process and record the override separately. It is not a
verified pass.

**Next:** [Evidence rules](evidence.md) · [Reference: `check` flags](reference.md#tsumikai-check)
