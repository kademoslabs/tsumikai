<p align="center">
  <picture>
    <source
      media="(prefers-color-scheme: dark)"
      srcset="docs/assets/tsumikai-dark.png">
    <img
      src="docs/assets/tsumikai-light.png"
      alt="tsumikai"
      width="480">
  </picture>
</p>

<p align="center">
  <strong>Continuous threat modelling for every pull request.</strong>
</p>

<p align="center">
  <a href="https://dl.circleci.com/status-badge/redirect/gh/kademoslabs/tsumikai/tree/main"><img src="https://dl.circleci.com/status-badge/img/gh/kademoslabs/tsumikai/tree/main.svg?style=shield" alt="CircleCI"></a>
  <a href="https://github.com/kademoslabs/tsumikai/actions/workflows/integration.yml"><img src="https://github.com/kademoslabs/tsumikai/actions/workflows/integration.yml/badge.svg" alt="Action integration"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/kademoslabs/tsumikai" alt="License"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.10%2B-blue" alt="Python 3.10+"></a>
  <a href="docs/reference.md#threat-rules"><img src="https://img.shields.io/badge/threat%20model-STRIDE-informational" alt="Threat model: STRIDE"></a>
  <a href="docs/ci.md"><img src="https://img.shields.io/badge/runs%20in-any%20CI-success" alt="Runs in any CI"></a>
  <a href="CONTRIBUTING.md"><img src="https://img.shields.io/badge/contributions-welcome-brightgreen" alt="Contributions welcome"></a>
</p>

Tsumikai (tsoo-mee-kai) finds the security-relevant changes in your code and infrastructure, applies STRIDE, checks each
required control against the implementation and the test evidence, and says what must change before you
merge. It is a command-line program, so it runs locally and in any CI/CD system.

<p align="center">
  <img
    src="docs/demo/02-pull-request.gif"
    alt="A pull request adds a download endpoint. tsumikai returns amber and names the missing tenant check, explains the threat, and returns green once the fix and its test are in."
    width="900">
</p>

On every change it answers five things:

1. What changed in the security architecture?
2. Which threats did that introduce or worsen?
3. Which controls are now required?
4. What evidence shows those controls work?
5. What exactly must the developer do about what is outstanding?

```text
🟡 AMBER — review required  (exports-api @ 0bcfba3)
  🟡 Cross-tenant access via GET /exports/{export_id}/download [critical, new]
       why:    mandatory control lacks passing evidence for this revision
       clears: A test bound with `@pytest.mark.tsumikai(control="CTL-TENANT-ISOLATION",
               route="GET /exports/{export_id}/download")` passes in the JUnit evidence for this revision.
  impact: 2 file(s) changed; routes: 1 added, 0 changed, 1 affected through code they call;
          controls: 4 apply, 1 proven, 1 outstanding
```

That change edited a shared data-access function and added one route. No existing route file was
touched, yet tsumikai reports the existing route that reaches the edited function, and the one control
still unproven.

One principle sits behind every rule: **the gate only claims what its evidence supports.** A confirmed
problem can fail a build. Missing evidence asks for review. Nothing it cannot read is silently passed.

It has been tested on six deliberately vulnerable open-source applications. On the three it had never
seen, it stopped 9 of 16 flawed changes on the first run and missed 7. The misses, the false alarms and
what was fixed afterwards are all in the [benchmark](benchmark/README.md).

## Contents

- [How it differs from a scanner](#how-it-differs-from-a-scanner)
- [What it does](#what-it-does)
- [What the result means](#what-the-result-means)
- [Install](#install)
- [Quick start](#quick-start)
- [Use it in CI](#use-it-in-ci)
- [Commands](#commands)
- [Configuration](#configuration)
- [What it reads](#what-it-reads)
- [Three rules worth knowing](#three-rules-worth-knowing)
- [Documentation](#documentation)
- [Limits](#limits)
- [Contributing](#contributing)
- [Security](#security)
- [License](#license)

## How it differs from a scanner

If you already run Semgrep, CodeQL or a similar scanner, keep running it. tsumikai does a different
job, and the two work together.

A scanner looks for code that is wrong: an injection, an unsafe call, a known bad pattern. tsumikai
looks for a protection that is missing. When a change adds an endpoint with no tenant check, no line
of that code is wrong, so there is nothing for a scanner to match. What is wrong is what is not there.

| | A code scanner | tsumikai |
|---|---|---|
| Asks | Is there a known flaw in this code? | Which protections does this change need, and is there proof they work? |
| Works from | Patterns and data flow in the code | Your team's own model: your login, permission and tenant checks, and which routes need them |
| Counts as proof | No finding | A passing test tied to the control, on the revision under review |
| When it cannot tell | Usually reports nothing | Asks for review, and says what would settle it |
| Finds injection, cross-site scripting and similar | Yes | No |

We ran the same 13 flawed changes through Semgrep and CodeQL with their standard rules. Neither
reported the missing check in any of them, and both found injection flaws in the same applications
that tsumikai has no rule for. [The comparison](benchmark/README.md#the-same-changes-through-two-scanners)

tsumikai reads scanner results too. Give it a SARIF file and a finding on the revision under review
joins the same decision, as something to triage. [Details](docs/evidence.md#scanner-findings)

## What it does

| Question | What tsumikai does |
|---|---|
| **1. What are we working on?** | Extracts routes, cloud resources and pipeline workflows from the target branch and from your change, and diffs them. Files it cannot analyse are listed as coverage gaps. |
| **2. What can go wrong?** | Applies STRIDE rules to each element. For every category it records a threat, or the reason it was ruled out. |
| **3. What are we going to do about it?** | Maps each threat to a control and gives the fix, a route in your repository that already applies it, a temporary mitigation, acceptance criteria and a test to write. |
| **4. Did we do a good job?** | Checks the evidence for each control, applies approved exceptions, compares with the target branch and evaluates policy. |

It follows Autodesk's Continuous Threat Modeling across delivery:

| Stage | Command |
|---|---|
| Story refinement | `tsumikai story` prints security acceptance criteria as "if you did X, then do Y". |
| Pull request | `tsumikai check` gates the change and flags a `potential-tm-update` when the model needs updating. |
| Deployment | `tsumikai check --environment prod --tf-plan plan.json` judges the effective configuration. |
| After release | `tsumikai check --full` on a schedule surfaces expired exceptions and assumptions, and overdue debt. |

## What the result means

| Result | Exit code | Meaning | Example |
|---|---|---|---|
| 🟢 **Green** | `0` | Every changed file is classified, no new or worsened threat is above policy, and required controls have a passing test on this revision. Accepted risks are shown. | The export endpoint is tenant-scoped and its cross-tenant test passes. |
| 🟡 **Amber** | `2` | Evidence is missing, or a person needs to decide. | A new route takes an object ID in a multi-tenant service and nothing shows the lookup is tenant-scoped. |
| 🔴 **Red** | `1` | A control demonstrably fails, or a prohibited configuration is present. | The cross-tenant test fails. A bucket the model classifies as private is made public. |
| ⚙️ **Error** | `3` | The run could not reach a trustworthy decision. There is no colour. | The target branch was not fetched. A setting in `policy.yaml` is misspelt. |

Things to know:

- **Only what the change affects can hold it.** Problems that already exist on the target branch are
  listed as debt. They re-enter the gate when a change removes their control, makes a test fail, or
  touches the code involved.
- **`--advisory` reports without enforcing.** A completed decision exits 0 and the report still says
  amber or red. A run error still exits 3.
- **Every item says what clears it.** `tsumikai explain TSM-…` gives the full reasoning for one threat.
- **One root cause is one line.** When several routes lack the same control for the same reason, the
  summary groups them; every item keeps its own ID in the detail.
- **Parsed is not the same as understood.** A file that uses a framework tsumikai does not extract
  (Django, gRPC, GraphQL and others) is reported as a coverage gap, and the report lists what it could
  and could not analyse in the repository.
- **An OpenAPI document is compared with the code, not trusted.** Each operation is reported as matched,
  source only, specification only, ambiguous, conflicting or unresolved. A declaration is never proof
  that a control is implemented.

More: [Reading and clearing a decision](docs/decisions.md).

## Install

Requires Python 3.10 or later. Change reviews need git.

```bash
python3 -m venv .venv && source .venv/bin/activate
python3 -m pip install tsumikai
tsumikai --version
```

In a pipeline, pin the version: `tsumikai==<version>`. To run unreleased code, install from the
repository: `python -m pip install "git+https://github.com/kademoslabs/tsumikai.git@<tag-or-commit>"`.

## Quick start

<p align="center">
  <img
    src="docs/demo/01-setup.gif"
    alt="Installing tsumikai, running doctor on an API that has never been threat-modelled, creating the model files and running the first full review."
    width="900">
</p>

**1. See it work on the bundled example**

```bash
git clone https://github.com/kademoslabs/tsumikai.git && cd tsumikai
tsumikai check --repo examples/exports-api --full \
  --junit examples/exports-api/evidence/junit.xml          # green
tsumikai check --repo examples/exports-api --full           # amber: three controls lost their test evidence
```

**2. Onboard your own service**

```bash
cd ../your-service
tsumikai init                                  # scaffold .tsumikai/
# edit .tsumikai/model.yaml with the service owner
git add .tsumikai && tsumikai validate         # check what you wrote
tsumikai doctor                                # is the repository ready, and what will not be analysed?

python3 -m pytest --junitxml=junit.xml
tsumikai check --full --junit junit.xml --advisory    # see where you stand
tsumikai baseline --junit junit.xml                   # record what stays open as owned, dated debt
```

Merge `.tsumikai/` to your default branch in its own reviewed change.

**3. Review a change**

```bash
git fetch origin main && git add -A
python3 -m pytest --junitxml=junit.xml
tsumikai check --base origin/main --junit junit.xml
```

Staging matters: a local assessment reads tracked files only. A new file stays out until `git add`, and
`tsumikai doctor` lists any untracked files it will not evaluate. Staging includes the file but does not
approve it. See [Which files a local assessment reads](docs/getting-started.md#which-files-a-local-assessment-reads).

**4. Clear an amber result** by binding a test to the control and the route:

```python
@pytest.mark.tsumikai(control="CTL-TENANT-ISOLATION", route="GET /exports/{export_id}/download")
def test_download_respects_tenant(client, tenant_a_headers, tenant_b_headers, export_b):
    own = client.get(f"/exports/{export_b.id}/download", headers=tenant_b_headers)
    assert own.status_code == 200                      # the owner succeeds
    denied = client.get(f"/exports/{export_b.id}/download", headers=tenant_a_headers)
    assert denied.status_code == 404                   # another tenant is denied
```

In other languages, a comment above the test does the same:
`// tsumikai: verifies CTL-TENANT-ISOLATION on GET /exports/{id}/download`.

Full walkthrough: [First run and service onboarding](docs/getting-started.md).

## Use it in CI

tsumikai detects the target branch on GitLab CI, GitHub Actions, Azure Pipelines, Bitbucket Pipelines,
Jenkins, Buildkite, Drone and Woodpecker. Anywhere else, including CircleCI, set `TSUMIKAI_BASE`.

```sh
git fetch origin main
tests=0; pytest --junitxml=junit.xml || tests=$?
gate=0; tsumikai check --junit junit.xml --report tsumikai-report.md || gate=$?
if [ "$gate" -ne 0 ]; then exit "$gate"; fi
exit "$tests"
```

Ready-to-copy configurations: [CircleCI](examples/ci/circleci.yml) and
[GitHub Actions](examples/ci/github-actions.yml), which uses the composite action in
[`action.yml`](action.yml). Start in advisory mode (`--advisory`) and switch to enforcing once the team
trusts the decisions.

The Action is exercised end to end on GitHub-hosted runners by the
[action integration workflow](https://github.com/kademoslabs/tsumikai/actions/workflows/integration.yml),
with the reproducible scenarios and expected job conclusions in
[the integration suite](integration/README.md).

Recipes for each CI system, the deployment gate and scheduled reviews:
[CI and deployment runbook](docs/ci.md).

## Commands

| Command | Purpose |
|---|---|
| `tsumikai check` | Threat-model a change, or the whole repository with `--full`, and decide. |
| `tsumikai impact` | What a change affects: routes edited, routes reached through changed code, invariants, and the state of each control's evidence. |
| `tsumikai architecture` | The cross-component architecture a change touches: components, flows, trust boundaries and cycles. |
| `tsumikai explain TSM-…` | One threat: why it was raised, the evidence considered, and what clears it. |
| `tsumikai coverage` | What was analysed and how well, each control's evidence status, and what could not be seen. |
| `tsumikai doctor` | Check a repository is ready, and list the frameworks and files tsumikai cannot analyse in it. |
| `tsumikai validate` | Check the `.tsumikai/` files for unknown keys, invalid values and bad references. |
| `tsumikai controls [ID]` | List the control catalogue, or show one control in full. |
| `tsumikai story` | Security acceptance criteria for story refinement. |
| `tsumikai baseline` | Record today's open threats as owned, dated debt. |
| `tsumikai promote` | Write a scenario a reviewer accepted into the model. |
| `tsumikai init` | Scaffold `.tsumikai/`. |
| `tsumikai hypothesize` | Optional scenario agent (below). |

<p align="center">
  <img
    src="docs/demo/03-features.gif"
    alt="tsumikai impact, coverage and controls run on the example service."
    width="900">
</p>

Every flag: [Reference](docs/reference.md#commands). The recordings on this page are generated by
[`docs/demo/record.sh`](docs/demo/README.md).

## Configuration

Four files in `.tsumikai/` hold what code cannot say. `tsumikai init` creates them with every field
commented.

| File | Holds | Owner |
|---|---|---|
| `model.yaml` | Assets and sensitivity, tenancy, privileged and public routes, how your codebase implements each control, assumptions, business invariants (which can require several controls together or one of several alternatives), owner-declared components, directed data flows and trust boundaries, your own controls, out-of-scope paths. | Service owner |
| `policy.yaml` | Thresholds, mandatory controls, allowed public ports, trusted scanner rules. | Security and platform |
| `exceptions.yaml` | Time-boxed risk acceptances: threat ID, approver, owner, reason, expiry, environments. | Risk approver |
| `baseline.yaml` | Existing debt with an owner and a due date. | Curator |

Guides: [Service model and risk ownership](docs/model.md) and
[Cross-component architecture](docs/architecture.md). Every setting:
[Reference](docs/reference.md#configuration).

## What it reads

| Area | Supported |
|---|---|
| Application code | Python (FastAPI, Flask) by syntax tree. JavaScript/TypeScript (Express, Fastify, Koa-style, Next.js, NestJS), Go (gin, echo, chi, fiber, gorilla, `net/http`), Java/Kotlin (Spring MVC), C# (ASP.NET), PHP (Laravel) by pattern. |
| Any other stack | An OpenAPI or Swagger document, reconciled with the code: operations in one and not the other are reported. |
| Infrastructure | Terraform, as HCL or plan JSON, for AWS, Google Cloud and Azure. |
| Pipelines | GitHub Actions workflows. |
| Evidence | JUnit XML from any test runner. SARIF from any scanner. |

Depth and gaps for each: [Supported stacks and limits](docs/supported-stacks.md).

## Three rules worth knowing

**1. A change cannot approve itself.** Policy, model, exceptions and baseline are read from the target
branch. A change's own edits to them are listed as "proposed, not applied" and take effect once merged.
[Details](docs/model.md#a-change-cannot-approve-itself)

**2. Only a passing test proves a control.** A marker in code or an owner's assumption is enough for
ordinary controls. Tenant isolation, authorisation and data exposure need a passing bound test on the
revision under review. A skipped, errored, ambiguous or assertion-free test earns nothing, and a failing
one is red. [Details](docs/evidence.md)

**3. A scanner finding is a report, not a fact.** A SARIF finding for this revision is amber for triage.
It turns the gate red only for rules your policy lists as trusted. AI-proposed scenarios can raise amber
and never red. [Details](docs/evidence.md#scanner-findings)

### Optional AI pass

`tsumikai hypothesize --out h.json` runs an agent that looks for scenarios the rules may have missed on
the changed elements. It is shown what the change did, then reads and searches the rest of the
repository to follow the code. It can only read: it cannot write files, run commands or reach the
network. Each scenario must point at a line the agent actually read, or it is dropped.
`tsumikai check --hypotheses h.json` feeds the result to the gate as hypotheses.

The agent says whether each scenario is new with this change or was already possible. Only new ones
can hold a change. The others are listed as existing problems.

You choose the model provider:

```bash
export ANTHROPIC_API_KEY=...; pip install "tsumikai[ai]"; tsumikai hypothesize
export OPENAI_API_KEY=...;    tsumikai hypothesize --provider openai --model <model>
export GEMINI_API_KEY=...;    tsumikai hypothesize --provider gemini --model <model>
tsumikai hypothesize --base-url http://localhost:11434/v1 --model <model>     # a local or other server
```

It **sends the source it reads to that provider**, so it runs only when you invoke it. Files that
commonly hold credentials are never sent. [Details](docs/agents.md#the-built-in-scenario-agent)

When a reviewer agrees a scenario is real, `tsumikai promote` writes it into the model. From then on
it is raised on every run, a passing test bound to it clears it, and a failing one turns the result
red. [Details](docs/model.md#accepted-threats)

Scenarios can come from any agent or person. Policy can require that they come from a separate,
approved CI job, so the agent that wrote a change is not the only one asked what could go wrong with
it. [Details](docs/provenance.md#independent-scenarios)

## Documentation

| I want to… | Read |
|---|---|
| Install tsumikai and onboard a first service | [First run and service onboarding](docs/getting-started.md) |
| Understand an amber, red or error result | [Reading and clearing a decision](docs/decisions.md) |
| Write the test that proves a control | [Control cookbook](docs/controls.md) |
| Describe my service, own debt and exceptions | [Service model and risk ownership](docs/model.md) |
| Model components, data flows and trust boundaries | [Cross-component architecture](docs/architecture.md) |
| Wire a pipeline or a deployment gate | [CI and deployment runbook](docs/ci.md) |
| Let an AI coding agent run the check on its own change | [Using tsumikai with coding agents](docs/agents.md) |
| Refine a story, describe a change, file a ticket | [Story, change and risk templates](docs/templates.md) |
| Know exactly what counts as evidence | [Evidence rules](docs/evidence.md) |
| Bind a Go test in a module root package | [Go root-package example](docs/go-root-package.md) |
| Look up a flag, a setting, a rule or the JSON output | [Reference](docs/reference.md) |
| See how it does on known flaws | [Benchmark on OWASP Juice Shop, NodeGoat and VAmPI](benchmark/README.md) |
| Check whether my stack is supported | [Supported stacks and limits](docs/supported-stacks.md) |
| Maintain tsumikai | [Acceptance scenarios](docs/scenarios.md) |
| Run the Action integration suite | [Action integration](integration/README.md) |

Index: [docs/README.md](docs/README.md).

## Limits

The ones that matter most before you rely on a green:

- **Static analysis shows a control is applied, not that its logic is right.** That is why the mandatory
  controls need a passing test.
- **A local assessment reads tracked files only.** Uncommitted edits to tracked files are included, but a
  new file is not part of the working-tree snapshot until you stage it with `git add`. Staging makes it
  visible, not approved. [Details](docs/getting-started.md#which-files-a-local-assessment-reads).
- **Outside Python, extractors read one file at a time.** A router mounted or protected in another file
  is not seen. The usual result is an amber asking for a test.
- **The data-flow graph is owner-declared.** Queues, workers and trust boundaries are not discovered from
  code. Declare components, flows and boundaries in `model.yaml` and attach invariants to the flows.
  [Details](docs/architecture.md).
- **Who produced the evidence is checked only when you set it up.** By default a JUnit or SARIF file is
  tied to its revision and nothing more. With an evidence manifest on GitHub Actions, tsumikai also
  checks the repository, workflow, job and run. On other CI systems the result is `unverified`.
  [Details](docs/provenance.md).
- **Approvals are recorded, not verified.** `--reviewed-by` and `--inputs-approved-by` record what the
  pipeline says. tsumikai does not ask the Git host whether that person approved.
- **Not analysed:** Django views (Django routes are read as an inventory only), gRPC and GraphQL
  services, Rails, Rust, Kubernetes, CloudFormation, Dockerfiles, and pipeline files other than GitHub
  Actions. Changes to them are coverage gaps (amber), not passes.
- **Green means policy was met for what changed.** It does not mean no risk remains.

The full list, including what has not yet been exercised:
[Supported stacks and limits](docs/supported-stacks.md#limits).

## Contributing

Contributions are welcome, and a small one is enough: an example of a framework pattern tsumikai misses,
or a decision that was hard to act on. Start with [CONTRIBUTING.md](CONTRIBUTING.md), which says which
single file each kind of change touches.

```bash
python3 -m pip install -e ".[dev]"
python3 -m pytest
```

- [Report a confusing decision](https://github.com/kademoslabs/tsumikai/issues/new?template=decision.yml)
- [Contribute a framework example](https://github.com/kademoslabs/tsumikai/issues/new?template=framework.yml)
- [Acceptance scenarios](docs/scenarios.md): the gate's expected behaviour, mapped to the tests that
  assert it

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md). That includes any way to
obtain a green result that should not be green.

## License

[GNU General Public License v3.0](LICENSE).
