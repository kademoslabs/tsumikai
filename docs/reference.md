# Reference

Commands, exit codes, configuration, threat rules and the JSON output.

[← Documentation index](README.md)

- [Commands](#commands)
- [Exit codes](#exit-codes)
- [Configuration](#configuration)
- [Threat rules](#threat-rules)
- [Statuses](#statuses)
- [JSON output](#json-output)

## Commands

| Command | Purpose |
|---|---|
| [`tsumikai check`](#tsumikai-check) | Threat-model a change, or the whole repository, and decide. |
| `tsumikai impact [--format json]` | What a change affects: routes added, edited and removed, routes reached through changed functions (with the function names), invariants whose flow changed, and how many of the applicable controls are proven, observed or outstanding. Needs a base. |
| `tsumikai architecture [--format json]` | The cross-component architecture a change touches: directly and indirectly affected components, flows, trust boundaries, invariants, unresolved assumptions and cycles. |
| `tsumikai doctor [--repo DIR]` | Readiness check: git history, comparison target, `.tsumikai/` validity, what can and cannot be analysed, which required control tests are bound. Exits 1 if it finds a problem. Never gates. |
| `tsumikai explain <TSM-ID>` | One threat: why it was raised, the evidence considered, the bound tests, and what clears it. A unique prefix of the ID is enough. |
| `tsumikai coverage` | Files analysed and not analysed, each element's controls with their status, categories ruled out and why, and every bound test. |
| `tsumikai evidence manifest --junit FILE…` | Run in the job that produced the evidence: write `tsumikai-evidence.json`, the [evidence manifest](provenance.md). Flags: `--findings`, `--hypotheses`, `--out`, `--job`, `--artifact`, `--status`, `--environment`, `--producer`, and overrides for values read from the CI environment. |
| `tsumikai evidence verify --manifest FILE…` | Check evidence files against their manifests without running the gate. Exit 0 every file verified, 1 otherwise, 3 the CI provider could not be asked. Flags: `--junit`, `--findings`, `--hypotheses`, `--repository`, `--revision`, `--workflow`, `--job`, `--max-age-hours`, `--format json`. |
| `tsumikai validate [--repo DIR]` | Check the `.tsumikai/` files in the working tree. Exits 1 if there are errors. |
| `tsumikai controls [ID] [--repo DIR]` | List the control catalogue, including controls the repository's model defines, or show one control. |
| `tsumikai story [--control ID]…` | Print security acceptance criteria for story refinement. |
| `tsumikai baseline [--repo DIR] [--junit FILE]…` | Write `.tsumikai/baseline.yaml` from today's open threats. |
| `tsumikai promote FILE [--pick N --control CTL-ID --accepted-by WHO] [--id ID] [--severity LEVEL] [--dry-run] [--repo DIR]` | Write a scenario from a hypotheses file into the model as an accepted threat. Without `--pick`, list the scenarios. Edits `.tsumikai/model.yaml` in the working tree only. [Details](model.md#accepted-threats) |
| `tsumikai init [--repo DIR]` | Scaffold `.tsumikai/`. Keeps files that exist. |
| `tsumikai hypothesize [--out FILE] [--provider NAME] [--model ID] [--base-url URL] [--api-key-env NAME] [--trace FILE] [--max-steps N] [--exclude GLOB] [--effort LEVEL] [--verbose]` | Optional. An agent reads the repository with read-only tools and proposes scenarios the rules may have missed. Sends the source it reads to the model provider you choose: `anthropic` (default), `openai`, `gemini`, or any OpenAI-compatible address given with `--base-url`. [Details](agents.md#the-built-in-scenario-agent) |

`explain`, `coverage` and `impact` take the same scope and evidence flags as `check`. With no base given
or detected, `explain` and `coverage` review the whole repository.

### `tsumikai check`

**What to compare**

| Flag | Meaning |
|---|---|
| `--repo DIR` | Repository to evaluate. Default: the current directory. |
| `--base REF` | Git ref of the target. The merge base with it is used. Default: detected from the CI environment, or `TSUMIKAI_BASE`. |
| `--base-dir DIR` | A directory snapshot to compare against. No git needed. |
| `--full` | Review the whole repository. Everything not in the baseline counts as new. |
| `--head REF` | Git ref to evaluate. Default: the working tree (tracked files only; see [which files a local assessment reads](getting-started.md#which-files-a-local-assessment-reads)). |
| `--revision LABEL` | Revision to bind the decision to. Default: git `HEAD`. |
| `--environment NAME` | Target environment for a deployment gate. Applies only exceptions valid for it. |

**Evidence**

| Flag | Meaning |
|---|---|
| `--junit FILE` | JUnit XML from this revision's test run. Repeatable. |
| `--tf-plan FILE` | Output of `terraform show -json`: the effective configuration. |
| `--base-tf-plan FILE` | The same for the base revision, to compare plan with plan. |
| `--findings FILE` | SARIF from an external scanner. Repeatable. |
| `--evidence-manifest FILE` | [Evidence manifest](provenance.md) written by the job that produced the JUnit or SARIF files. Repeatable. |
| `--provenance-provider auto\|github-actions\|none` | CI provider asked to confirm where evidence came from. Default: `auto`, which uses GitHub Actions when the job has a token. |
| `--hypotheses FILE` | JSON list of proposed scenarios. |
| `--reviewed-by ID` | A designated reviewer approved this change, as attested by the pipeline. Clears coverage gaps, removed guard registrations, hypotheses and architecture review items only. |
| `--inputs-approved-by ID` | A code owner approved this revision's `.tsumikai/` edits, as verified by the pipeline. Used only with policy `inputs_from: head-if-codeowners`. |

**Output**

| Flag | Meaning |
|---|---|
| `--format console\|markdown\|json` | What to print. Default: `console`. |
| `--report FILE` | Write the markdown report. |
| `--json FILE` | Write the full decision. |
| `--advisory` | Do not enforce: exit 0 for any completed decision. The report still shows the real verdict. A run error still exits 3. |

When `GITHUB_STEP_SUMMARY` and `GITHUB_OUTPUT` are set, the report and the outputs `execution`,
`verdict` and `tm_update_needed` are written to them.

## Exit codes

| Code | `check` | Other commands |
|---|---|---|
| `0` | Green, or any completed decision with `--advisory`, or amber when policy sets `amber_blocks: false`. | Success. |
| `1` | Red. | `validate`: errors found. `explain`, `controls`: no such ID. |
| `2` | Amber. | — |
| `3` | No verdict: the run could not establish a trustworthy decision. Also a usage error. | `explain`, `coverage`, `hypothesize`: the run failed. |

## Configuration

Four files in `.tsumikai/`, all read from the target branch during a change review
([why](model.md#a-change-cannot-approve-itself)). An unknown key or an invalid value makes `check` exit 3
rather than fall back to a default.

### `model.yaml`

| Key | Type | Meaning |
|---|---|---|
| `service.name` | string | Used in threat IDs. Changing it changes every ID. |
| `service.owners` | list | The first is the default owner of baseline entries. |
| `service.exposure` | `internet` \| `internal` | `internal` lowers every route's severity by one step. Default: `internet`. |
| `service.multi_tenant` | bool | `true` turns on the tenant-isolation rule. |
| `service.default_sensitivity` | `public` \| `internal` \| `confidential` \| `restricted` | For routes not mapped to an asset. |
| `assets[]` | list | `id`, `sensitivity`, `tenant_scoped`, `exposure` (`private` \| `public`, public needs `approved_by`), `routes` (globs), `resources` (Terraform addresses). |
| `routes.privileged` | globs | Operations that need a permission check. `"/admin/*"` or `"DELETE /users/*"`. |
| `routes.owned` | globs | Routes that serve records belonging to one user, such as `"/orders/*"`. Each needs `CTL-OBJECT-OWNERSHIP`. Leave it out and the rule does not exist for the service. |
| `routes.expensive` | globs | Operations that need rate limiting. |
| `routes.public[]` | list | `route`, `approved_by`, `reason`. Without `approved_by` the route must still authenticate, and `validate` warns. A plain string such as `"/health"` has no approver, so it is not enough. |
| `conventions.<name>` | map | `markers` (names recognised as the control), `checks` (conditions of an `if` that opens a Python handler and leaves it, see [Inline checks](model.md#inline-checks)), `strict` (bool), `example` (snippet shown in remediation). Names: `authentication`, `authorization`, `tenant_isolation`, `object_ownership`, `audit_logging`, `rate_limiting`, `input_validation`. |
| `assumptions[]` | list | `id`, `control`, `scope` (route globs), `statement`, `confirmed_by`, `review_by` (date). |
| `components[]` | list | `id`, `type` (`service`, `worker`, `queue`, `data_store`, `database`, `storage`, `external`, `infrastructure`), `name`, `paths` (repository globs), `description`. See [Cross-component architecture](architecture.md). |
| `flows[]` | list | `id`, `source` and `destination` (component ids), `data`, `origin` (`declared`, `observed`, `inferred`), `confidence` (`confirmed`, `provisional`), `description`. An inferred flow is always provisional. |
| `trust_boundaries[]` | list | `id`, `name`, `components` (member ids), `description`. A flow crosses a boundary when exactly one endpoint is a member. |
| `invariants[]` | list | `id`, `statement`, `applies_to`, `flows`, `components`, `required_controls`, `severity`, `owner`. One of `applies_to`, `flows` or `components` is required. `required_controls` is a list of control IDs (all required) or nested `all_of` / `any_of` groups. See [Invariants](model.md#invariants) and [Combining controls](model.md#combining-controls). |
| `controls.<CTL-ID>` | map | Controls defined by this repository: `name` and `enforce` (required), `acceptance`, `stride`, `cwe`, `mitigation`, `residual`, `test`. Cannot redefine a built-in control. See [Defining your own controls](model.md#defining-your-own-controls). |
| `scope.ignore` | globs | Paths owners assert are out of scope. |

### `policy.yaml`

| Key | Default | Meaning |
|---|---|---|
| `gate.block_at` | `high` | Confirmed new, worsened or reopened risk at or above this severity is red. |
| `gate.review_at` | `high` | Unresolved risk at or above this severity is amber. |
| `gate.amber_blocks` | `true` | Amber exits 2. `false` makes amber exit 0. |
| `gate.existing_debt` | `advisory` | `advisory` \| `baseline-only` \| `gate`. See [the model guide](model.md#keep-four-different-records-distinct). |
| `gate.convention_breach` | `block` | `block` \| `review`. A strict marker is absent and nothing verifies the control. |
| `gate.coverage_gaps` | `review` | `review` \| `advisory`. Whether a changed file tsumikai cannot analyse is amber. |
| `gate.inputs_from` | `base` | `base` \| `head-if-codeowners`. |
| `gate.reopen_on_change` | `true` | An existing open threat re-enters the gate when its handler, or code it calls, changes. |
| `mandatory_controls` | `CTL-TENANT-ISOLATION`, `CTL-OBJECT-OWNERSHIP`, `CTL-AUTHZ`, `CTL-DATA-EXPOSURE` | Controls that need a passing bound test. |
| `allowed_public_ports` | `[80, 443]` | Ports that may be open to the internet. |
| `debt_due_days` | critical 7, high 30, medium 90, low 180 | Due dates written by `tsumikai baseline`. |
| `evidence.require_revision` | `false` | `true` refuses JUnit files that do not name their revision. |
| `evidence.provenance.mode` | `report` | `off` \| `report` \| `require`. With `require`, only evidence a CI provider confirmed is used. See [Evidence provenance](provenance.md). |
| `evidence.provenance.repository` | the CI job's repository | `owner/name` that evidence must come from. |
| `evidence.provenance.producers` | `[]` | Approved producers: a list of `{workflow, jobs}`. Every job listed must have produced complete evidence. Required with `require`. |
| `evidence.hypotheses.required` | `false` | `true` holds a change to the model for review unless a hypotheses file from an approved job is supplied and verified. See [Independent scenarios](provenance.md#independent-scenarios). |
| `evidence.hypotheses.producers` | `[]` | Jobs approved to propose scenarios: a list of `{workflow, jobs}`. Separate from the producers of test evidence. Required with `required: true`. |
| `evidence.provenance.max_age_hours` | `24` | Evidence older than this is `expired`. |
| `external_findings.trusted` | `[]` | `"tool/rule"` globs whose findings may block without triage. |

### `exceptions.yaml`

```yaml
exceptions:
  - fingerprint: TSM-1A2B3C4D5E6F     # the threat ID
    reason: "…"
    owner: "@team"
    approved_by: "@appsec"
    expires: 2027-01-31
    environments: [staging]            # optional; default: all
    compensating_control: "…"          # optional
```

An entry missing `approved_by`, `owner`, `reason` or `expires`, past its expiry, or for another
environment is not applied, and the report says why.

### `baseline.yaml`

Written by `tsumikai baseline`. Each entry under `debt` has `fingerprint`, `title`, `severity`, `owner`
and `due`.

## Threat rules

### Routes

| Rule | STRIDE | Control | Raised when |
|---|---|---|---|
| `TM-S-AUTHN` | Spoofing | `CTL-AUTHN` | Every route, unless the model approves it as public. |
| `TM-T-INPUT` | Tampering | `CTL-INPUT-VALIDATION` | The method is POST, PUT or PATCH. A typed request model counts as the control. Severity is capped at medium. |
| `TM-R-AUDIT` | Repudiation | `CTL-AUDIT` | The route is privileged, or it changes confidential or restricted data. Capped at medium. |
| `TM-I-TENANT` | Information disclosure | `CTL-TENANT-ISOLATION` | The service is multi-tenant and the route's asset is tenant-scoped, or, with no asset mapped, the route takes an object reference. |
| `TM-I-OWNER` | Information disclosure | `CTL-OBJECT-OWNERSHIP` | The model lists the route under `routes.owned`. |
| `TM-D-RATE` | Denial of service | `CTL-RATE-LIMIT` | The route is public, declared expensive, or an authentication endpoint on an internet-facing service. Capped at medium. |
| `TM-E-AUTHZ` | Elevation of privilege | `CTL-AUTHZ` | The model declares the route privileged, or its path looks administrative (`admin`, `internal`, `manage`, …). |

For each route the report lists every category, either as a threat or with the reason it was ruled out.

### Other elements

| Rule | Raised when |
|---|---|
| `TM-ACCEPTED` | An accepted threat in the model (`threats:`) has no passing test bound to it, or its bound test failed. |
| `TM-INVARIANT/<control>` | A model invariant has no passing test bound to it for that control. |
| `TM-INVARIANT/any_of(<controls>)` | A composed requirement on an invariant is not met: none of the alternatives has a passing bound test, or one of them has a failing test. Nested groups appear the same way, for example `any_of(CTL-A,all_of(CTL-B,CTL-C))`. |
| `SHARED-CONTROL-CHANGED` | The implementation of a function the model names as a control marker changed, and routes that rely on it lack a passing bound test. |
| `TF-PUBLIC-STORE` | A storage bucket or container allows public access, or its public-access safeguard is off. |
| `TF-PUBLIC-DB` | A database is publicly accessible or accepts connections from any address. |
| `TF-OPEN-ADMIN-PORT` | An administrative or database port is open to the internet. |
| `TF-OPEN-PORT` | A port outside `allowed_public_ports` is open to the internet. |
| `TF-IAM-ADMIN` | A grant of every action on every resource, or an owner-level role. |
| `TF-IAM-PRIVESC` | A grant that lets its holder escalate privileges. |
| `TF-IAM-BROAD` | A service-wide wildcard grant on every resource. |
| `TF-IAM-OPEN-TRUST` | A role any principal can assume, with no condition. |
| `GHA-PWN-REQUEST` | A privileged workflow trigger checks out and runs pull-request code. |
| `GHA-SCRIPT-INJECTION` | Untrusted event text is interpolated into a shell step. |
| `GHA-WRITE-ALL` | The workflow token has write-all permissions. |
| `GHA-UNPINNED-ACTION` | A third-party action is referenced by a mutable tag. |
| `HYP-…` | A hypothesis supplied with `--hypotheses`. |
| `HYP-REQUIRED` | Policy requires scenarios from an approved job, and none were supplied or their origin is not verified. |

Scanner findings from `--findings` appear as `EXT-<tool>-<rule>`. Severity comes from the SARIF
`security-severity` score where present, otherwise from the result level.

Rules that did not fire are not proof of absence.

## Statuses

**Threat ID.** `TSM-` plus 12 hex digits, derived from the service name, the element and the rule. It is
stable across runs and line moves.

| Field | Values |
|---|---|
| `status` | `verified` (passing bound test) · `implemented` (seen in code or owner-confirmed) · `unverified` (seen, but a test is required) · `not_evidenced` · `hypothesis` · `finding` · `missing` (prohibited configuration) · `convention_breach` · `failed` |
| `confidence` | `confirmed` · `unresolved` · `hypothesis` |
| `change` | `new` · `worsened` · `reopened` · `existing` |
| `disposition` | `block` (red) · `review` (amber) · `advisory` (below thresholds) · `debt` · `accepted` (exception) · `mitigated` |

Only `new`, `worsened` and `reopened` threats can gate, unless policy `existing_debt` says otherwise.

## JSON output

Written by `--json FILE` or `--format json`. `schema_version` is `2`.

| Field | Contents |
|---|---|
| `execution` | `complete` or `error`. |
| `verdict` | `green`, `amber`, `red`; `null` on error. |
| `enforcement`, `exit_code` | `enforcing` or `advisory`, and the code the process returned. |
| `error` | On error only: the reason. |
| `service`, `revision`, `base`, `environment`, `date` | What was evaluated. |
| `policy` | `source`, `sha256` (digest of the policy text), `gate`, `mandatory_controls`. |
| `inputs` | `read_from`, and `proposed_not_applied`: `.tsumikai/` files the change edits. |
| `evidence_inputs` | The JUnit, plan, SARIF, manifest and hypotheses files and attestations supplied. |
| `provenance` | `mode`, `provider` (who confirmed, or `null`), `evidence[]` (per file: `file`, `kind`, `state`, `reason`, `manifest`, `repository`, `workflow`, `job`, `run_id`, `run_attempt`, `digest`, `observed_by`) and `manifests[]` (`path`, `state`, `reason`). States are listed in [Evidence provenance](provenance.md#the-states). |
| `hypotheses` | `required` (policy), `file`, `provenance` (the file's state, or `null`), `proposed_by` (what the scenarios say about their author; not checked), `satisfied` (the file's origin is verified). |
| `accepted_threats[]` | Threats under `threats:` in the model: `id`, `element`, `title`, `control`, `accepted_by`, `status`. |
| `gate_items[]` | Each reason for amber or red: `level` (`block` or `review`), `fingerprint`, `control`, `rule`, `element`, `title`, `reason`, `clears`. |
| `impact` | For a change review: `files_changed`, `routes_added`, `routes_changed_directly`, `routes_affected_indirectly` (each with `via`, the changed functions it reaches), `routes_removed`, `other_elements_changed`, `invariants_affected`, `accepted_threats_affected`, and the `controls_*` counts. `null` in a full review. |
| `architecture` | When components, flows or boundaries are declared: counts, `direct_components`, `upstream_components`, `downstream_components`, `indirect_components` (with `direction`, `hops` and `via`), `flows_affected`, added/removed/changed `flows_*` and `components_*`, `flows_detached` (still declared, endpoint component gone), `declared` (the graph itself: `components`, `flows` with `crosses`, `boundaries`), `boundaries_*` and `boundaries_crossed`, `invariants`, `controls_to_reassess`, `unresolved_assumptions`, `cycles`, `unmapped_files`. Also present as `impact.architecture` for a change review. |
| `untracked[]` | Untracked files in the working tree that tsumikai would read and did not evaluate. Empty when the head is a git ref. |
| `capabilities[]` | What was recognised in the whole repository: `component`, `state` (`supported`, `partial`, `inventory_only`, `unsupported`, `unknown`, `excluded`), `reason`. |
| `contract` | When an OpenAPI document is present, the [API inventory reconciliation](supported-stacks.md#openapi-is-reconciled-not-trusted). `summary`: a count per state. `operations[]`: `state` (`matched`, `source_only`, `specification_only`, `ambiguous`, `conflicting`, `unresolved`), `method`, `path`, `scope`, `source` (`method`, `path`, `file`, `line`, `framework`, or `null`), `specification` (`method`, `path`, `document`, `operation_id`, `also_in`, or `null`), `normalised` (matched with different parameter names), `reason`, `candidates`. `documents[]`: `path`, `scope`, `operations`, `state` (`read`, `empty`, `incomplete`). The earlier lists remain: `correlated`, `undocumented`, `unimplemented`. |
| `model_diff[]` | Elements added, changed, removed or in scope, with their facts and evidence states. |
| `stride` | Per element, each STRIDE category: applicable or not, and why. |
| `coverage` | Changed files by class (`analysed`, `no-impact`, `ignored`, `delegated`, `gate-config`) and `gaps[]`: `where`, `reason`, `clears`, `reviewed_by`, and for a framework tsumikai does not extract, `framework`. A Django URL configuration also has `construct: url-configuration`. |
| `bindings[]` | Each bound test: `control`, `target`, `test`, `where`, `outcome`, `added_in_this_change`. |
| `threats[]` | Every threat with status, confidence, change, disposition, evidence, exception and remediation. |
| `exception_problems[]` | Exceptions that were not applied, and why. |
| `ctm` | `tm_update_needed` and the checklist items the change triggered. |
| `notes[]` | Everything else a reader should know: stale files, unmatched bindings, input warnings. |

On error the object holds only `tool`, `schema_version`, `execution`, `verdict`, `error`, `enforcement`
and `exit_code`.
