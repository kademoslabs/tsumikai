# Service model and risk ownership

**For:** service owners, curators and approvers. **You will:** decide what to record in `.tsumikai/`,
and who reviews each part.

The generated files in `.tsumikai/` are the starting point. `tsumikai init` scaffolds them with every
field commented, and `tsumikai validate` checks them. Field-by-field detail is in the
[reference](reference.md#configuration).

[← Documentation index](README.md)

## Who reviews each input?

| File | Read from | What the reviewer checks |
|---|---|---|
| `model.yaml` | Target branch | The service owner verifies assets, sensitivity, tenancy, privileged and public routes, external enforcement, conventions, invariants and exclusions against the actual architecture. |
| `policy.yaml` | Target branch, always | Security and platform owners agree which controls are mandatory, which exposures are allowed and which changes block delivery. |
| `exceptions.yaml` | Target branch | The risk approver verifies the exact threat, environment, reason, duration, owner and compensating control. |
| `baseline.yaml` | Target branch | The curator checks the issue existed before the feature, still has the same risk, and has an accountable owner and due date. |

### A change cannot approve itself

"Target branch" means the merge base of the change with its target. A change may edit these files, but
the edits are **proposals**: the report lists them under "Proposed, not applied" and they take effect
once merged. So an exception, a new exclusion or a public-route approval is merged by its owners first,
in its own change, before a feature can rely on it.

Treat any edit that reduces scrutiny with particular care: broadening a public route, changing a
convention, narrowing scope, lowering a sensitivity, extending an expiry, or adding debt.

The change's own copy is used in exactly three cases:

| Case | Why |
|---|---|
| `--full` review | There is no base. Run it on the default branch, where the files are already merged. |
| First adoption | The target branch has no `.tsumikai/` yet. The report says so; review the proposed files in that change. |
| Policy `inputs_from: head-if-codeowners` on the target branch, CODEOWNERS there covers `.tsumikai/`, **and** the pipeline passes `--inputs-approved-by` | For teams that want an exception approved in the same change. A CODEOWNERS pattern names reviewers; it does not show that one approved this revision, and tsumikai does not ask your Git host. The pipeline verifies the approval and attests it. The policy itself still comes from the target branch. |

The baseline never hides anything in a change review. There, "already existed" is computed by analysing
the target branch itself. `baseline.yaml` adds an owner and a due date.

## Build the smallest useful service model

Record the following with the team. The example describes the exports service in business terms.

| Decision | Where in `model.yaml` | Example |
|---|---|---|
| Owner and purpose | `service.name`, `owners`, `purpose` | The Exports team provides downloadable customer reports. A senior developer curates the model. |
| Exposure and tenancy | `service.exposure`, `multi_tenant`, `default_sensitivity` | Internet-facing and multi-tenant. |
| Asset and boundary | `assets[]`: `sensitivity`, `tenant_scoped`, `routes`, `resources` | Reports contain private customer data. Tenant membership and export permission determine access. |
| Privileged and public routes | `routes.privileged`, `routes.expensive`, `routes.public[]` | `/admin/*` is privileged. `GET /health` is public, approved by AppSec with a reason. |
| Records that belong to one user | `routes.owned` | `/orders/*` serves one customer's orders. Each listed route needs a test showing another user is refused; a change to its handler is held until that test passes. |
| How controls look in this codebase | `conventions.<name>.markers`, `checks` | Authentication is `get_current_user` or `require_role`. Or each handler starts with `if 'username' not in g.session:`. |
| External control | `assumptions[]` | The gateway authenticates requests. Record the scope, who confirmed it and the next review date. |
| Business invariant | `invariants[]` | An export belongs to one tenant throughout creation, processing and download. |
| Coverage limits | `scope.ignore` | Paths the owners assert are out of scope, each with a reason in the review. |

Components, directed data flows and trust boundaries can be declared in the model when you need to
reason beyond what code extraction sees (queues, workers, object storage and external systems). tsumikai
does not discover them automatically: every relationship in the graph is owner-declared. See
[Cross-component architecture](architecture.md) for the schema, the graph rules and a complete example.
Older models that only use `applies_to` remain valid and are assessed exactly as before.

When changing a shared middleware component or repository function, identify every dependent route,
worker and service. tsumikai does this for Python code it can follow by import, and for declared flows
in both directions through the component graph; anywhere else, widen the review to the owning service.

## Invariants

A route-level check cannot see what happens after the handler returns. An invariant states a property
that must hold across components and names what it spans.

```yaml
invariants:
  - id: INV-TENANT-001
    statement: An export belongs to exactly one tenant through creation, processing and download.
    applies_to: ["/exports*", "app/worker.py", "app/storage/*.py"]
    required_controls: [CTL-TENANT-ISOLATION]
    severity: critical
    owner: "@exports-team"
```

| Field | Meaning |
|---|---|
| `applies_to` | Route globs (starting with `/`, or `METHOD /path`) and file globs. This is the owners' statement of what the flow includes; keep it current. |
| `flows` | Optional data-flow ids from the architecture graph. A change to either endpoint, or to the flow itself, re-opens the invariant even if no route or `applies_to` glob was edited. |
| `components` | Optional component ids, for properties that do not follow one particular flow. |
| `required_controls` | Each needs a passing test **bound to the invariant itself**. Tests on a single route do not count, because they do not show the property survives the hand-offs. A list means all of them; see [Combining controls](#combining-controls) for alternatives. |
| `severity` | `low`, `medium`, `high` or `critical`. Defaults to `high`. |

An invariant needs at least one of `applies_to`, `flows` or `components`. All three can be combined.

Bind the end-to-end test like this:

```python
@pytest.mark.tsumikai(control="CTL-TENANT-ISOLATION", element="invariant:INV-TENANT-001")
def test_export_keeps_its_tenant_end_to_end(client, worker, storage): ...
```

In other languages: `// tsumikai: verifies CTL-TENANT-ISOLATION on invariant:INV-TENANT-001`.

How it gates:

- A change to any listed route or file marks the invariant as changed. An unverified invariant then holds
  the change (amber), even when no route was touched.
- A failing invariant test is red.
- An unverified invariant whose flow is untouched is debt, like any existing gap.

Other invariants worth recording: a revoked user loses access to resources already issued; a user cannot
approve their own privileged request; a payment is processed once per transaction; a background job
keeps the tenant context of the request that started it.

## Combining controls

Some requirements are met by several controls together, and some by any one of several designs.
`required_controls` accepts both, nested as deeply as needed.

```yaml
invariants:
  - id: INV-DELIVERY
    statement: An export file reaches only members of the tenant that owns it.
    applies_to: ["/exports*", "app/worker.py"]
    severity: critical
    required_controls:
      all_of:
        - CTL-TENANT-ISOLATION
        - any_of: [CTL-STREAM-DELIVERY, CTL-SCOPED-LINK]
```

| Form | Meaning |
|---|---|
| `[CTL-A, CTL-B]` | All of them. The original form; nothing changes for existing models. |
| `{all_of: [...]}` | Every member is required. |
| `{any_of: [...]}` | One member is enough. |

A group is always spelt out as `all_of` or `any_of`, so there is no precedence to remember.

How a composed requirement is judged:

- **Each member of the outer `all_of` is its own obligation**, with its own threat ID and its own line in
  the report. A satisfied alternative never hides a missing control beside it: in the example, proving
  the delivery design does not excuse an unproven `CTL-TENANT-ISOLATION`.
- **Each control counts only through its own passing test**, bound to that control on the invariant. A
  test for one alternative is not evidence for another.
- **A failing test is never outvoted.** If the test bound to one alternative fails, the requirement is
  red even when another alternative passes. Fix it, or remove the binding if that control is no longer
  how the requirement is met.
- **An `any_of` with nothing proven is amber**, and the report lists every alternative with what it must
  enforce.

A simple control keeps the threat ID it always had. A group's ID is derived from the controls it names,
so reordering them changes nothing, and adding or removing an alternative gives a new ID: an exception
granted for the old requirement does not carry over to a different one.

### Defining your own controls

Alternatives are usually specific to your design, so the model can define controls beside the built-in
catalogue.

```yaml
controls:
  CTL-SCOPED-LINK:
    name: Deliver through a short-lived link scoped to one object
    enforce: The link names one object, expires within minutes and is issued only after the ownership check.
    acceptance:
      - A link for tenant A's export cannot fetch tenant B's.
      - An expired link is refused.
    stride: [Information disclosure]
    cwe: CWE-639
```

| Field | Required | Meaning |
|---|---|---|
| `name`, `enforce` | Yes | What the control is, and what it must do. Shown in the report. |
| `acceptance` | Recommended | What a bound test should assert. |
| `stride`, `cwe`, `mitigation`, `residual`, `test` | No | Shown with the remediation. |

The ID is `CTL-` followed by upper-case letters, digits and hyphens, and cannot reuse a built-in ID. Like
the rest of the model, these definitions are read from the target branch. A control defined here is
evidence only through a passing test bound to it on an invariant: it has no code markers, and the
route rules do not use it. `tsumikai controls` lists it with the built-in ones.

## Accepted threats

A hypothesis is a proposal. It can ask for review once, and it is gone on the next run unless someone
supplies it again. When a reviewer agrees that a proposed scenario is real, promote it into the model.
It then stays: tsumikai raises it on every run until a test shows it is dealt with.

```bash
tsumikai promote hypotheses.json                       # list the scenarios in the file
tsumikai promote hypotheses.json --pick 1 \
    --control CTL-TENANT-ISOLATION --accepted-by @acme/appsec
```

The command adds one entry under `threats:` in `.tsumikai/model.yaml` and leaves the rest of the file,
comments included, as it was. You can also write the entry by hand:

```yaml
threats:
  - id: THR-001
    element: "route:GET /exports/{export_id}/download"
    title: "Signed link outlives the caller's permission"
    severity: high
    scenario: "A member removed from a tenant keeps a link issued earlier and still downloads the export."
    impact: "Data leaves the tenant after access was withdrawn."
    control: CTL-TENANT-ISOLATION        # built-in, or one of your own under `controls`
    accepted_by: "@acme/appsec"
    accepted_on: "2026-12-23"
    proposed_by: "tsumikai hypothesize (claude-opus-5-5)"
```

`id`, `element`, `title`, `control` and `accepted_by` are required. `proposed_by` is kept as a record
of where the idea came from. It is a claim and nothing checks it. What makes the threat part of the
model is `accepted_by` and the review of the model change.

**What clears it.** A passing test bound to the control on the threat itself:

```python
@pytest.mark.tsumikai(control="CTL-TENANT-ISOLATION", element="threat:THR-001")
def test_old_link_is_refused_after_removal(client): ...
```

In other languages, put `tsumikai: verifies CTL-TENANT-ISOLATION on threat:THR-001` in a comment above
the test. A test bound to the same control on the route does not count. That test was written for a
different question.

**What it does to a result.**

| State | Result |
|---|---|
| A bound test passes | Dealt with. |
| A bound test fails | Red. |
| No test yet, and the change touches the threat's element | Amber, for severities at or above your review threshold. |
| No test yet, and the change does not touch the element | Listed as existing debt. Policy `existing_debt` can change this. |

This is the difference from a hypothesis. A hypothesis can never turn a result red, because nobody has
agreed it is real. An accepted threat can, because someone has, and a test has shown the control fails.

**A change cannot accept its own threat.** The model is read from the target branch. An entry added in
a pull request is a proposal until the model's owners merge it.

**The same scenario proposed again** for the same element, with the same title, is not raised again as
a hypothesis. The report notes which accepted threat covers it. An agent that words the title
differently will raise it again. `tsumikai hypothesize` is told which threats are already accepted.

To reject a scenario instead, a reviewer clears the run with `--reviewed-by`. Nothing is recorded in
the model for a rejected scenario.

## Keep four different records distinct

| Record | Use it when | What ends it |
|---|---|---|
| **Assumption** | Another component enforces a control. Record scope, who confirmed it and a `review_by` date. | The date passes: it stops counting as evidence until re-confirmed. Or the design changes, or the control moves. |
| **Baseline debt** | A reviewed problem already exists and policy permits the team to track it separately. | The issue is fixed, or a change removes its control, raises its severity, or touches its flow. Escalate overdue work. |
| **Risk exception** | An authorised person temporarily accepts a specific residual risk under policy. | It expires, or the environment does not match. The underlying result then decides the colour again. |
| **False positive** | Review shows the tool's claim is incorrect for this case. | There is no separate record type: use an exception with that reason, so it is visible and revisited at expiry. |

An assumption cannot stand in for a mandatory control's test.

Policy `existing_debt` decides how old, unrecorded problems are treated:

| Value | Effect |
|---|---|
| `advisory` (default) | Listed as debt. Never holds a change. |
| `baseline-only` | Holds a change (amber) unless the item is in the reviewed baseline on the target branch. |
| `gate` | Treated like a new threat. |

## Strict conventions

`strict: true` on a convention says "this marker is our required way of doing it". A handler without it
is a **convention breach**. That is a fact about your rule, not proof that the security property fails,
because another implementation may enforce it.

- A passing bound test verifies the control, strict or not.
- Without one, the breach is red by default. Set `convention_breach: review` in policy to make it amber.

## Inline checks

Some code has no named function for a control. Each handler starts with the check itself:

```python
@app.route("/notes", methods=["POST"])
def create_note():
    if 'username' not in g.session:
        return redirect("/login")
    ...
```

List the condition under `checks`, written as it is in the code:

```yaml
conventions:
  authentication:
    checks: ["'username' not in g.session"]
```

A handler that opens with that `if` now has the control, the same as one that carries a marker. If a
change removes the check, the report says the control was lost.

The rule is narrow on purpose:

- Python handlers only (FastAPI, Flask, and handlers named by an OpenAPI `operationId`).
- The `if` must be the first statement of the handler, after a docstring. Only other declared checks
  may come before it.
- Its branch must always leave the function: it ends in `return`, `raise` or `abort()`, and the `if`
  has no `else`.
- The condition must match what you listed. Quotes and extra brackets do not matter. A different
  condition, such as `not g.user`, needs its own entry.
- Only the handler itself is read, not the functions it calls. Use a marker for a check kept in a
  helper.

A check anywhere else earns nothing, and the route is reported as before.

## Roles

| Role | Responsibility |
|---|---|
| Developer | Addresses threats, implements controls and binds the tests. |
| Threat model curator | Keeps `model.yaml` true, triages every `potential-tm-update`, reviews the baseline. |
| Service or product owner | States the business rules that become invariants and public-route approvals. |
| AppSec engineer | Owns policy and the control catalogue; approves exceptions with the risk owner. |
| Platform engineer | Keeps the pipeline trustworthy: pinned tool, fresh evidence, attested approvals. |
| Risk owner | Approves time-boxed exceptions. |

## Approval checklist

- Verify the decision against the exact candidate and target environment. Record the approver and an
  evidence link.
- Review the behaviour of any `strict: true` convention. A missing marker is a breach of the convention
  even where another implementation enforces the property.
- Inspect new exclusions and changes to data sensitivity or tenancy. Record the rationale, scope and who
  accepted the change.
- Revisit assumptions, invariants and exceptions after an architectural change, incident, evidence expiry
  or change to their supporting control.
- Assign a curator to triage `potential-tm-update` items. Close each with a reviewed model update or a
  recorded explanation of why the existing model covers the change.

See the [review templates](templates.md) and the
[Autodesk Continuous Threat Modeling Handbook](https://github.com/Autodesk/continuous-threat-modeling/blob/master/Continuous_Threat_Modeling_Handbook.md).

**Next:** [Reference: configuration](reference.md#configuration) · [CI and deployment runbook](ci.md)
