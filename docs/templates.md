# Story, change and risk templates

**For:** teams and product owners. **You will:** copy text into your tracker or pull request.

These are team templates. tsumikai does not parse them.

[← Documentation index](README.md)

## Story refinement

Run `tsumikai story` for the checklist (or `tsumikai story --control CTL-TENANT-ISOLATION` for one
control). Select the criteria relevant to this change, then answer:

- **Change and owner.** Who needs to do what? Who maintains the flow?
- **Actors and assets.** Which identities and data are involved? Which systems handle them?
- **Boundary change.** Does data move between tenants, services, accounts or networks? Can a new party
  perform an action?
- **Security rule.** What must always be true, including in callbacks, retries and background jobs? If
  it spans components, record it in `model.yaml` as an [invariant](model.md#invariants).
- **Threats.** Which STRIDE categories matter? What business rule could fail even if authentication
  succeeds?
- **Controls.** Where will the rule be enforced? What depends on another team or environment?
- **Acceptance criteria.** Which allowed, denied and failure cases will demonstrate the behaviour?
- **Model update.** Assign a curator and link the item if the architecture, scope or assumptions changed.

## Pull request

```markdown
### Security impact

- Affected flow and change in trust or privilege —
- Required security property —
- Affected shared components and downstream services —
- Control implementation and evidence links —
- Allowed behaviour verified —
- Denied behaviour verified —
- Remaining unknowns and reviewer needed —
- Model update or rationale for keeping the existing model —
- Relevant exception (threat ID, owner, expiry) if applicable —
```

## Example of a completed review

**Change.** A tenant member can download a completed report through the API. The worker's existing
object-writing path now feeds this endpoint.

**Risk.** The API could authorise a member for one tenant and serve data belonging to another. A query
scoped to tenant and export ID protects the metadata lookup. The worker-to-object association still needs
explicit verification.

**Evidence.** The bound test demonstrates successful downloads for two tenants and denial when tenant A
requests tenant B's export. The worker owner has yet to confirm how object keys are assigned.

**Decision.** The route is verified. The worker association is material and unresolved, so the curator
records an invariant covering the API, the worker and storage. It holds the next change to any of them
until an end-to-end test is bound to it. The curator closes the model-update item once that is reviewed.

## Remediation ticket

- Title, service, threat ID (`TSM-…`) and environment
- Affected flow, scenario, preconditions, affected users and impact
- Evidence location, revision and confidence
- Current control and why it falls short
- Permanent fix and implementation location
- Temporary mitigation, limitations and removal date
- Required verification, including an allowed case and a denied or failure case
- Owner, due date, reviewer, residual risk and last observed revision

`tsumikai explain TSM-…` prints most of these fields for one threat.

When automating ticket updates from the `--json` output, key them on the threat ID. It is derived from
the service, the element and the rule, so a retried run updates the same issue. Close an issue only when
a later full review no longer reports the threat, not when a change review happens not to touch it.

## Risk exception request

- Exact threat ID, affected service, flow, environments and linked finding
- Reason for temporary acceptance and alternatives considered
- Compensating control, verification link and remaining risk
- Owner and approver
- Expiry date
- Remediation issue, expiry action and conditions requiring earlier review

A request in a pull request describes intent. The exception takes effect when its entry is merged to the
target branch by its owners:

```yaml
# .tsumikai/exceptions.yaml
exceptions:
  - fingerprint: TSM-1A2B3C4D5E6F
    reason: "Migration window; the bucket is emptied on 2027-01-20."
    owner: "@exports-team"
    approved_by: "@appsec"
    expires: 2027-01-31
    environments: [staging]
    compensating_control: "Bucket policy restricts reads to the VPC endpoint."
```

An entry needs `approved_by`, `owner`, `reason` and `expires` to be applied. Dates are compared with the
date of the run.

**Next:** [Service model and risk ownership](model.md)
