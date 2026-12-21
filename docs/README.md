# tsumikai documentation

Start with the guide that matches what you are doing. Each page stands on its own.

## Guides

| I want to… | Read | Time |
|---|---|---|
| Install tsumikai and onboard a first service | [First run and service onboarding](getting-started.md) | 15 min |
| Understand an amber, red or error result and clear it | [Reading and clearing a decision](decisions.md) | 10 min |
| Write the test that proves a control | [Control cookbook](controls.md) | 10 min |
| Describe my service, own debt and exceptions | [Service model and risk ownership](model.md) | 15 min |
| Model components, data flows and trust boundaries | [Cross-component architecture](architecture.md) | 10 min |
| Wire a pipeline or a deployment gate | [CI and deployment runbook](ci.md) | 15 min |
| Let an AI coding agent run the check on its own change | [Using tsumikai with coding agents](agents.md) | 5 min |
| Refine a story, describe a change, file a ticket | [Story, change and risk templates](templates.md) | 5 min |

## Reference

| Page | Contents |
|---|---|
| [Evidence rules](evidence.md) | What counts as evidence for a control, how a test is linked to its JUnit result, what scanner findings and AI hypotheses can and cannot do. |
| [Evidence provenance](provenance.md) | Accept test and scanner results only from the workflow you approved: the manifest, the policy settings, each verification state and the GitHub Actions setup. |
| [Go root-package tests](go-root-package.md) | Worked example of binding a Go test in a module's root package to a control with an explicit `junit=` ID. |
| [Reference](reference.md) | Every command and flag, exit codes, every setting in `.tsumikai/`, the threat rules, and the JSON output. |
| [Supported stacks and limits](supported-stacks.md) | Which languages, frameworks, clouds and pipelines are read, how deeply, and what tsumikai does not do. |
| [Acceptance scenarios](scenarios.md) | For maintainers: 38 gate scenarios and the test that covers each. |
| [Benchmark](../benchmark/README.md) | Known access-control flaws in OWASP Juice Shop, NodeGoat and VAmPI replayed as changes: what was stopped, what was missed, and the script to re-run it. |
| [Demo recordings](demo/README.md) | For maintainers: how the terminal recordings in the README are generated. |
| [Action integration](../integration/README.md) | End-to-end scenarios for the composite GitHub Action, expected job conclusions, permissions, artefacts and troubleshooting. |

## The idea in one minute

tsumikai answers four questions about every change:

1. **What are we working on?** It extracts routes, cloud resources and pipeline workflows and diffs them
   against the target branch.
2. **What can go wrong?** It applies STRIDE rules to each element.
3. **What are we going to do about it?** It maps each threat to a control, with a fix and a test to write.
4. **Did we do a good job?** It checks the evidence for each control and returns one decision.

| Result | Meaning |
|---|---|
| 🟢 Green | Policy is met for what changed. |
| 🟡 Amber | Evidence is missing or a person needs to decide. |
| 🔴 Red | A control demonstrably fails, or a prohibited configuration is present. |
| ⚙️ Error | The run could not reach a decision. Fix the run. |

One rule sits behind all of it: **the gate only claims what its evidence supports.**
