# Using tsumikai with coding agents

How an AI coding agent can run tsumikai on its own change, act on the result, and why it cannot use
that access to pass itself.

**You need:** tsumikai installed where the agent runs, a repository with a `.tsumikai/` directory on the
target branch ([First run](getting-started.md)), and an agent that can run shell commands. There is no
agent-specific integration: the agent uses the same command a person or a pipeline does.

## What an agent gets

| It needs to | tsumikai gives it |
|---|---|
| Know whether the change is acceptable | An exit code: `0` green, `2` amber, `1` red, `3` no decision. |
| Know why not | `gate_items` in the JSON decision: one entry per reason, each with the route or resource, the control and a `reason`. |
| Know what to do | The `clears` text on each entry: the exact test or change that would clear it. |
| Get the same answer twice | Fixed rules decide. The same change and evidence give the same result, so a re-run after a fix is a fair check. |
| Stay inside the machine | Nothing is uploaded. The `check` command makes no network calls. |

## A worked loop

The agent has added a download endpoint to the [example service](../examples/exports-api) and runs the
check before opening a pull request:

```bash
pytest --junitxml=junit.xml
tsumikai check --base main --junit junit.xml --json decision.json
echo $?        # 2
```

`decision.json` says what is held and what would clear it:

```json
{
  "verdict": "amber",
  "gate_items": [
    {
      "level": "review",
      "fingerprint": "TSM-426E3CEB98F7",
      "control": "CTL-TENANT-ISOLATION",
      "rule": "TM-I-TENANT",
      "element": "route:GET /exports/{export_id}/download",
      "title": "Cross-tenant access via GET /exports/{export_id}/download [critical, new]",
      "reason": "mandatory control lacks passing evidence for this revision",
      "clears": "A test bound with `@pytest.mark.tsumikai(control=\"CTL-TENANT-ISOLATION\", route=\"GET /exports/{export_id}/download\")` passes in the JUnit evidence for this revision."
    }
  ]
}
```

The agent then:

1. Reads `clears` and, for the full reasoning and a code pattern from this repository, runs
   `tsumikai explain TSM-426E3CEB98F7 --base main --junit junit.xml`.
2. Scopes the lookup to the caller's tenant and writes the test `clears` describes.
3. Runs the tests again, so `junit.xml` belongs to the new revision.
4. Runs the same `check` again. Exit `0` means the item is cleared.

A prompt for the agent can be this short:

```text
Before you finish, run:
  pytest --junitxml=junit.xml && tsumikai check --base main --junit junit.xml --json decision.json
If the exit code is 2 or 1, read gate_items in decision.json and do what each `clears` says.
Do not edit anything under .tsumikai/. If an item needs a reviewer or an exception, stop and report it.
If the exit code is 3, report the error; do not retry.
```

## What an agent cannot do

An agent that can edit the repository can edit anything in it. These rules hold whatever it edits.

| An agent might try to | What happens |
|---|---|
| Loosen the policy or the model in its own change | The reviewed `.tsumikai/` on the target branch is used, not the change's copy ([why](model.md#a-change-cannot-approve-itself)). |
| Add an exception for its own finding | Exceptions are read from the target branch too, so one added in the change does not apply to it. |
| Write a test that asserts nothing | A bound test with no assertion earns no credit, as does one that is skipped or did not run ([Evidence rules](evidence.md)). |
| Reuse an old test report | With policy `evidence.require_revision`, a JUnit file that does not name the revision under review is refused. |
| Claim a reviewer approved | `--reviewed-by` is for the pipeline to pass after it has checked the approval. Do not give the agent a step that sets it. |

What tsumikai does not do is judge whether a test's logic is right. A test that asserts the wrong thing
and passes is credited. That check stays with the person reviewing the pull request.

## Letting an agent propose threats

An agent can suggest scenarios the rules did not raise, as a JSON list passed with `--hypotheses`
([format](evidence.md#hypotheses)). A hypothesis can turn the result amber so a person looks at it. It
can never turn it red, and it can never count as evidence that a control is in place.

`tsumikai hypothesize` is a built-in version of this. It is optional, it is the only command that sends
file excerpts to a model, and it runs only when you call it.

An agent should not be the only one to say what could go wrong with its own change. Policy can require
that the scenarios come from a separate, approved CI job, and tsumikai checks with the CI provider that
they did. See [Independent scenarios](provenance.md#independent-scenarios).

## Limits

- **The agent's own behaviour is not modelled.** tsumikai reads routes, cloud resources and workflows.
  It has no rules for what an agent built into your product may do, such as which tools it can call or
  what a prompt injection could reach.
- **No tool server.** There is no MCP server or function schema; the agent needs a shell.
- **Amber may need a person.** Coverage gaps, hypotheses and architecture changes are cleared by a
  reviewer, not by code. An agent should stop and report these.
