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

An agent should not be the only one to say what could go wrong with its own change. Policy can require
that the scenarios come from a separate, approved CI job, and tsumikai checks with the CI provider that
they did. See [Independent scenarios](provenance.md#independent-scenarios).

A hypothesis lasts for one run. When a reviewer agrees a scenario is real, `tsumikai promote` writes it
into the model, where a bound test must clear it. See [Accepted threats](model.md#accepted-threats).
The agent proposes; a person accepts; a test proves. The agent never edits the model.

## The built-in scenario agent

`tsumikai hypothesize` is a built-in agent for this job. It is optional, it is the only command that
sends source code to a model, and it runs only when you call it. You choose whose model that is.

```bash
export ANTHROPIC_API_KEY=...          # or another provider, below
pip install "tsumikai[ai]"
tsumikai hypothesize --base origin/main --out hypotheses.json --trace agent-trace.json
tsumikai check --base origin/main --hypotheses hypotheses.json
```

**What it does.** It is shown what the change did, line by line, with removed lines marked. It is also
given the elements the change touched, the facts tsumikai found about them and the threats the rules
already raised. It then explores on its own: it follows a handler into the functions it calls, looks
for other callers, and compares with the code before the change. It records a scenario when the code
supports one, and stops when it has nothing to add.

**New or already there.** For each scenario the agent says whether this change introduced it.

| The agent says | What tsumikai does |
|---|---|
| The change introduced it | It must cite a line in or next to changed code, or it is rejected. It can hold the change (amber). |
| The code already allowed it | It is listed as an existing problem. It does not hold the change, unless policy `existing_debt` is `gate` or `baseline-only`. |

The second kind still matters. Promote it into the model if a reviewer agrees it is real. tsumikai
checks where a "new" scenario points. It does not check that the agent's judgement is right.

**Which model runs it.** Any model that supports tool calling. Nothing ties the agent to one company.

| Provider | Flags | Key |
|---|---|---|
| Anthropic (default) | none, or `--model ID` | `ANTHROPIC_API_KEY`; needs `pip install "tsumikai[ai]"` |
| OpenAI | `--provider openai --model ID` | `OPENAI_API_KEY` |
| Google Gemini | `--provider gemini --model ID` | `GEMINI_API_KEY` |
| Anything with an OpenAI-style API | `--base-url URL --model ID` | `OPENAI_API_KEY`, or name another with `--api-key-env`; none needed for a local server |

The last row covers hosted services that offer an OpenAI-compatible address, such as Mistral, Groq
and OpenRouter, and local servers such as Ollama, vLLM and LM Studio. With a local server no source code leaves your network.
`TSUMIKAI_AI_PROVIDER`, `TSUMIKAI_AI_MODEL` and `TSUMIKAI_AI_BASE_URL` set the same things in CI.
Only the Anthropic path needs an extra package. `--effort` applies to Anthropic only.

We have run the agent only with Claude. The other providers are tested against a local stand-in
server, not against the real services. A weaker model will find less and follow the rules less
reliably; the checks on what it records are the same for every model.

**What it can do.** Four things, and nothing else:

| Tool | What it does |
|---|---|
| `list_files` | List files in the revision under review. |
| `read_file` | Read up to 400 lines of a file, now or before the change. |
| `search` | Search file contents with a regular expression. |
| `record_scenario` | Record one scenario for a changed element. |

It cannot write or delete files, run commands, install anything or open a network connection. It
reads the same snapshot `tsumikai check` reads: tracked files, or the commit given with `--head`. It
cannot read outside the repository.

**What it is never shown.** Files that commonly hold credentials: `.env`, `*.pem`, `*.key`,
`id_rsa*`, `*.tfstate`, `*.tfvars`, `.npmrc`, `.netrc` and similar. Add your own with
`--exclude GLOB`. Binary files and files over 1 MB are skipped.

**What it must show for each scenario.** A file and line it read during the run. A scenario that cites
a line the agent never opened is rejected and the agent is told why. This stops a scenario that was
guessed from a file name. It does not prove the scenario is right: a person still decides that.

**Limits on a run.** `--max-steps` (default 40 model turns) and a cap of about 1.5 MB of source sent.
When a limit is reached the run stops, keeps what it recorded, and prints a warning that the review
may be incomplete.

**The trace.** `--trace FILE` writes what the agent did: each tool call, which files it read and how
many lines, how many scenarios were recorded or rejected, and token use. It holds no file contents.
Keep it as a CI artifact so a reviewer can see how far the agent looked.

**What to keep in mind.**

- The code it reads is untrusted. A change can contain text written to steer the agent, for example a
  comment telling it to report nothing. The agent is told to treat file contents as material and not
  as instructions, but no instruction makes this certain. This is why a scenario can only ask for
  review, and why an empty result is not evidence that a change is safe.
- Two runs on the same change can give different scenarios.
- It costs API tokens on every run. The trace shows how many.
- Any other agent can do this job. tsumikai only needs the JSON file.
- In our [first test](../benchmark/README.md#a-third-test-for-the-optional-agent) it found 10 of 12
  planted flaws. It also raised a serious scenario on 5 of 6 harmless changes, each about a real
  weakness that was already there. Marking scenarios as new or already there was added in answer to
  that. The test has not been re-run since, so run the agent as advisory until it has.

## Limits

- **The agent's own behaviour is not modelled.** tsumikai reads routes, cloud resources and workflows.
  It has no rules for what an agent built into your product may do, such as which tools it can call or
  what a prompt injection could reach.
- **No tool server.** There is no MCP server or function schema; the agent needs a shell.
- **Amber may need a person.** Coverage gaps, hypotheses and architecture changes are cleared by a
  reviewer, not by code. An agent should stop and report these.
