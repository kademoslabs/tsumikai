# We pointed a threat-modelling gate at OWASP Juice Shop

Here is what it caught, what it missed, and what it got wrong the first time.

## The short version

- We replayed 12 known access-control flaws as code changes and asked tsumikai to judge each one.
- On the first run it stopped 3 of the 12. After the first round of fixes it stopped 10. Version 0.3.0
  stops all 12.
- It let through all 8 harmless changes we used as a control, in every run.
- Each decision took under 0.7 seconds, with no code leaving the machine.
- Twelve of twelve is not a prediction. We fixed the tool with these cases in front of us, so the number
  shows the fixes work, not how it will do on flaws it has never seen.
- So we ran a second test on three applications it had never seen, with the cases written first. There
  it stopped 9 of 16, and missed all 7 in one application without saying it could not read it. That
  result is below, unchanged.
- Catching the last two has a cost, described below: some harmless changes are now held until a test
  exists.

Everything here can be re-run with [one script](change_based.py).

## What tsumikai is

Most teams threat-model a system once, in a workshop, and the document is out of date within a few
releases. tsumikai does a small part of that work on every code change instead. When a change adds or
alters something security-relevant, such as a new API endpoint, it asks two questions: which protections
does this need, and is there evidence they are in place? It answers green, amber or red, and says what
would clear an amber.

It is not a vulnerability scanner. It does not look for injection or cross-site scripting. It checks
that the protections your own team requires (a login check, a permission check, tenant separation) are
present and tested.

## The test

[OWASP Juice Shop](https://github.com/juice-shop/juice-shop) is a web shop built to be insecure, used
worldwide for security training. We also used [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) and
[VAmPI](https://github.com/erev0s/VAmPI), two smaller applications of the same kind.

For each known flaw we made two copies of the application: one with the flaw fixed, one with it present.
The difference between them is the change a developer would have made to introduce the flaw. We asked
tsumikai to review that change. The right answer is to stop it and ask for a review.

Then we did the same with 8 harmless changes, such as editing documentation or adding a properly
protected endpoint. The right answer is to let them through.

tsumikai was given a few lines about each application: the names of its own login and permission
checks, which addresses are meant to be public or admin-only, and which serve records that belong to one
customer (baskets, orders, saved cards).

## Results

| | First run | Version 0.2.0 | Version 0.3.0 |
|---|---:|---:|---:|
| Flawed changes stopped | 3 of 12 | 10 of 12 | 12 of 12 |
| Harmless changes let through | 8 of 8 | 8 of 8 | 8 of 8 |
| Time per decision | under 0.4 s | under 0.5 s | under 0.7 s |

| Application | The change | 0.2.0 | 0.3.0 |
|---|---|---|---|
| Juice Shop | Login check removed from the metrics page | Stopped | Stopped |
| Juice Shop | Login check removed from product reviews | Stopped | Stopped |
| Juice Shop | Login check removed from feedback | Stopped | Stopped |
| Juice Shop | Guard removed from the server log listing | Stopped | Stopped |
| Juice Shop | Guard removed from the file listing | Stopped | Stopped |
| Juice Shop | Guard on product editing commented out | Stopped | Stopped |
| Juice Shop | Basket no longer checks who owns it | **Missed** | Stopped |
| NodeGoat | Admin check removed from the benefits pages | Stopped | Stopped |
| NodeGoat | Allocations page trusts the user ID in the address | **Missed** | Stopped |
| NodeGoat | Login check removed from memos | Stopped | Stopped |
| VAmPI | Token check removed from the debug endpoint | Stopped | Stopped |
| VAmPI | Token check removed from the profile endpoint | Stopped | Stopped |

We re-ran the test on version 0.5.1, the current release. Every case gets the same answer as on 0.3.0:
12 of 12 stopped, 8 of 8 let through, each decision under 0.7 seconds. [`results.json`](results.json)
holds that run.

The script also contains a thirteenth case, a guard removed from a whole address prefix. We added it
together with the fix for it, so it is a regression check and is not counted above.

## The two it used to miss

Both were the same kind of flaw: the application checks that you are logged in, but not that the record
you asked for is yours. In both, the check sits inside the function that handles the request, in a
different file from the one where the endpoint is declared. Up to 0.2.0, tsumikai read only the
declaration for JavaScript applications, so it did not see the change at all.

Version 0.3.0 changes two things:

- **It follows the request into the other file.** A change inside the handling function now counts as a
  change to the endpoint.
- **It can ask for proof of ownership.** The team lists the addresses that serve one customer's records.
  For those, tsumikai asks for a test showing that a second customer is refused.

It does not try to recognise the ownership check in the code. It holds the change because the handling
function changed and no test proves that customers are kept apart.

## What that costs

The same rule holds harmless changes. We added two cases to show it: an edit to the basket function and
an edit to the allocations function, each leaving the ownership check in place. Both are held. They stay
held until the team writes the ownership test once; after that, edits pass for as long as the test
does. A change to comments or layout alone is not held.

These two cases are reported on their own line by the script and are not counted among the 8 harmless
changes, because holding them is the intended result. A team that does not list any such addresses is
never asked for an ownership test.

## The held-out test

The table above shows the fixes work. It does not show how tsumikai does on code it was not fixed
against. For that we took three more deliberately insecure applications that were never used while
building it: [DVNA](https://github.com/appsecco/dvna),
[dvws-node](https://github.com/snoopysecurity/dvws-node) and
[vulpy](https://github.com/fportantier/vulpy).

We read their source, wrote 16 flawed changes, 9 harmless ones and a description of each application,
and only then ran tsumikai 0.3.0, once. Nothing was adjusted afterwards. The cases are in
[`held_out.py`](held_out.py) and the output in [`held-out-results.json`](held-out-results.json).

| Application | Flawed changes stopped | Harmless changes let through |
|---|---:|---:|
| DVNA | 5 of 5 | 3 of 3 |
| vulpy | 4 of 4 | 2 of 3 |
| dvws-node | 0 of 7 | 3 of 3 |
| **Total** | **9 of 16** | **8 of 9** |

What the numbers hide:

- **dvws-node: every flaw missed, silently.** This application declares its endpoints in a style
  tsumikai does not read (`router.route('/notes').get(…)`). It saw 16 of the application's endpoints,
  missed the rest, and did not report the files as unread. That breaks the rule we care most about: say
  what you could not read. It is the same kind of failure as the first run on NodeGoat, in a form we
  had not met.
- **DVNA: all five stopped, two of them inside a handler in another file.** Those two are the kind
  version 0.3.0 was built for, here on code it had not seen.
- **vulpy: stopped, but three of the four for a weak reason.** vulpy checks the login with a line of
  code inside each function, not a named check tsumikai can recognise. It held those changes because
  the function changed and nothing proved it was protected. It would hold a harmless edit to the same
  functions just the same.
- **The one false alarm has that cause.** A text change in a public page was held, because our
  description listed the page as public without recording who approved it, so tsumikai still expected
  a login check there.
- Two more harmless edits, to functions serving one user's records, were held on purpose, as described
  under "What that costs".

**After the run.** Version 0.3.1 reads that routing style, and reports the forms of it that it still
cannot follow. With it, all 7 dvws-node cases are stopped, for 16 of 16. That number is a regression
check like the first twelve, not a held-out result: the fix was written after seeing the misses. The
9 of 16 above is the fair figure, and [`held-out-results.json`](held-out-results.json) keeps that run.

**The false alarm was our mistake, and tsumikai did not point it out.** We listed the public pages as
plain addresses. tsumikai only accepts a public page when the description names who approved it, so it
ignored our list, and it gave no warning. Version 0.5.1 warns about every such entry and says how to
write it. The decision rule is the same. With the approver added to our descriptions, the text change
is let through, for 9 of 9, and the 16 flawed changes are still stopped. Like the 16 of 16, this is a
check made after seeing the result, not a held-out result. The 8 of 9 above is the fair figure.

**The weak reasons on vulpy are fixed in version 0.5.1.** The description can now name a check written
inline, such as `if 'username' not in g.session:`. With that one line added to our vulpy description,
the three changes are stopped because the session check was removed, not only because the function
changed. We added one harmless case to test the other side: an edit to the same kind of function that
keeps its check. Before the fix it was held; now it is let through, for 10 of 10. This too is a check
made after seeing the result.

## What it got wrong the first time

The first run was worse than "3 of 12" suggests. A broader review of Juice Shop and NodeGoat showed two
failures that matter more than a miss:

- A login check that had been commented out was counted as working.
- The main routes file of NodeGoat was skipped, and the report did not say so.

A security gate can be forgiven for missing something. It cannot be trusted if it reports protection
that is not there, or stays silent about what it did not read. Both are fixed, along with four other
defects, each with a test. Finding them was the reason to run this.

## What this does not prove

- Twelve cases is a small number, and we chose them and wrote them.
- The held-out test is 16 cases on three applications, still written by us. It is fairer than the first
  twelve, and still small.
- We have not run other tools on the same cases, so this is not a comparison.
- Only access-control flaws were tested. The other flaws in these applications are outside what
  tsumikai does.

## Why it is built this way

- **It runs inside your own pipeline.** Your code is read where it already lives. Nothing is uploaded.
- **Rules decide, not a language model.** The same change gets the same answer every time, and the
  answer comes with its reasons. An optional AI step can suggest extra scenarios for a person
  to review; it cannot declare a failure, and it only runs if you call it.
- **It says what it could not read.** A file it cannot analyse is reported as a gap, not passed. The
  held-out test found a case where it did not; that case is fixed in 0.3.1, and there may be others.
- **It asks for proof.** A protection counts as verified only when a test tied to it passes on the exact
  version being reviewed.
- **It is open source** (GPL-3.0), so every claim above can be checked.

## The same changes through two scanners

People ask why they would run tsumikai when they already run a code scanner. So we gave the identical
changes from the first test to Semgrep and CodeQL and recorded what each reported that was new.

This is not a ranking. The cases are access-control flaws, which is the job tsumikai was built for and
not the job a scanner's standard rules are built for. The point is to show, on the same inputs, which
kind of tool answers which kind of question.

**How it was run.** For each case, each scanner read the copy before the change and the copy after it,
with the rule pack it ships as its standard security set:

- Semgrep 1.166.0 with `p/default`.
- CodeQL 2.27.7 with its `security-extended` suite, which includes everything GitHub code scanning
  runs by default and more.

A finding counts as new when the scanner reports it after the change and not before. That is what a
scanner in CI raises on a pull request. The script is [`scanner_comparison.py`](scanner_comparison.py)
and every finding is in [`scanner-results.json`](scanner-results.json). The 13 flawed changes are the
12 in the table above and the thirteenth case the script contains.

| | tsumikai 0.5.1 | Semgrep | CodeQL |
|---|---:|---:|---:|
| Flawed changes with something new reported | 13 of 13 | 0 of 13 | 1 of 13 |
| … where what was reported is about the flaw | 13 of 13 | 0 of 13 | 0 of 13 |
| Harmless changes with something new reported | 2 of 10 | 0 of 10 | 0 of 10 |

**The one CodeQL result.** On the change that removes the login check from product reviews, CodeQL
reports "missing rate limiting" on that route. It reported the same thing on the same route before
the change. It appears again only because the change rewrote the line. It says nothing about the
login check.

**The two tsumikai results on harmless changes** are the ones described under
[What that costs](#what-that-costs): edits to a handler that serves one customer's records, held
until a test proves the ownership check. They are held on purpose, and they are still two harmless
changes a developer has to deal with. Neither scanner held anything harmless.

**What the scanners found that tsumikai did not.** Plenty, in the applications as a whole:

| Application | Semgrep findings | CodeQL findings | Examples tsumikai has no rule for |
|---|---:|---:|---|
| Juice Shop | 70 | 93 | SQL injection, path injection, stack traces sent to the user |
| NodeGoat | 35 | 17 | Code injection, SQL injection, request forgery |
| VAmPI | 8 | 3 | A hard-coded secret key, slow regular expressions |

Those findings were the same before and after every change here, so they do not show in the first
table. The counts are everything each scanner reported, including findings in build and deployment
files. The examples are real problems of a kind tsumikai does not look for at all.

**What this shows, and what it does not.**

- A scanner's standard rules look for code that is wrong. In these 13 changes a check was removed or
  left out, and the code that remained was not wrong by any rule, so there was nothing to report.
- tsumikai was told which checks each application uses and which routes need them. The scanners were
  told nothing. That is the difference in kind, and it is also an advantage we gave tsumikai.
- Both scanners can be given custom rules. Someone could write a Semgrep rule for "this route has no
  login check" for their own codebase. We ran the standard packs because that is what most teams run.
- We chose these cases to test tsumikai. A set of injection flaws would give the opposite table.
- Run both. The scanners and tsumikai did not overlap on a single finding here.

Each Semgrep scan of Juice Shop took about 30 seconds and each CodeQL analysis about 35, with
CodeQL using 20 threads. tsumikai took under 0.7 seconds per decision. It reads far less of the code, which
is why.

## A third test, for the optional agent

The two tests above measure the rules. Version 0.6.0 adds an optional agent, `tsumikai hypothesize`,
that reads the code and proposes threats the rules cannot see. It needs its own test, because the
question is different: not "is the login check there?" but "does this change break a business rule
while every check stays in place?"

The cases were written and committed before the agent was run on them. The first run is reported
below as it came out.

What it measures, on a small billing service written for the purpose
([`agent/app`](agent/app)):

- **12 flawed changes.** Each breaks a rule about money, invitations or data while the login,
  permission and tenant checks stay where they were. Examples: a refund that no longer checks the
  invoice was paid, an invitation any signed-in user can accept, a profile update that also writes
  the caller's roles. The rules answer green on all 12, and the script checks that before every run.
  In 6 of them the flaw is in a different file from the handler, so the agent has to go and look.
- **6 harmless changes**, such as renaming a variable or moving a check into a helper. The right
  answer is to say nothing serious.

How a run is scored, from the agent's output alone:

- A flaw is **found** when a scenario cites the code where the flaw is and its text names the right
  problem. The right place for the wrong reason is a near miss.
- A harmless change is a **false alarm** when the agent records a scenario at high or critical
  severity, which is what would hold the change.

### First run

One complete pass over the 18 cases, with tsumikai 0.6.0 and `claude-opus-5-5`. We asked for three
passes; the API account ran out of credit five cases into the second, so the numbers below are from
the first pass only. The file is [`agent-first-run.json`](agent-first-run.json), unchanged.

| | Result |
|---|---:|
| Flawed changes found | 10 of 12 |
| … found at high or critical severity, so the change would be held | 8 of 12 |
| … found where the flaw is in a different file from the handler | 5 of 6 |
| Harmless changes with a false alarm | 5 of 6 |
| Steps per case | 5 to 8 |
| Files read per case | 2 to 6 |

**The two misses.** In both, the agent opened the file that held the flaw and wrote about something
else.

- *Attachment not tied to its invoice.* The change stopped passing the invoice to the attachment
  lookup. The agent did not report it. In the five cases the second pass finished, it missed this
  one again, and recorded nothing at all.
- *Export lookup drops the tenant.* The tenant comparison was removed two calls below the handler.
  The agent read that function and reported an unsigned download link instead.

**The five false alarms are the main result.** None of them is invented. Each describes a real
weakness in the test service, and each was there before the change:

| What the agent reported at high severity | Harmless changes it was raised on |
|---|---:|
| A role granted in one tenant also counts in the user's other tenants | 4 |
| Two refunds sent at once can both pass the balance check | 2 |
| The download link is not signed, so it can be forged | 1 |

We did not plant these. Two are mistakes we made writing the service. The third is a placeholder
where a real service would sign the link. The agent found all three, and that is to its credit. But a
developer who renames a variable should not be stopped by a problem the code already had. The agent
was asked what could go wrong with the changed code, and it answered that question. It was not told
which lines changed, and it does not say whether a problem is new.

The same thing shows on the flawed changes: on 4 of the 10 it found, it also recorded one or two
scenarios about code the change did not touch.

**What we take from it.**

- The agent can find a broken business rule that the rules cannot see, including one in another
  file. Ten of twelve on a first run is a reason to keep going. It is one run on a small service
  that we wrote, and it is not a prediction.
- As it stands, it holds harmless changes too often to be made a required step. Treat it as
  advisory.
- The fix is not to make it say less. It is to tell it what changed, have it mark each scenario as
  new with this change or already there, and treat the second kind the way tsumikai treats other
  existing problems: listed, and not a reason to hold the change.
- That change is now in 0.6.0: the agent is shown the change line by line, marks each scenario as
  new or already there, and only new ones can hold a change. **It has not been run on this test
  yet**, so we do not know whether it works. The run above was made before it and stays here, as the
  earlier runs of the first test do. A harmless change now counts as a false alarm only when a
  scenario would actually hold it.

The token counts in this file are too low. The run did not count input the API served from its
cache, which is most of it. That is fixed for later runs, so this run's cost cannot be read from the
file.

What to keep in mind:

- We wrote the agent's instructions and the cases. The cases were committed before the agent was run
  on them, and its instructions were not changed afterwards, but the same people chose both.
- The service is about 300 lines. A real codebase gives the agent far more to read and more ways to
  go wrong.
- The agent is not deterministic. `--runs N` repeats each case so the spread is visible.
- Even a found flaw only asks for review. A person decides whether it is real.

```bash
pip install anthropic pyyaml                       # the script uses the tsumikai in the checkout
export ANTHROPIC_API_KEY=...                       # an API key from the Claude Console
python tsumikai/benchmark/agent_bench.py check     # no API calls: confirms the 18 cases are well formed
python tsumikai/benchmark/agent_bench.py run --runs 3
```

To use another provider, set its key and name the model, for example
`run --provider openai --model <model>` with `OPENAI_API_KEY`, `--provider gemini` with
`GEMINI_API_KEY`, or `--base-url http://localhost:11434/v1` for a local server. Those need no
`pip install anthropic`. Results from different models are not comparable with each other, so the
file records which one was used.

`run` calls the model provider several times per case and costs money. It sends only the benchmark
service's own code. Results are written to `agent-results.json` after every case, with every scenario
the agent recorded, so that anyone can read them and disagree with the scoring. If the account runs
out of credit the run stops and keeps what it measured.

## Run it yourself

```bash
pip install tsumikai
git clone https://github.com/kademoslabs/tsumikai.git
python tsumikai/benchmark/change_based.py
```

The script downloads the three applications at fixed versions, builds each pair of copies and prints one
line per case. `python tsumikai/benchmark/held_out.py` runs the held-out test the same way. Both need git
and network access. Nothing from the three applications is executed;
tsumikai only reads their files. Results from our run are in [`results.json`](results.json).

`python tsumikai/benchmark/scanner_comparison.py --codeql /path/to/codeql` repeats the scanner
comparison. It needs `semgrep` and the CodeQL CLI, and takes about 20 minutes.

## Help us test it

We are looking for five to ten teams to run tsumikai in advisory mode for two weeks. Advisory mode
reports and never blocks a build. What we want back is the false alarms: every amber that should have
been green. [Open an issue](https://github.com/kademoslabs/tsumikai/issues) to take part or to tell us
what it got wrong.
