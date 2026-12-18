# We pointed a threat-modelling gate at OWASP Juice Shop

Here is what it caught, what it missed, and what it got wrong the first time.

## The short version

- We replayed 12 known access-control flaws as code changes and asked tsumikai to judge each one.
- On the first run it stopped 3 of the 12. After the first round of fixes it stopped 10. Version 0.3.0
  stops all 12.
- It let through all 8 harmless changes we used as a control, in every run.
- Each decision took under 0.7 seconds, with no code leaving the machine.
- Twelve of twelve is not a prediction. We fixed the tool with these cases in front of us, so the number
  shows the fixes work, not how it will do on flaws it has never seen. See "What this does not prove".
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
- The fixes were written after seeing the misses. A fair test of 0.3.0 needs new cases written before
  running it, on an application we have not used. We have not done that yet.
- We have not run other tools on the same cases, so this is not a comparison.
- Only access-control flaws were tested. The other flaws in these applications are outside what
  tsumikai does.

## Why it is built this way

- **It runs inside your own pipeline.** Your code is read where it already lives. Nothing is uploaded.
- **Rules decide, not a language model.** The same change gets the same answer every time, and the
  answer comes with its reasons. An optional AI step can suggest extra scenarios for a person
  to review; it cannot declare a failure, and it only runs if you call it.
- **It says what it could not read.** A file it cannot analyse is reported as a gap, not passed.
- **It asks for proof.** A protection counts as verified only when a test tied to it passes on the exact
  version being reviewed.
- **It is open source** (GPL-3.0), so every claim above can be checked.

## Run it yourself

```bash
pip install tsumikai
git clone https://github.com/kademoslabs/tsumikai.git
python tsumikai/benchmark/change_based.py
```

The script downloads the three applications at fixed versions, builds each pair of copies and prints one
line per case. It needs git and network access. Nothing from the three applications is executed;
tsumikai only reads their files. Results from our run are in [`results.json`](results.json).

## Help us test it

We are looking for five to ten teams to run tsumikai in advisory mode for two weeks. Advisory mode
reports and never blocks a build. What we want back is the false alarms: every amber that should have
been green. [Open an issue](https://github.com/kademoslabs/tsumikai/issues) to take part or to tell us
what it got wrong.
