# We pointed a threat-modelling gate at OWASP Juice Shop

Here is what it caught, what it missed, and what it got wrong the first time.

## The short version

- We replayed 12 known access-control flaws as code changes and asked tsumikai to judge each one.
- On the first run it stopped 3 of the 12. We fixed what we found in version 0.1.1. The current version, 0.2.0, stops 10 of the 12.
- It let through all 8 harmless changes we used as a control, in both runs.
- Each decision took under half a second, with no code leaving the machine.
- The two it still misses share one cause, described below.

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
checks, and which addresses are meant to be public or admin-only.

## Results

| | First run | Version 0.2.0 |
|---|---:|---:|
| Flawed changes stopped | 3 of 12 | 10 of 12 |
| Harmless changes let through | 8 of 8 | 8 of 8 |
| Time per decision | under 0.4 s | under 0.5 s |

| Application | The change | 0.2.0 |
|---|---|---|
| Juice Shop | Login check removed from the metrics page | Stopped |
| Juice Shop | Login check removed from product reviews | Stopped |
| Juice Shop | Login check removed from feedback | Stopped |
| Juice Shop | Guard removed from the server log listing | Stopped |
| Juice Shop | Guard removed from the file listing | Stopped |
| Juice Shop | Guard on product editing commented out | Stopped |
| Juice Shop | Basket no longer checks who owns it | **Missed** |
| NodeGoat | Admin check removed from the benefits pages | Stopped |
| NodeGoat | Allocations page trusts the user ID in the address | **Missed** |
| NodeGoat | Login check removed from memos | Stopped |
| VAmPI | Token check removed from the debug endpoint | Stopped |
| VAmPI | Token check removed from the profile endpoint | Stopped |

The script also contains a thirteenth case, a guard removed from a whole address prefix. We added it
together with the fix for it, so it is a regression check and is not counted above.

## What it missed

Both misses are the same kind of flaw: the application checks that you are logged in, but not that the
record you asked for is yours. In both, the missing check sits inside the function that handles the
request, in a different file from the one where the endpoint is declared. For JavaScript applications
tsumikai reads the declarations and the guards attached to them. It does not yet follow the request into
another file. For Python applications it does.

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
