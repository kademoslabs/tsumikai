"""Optional AI pass: propose threat scenarios the rules may have missed, for the elements a change touches.

Its output is a hypotheses file for `tsumikai check --hypotheses`. Hypotheses can raise amber; they can
never raise red, because nothing here verifies them.

Running this sends excerpts of the changed source files to the Claude API. It only runs when you invoke
`tsumikai hypothesize` yourself, and needs `pip install "tsumikai[ai]"` plus Anthropic credentials.
"""
from __future__ import annotations

import json

MODEL = "claude-opus-5-5"
STRIDE = ["Spoofing", "Tampering", "Repudiation", "Information disclosure", "Denial of service",
          "Elevation of privilege"]

SYSTEM = """You are reviewing a code change as an application security engineer doing threat modelling.

A rule engine has already applied STRIDE to each changed element and listed the threats it found. Your job
is to propose realistic threat scenarios it missed: ones that depend on what the code actually does, such
as business-logic flaws, unsafe state transitions, data leaking through a new field or log line, missing
checks on a second identifier, time-of-check/time-of-use gaps, or a trust boundary the change moved.

Rules:
- Use only what the excerpts and facts show. Cite the line or name that supports each scenario in
  `rationale`. If nothing supports a scenario, leave it out. An empty list is a good answer.
- Do not repeat a threat the rule engine already lists for that element.
- `element` must be one of the element ids given, copied exactly.
- `severity` is low, medium, high or critical, judged from the data sensitivity and exposure stated.
- `stride` uses these names: Spoofing, Tampering, Repudiation, Information disclosure, Denial of service,
  Elevation of privilege.
- `scenario` is one or two sentences: who does what, and why it works. `impact` is one sentence.
"""


def build_prompt(result: dict, head) -> tuple[str, list]:
    """One block per changed element: its facts, the rule engine's threats, and the surrounding source."""
    parts, ids = [], []
    known = {}
    for t in result["threats"]:
        known.setdefault(t["element_id"], []).append(f"{t['title']} [{t['status']}]")
    files = head.files()
    for e in result["model_diff"]:
        if e["change"] == "removed":
            continue
        ids.append(e["id"])
        excerpt = ""
        if e["file"] in files:
            lines = head.read(e["file"]).splitlines()
            lo, hi = max(0, e["line"] - 15), min(len(lines), e["line"] + 60)
            excerpt = "\n".join(f"{n + 1}: {lines[n]}" for n in range(lo, hi))
        parts.append(
            f"<element id=\"{e['id']}\" change=\"{e['change']}\" file=\"{e['file']}\">\n"
            "<facts>\n" + "\n".join(f"- {f['fact']} ({f['state']})" for f in e["facts"]) + "\n</facts>\n"
            "<already_found>\n" + "\n".join(f"- {x}" for x in known.get(e["id"], [])) + "\n</already_found>\n"
            f"<source>\n{excerpt}\n</source>\n</element>")
    return f"Service: {result['service']}\n\n" + "\n\n".join(parts), ids


def generate(result: dict, head, model: str = MODEL, client=None) -> list:
    prompt, ids = build_prompt(result, head)
    if not ids:
        return []
    if client is None:
        try:
            import anthropic
        except ImportError:
            raise SystemExit('tsumikai hypothesize needs the Anthropic SDK: pip install "tsumikai[ai]"')
        client = anthropic.Anthropic()  # credentials come from the environment or `ant auth login`
    from pydantic import BaseModel

    class Hypothesis(BaseModel):
        element: str
        title: str
        stride: list[str]
        severity: str
        scenario: str
        impact: str
        rationale: str

    class Hypotheses(BaseModel):
        hypotheses: list[Hypothesis]

    response = client.messages.parse(
        model=model, max_tokens=16000, system=SYSTEM,
        messages=[{"role": "user", "content": prompt}],
        output_format=Hypotheses,
    )
    if response.stop_reason == "refusal":
        raise SystemExit("tsumikai hypothesize: the model declined this request; no hypotheses were produced.")
    if response.stop_reason == "max_tokens" or response.parsed_output is None:
        raise SystemExit("tsumikai hypothesize: the response was cut off or could not be parsed; "
                         "narrow the change and retry.")
    out = []
    for h in response.parsed_output.hypotheses:
        if h.element not in ids:
            continue  # the model may only speak about elements it was shown
        out.append({"element": h.element, "title": h.title,
                    "stride": [s for s in h.stride if s in STRIDE] or ["Unclassified"],
                    "severity": h.severity if h.severity in ("low", "medium", "high", "critical") else "medium",
                    "scenario": h.scenario, "impact": h.impact, "rationale": h.rationale,
                    "source": f"AI hypothesis ({model})", "proposed_by": f"tsumikai hypothesize ({model})"})
    return out


def write(path: str, hypotheses: list):
    with open(path, "w") as f:
        json.dump(hypotheses, f, indent=2)
