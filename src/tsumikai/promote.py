"""Promote an accepted threat scenario into the service model.

A hypothesis is someone's proposal: it can only ask for review. When a reviewer agrees a scenario is real,
`tsumikai promote` writes it into `.tsumikai/model.yaml` under `threats:`, with the control that answers it
and the name of the person who accepted it. From then on the rule engine raises it on every run, and it
counts only through a passing test bound to it.

The command edits the file in your working tree and nothing else. The edit is a proposal like any other
change to the model: it takes effect when the people who own the model have merged it.
"""
from __future__ import annotations

import datetime as dt
import json
import re

import yaml

from . import validate
from .config import DIR, Config
from .engine import RunError, _title_key
from .model import SEVERITIES
from .provenance import clean

HEADER = ("# Threat scenarios a reviewer accepted into the model (see `tsumikai promote`). Each counts only\n"
          "# through a passing test bound to its control on the threat itself: element=\"threat:<id>\".\n")


def load(path: str) -> list:
    try:
        data = json.load(open(path))
    except (OSError, ValueError) as e:
        raise RunError(f"cannot read the hypotheses file {path}: {e}")
    if not isinstance(data, list) or not all(isinstance(h, dict) and h.get("element") and h.get("title") for h in data):
        raise RunError(f"{path} is not a hypotheses file: it must be a JSON list of scenarios, each with "
                       "`element` and `title`")
    return data


def _text(v, limit: int) -> str:
    """Scenario text comes from an agent or a file someone handed over. Keep it to one printable line."""
    s = " ".join("".join(ch if ch.isprintable() else " " for ch in str(v or "")).split())
    return s[:limit] + ("…" if len(s) > limit else "")


def next_id(model: dict) -> str:
    used = {str(d.get("id")) for d in model.get("threats") or [] if isinstance(d, dict)}
    n = 1
    while f"THR-{n:03d}" in used:
        n += 1
    return f"THR-{n:03d}"


def entry(h: dict, tid: str, control: str, accepted_by: str, today: dt.date, severity: str | None = None) -> dict:
    sev = severity or (h.get("severity") if h.get("severity") in SEVERITIES else "medium")
    e = {"id": tid, "element": _text(h["element"], 300), "title": _text(h["title"], 160)}
    stride = [s for s in h.get("stride") or [] if s in validate.STRIDE]
    if stride:
        e["stride"] = stride
    e["severity"] = sev
    for k in ("scenario", "impact"):
        if h.get(k):
            e[k] = _text(h[k], 600)
    e["control"] = control
    e["accepted_by"] = accepted_by
    e["accepted_on"] = str(today)
    if h.get("proposed_by"):
        e["proposed_by"] = clean(h["proposed_by"], 80)
    if h.get("file"):
        e["cites"] = _text(h["file"], 200) + (f":{int(h['line'])}" if str(h.get("line") or "").isdigit() else "")
    return e


def insert(text: str, e: dict) -> str:
    """Add one entry under `threats:` without rewriting the rest of the file, so comments survive."""
    item = yaml.safe_dump([e], sort_keys=False, allow_unicode=True, width=100, default_flow_style=False)
    lines = text.splitlines(True)
    idx = next((i for i, ln in enumerate(lines) if re.match(r"^threats\s*:", ln)), None)
    if idx is None:
        body = "".join("  " + ln for ln in item.splitlines(True))
        return text.rstrip("\n") + "\n\n" + HEADER + "threats:\n" + body
    inline = lines[idx].split(":", 1)[1].split("#")[0].strip()
    if inline not in ("", "[]", "null", "~"):
        raise RunError(f"`threats` in {DIR}/model.yaml is written on one line; rewrite it as a block list "
                       "(one `- id:` per entry) and run this again")
    lines[idx] = "threats:\n"
    end = idx + 1
    while end < len(lines) and (lines[end][:1] in (" ", "\t", "-", "#") or not lines[end].strip()):
        end += 1
    while end > idx + 1 and (not lines[end - 1].strip() or lines[end - 1].startswith("#")):
        end -= 1
    first = next((ln for ln in lines[idx + 1:end] if re.match(r"^\s*- ", ln)), None)
    indent = re.match(r"^\s*", first).group(0) if first else "  "
    if end > idx + 1 and not lines[end - 1].endswith("\n"):
        lines[end - 1] += "\n"
    lines.insert(end, "".join(indent + ln for ln in item.splitlines(True)))
    return "".join(lines)


def promote(model_text: str, h: dict, control: str, accepted_by: str, today: dt.date,
            tid: str | None = None, severity: str | None = None) -> tuple[str, dict]:
    """Returns the new model text and the entry added. Raises RunError when the result would not be valid."""
    before = Config(model_text, None, None, None, today)
    control = control.upper()
    if control not in before.catalog["controls"]:
        raise RunError(f"`{control}` is not a control. Run `tsumikai controls` for the list, or define your own "
                       f"under `controls` in {DIR}/model.yaml first")
    if not accepted_by or not accepted_by.strip():
        raise RunError("--accepted-by is empty: name the person or team who agreed this threat is real")
    if severity and severity not in SEVERITIES:
        raise RunError(f"--severity must be one of {', '.join(SEVERITIES)}")
    for d in before.model.get("threats") or []:
        if isinstance(d, dict) and (str(d.get("element")), _title_key(d.get("title"))) == (
                _text(h["element"], 300), _title_key(_text(h["title"], 160))):
            raise RunError(f"this scenario is already in the model as {d.get('id')}")
    e = entry(h, tid or next_id(before.model), control, clean(accepted_by.strip(), 80), today, severity)
    new = insert(model_text, e)
    try:
        after = Config(new, None, None, None, today)
    except yaml.YAMLError as err:
        raise RunError(f"could not add the entry without breaking {DIR}/model.yaml ({' '.join(str(err).split())}); "
                       "nothing was written") from err
    want = list(before.model.get("threats") or []) + [e]
    rest = lambda m: {k: v for k, v in m.items() if k != "threats"}  # noqa: E731
    if (after.model.get("threats") or []) != want or rest(after.model) != rest(before.model):
        raise RunError(f"could not add the entry to {DIR}/model.yaml without changing something else; nothing "
                       "was written. Add it by hand:\n" + yaml.safe_dump([e], sort_keys=False))
    old_errors = set(validate.fmt(validate.check(before)[0]))
    new_errors = [x for x in validate.fmt(validate.check(after)[0]) if x not in old_errors]
    if new_errors:
        raise RunError("the entry is not valid, so nothing was written: " + "; ".join(new_errors))
    return new, e
