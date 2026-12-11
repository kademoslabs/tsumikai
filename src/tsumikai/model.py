"""Core records. Every claim the tool makes is a Threat backed by Evidence."""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field

SEVERITIES = ["low", "medium", "high", "critical"]
SENSITIVITY = ["public", "internal", "confidential", "restricted"]

# Higher rank = worse. Anything >= 2 is an open (unmitigated or unproven) threat.
STATUS_RANK = {
    "verified": 0,       # a bound test passed for this revision
    "implemented": 1,    # control observed in code or owner-confirmed
    "unverified": 2,     # control present, but a mandatory control lacks passing test evidence
    "not_evidenced": 3,  # no evidence the control exists (absence of evidence)
    "hypothesis": 3,     # externally supplied (e.g. AI) scenario, unproven
    "missing": 4,        # prohibited configuration observed
    "convention_breach": 4,  # the model's strict marker is absent (policy fact, not a proven failure)
    "finding": 4,        # external scanner finding
    "failed": 5,         # the verification test ran and failed
}


def sev_rank(s: str) -> int:
    return SEVERITIES.index(s)


def is_open(status: str) -> bool:
    return STATUS_RANK[status] >= 2


@dataclass
class Evidence:
    # observed | owner-confirmed | inferred | unknown | missing
    # | test-passed | test-failed | test-skipped | test-not-run | external
    state: str
    detail: str
    source: str = ""


@dataclass
class Element:
    id: str      # stable identity, e.g. "route:GET /exports/{export_id}"
    kind: str    # route | tf | workflow | file
    name: str
    file: str
    line: int
    digest: str  # content hash, used to detect change between base and head
    props: dict = field(default_factory=dict)
    facts: list = field(default_factory=list)  # [(statement, evidence state)]


@dataclass
class Threat:
    rule_id: str
    stride: list
    title: str
    element_id: str
    file: str
    line: int
    scenario: str
    impact: str
    severity: str
    control_id: str
    status: str
    confidence: str  # confirmed | unresolved | hypothesis
    evidence: list
    fingerprint: str
    prohibited: bool = False
    change: str = ""        # new | worsened | existing
    disposition: str = ""   # block | review | advisory | debt | accepted | mitigated
    gate_reason: str = ""
    exception: dict | None = None
    remediation: dict | None = None
    debt: dict | None = None
    requires: str = ""                               # composed requirement in words, e.g. "any one of CTL-A, CTL-B"
    alternatives: list = field(default_factory=list)  # every control named by a composed requirement

    @property
    def open(self) -> bool:
        return is_open(self.status)

    def to_dict(self) -> dict:
        return asdict(self)


def fingerprint(service: str, element_id: str, rule_id: str) -> str:
    """Stable across runs and line moves, so one ticket tracks one threat."""
    h = hashlib.sha256(f"{service}|{element_id}|{rule_id}".encode()).hexdigest()
    return "TSM-" + h[:12].upper()
