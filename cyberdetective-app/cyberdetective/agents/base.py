from __future__ import annotations

import itertools

from ..mitre import technique
from ..models import Finding, ts_of

_counter = itertools.count(1)


def reset_ids():
    global _counter
    _counter = itertools.count(1)


class Agent:
    """Specialist agent contract: run(store) -> list[Finding]; narrate via note()."""
    name = "Agent"
    role = ""

    def __init__(self, config: dict | None = None):
        self.config = config or {}
        self.notes: list[str] = []

    def note(self, msg: str):
        self.notes.append(msg)

    def finding(self, *, title: str, technique_id: str, severity: str, confidence: float,
                ts: list[int], entities: dict[str, str], evidence: list[str], description: str,
                rule: str, metrics: dict | None = None, tactic: str | None = None) -> Finding:
        tname, ttactic = technique(technique_id)
        ts = [t for t in ts if t] or [0]
        return Finding(
            id=f"F-{next(_counter):03d}", agent=self.name, title=title,
            technique_id=technique_id, technique=tname, tactic=tactic or ttactic,
            severity=severity, confidence=round(float(confidence), 2),
            ts_start=ts_of(min(ts)), ts_end=ts_of(max(ts)),
            entity_keys=list(dict.fromkeys(entities)), labels=dict(entities),
            evidence_ids=list(dict.fromkeys(e for e in evidence if e)),
            description=description, rule=rule, metrics=metrics or {},
        )

    def run(self, store) -> list[Finding]:
        raise NotImplementedError
