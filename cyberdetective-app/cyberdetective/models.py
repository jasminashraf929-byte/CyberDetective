from __future__ import annotations

from dataclasses import asdict, dataclass, field

import pandas as pd

# Kill-chain order (MITRE ATT&CK Enterprise tactics) used to reconstruct the attack sequence
STAGES = [
    "Reconnaissance", "Initial Access", "Execution", "Persistence",
    "Privilege Escalation", "Defense Evasion", "Credential Access",
    "Discovery", "Lateral Movement", "Collection", "Command and Control",
    "Exfiltration", "Impact",
]
STAGE_RANK = {s: i for i, s in enumerate(STAGES)}

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

ENTITY_KINDS = {"proc": "process", "file": "file", "net": "netflow", "ip": "remote IP"}


def ts_of(ns: int | None) -> pd.Timestamp:
    return pd.Timestamp(int(ns or 0), unit="ns", tz="UTC")


def t12(ts, seconds: bool = True) -> str:
    """Clock time on a 12-hour dial, e.g. '3:20:12 PM' (no leading zero; portable — Windows strftime has no %-I)."""
    if ts is None or (isinstance(ts, str) and not ts.strip()):
        return "—"
    t = pd.Timestamp(ts)
    if pd.isna(t):
        return "—"
    sec = f":{t.second:02d}" if seconds else ""
    return f"{t.hour % 12 or 12}:{t.minute:02d}{sec} {'AM' if t.hour < 12 else 'PM'}"


def dt12(ts, seconds: bool = True) -> str:
    """Date plus 12-hour clock time, e.g. '2018-04-06 3:20:12 PM'."""
    if ts is None or (isinstance(ts, str) and not ts.strip()):
        return "—"
    t = pd.Timestamp(ts)
    return "—" if pd.isna(t) else f"{t:%Y-%m-%d} {t12(t, seconds)}"


@dataclass
class Finding:
    id: str
    agent: str
    title: str
    technique_id: str
    technique: str
    tactic: str
    severity: str
    confidence: float
    ts_start: pd.Timestamp
    ts_end: pd.Timestamp
    entity_keys: list[str]          # proc:<uuid> · file:<path> · net:<uuid> · ip:<addr>
    evidence_ids: list[str]         # CDM event UUIDs (key events or aggregated-edge samples)
    description: str
    rule: str = ""
    labels: dict = field(default_factory=dict)    # entity key -> human label
    metrics: dict = field(default_factory=dict)   # numbers the rule relied on
    intel: list[str] = field(default_factory=list)

    @property
    def stage_rank(self) -> int:
        return STAGE_RANK.get(self.tactic, 99)

    def entities(self) -> set[str]:
        return set(self.entity_keys)

    def _of(self, prefix: str) -> list[str]:
        return [k.split(":", 1)[1] for k in self.entity_keys if k.startswith(prefix + ":")]

    @property
    def processes(self) -> list[str]:
        return self._of("proc")

    @property
    def files(self) -> list[str]:
        return self._of("file")

    @property
    def netflows(self) -> list[str]:
        return self._of("net")

    @property
    def ips(self) -> list[str]:
        return self._of("ip")

    def label(self, key: str) -> str:
        return self.labels.get(key, key.split(":", 1)[-1])

    def process_labels(self) -> list[str]:
        return [self.label(f"proc:{u}") for u in self.processes]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["ts_start"] = str(self.ts_start)
        d["ts_end"] = str(self.ts_end)
        return d

    def brief(self) -> dict:
        """Compact form sent to the LLM — no raw records, only what the agents established."""
        return {
            "id": self.id, "time": dt12(self.ts_start),
            "tactic": self.tactic, "technique": f"{self.technique_id} {self.technique}",
            "title": self.title, "processes": self.process_labels(), "files": self.files,
            "remote_ips": self.ips, "severity": self.severity, "confidence": self.confidence,
            "evidence_count": len(self.evidence_ids), "detail": self.description,
        }


def uniq(values) -> list:
    out = []
    for v in values:
        if v is None or (isinstance(v, float) and pd.isna(v)) or v is pd.NA:
            continue
        if v not in out:
            out.append(v)
    return out
