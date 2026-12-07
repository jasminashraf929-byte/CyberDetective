"""Incident ranking by *chain composition*.

On a real trace many weak signals fire (crawlers hitting rare hosts, admins
running lsof). A single rule is never enough. An incident earns its rank by
covering several kill-chain stages, with independent agents agreeing, and by
forming the provenance shape of an intrusion: something came in over the
network → a file was dropped → it ran → it talked out. All features are
relative to the findings themselves; nothing references a known attack.
"""
from __future__ import annotations

from ..models import SEVERITY_RANK, Finding


def features(cluster: list[Finding]) -> dict:
    tactics = {f.tactic for f in cluster}
    rules = {f.rule for f in cluster}
    return {
        "findings": len(cluster),
        "tactics": len(tactics),
        "agents": len({f.agent for f in cluster}),
        "evidence_weight": round(sum(SEVERITY_RANK[f.severity] * f.confidence for f in cluster), 2),
        "network_entry": "server_outbound_pivot" in rules,
        "dropped_and_run": any(f.rule == "dropped_executable" and f.metrics.get("executions") for f in cluster),
        "dropped": "dropped_executable" in rules or "payload_in_data_dir" in rules,
        "outbound_c2": "Command and Control" in tactics,
        "post_exploitation": bool(tactics & {"Privilege Escalation", "Defense Evasion", "Discovery",
                                             "Credential Access", "Persistence"}),
    }


def score(cluster: list[Finding]) -> tuple[float, dict]:
    ft = features(cluster)
    s = ft["evidence_weight"] + 2 * ft["tactics"] + 1.0 * ft["agents"]
    chain = [ft["network_entry"], ft["dropped"], ft["dropped_and_run"], ft["outbound_c2"], ft["post_exploitation"]]
    s += 3 * sum(chain)
    if sum(chain) >= 3:  # an end-to-end provenance chain, not scattered signals
        s *= 1.5
    ft["chain_links"] = sum(chain)
    return round(s, 2), ft
