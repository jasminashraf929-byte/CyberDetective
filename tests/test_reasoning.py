"""Critic agent: hallucinated finding IDs and invented entities are caught and penalised."""
import networkx as nx
import pandas as pd

from cyberdetective.agents.reasoning import CriticAgent, HypothesisAgent
from cyberdetective.models import Finding


def _f(i, tactic, sev, t, agent="A", tid="T1105", **kw):
    ts = pd.Timestamp("2018-04-06 15:00", tz="UTC") + pd.Timedelta(minutes=t)
    return Finding(id=f"F-{i:03d}", agent=agent, title=f"finding {i}", technique_id=tid, technique="x", tactic=tactic,
                   severity=sev, confidence=0.9, ts_start=ts, ts_end=ts, entity_keys=[f"proc:P{i}"],
                   evidence_ids=[f"E{i}"], description="d", **kw)


def _corr():
    prim = [_f(1, "Initial Access", "high", 0, tid="T1190"), _f(2, "Execution", "critical", 5, agent="B"),
            _f(3, "Command and Control", "medium", 9, agent="C", tid="T1071.001")]
    return {"primary": prim, "sequence": ["Initial Access", "Execution", "Command and Control"], "graph": nx.DiGraph(),
            "assets": {"external_ips": ["198.51.100.7"], "files": ["/tmp/payload"], "host_ips": ["10.0.0.5"],
                       "processes": {"P1": "web"}}, "root_cause": [], "gaps": []}


def test_hallucinated_finding_id_flagged_and_penalised():
    corr = _corr()
    good = {"title": "good", "supporting_findings": ["F-001", "F-002", "F-003"], "attack_path": ["F-001", "F-002", "F-003"],
            "stages": corr["sequence"], "confidence": 0.8, "narrative": "Payload /tmp/payload talked to 198.51.100.7."}
    bad = dict(good, title="bad", supporting_findings=["F-001", "F-002", "F-003", "F-999"])
    c = CriticAgent(None)
    g, b = c.verify(dict(good), corr), c.verify(dict(bad), corr)
    assert not any("HALLUCINATION" in x for x in g["flags"])
    assert any("F-999" in x for x in b["flags"])
    assert "F-999" not in b["supporting_findings"]
    assert b["final_confidence"] < g["final_confidence"]


def test_invented_entities_flagged():
    corr = _corr()
    h = {"title": "h", "supporting_findings": ["F-001", "F-002"], "attack_path": ["F-001", "F-002"],
         "stages": ["Initial Access", "Execution"], "confidence": 0.8,
         "narrative": "It beaconed to 203.0.113.9 and staged /opt/evil/tool. Then /tmp/payload."}
    out = CriticAgent(None).verify(h, corr)
    flag = next(x for x in out["flags"] if "absent from the evidence" in x)
    assert "203.0.113.9" in flag and "/opt/evil/tool" in flag and "/tmp/payload" not in flag


def test_temporal_inversion_flagged():
    corr = _corr()
    h = {"title": "h", "supporting_findings": ["F-001", "F-002", "F-003"], "attack_path": ["F-003", "F-001"],
         "stages": [], "confidence": 0.5}
    out = CriticAgent(None).verify(h, corr)
    assert out["metrics"]["temporal_consistency"] < 1


def test_rule_based_fallback_produces_competing_hypotheses():
    hyps = HypothesisAgent(None).run(_corr())
    assert len(hyps) >= 2 and all(h["source"] == "rules" for h in hyps)
    verified = CriticAgent(None).run(hyps, _corr())
    assert verified[0]["verdict"] in ("Supported", "Plausible")
