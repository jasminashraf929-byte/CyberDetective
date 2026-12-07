"""The sample log in samples/ must produce the output documented in samples/README.md (rule-based engine)."""
from pathlib import Path

import pandas as pd
import pytest

from cyberdetective.models import dt12, t12

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "cadets_e3_0406_1445-1609.json.gz"
pytestmark = pytest.mark.skipif(not SAMPLE.exists(), reason="sample log not present")


@pytest.fixture(scope="module")
def run(tmp_path_factory):
    from cyberdetective.cdm.parse import build_store
    from cyberdetective.cdm.source import expand
    from cyberdetective.orchestrator import Orchestrator
    store = build_store(expand([SAMPLE]), tmp_path_factory.mktemp("db") / "sample.db")
    return store, Orchestrator(None).run(store)


def test_reconstructed_incident(run):
    _, r = run
    c = r["correlation"]
    primary = c["primary"]
    assert len(r["findings"]) == 19
    assert len(primary) == 11
    assert c["sequence"] == ["Initial Access", "Command and Control", "Execution", "Privilege Escalation",
                             "Defense Evasion", "Discovery"]
    lo, hi = min(f.ts_start for f in primary), max(f.ts_end for f in primary)
    assert f"{dt12(lo)} → {t12(hi)}" == "2018-04-06 3:20:12 PM → 4:08:46 PM"
    assert sorted(f.technique_id for f in primary) == sorted(
        ["T1190", "T1071.001", "T1106", "T1105", "T1068", "T1620", "T1071.001", "T1070.004", "T1087.001",
         "T1036.005", "T1105"])
    entities = set().union(*(f.labels.values() for f in primary))
    for name in ["/tmp/vUgefal", "/var/log/devc", "/etc/passwd", "139.123.0.113", "200.36.109.214",
                 "61.167.39.128", "78.205.235.65", "81.49.200.166"]:
        assert any(name in str(v) for v in entities), name


def test_hypotheses(run):
    _, r = run
    verdicts = [(h["verdict"], round(h["final_confidence"], 2)) for h in r["hypotheses"]]
    assert verdicts[0] == ("Supported", 0.90)
    assert [v for v, _ in verdicts] == ["Supported", "Plausible", "Weak"]


def test_evaluation(run):
    from cyberdetective.evaluate import evaluate
    store, r = run
    ev = evaluate(r, store=store)
    assert round(ev["entity_level"]["all"]["f1"], 2) == 0.78
    assert round(ev["entity_level"]["all_observable"]["f1"], 2) == 0.86
    assert ev["node_level"]["recall"] == 1.0
    assert round(ev["stage_order_kendall_tau"], 2) == 0.87
    assert ev["window"]["fraction_of_findings_inside"] == 1.0
    assert pd.Timestamp(ev["window"]["incident_start"]) < pd.Timestamp("2018-04-06 15:21", tz="UTC")


def test_critic_rejects_benign_label_on_malicious_evidence(run):
    """A small LLM once labelled the whole chain 'Software Update / Admin Activity' and cited every finding.
    Citing serious malicious findings must count against a benign or 'failed attempt' hypothesis, not for it."""
    from cyberdetective.agents.reasoning import CriticAgent
    _, r = run
    corr = r["correlation"]
    ids = [f.id for f in corr["primary"]]
    seq = corr["sequence"]
    critic = CriticAgent()
    for title in ("Software Update / Admin Activity", "Failed or Contained Exploitation Attempt"):
        h = critic.verify({"title": title, "narrative": "", "attack_path": ids, "supporting_findings": ids,
                           "stages": seq, "confidence": 0.8}, corr)
        assert h["verdict"] in ("Weak", "Contradicted"), (title, h["verdict"], h["final_confidence"])
        assert h["flags"][0].startswith("INCONSISTENT")
    full = critic.verify({"title": "Multi-stage intrusion", "narrative": "", "attack_path": ids,
                          "supporting_findings": ids, "stages": seq, "confidence": 0.8}, corr)
    assert full["verdict"] == "Supported"


def test_stated_confidence_does_not_change_the_score(run):
    """Same evidence, same score: a generator cannot raise its result by claiming to be sure."""
    from cyberdetective.agents.reasoning import CriticAgent
    _, r = run
    corr = r["correlation"]
    ids = [f.id for f in corr["primary"]]
    scores = {c: CriticAgent().verify({"title": "Multi-stage intrusion", "narrative": "", "attack_path": ids,
                                       "supporting_findings": ids, "stages": corr["sequence"], "confidence": c},
                                      corr)["final_confidence"] for c in (0.2, 0.66, 0.99)}
    assert len(set(scores.values())) == 1, scores
