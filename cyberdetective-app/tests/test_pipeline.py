"""End-to-end smoke test on the fixture slice: parse → agents → correlation → reasoning → report."""
from cyberdetective.orchestrator import Orchestrator


def test_pipeline_runs_without_llm(store):
    r = Orchestrator(None).run(store)
    assert r["engine"].startswith("rule-based")
    assert "## 8. Investigation limitations" in r["report"]
    assert r["report_html"].startswith("<!doctype html>")
    assert r["trace"] and r["trace"][0]["from"] == "Orchestrator"
    for f in r["findings"]:
        assert f.evidence_ids, f"{f.id} has no evidence"
        for e in f.evidence_ids:
            assert store.known_event(e), f"{f.id} cites unknown event {e}"
