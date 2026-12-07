"""Builds notebooks/cyberdetective_dev.ipynb, the backend development notebook.

    python scripts/build_notebook.py
"""
from __future__ import annotations

import json
from pathlib import Path


def md(src: str) -> dict:
    return {"cell_type": "markdown", "metadata": {}, "source": src.strip("\n").splitlines(keepends=True)}


def code(src: str) -> dict:
    return {"cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [],
            "source": src.strip("\n").splitlines(keepends=True)}


cells = [
    md("""
# CyberDetective — backend development notebook
Work on the agents here; the Streamlit app (`streamlit run app.py`) uses the same package.

**Pipeline:** CDM18 records → streaming parser → SQLite provenance store → Process / FileActivity / Network /
SystemEvents agents → ThreatIntel enrichment → Correlation (provenance graph + incident scoring) →
Hypothesis (LLM or rules) → Critic → Report → Evaluation (ground truth read **only** here).
"""),
    code("""
%load_ext autoreload
%autoreload 2
import os, sys, json, time
from pathlib import Path
ROOT = Path.cwd().parent if Path.cwd().name == "notebooks" else Path.cwd()
sys.path.insert(0, str(ROOT))
import pandas as pd
import matplotlib.pyplot as plt
pd.set_option("display.max_colwidth", 120)

from cyberdetective.cdm import open_or_build
from cyberdetective.agents.base import reset_ids
from cyberdetective.agents.context import Context
from cyberdetective.agents.process import ProcessAgent
from cyberdetective.agents.file_activity import FileActivityAgent
from cyberdetective.agents.network import NetworkAgent
from cyberdetective.agents.system_events import SystemEventsAgent
from cyberdetective.agents.intel import IntelAgent
from cyberdetective.agents.correlation import CorrelationAgent
from cyberdetective.orchestrator import Orchestrator
from cyberdetective.llm import make_llm
"""),
    md("""
## 1. Load evidence
Point `CDM_PATH` at a CADETS file (`.json`, `.json.N`, `.gz`, `.tar.gz`) or a folder of them. The first run streams
the whole file once (≈5 min for the 3.4 GB `ta1-cadets-e3-official.json.2`); later runs open the cached store under
`cache/` instantly. The bundled tail slice is used when no path is given.
"""),
    code("""
CDM_PATH = os.environ.get("CDM_PATH", str(ROOT / "tests/fixtures/cadets_tail_slice.json"))
t = time.time()
store, cached = open_or_build([CDM_PATH], ROOT / "cache",
                              progress=lambda d, tot, n: print(f"\\r{n}: {d/tot:5.1%}", end=""))
print(f"\\nstore={store.path.name} cached={cached} in {time.time()-t:.1f}s")
meta = store.meta()
pd.Series(meta["counts"])
"""),
    md("## 2. Exploratory data analysis"),
    code("""
hist = pd.Series({pd.Timestamp(int(k) * 60, unit="s"): v for k, v in meta["minute_hist"].items()}).sort_index()
ax = hist.plot(figsize=(11, 2.6), color="#800020", title="CDM events per minute (UTC)")
ax.set_ylabel("events"); plt.show()
et = pd.Series(meta["event_types"]).sort_values(ascending=False)
et.head(20).plot.barh(figsize=(8, 5), color="#D98BA0", logx=True, title="Event types (log)").invert_yaxis(); plt.show()
print("host IPs:", store.host_ips(), "| principals:", meta["n_principals"], "| hosts:", meta["n_hosts"])
"""),
    code("""
pd.DataFrame([dict(r) for r in store.q(
    "SELECT name, count(DISTINCT subject) processes, sum(count) events FROM names "
    "GROUP BY name ORDER BY events DESC LIMIT 15")])
"""),
    md("## 3. Run each specialist agent on its own\nEvery finding carries the CDM event UUIDs it rests on."),
    code("""
reset_ids()
ctx = Context(store)
findings = []
for A in (ProcessAgent, FileActivityAgent, NetworkAgent, SystemEventsAgent):
    t = time.time(); agent = A(ctx=ctx); out = agent.run(store); findings += out
    print(f"{A.name:20} {len(out):3} findings  {time.time()-t:5.1f}s  {agent.notes[:2]}")
IntelAgent(ctx=ctx).run(store, findings)
pd.DataFrame([{"id": f.id, "time": f.ts_start, "agent": f.agent, "tactic": f.tactic, "technique": f.technique_id,
               "severity": f.severity, "conf": f.confidence, "rule": f.rule, "title": f.title,
               "evidence": len(f.evidence_ids)} for f in sorted(findings, key=lambda f: f.ts_start)])
"""),
    md("## 4. Correlation and incident ranking"),
    code("""
corr = CorrelationAgent(store, ctx).run(findings)
print("sequence:", " → ".join(corr["sequence"]))
print("entry point:", corr["root_cause"][:1])
pd.DataFrame(corr["incident_scores"]).head(8)
"""),
    md("## 5. Full orchestrated run (rule-based reasoning; set `backend` to `ollama` to use a local model)"),
    code("""
result = Orchestrator(make_llm({"backend": "none"})).run(store)
for h in result["hypotheses"]:
    print(f"{h['verdict']:12} {h['final_confidence']:.2f}  {h['title']}")
print(result["report"][:3000])
"""),
    md("""
## 6. Evaluation against the official ground truth
This is the only place the ground truth is read. It never feeds back into the agents.
"""),
    code("""
from cyberdetective.evaluate import evaluate, load_truth
ev = evaluate(result, load_truth(), store)
pd.DataFrame({k: {m: v[m] for m in ("precision", "recall", "f1")} for k, v in ev["entity_level"].items()}).T
"""),
    code("""
{k: ev[k] for k in ("node_level", "techniques", "stage_order_kendall_tau", "window")}
"""),
]

nb = {"cells": cells, "metadata": {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
                                   "language_info": {"name": "python"}},
      "nbformat": 4, "nbformat_minor": 5}
out = Path(__file__).resolve().parents[1] / "notebooks" / "cyberdetective_dev.ipynb"
out.parent.mkdir(exist_ok=True)
out.write_text(json.dumps(nb, indent=1, ensure_ascii=False), encoding="utf-8")
print("wrote", out)
