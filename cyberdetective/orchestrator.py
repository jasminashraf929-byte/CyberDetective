"""Investigation Orchestrator — plans the investigation and delegates to agents.

Workflow: specialist agents (process / file / network / system) → threat intel →
correlation (provenance graph, incident ranking, reconstruction) → hypothesis →
critic → report. Nothing is pointed at a starting event: every agent scans the
whole store and the correlation agent decides what belongs together.
"""
from __future__ import annotations

import time
from typing import Callable

from .agents.base import reset_ids
from .agents.context import Context
from .agents.correlation import CorrelationAgent
from .agents.file_activity import FileActivityAgent
from .agents.intel import IntelAgent
from .agents.network import NetworkAgent
from .agents.process import ProcessAgent
from .agents.reasoning import CriticAgent, HypothesisAgent
from .agents.system_events import SystemEventsAgent
from .cdm.store import ProvenanceStore
from .report import build_report, render_html

Trace = Callable[[str, str, str], None]

NEEDS = {  # which CDM event types make each specialist worth running
    "ProcessAgent": {"EVENT_EXECUTE", "EVENT_FORK", "EVENT_CLONE", "EVENT_CHANGE_PRINCIPAL"},
    "FileActivityAgent": {"EVENT_WRITE", "EVENT_MODIFY_FILE_ATTRIBUTES", "EVENT_UNLINK", "EVENT_READ"},
    "NetworkAgent": {"EVENT_CONNECT", "EVENT_ACCEPT", "EVENT_SENDTO", "EVENT_RECVFROM"},
    "SystemEventsAgent": {"EVENT_MPROTECT", "EVENT_LOGIN", "EVENT_MMAP", "EVENT_EXIT"},
}


class Orchestrator:
    name = "Orchestrator"

    def __init__(self, llm=None, config: dict | None = None):
        self.llm = llm
        self.config = config or {}
        self.trace: list[dict] = []
        self.timings: dict[str, float] = {}

    def _log(self, cb: Trace | None, frm: str, to: str, msg: str):
        entry = {"t": time.strftime("%I:%M:%S %p").lstrip("0"), "from": frm, "to": to, "msg": msg}
        self.trace.append(entry)
        if cb:
            cb(frm, to, msg)

    def plan(self, store: ProvenanceStore) -> list[str]:
        """Only call agents whose evidence is actually present in the trace."""
        present = set(store.meta().get("event_types", {}))
        return [a for a, need in NEEDS.items() if present & need]

    def run(self, store: ProvenanceStore, cb: Trace | None = None) -> dict:
        reset_ids()
        self.trace, self.timings = [], {}
        m = store.meta()
        self._log(cb, self.name, "—", f"Evidence: {m.get('lines', 0):,} CDM records, "
                  f"{m['counts']['key_events']:,} key events, {m['counts']['aggregated_edges']:,} reduced edges, "
                  f"{m['counts']['subjects']:,} processes; host address(es) {', '.join(store.host_ips()) or 'unknown'} "
                  f"({m.get('host_ips_source')})")
        plan = self.plan(store)
        self._log(cb, self.name, "—", "Investigation plan: " + " → ".join(
            plan + ["ThreatIntelAgent", "CorrelationAgent", "HypothesisAgent", "CriticAgent", "ReportAgent"]))

        ctx = Context(store)
        cfg = self.config
        registry = {"ProcessAgent": ProcessAgent(cfg.get("process"), ctx),
                    "FileActivityAgent": FileActivityAgent(cfg.get("file"), ctx),
                    "NetworkAgent": NetworkAgent(cfg.get("network"), ctx),
                    "SystemEventsAgent": SystemEventsAgent(cfg.get("system"), ctx)}
        findings, per_agent, gaps = [], {}, []
        for name in plan:
            ag = registry[name]
            self._log(cb, self.name, name, f"Delegating: {ag.role}")
            t = time.time()
            out = ag.run(store)
            self.timings[name] = round(time.time() - t, 1)
            per_agent[name] = out
            findings += out
            for n in ag.notes:
                self._log(cb, name, self.name, n)
            self._log(cb, name, self.name, f"Returned {len(out)} finding(s) in {self.timings[name]}s")
            if isinstance(ag, SystemEventsAgent):
                gaps = ag.gaps

        ti = IntelAgent(ctx=ctx, feed_path=cfg.get("intel_feed"))
        self._log(cb, self.name, ti.name, f"Delegating: {ti.role}")
        ti.run(store, findings)
        per_agent[ti.name] = []
        for n in ti.notes:
            self._log(cb, ti.name, self.name, n)

        corr_agent = CorrelationAgent(store, ctx, window=cfg.get("window", "2h"), hops=cfg.get("hops", 3),
                                      max_degree=cfg.get("max_degree", 25))
        self._log(cb, self.name, corr_agent.name, f"Correlate {len(findings)} findings over the provenance graph "
                  f"(hops ≤ {corr_agent.hops}, window {cfg.get('window', '2h')})")
        t = time.time()
        corr = corr_agent.run(findings)
        corr["gaps"] = gaps
        self.timings["CorrelationAgent"] = round(time.time() - t, 1)
        for n in corr_agent.notes:
            self._log(cb, corr_agent.name, self.name, n)
        if corr["sequence"]:
            self._log(cb, corr_agent.name, self.name, "Reconstructed stage sequence: " + " → ".join(corr["sequence"]))

        llm = self.llm
        if llm:
            ok, msg = llm.available()
            self._log(cb, self.name, "—", msg)
            if not ok:
                llm = None
        engine = self.llm.label if llm else "rule-based fallback (no LLM)"

        t = time.time()
        hyp = HypothesisAgent(llm)
        self._log(cb, self.name, hyp.name, f"Generate competing hypotheses for {len(corr['primary'])} correlated findings")
        hyps = hyp.run(corr)
        self.timings["HypothesisAgent"] = round(time.time() - t, 1)
        t = time.time()
        for n in hyp.notes:
            self._log(cb, hyp.name, self.name, n)
        critic = CriticAgent(llm, store)
        self._log(cb, self.name, critic.name, f"Verify {len(hyps)} hypotheses against the evidence")
        hyps = critic.run(hyps, corr)
        for n in critic.notes:
            self._log(cb, critic.name, self.name, n)
        self.timings["CriticAgent"] = round(time.time() - t, 1)

        # original CDM records behind every primary finding (+ a sample for the others)
        want = [e for f in corr["primary"] for e in f.evidence_ids[:8]]
        want += [e for c in corr["others"] for f in c for e in f.evidence_ids[:2]]
        evidence = store.raw_records(want)

        result = {"meta": m, "store_path": str(store.path), "findings": findings, "per_agent": per_agent,
                  "correlation": corr, "hypotheses": hyps, "gaps": gaps, "engine": engine,
                  "evidence": evidence, "timings": self.timings, "config": {k: v for k, v in cfg.items() if k != "llm"}}
        self._log(cb, self.name, "ReportAgent", "Write the forensic report")
        result["llm_calls"] = list(self.llm.calls) if self.llm else []
        result["report"] = build_report(result, llm)
        result["report_html"] = render_html(result["report"])
        result["llm_calls"] = list(self.llm.calls) if self.llm else []
        result["trace"] = self.trace
        return result
