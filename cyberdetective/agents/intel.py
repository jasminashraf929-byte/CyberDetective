"""Threat-intel agent: enriches findings with *data-derived* reputation.

Ships with no indicators. Reputation of a remote address is computed from how
this host used it (first seen, how many processes, how many connections,
direction, ports). An optional user-supplied feed (JSON list of
{"type": "ip"|"path"|"name", "value": ..., "description": ...}) can be loaded
from the UI; matches are reported as such and never invented.
"""
from __future__ import annotations

import json
from pathlib import Path

from ..models import Finding, ts_of
from .base import Agent
from .context import Context


class IntelAgent(Agent):
    name = "ThreatIntelAgent"
    role = "Enriches remote peers with data-derived reputation (+ optional user feed)"

    def __init__(self, config=None, ctx: Context | None = None, feed_path: str | None = None):
        super().__init__(config)
        self.ctx = ctx
        self.feed = []
        if feed_path and Path(feed_path).exists():
            try:
                self.feed = json.loads(Path(feed_path).read_text()).get("indicators", [])
            except (OSError, json.JSONDecodeError, AttributeError):
                self.note(f"Could not read intel feed {feed_path}")

    def run(self, store, findings: list[Finding] | None = None) -> list[Finding]:
        ctx = self.ctx or Context(store)
        findings = findings or []
        span = max(1, (store.meta().get("last_ts") or 1) - (store.meta().get("first_ts") or 0))
        enriched = 0
        for f in findings:
            for ip in f.ips:
                p = ctx.peer_stats.get(ip)
                if not p:
                    continue
                pos = (p["first"] - (store.meta().get("first_ts") or 0)) / span
                f.intel.append(
                    f"{ip}: {ctx.locality(ip)}; first seen {ts_of(p['first']):%Y-%m-%d %H:%M:%S} UTC "
                    f"({pos:.0%} into the trace); {len(p['procs'])} process(es), {p['n']} connection(s), "
                    f"direction {'/'.join(sorted(p['dirs']))}, ports {sorted(x for x in p['ports'] if x is not None)[:5]}")
                enriched += 1
            for ind in self.feed:
                v = str(ind.get("value", ""))
                hit = (ind.get("type") == "ip" and v in f.ips) or (ind.get("type") == "path" and v in f.files) or \
                      (ind.get("type") == "name" and any(v == lbl.split(" ")[0] for lbl in f.process_labels()))
                if hit:
                    f.intel.append(f"FEED MATCH {v}: {ind.get('description', '')}")
                    f.confidence = round(min(1.0, f.confidence + 0.1), 2)
        self.note(f"Enriched {enriched} peer reference(s) with trace-derived reputation"
                  + (f"; {len(self.feed)} user feed indicator(s) loaded" if self.feed else "; no external feed loaded"))
        return []
