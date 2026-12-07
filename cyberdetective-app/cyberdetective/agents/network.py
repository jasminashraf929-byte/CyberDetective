"""Network agent: who talked to whom, and which of it is unusual for this host.

Learns roles from the trace itself — a process image that ACCEPTs connections is
a server; servers that suddenly CONNECT out to external peers are the classic
sign of an exploited public-facing service. Peer rarity is relative to this
dataset (distinct processes x connection count), never to an IoC list.
"""
from __future__ import annotations

from collections import defaultdict

from .base import Agent
from .context import Context

WEB_PORTS = {80, 443, 8080, 8000, 8443}


class NetworkAgent(Agent):
    name = "NetworkAgent"
    role = "Network connections: server pivots, rare external peers, scanning, outbound volume"

    def __init__(self, config=None, ctx: Context | None = None):
        super().__init__(config)
        self.ctx = ctx

    def run(self, store):
        ctx = self.ctx or Context(store)
        out = []
        out += self._server_pivot(ctx)
        out += self._rare_peers(ctx)
        out += self._fanout(ctx)
        out += self._volume(ctx, store)
        self.note(f"{len(ctx.net_events)} connect/accept events with resolved peers, "
                  f"{len(ctx.peer_stats)} distinct remote addresses, host IPs {sorted(ctx.host_ips)}")
        return out

    # A process that serves inbound connections and then initiates outbound ones to external peers
    def _server_pivot(self, ctx: Context):
        by_subj = defaultdict(list)
        for e in ctx.net_events:
            by_subj[e["subject"]].append(e)
        out = []
        for subj, evs in by_subj.items():
            accepts = [e for e in evs if e["type"] == "EVENT_ACCEPT" and e["locality"] in ("external", "local-net")]
            outs = [e for e in evs if e["type"] == "EVENT_CONNECT" and e["locality"] == "external"]
            if not accepts or not outs:
                continue
            name = outs[0]["exec"]
            # how normal is outbound for this server image across the whole trace?
            role = ctx.role_by_name.get(name)
            served = role["accept_ext"] + role["accept_local"]
            if served < 3 * len(outs):   # mostly a client, not a server
                continue
            first_out = min(e["ts"] for e in outs)
            before = [e for e in accepts if e["ts"] <= first_out and e["locality"] == "external"]
            trigger = max(before, key=lambda e: e["ts"]) if before else None
            ents = {f"proc:{subj}": ctx.label(subj)}
            ev = [e["uuid"] for e in outs]
            if trigger:
                ents[f"ip:{trigger['raddr']}"] = f"{trigger['raddr']} (inbound, last before pivot)"
                ents[f"net:{trigger['flow']}"] = f"{trigger['raddr']}:{trigger['rport']} → :{trigger['lport']}"
                ev.insert(0, trigger["uuid"])
            for e in outs:
                ents[f"ip:{e['raddr']}"] = e["raddr"]
                ents[f"net:{e['flow']}"] = f"→ {e['raddr']}:{e['rport']}"
            peers = sorted({f"{e['raddr']}:{e['rport']}" for e in outs})
            out.append(self.finding(
                title=f"Network-facing service '{name}' initiated outbound connections",
                technique_id="T1190", severity="high", confidence=0.8 if trigger else 0.6,
                ts=[e["ts"] for e in outs] + ([trigger["ts"]] if trigger else []),
                entities=ents, evidence=ev, rule="server_outbound_pivot",
                description=(f"'{name}' accepted {served} inbound connection(s) in the trace (a server role), "
                             f"but process {ctx.label(subj)} opened {len(outs)} outbound connection(s) to external "
                             f"peer(s) {', '.join(peers[:6])}. Servers do not normally dial out; this is the "
                             "pattern of an exploited public-facing service fetching a payload."
                             + (f" The last inbound connection before the pivot came from {trigger['raddr']}."
                                if trigger else "")),
                metrics={"accepts_by_image": served, "outbound": len(outs), "peers": peers},
            ))
        return out

    # External peers contacted by very few processes, very few times (first-seen / rare)
    def _rare_peers(self, ctx: Context):
        by_subj = defaultdict(list)
        for ip, p in ctx.peer_stats.items():
            if ctx.locality(ip) != "external" or "out" not in p["dirs"]:
                continue
            if len(p["procs"]) <= 1 and p["n"] <= 3:
                for s in p["procs"]:
                    by_subj[s].append(ip)
        out = []
        for subj, ips in by_subj.items():
            evs = [e for e in ctx.net_events if e["subject"] == subj and e["raddr"] in ips and e["type"] == "EVENT_CONNECT"]
            if not evs:
                continue
            name = evs[0]["exec"]
            ports = {e["rport"] for e in evs}
            # A process image that contacts many distinct rare hosts is a crawler/browser, not a beacon
            same_name_rare = sum(1 for s, v in by_subj.items() if ctx.proc.get(s, {}).get("name") == name for _ in v)
            web = bool(ports & WEB_PORTS)
            tid = "T1071.001" if web else ("T1571" if ports and min(ports) > 1024 else "T1071")
            sev = "medium" if len(ips) <= 3 else "low"
            conf = 0.55 if same_name_rare <= 3 else 0.3
            ents = {f"proc:{subj}": ctx.label(subj)}
            for e in evs:
                ents[f"ip:{e['raddr']}"] = e["raddr"]
                ents[f"net:{e['flow']}"] = f"→ {e['raddr']}:{e['rport']}"
            out.append(self.finding(
                title=f"'{name}' contacted {len(ips)} rare external peer(s)",
                technique_id=tid, severity=sev, confidence=conf, ts=[e["ts"] for e in evs],
                entities=ents, evidence=[e["uuid"] for e in evs], rule="rare_external_peer",
                description=(f"{ctx.label(subj)} connected to {', '.join(sorted(ips)[:8])} on port(s) "
                             f"{sorted(ports)}. Each address was contacted by a single process, at most 3 times, "
                             "in the whole trace — candidate command-and-control or download channel."),
                metrics={"peers": sorted(ips), "ports": sorted(ports), "rare_peers_same_image": same_name_rare},
            ))
        return out

    # Many distinct destinations/ports from one process in a short span → scanning
    def _fanout(self, ctx: Context, min_targets: int = 15, span_ns: int = 120 * 10**9):
        by_subj = defaultdict(list)
        for e in ctx.net_events:
            if e["type"] == "EVENT_CONNECT" and e["locality"] in ("external", "local-net"):
                by_subj[e["subject"]].append(e)
        out = []
        for subj, evs in by_subj.items():
            evs.sort(key=lambda e: e["ts"])
            j = 0
            for i in range(len(evs)):
                while evs[i]["ts"] - evs[j]["ts"] > span_ns:
                    j += 1
                win = evs[j:i + 1]
                targets = {(e["raddr"], e["rport"]) for e in win}
                if len(targets) >= min_targets and len({e["rport"] for e in win}) >= 5:
                    out.append(self.finding(
                        title=f"Connection fan-out from '{evs[0]['exec']}' ({len(targets)} targets)",
                        technique_id="T1046", severity="medium", confidence=0.6,
                        ts=[e["ts"] for e in win], entities={f"proc:{subj}": ctx.label(subj)},
                        evidence=[e["uuid"] for e in win][:50], rule="connection_fanout",
                        description=f"{len(targets)} distinct host:port targets within {span_ns // 10**9}s.",
                        metrics={"targets": len(targets)}))
                    break
        return out

    # Unusually large outbound volume to an external peer (aggregated SENDTO/WRITE bytes on netflows)
    def _volume(self, ctx: Context, store):
        rows = store.q("SELECT subject, obj, sum(bytes) b, min(first_ts) t0, max(last_ts) t1, sample_uuid "
                       "FROM edges WHERE type IN ('EVENT_SENDTO','EVENT_SENDMSG','EVENT_WRITE') "
                       "AND obj IN (SELECT uuid FROM netflows) GROUP BY subject, obj")
        vols = [(r, ctx.flows.get(r["obj"], {})) for r in rows]
        ext = [(r, f) for r, f in vols if f.get("locality") == "external" and (r["b"] or 0) > 0]
        if len(ext) < 10:
            return []
        sizes = sorted(r["b"] for r, _ in ext)
        p99 = sizes[int(0.99 * (len(sizes) - 1))]
        out = []
        for r, f in ext:
            if r["b"] >= max(p99, 50 * 2**20):
                out.append(self.finding(
                    title=f"Large outbound transfer to {f['raddr']}", technique_id="T1041",
                    severity="medium", confidence=0.5, ts=[r["t0"], r["t1"]],
                    entities={f"proc:{r['subject']}": ctx.label(r["subject"]), f"ip:{f['raddr']}": f["raddr"],
                              f"net:{r['obj']}": f"→ {f['raddr']}:{f['rport']}"},
                    evidence=[r["sample_uuid"]], rule="outbound_volume",
                    description=f"{r['b'] / 2**20:.1f} MiB sent (top 1% of external flows).",
                    metrics={"bytes": r["b"]}))
        return out
