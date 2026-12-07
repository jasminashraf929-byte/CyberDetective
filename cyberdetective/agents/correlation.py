"""Correlation agent: provenance graph, incident clustering, attack reconstruction.

Findings are connected when their entities are linked through the provenance
graph (process tree, exec, write/read, network flows) within a hop limit and a
time window. High-degree nodes (init, shared libraries, /dev/null…) are never
traversed, which stops dependency explosion. The best-scoring cluster is the
reconstructed attack; its stages are ordered by first evidence time.
"""
from __future__ import annotations

from collections import deque

import networkx as nx
import pandas as pd

from ..cdm.store import ProvenanceStore
from ..models import STAGE_RANK, Finding, ts_of
from . import scoring
from .context import LIB_HINTS, NOISY_PATHS, Context

SEVERITY_COLORS = {"low": "#D68A9E", "medium": "#B84A6C", "high": "#86193A", "critical": "#4A0616"}  # CVD-checked ramp
FLOW_EVENTS = ("EVENT_SENDTO", "EVENT_RECVFROM", "EVENT_SENDMSG", "EVENT_RECVMSG", "EVENT_READ", "EVENT_WRITE")


class ProvenanceGraph:
    """Lazily expanded provenance graph over the store, with degree pruning."""

    def __init__(self, store: ProvenanceStore, ctx: Context, max_degree: int = 40):
        self.s, self.ctx, self.max_degree = store, ctx, max_degree
        self.G = nx.MultiDiGraph()
        self.hubs: set[str] = set()
        self._expanded: set[str] = set()
        self._rc: dict[str, int] = {}

    # ----- node helpers -----
    def file_node(self, fobj: str | None, path_hint: str | None = None) -> str | None:
        if not fobj:
            return None
        p = self.s.path_of(fobj) or path_hint
        return f"file:{p}" if p else f"fobj:{fobj}"

    def _add_node(self, n: str):
        if n in self.G:
            return
        kind, val = n.split(":", 1)
        if kind == "proc":
            label, extra = self.ctx.label(val), {}
        elif kind == "net":
            f = self.ctx.flows.get(val, {})
            label = f"{f.get('raddr')}:{f.get('rport')}"
            extra = {"locality": f.get("locality")}
        elif kind == "ip":
            label, extra = val, {"locality": self.ctx.locality(val)}
        else:
            label, extra = val, {}
        self.G.add_node(n, kind=kind, label=label, **extra)

    def _edge(self, a: str, b: str, etype: str, ts: int | None, uuid: str | None, count: int = 1, ts_end=None):
        self._add_node(a)
        self._add_node(b)
        if not self.G.has_edge(a, b, key=etype):
            self.G.add_edge(a, b, key=etype, type=etype.replace("EVENT_", ""), ts=ts, ts_end=ts_end or ts,
                            uuid=uuid, count=count)

    def is_hub(self, n: str) -> bool:
        if n in self.hubs:
            return True
        kind, val = n.split(":", 1)
        if kind == "file" and (val.startswith(NOISY_PATHS) or any(h in val for h in LIB_HINTS)
                               or val.startswith("/dev/")):
            self.hubs.add(n)
            return True
        if kind == "proc" and len(self.ctx.children.get(val, [])) > self.max_degree:
            self.hubs.add(n)
            return True
        return False

    # ----- expansion -----
    def expand(self, n: str):
        if n in self._expanded:
            return
        self._expanded.add(n)
        self._add_node(n)
        kind, val = n.split(":", 1)
        s = self.s
        if kind == "proc":
            p = self.ctx.proc.get(val, {})
            if p.get("parent"):
                self._edge(f"proc:{p['parent']}", n, "EVENT_FORK", p.get("first_ts"), None)
            for c in self.ctx.children.get(val, [])[: self.max_degree]:
                self._edge(n, f"proc:{c}", "EVENT_FORK", self.ctx.proc.get(c, {}).get("first_ts"), None)
            for e in s.q("SELECT uuid, ts, type, obj, obj_path, obj2, obj2_path FROM events WHERE subject=? AND type IN "
                         "('EVENT_EXECUTE','EVENT_MODIFY_FILE_ATTRIBUTES','EVENT_UNLINK','EVENT_RENAME','EVENT_CONNECT',"
                         "'EVENT_ACCEPT','EVENT_MODIFY_PROCESS','EVENT_SIGNAL','EVENT_LINK','EVENT_TRUNCATE')", (val,)):
                t = e["type"]
                if t in ("EVENT_CONNECT", "EVENT_ACCEPT"):
                    fid = e["obj2"] if t == "EVENT_ACCEPT" and e["obj2"] in self.ctx.flows else e["obj"]
                    if fid in self.ctx.flows:
                        a, b = (f"net:{fid}", n) if t == "EVENT_ACCEPT" else (n, f"net:{fid}")
                        self._edge(a, b, t, e["ts"], e["uuid"])
                elif t in ("EVENT_MODIFY_PROCESS", "EVENT_SIGNAL"):
                    if e["obj"] and e["obj"] != val and e["obj"] in self.ctx.proc:
                        self._edge(n, f"proc:{e['obj']}", t, e["ts"], e["uuid"])
                elif t == "EVENT_EXECUTE":
                    fn = self.file_node(e["obj"], e["obj_path"])
                    if fn:
                        self._edge(fn, n, t, e["ts"], e["uuid"])
                else:
                    fn = self.file_node(e["obj"], e["obj_path"])
                    if fn:
                        self._edge(n, fn, t, e["ts"], e["uuid"])
            for r in s.q("SELECT obj, type, first_ts, last_ts, count, sample_uuid, sample_path FROM edges "
                         "WHERE subject=? AND type IN (%s)" % ",".join("?" * len(FLOW_EVENTS)), (val, *FLOW_EVENTS)):
                if r["obj"] in self.ctx.flows:
                    a, b = (n, f"net:{r['obj']}") if r["type"] in ("EVENT_SENDTO", "EVENT_SENDMSG", "EVENT_WRITE") \
                        else (f"net:{r['obj']}", n)
                elif r["type"] == "EVENT_WRITE":
                    fn = self.file_node(r["obj"], r["sample_path"])
                    if not fn or self.is_hub(fn):
                        continue
                    a, b = n, fn
                elif r["type"] == "EVENT_READ":
                    fn = self.file_node(r["obj"], r["sample_path"])
                    if not fn or self.is_hub(fn) or self._readers(r["obj"]) > 5:
                        continue
                    a, b = fn, n
                else:
                    continue
                self._edge(a, b, r["type"], r["first_ts"], r["sample_uuid"], r["count"], r["last_ts"])
        elif kind in ("file", "fobj"):
            uuids = s.uuids_for_path(val) if kind == "file" else [val]
            if not uuids:
                return
            ph = ",".join("?" * len(uuids))
            writers = s.q(f"SELECT subject, first_ts, last_ts, count, sample_uuid FROM edges WHERE obj IN ({ph}) "
                          f"AND type='EVENT_WRITE'", uuids)
            readers = s.q(f"SELECT subject, first_ts, last_ts, count, sample_uuid FROM edges WHERE obj IN ({ph}) "
                          f"AND type='EVENT_READ' LIMIT {self.max_degree + 1}", uuids)
            evs = s.q(f"SELECT uuid, ts, type, subject FROM events WHERE obj IN ({ph}) AND type IN "
                      f"('EVENT_EXECUTE','EVENT_MODIFY_FILE_ATTRIBUTES','EVENT_UNLINK','EVENT_RENAME')", uuids)
            if len(writers) + len(evs) > self.max_degree:
                self.hubs.add(n)
            for w in writers[: self.max_degree]:
                self._edge(f"proc:{w['subject']}", n, "EVENT_WRITE", w["first_ts"], w["sample_uuid"], w["count"], w["last_ts"])
            if len(readers) <= self.max_degree:
                for r in readers:
                    self._edge(n, f"proc:{r['subject']}", "EVENT_READ", r["first_ts"], r["sample_uuid"], r["count"], r["last_ts"])
            else:
                self.hubs.add(n)
            for e in evs[: self.max_degree]:
                if e["type"] == "EVENT_EXECUTE":
                    self._edge(n, f"proc:{e['subject']}", e["type"], e["ts"], e["uuid"])
                else:
                    self._edge(f"proc:{e['subject']}", n, e["type"], e["ts"], e["uuid"])
        elif kind == "net":
            f = self.ctx.flows.get(val)
            if f and f.get("raddr"):
                self._edge(f"ip:{f['raddr']}", n, "PEER", None, None)
            for e in s.q("SELECT uuid, ts, type, subject FROM events WHERE (obj=? OR obj2=?) AND type IN "
                         "('EVENT_CONNECT','EVENT_ACCEPT')", (val, val)):
                a, b = (n, f"proc:{e['subject']}") if e["type"] == "EVENT_ACCEPT" else (f"proc:{e['subject']}", n)
                self._edge(a, b, e["type"], e["ts"], e["uuid"])
        elif kind == "ip":
            nets = [u for u, f in self.ctx.flows.items() if f["raddr"] == val]
            if len(nets) > self.max_degree:
                self.hubs.add(n)
                nets = nets[: self.max_degree]
            for u in nets:
                self._edge(n, f"net:{u}", "PEER", None, None)

    def _ok_time(self, data: dict, lo: int | None, hi: int | None) -> bool:
        for d in data.values():
            t0, t1 = d.get("ts"), d.get("ts_end") or d.get("ts")
            if t0 is None or lo is None or (t0 <= hi and (t1 or t0) >= lo):
                return True
        return False

    def _readers(self, fobj: str) -> int:
        if fobj not in self._rc:
            self._rc[fobj] = self.s.one("SELECT count(*) c FROM (SELECT 1 FROM edges WHERE obj=? AND type='EVENT_READ' "
                                        "LIMIT 50)", (fobj,))["c"]
        return self._rc[fobj]

    def reach(self, seeds: set[str], hops: int, lo: int | None = None, hi: int | None = None) -> dict[str, int]:
        """Undirected hop distance from seeds within [lo, hi], never passing *through* a hub."""
        dist = {s: 0 for s in seeds}
        dq = deque(seeds)
        while dq:
            n = dq.popleft()
            if dist[n] >= hops or (n not in seeds and self.is_hub(n)):
                continue
            self.expand(n)
            G = self.G
            for m in G.successors(n):
                if m not in dist and self._ok_time(G.get_edge_data(n, m), lo, hi):
                    dist[m] = dist[n] + 1
                    dq.append(m)
            for m in G.predecessors(n):
                if m not in dist and self._ok_time(G.get_edge_data(m, n), lo, hi):
                    dist[m] = dist[n] + 1
                    dq.append(m)
        return dist


def finding_nodes(f: Finding, store: ProvenanceStore) -> set[str]:
    return set(f.entity_keys)


class CorrelationAgent:
    name = "CorrelationAgent"
    role = "Builds the provenance graph, links findings, ranks incidents, reconstructs the attack"

    def __init__(self, store: ProvenanceStore, ctx: Context | None = None, window: str = "2h", hops: int = 3,
                 max_degree: int = 25):
        self.s, self.ctx = store, ctx or Context(store)
        self.window, self.hops = pd.Timedelta(window), hops
        self.pg = ProvenanceGraph(store, self.ctx, max_degree)
        self.notes: list[str] = []

    def run(self, findings: list[Finding]) -> dict:
        by_id = {f.id: f for f in findings}
        nodes = {f.id: finding_nodes(f, self.s) for f in findings}
        w = int(self.window.value)
        reach = {f.id: self.pg.reach(nodes[f.id], self.hops, f.ts_start.value - w, f.ts_end.value + w)
                 for f in findings}
        link = nx.Graph()
        link.add_nodes_from(by_id)
        for i, a in enumerate(findings):
            for b in findings[i + 1:]:
                if abs(a.ts_start - b.ts_start) > self.window and abs(a.ts_end - b.ts_start) > self.window \
                        and abs(b.ts_end - a.ts_start) > self.window:
                    continue
                shared = nodes[a.id] & nodes[b.id]
                via = shared or (nodes[b.id] & set(reach[a.id])) or (nodes[a.id] & set(reach[b.id]))
                if via:
                    d = 0 if shared else min(reach[a.id].get(x, 99) for x in nodes[b.id] | nodes[a.id] if x in reach[a.id] or x in reach[b.id])
                    link.add_edge(a.id, b.id, via=sorted(via)[:3], hops=d)
        clusters = [[by_id[n] for n in comp] for comp in nx.connected_components(link)]
        ranked = sorted(((scoring.score(c), c) for c in clusters), key=lambda x: x[0][0], reverse=True)
        self.notes.append(f"{len(findings)} findings → {len(clusters)} candidate incident(s); provenance graph "
                          f"expanded to {self.pg.G.number_of_nodes()} nodes / {self.pg.G.number_of_edges()} edges, "
                          f"{len(self.pg.hubs)} high-degree node(s) pruned")
        if not ranked:
            return self._empty(link)
        (top_score, top_ft), top = ranked[0]
        primary = sorted(top, key=lambda f: (f.ts_start, f.stage_rank))
        others = [sorted(c, key=lambda f: f.ts_start) for _, c in ranked[1:]]
        incident_scores = [{"score": sc, **ft, "finding_ids": [f.id for f in sorted(c, key=lambda f: f.ts_start)],
                            "start": str(min(f.ts_start for f in c)), "end": str(max(f.ts_end for f in c))}
                           for (sc, ft), c in ranked]
        self.notes.append(f"Primary incident: {len(primary)} findings, score {top_score} "
                          f"({top_ft['tactics']} tactics, {top_ft['chain_links']}/5 chain links); "
                          f"runner-up score {ranked[1][0][0] if len(ranked) > 1 else '—'}")

        # finding-level attack graph (one best predecessor per finding)
        g = nx.DiGraph()
        for f in primary:
            g.add_node(f.id, label=f.title, tactic=f.tactic, technique=f.technique_id, ts=f.ts_start, severity=f.severity)
        for j, b in enumerate(primary):
            best = None
            for a in reversed(primary[:j]):
                if not link.has_edge(a.id, b.id):
                    continue
                key = (a.stage_rank <= b.stage_rank, a.ts_start)
                if best is None or key > best[0]:
                    best = (key, a)
            if best:
                g.add_edge(best[1].id, b.id, via=", ".join(x.split(":", 1)[1][:24] for x in link.edges[best[1].id, b.id]["via"]))

        prov = self._incident_subgraph(primary, nodes)
        first_seen = {}
        for f in primary:
            first_seen.setdefault(f.tactic, f.ts_start)
        sequence = sorted(first_seen, key=lambda t: (first_seen[t], STAGE_RANK.get(t, 99)))
        assets = self._assets(primary, prov)
        root = self._root_cause(primary, prov)
        if root:
            self.notes.append("Backward tracking reached entry point(s): " + ", ".join(r["label"] for r in root))
        return {"primary": primary, "others": others, "graph": g, "sequence": sequence, "first_seen": first_seen,
                "assets": assets, "link_graph": link, "prov_graph": prov, "incident_scores": incident_scores,
                "root_cause": root, "score": top_score, "features": top_ft}

    def _empty(self, link):
        return {"primary": [], "others": [], "graph": nx.DiGraph(), "sequence": [], "first_seen": {},
                "assets": {}, "link_graph": link, "prov_graph": nx.MultiDiGraph(), "incident_scores": [],
                "root_cause": [], "score": 0, "features": {}}

    def _incident_subgraph(self, primary: list[Finding], nodes: dict) -> nx.MultiDiGraph:
        """Entities of the incident + the provenance paths that connect them."""
        G = self.pg.G
        keep: set[str] = set()
        owner: dict[str, list[str]] = {}
        for f in primary:
            for n in nodes[f.id]:
                if n in G or n.startswith(("proc:", "ip:", "net:", "file:")):
                    keep.add(n)
                    owner.setdefault(n, []).append(f.id)
        U = nx.Graph()
        for a, b in G.edges():
            if not ((self.pg.is_hub(a) and a not in keep) or (self.pg.is_hub(b) and b not in keep)):
                U.add_edge(a, b)
        ks = [k for k in keep if k in U]
        for i, a in enumerate(ks):
            for b in ks[i + 1:]:
                try:
                    p = nx.shortest_path(U, a, b)
                except (nx.NetworkXNoPath, nx.NodeNotFound):
                    continue
                if len(p) - 1 <= self.hops + 1:
                    keep.update(p)
        # one-hop context: external peers / dropped files touched by incident processes *during* the incident
        lo = min(f.ts_start for f in primary).value - 5 * 60 * 10**9
        hi = max(f.ts_end for f in primary).value + 5 * 60 * 10**9
        for n in list(keep):
            if not (n.startswith("proc:") and n in G):
                continue
            for m in set(G.successors(n)) | set(G.predecessors(n)):
                if m in keep:
                    continue
                data = {**(G.get_edge_data(n, m) or {}), **(G.get_edge_data(m, n) or {})}
                if not self.pg._ok_time(data, lo, hi) or all(d.get("ts") is None for d in data.values()):
                    continue
                types = {d.get("type") for d in data.values()}
                if m.startswith("net:") and G.nodes[m].get("locality") == "external":
                    keep.add(m)
                    keep.update(x for x in G.predecessors(m) if x.startswith("ip:"))
                elif m.startswith("file:") and not self.pg.is_hub(m) and types & {"WRITE", "EXECUTE", "UNLINK",
                                                                                   "MODIFY_FILE_ATTRIBUTES", "RENAME"}:
                    keep.add(m)
        for n in keep:
            if n not in G:
                self.pg._add_node(n)
        sub = G.subgraph(keep).copy()
        for n in sub.nodes:
            sub.nodes[n]["findings"] = owner.get(n, [])
        return sub

    def _assets(self, primary, prov) -> dict:
        procs, files, ips = {}, set(), set()
        for f in primary:
            for k in f.entity_keys:
                kind, v = k.split(":", 1)
                if kind == "proc":
                    procs[v] = f.label(k)
                elif kind == "file":
                    files.add(v)
                elif kind == "ip":
                    ips.add(v)
        for n, d in prov.nodes(data=True):
            if d.get("kind") == "ip":
                ips.add(n.split(":", 1)[1])
            elif d.get("kind") == "proc":
                procs.setdefault(n.split(":", 1)[1], d.get("label"))
        ext = sorted(i for i in ips if self.ctx.locality(i) == "external")
        return {"processes": procs, "files": sorted(files), "external_ips": ext,
                "local_ips": sorted(i for i in ips if i not in ext), "host_ips": sorted(self.ctx.host_ips),
                "host": self.s.host_name()}

    def _root_cause(self, primary, prov) -> list[dict]:
        """Backward tracking: external peers whose flows lead (via ACCEPT/RECV) into incident processes
        before the first incident finding."""
        if not primary:
            return []
        t0 = min(f.ts_start for f in primary)
        out = []
        for n, d in prov.nodes(data=True):
            if d.get("kind") != "net" or d.get("locality") != "external":
                continue
            for _, m, ed in prov.out_edges(n, data=True):
                if m.startswith("proc:") and ed.get("type") in ("ACCEPT", "RECVFROM", "RECVMSG") and ed.get("ts"):
                    if ts_of(ed["ts"]) <= t0 + pd.Timedelta("5min"):
                        out.append({"node": n, "label": d.get("label"), "into": prov.nodes[m].get("label"),
                                    "ts": str(ts_of(ed["ts"])), "uuid": ed.get("uuid"), "type": ed.get("type")})
        out.sort(key=lambda r: r["ts"])
        return out[:5]
