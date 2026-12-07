"""CyberDetective — Streamlit UI.

Workflow: Upload Logs → Start Investigation → Specialist Agents → Correlate →
Reconstruct Attack → Verify → Forensic Report.   Run:  streamlit run app.py
"""
from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

from cyberdetective.agents.correlation import SEVERITY_COLORS
from cyberdetective.cdm.parse import open_or_build
from cyberdetective.cdm.store import ProvenanceStore
from cyberdetective.evaluate import evaluate, load_truth, truth_files
from cyberdetective.llm import make_llm
from cyberdetective.models import ts_of
from cyberdetective.orchestrator import Orchestrator

ROOT = Path(__file__).resolve().parent
CACHE = ROOT / "cache"
UPLOADS = CACHE / "uploads"
VERDICT_ICON = {"Supported": "🟥", "Plausible": "🟧", "Weak": "⬜", "Contradicted": "⛔"}
SEV_ORDER = ["low", "medium", "high", "critical"]
BURGUNDY, PINK, BLUSH, INK = "#800020", "#F7CAC9", "#FFF5F6", "#3B0A1B"
KIND_STYLE = {  # provenance graph node styling
    "proc": ("#800020", "dot"), "file": ("#E58FA3", "square"), "fobj": ("#E58FA3", "square"),
    "net": ("#C9A0AB", "diamond"), "ip": ("#4A0E1F", "triangle"),
}
STEPS = ["Upload Logs", "Start Investigation", "Specialist Agents", "Correlate", "Reconstruct Attack",
         "Verify", "Forensic Report"]

st.set_page_config(page_title="CyberDetective", page_icon="🕵️", layout="wide")
st.markdown(f"""<style>
h1, h2, h3, h4 {{ color: {BURGUNDY}; }}
[data-testid="stSidebar"] {{ background: linear-gradient(180deg, {PINK} 0%, #FCE4E8 100%); }}
[data-testid="stMetricValue"] {{ color: {BURGUNDY}; }}
div[data-testid="stMetric"] {{ background: white; border: 1px solid {PINK}; border-radius: 10px; padding: 8px 12px; }}
.stTabs [aria-selected="true"] {{ color: {BURGUNDY} !important; }}
.step {{ display:inline-block; padding:4px 10px; margin:2px; border-radius:14px; font-size:0.82rem;
        border:1px solid {BURGUNDY}; color:{BURGUNDY}; background:white; }}
.step.done {{ background:{BURGUNDY}; color:white; }}
.arrow {{ color:{BURGUNDY}; margin:0 2px; }}
code {{ color: {BURGUNDY}; }}
</style>""", unsafe_allow_html=True)


# ------------------------------------------------------------------ helpers
@st.cache_resource(show_spinner=False)
def get_store(db_path: str) -> ProvenanceStore:
    return ProvenanceStore(db_path)


def save_uploads(files) -> list[str]:
    """Spool uploaded files to disk once so the parser can stream them like local files."""
    UPLOADS.mkdir(parents=True, exist_ok=True)
    out = []
    for f in files:
        h = hashlib.sha1(f"{f.name}|{f.size}".encode()).hexdigest()[:10]
        dest = UPLOADS / f"{h}_{Path(f.name).name}"
        if not dest.exists() or dest.stat().st_size != f.size:
            f.seek(0)
            with open(dest, "wb") as fh:
                shutil.copyfileobj(f, fh, 1 << 20)
        out.append(str(dest))
    return out


def parse_window(enabled: bool, start: str, end: str):
    if not enabled:
        return None
    lo, hi = pd.Timestamp(start, tz="UTC"), pd.Timestamp(end, tz="UTC")
    if hi <= lo:
        raise ValueError("Window end must be after its start")
    return int(lo.value), int(hi.value)


def step_bar(done: int):
    html = '<span class="arrow">→</span>'.join(
        f'<span class="step{" done" if i < done else ""}">{s}</span>' for i, s in enumerate(STEPS))
    st.markdown(html, unsafe_allow_html=True)


def fmt_ns(ns) -> str:
    return f"{ts_of(ns):%Y-%m-%d %H:%M:%S}" if ns else "—"


# ------------------------------------------------------------------ sidebar
with st.sidebar:
    st.header("1 · Evidence logs")
    st.caption("Kernel audit/provenance logs from the investigated host (CADETS CDM18 JSON lines). "
               "No starting point is needed: the agents decide what is suspicious.")
    mode = st.radio("How to provide the logs", ["Upload log file(s)", "Path on this computer"],
                    help="Upload works for any size the browser can send; Streamlit keeps an upload in RAM "
                         "while it transfers, so for multi-GB logs upload the .gz or use the path option.")
    paths: list[str] = []
    if mode.startswith("Upload"):
        ups = st.file_uploader("Log files (.json, .json.N, .gz, .tar.gz)", accept_multiple_files=True)
        st.caption("Tip: a gzip-compressed log (.gz) is many times smaller to upload and is read directly.")
        if ups:
            paths = save_uploads(ups)
    else:
        p = st.text_input("Path to a log file or a folder of logs",
                          placeholder=r"C:\logs\ta1-cadets-e3-official.json.2   or   ~/logs/cadets/")
        if p.strip():
            paths = [p.strip()]
    use_window = st.checkbox("Restrict to a time window (optional)", value=False,
                             help="Default: the whole log. Times are UTC.")
    w_start = st.text_input("Window start (UTC)", "2018-04-06 00:00:00", disabled=not use_window)
    w_end = st.text_input("Window end (UTC)", "2018-04-07 00:00:00", disabled=not use_window)
    force = st.checkbox("Re-parse even if cached", value=False)

    st.header("2 · Reasoning engine")
    backend = st.selectbox("LLM backend", ["Ollama (local)", "OpenAI-compatible endpoint", "None — rule-based only"])
    llm_cfg: dict = {"backend": "none"}
    if backend.startswith("Ollama"):
        llm_cfg = {"backend": "ollama", "host": st.text_input("Ollama host", "http://localhost:11434"),
                   "model": st.text_input("Model", "qwen2.5:7b", help="Any pulled model; 7B+ recommended")}
    elif backend.startswith("OpenAI"):
        llm_cfg = {"backend": "openai", "base_url": st.text_input("Base URL", "https://api.openai.com/v1"),
                   "api_key": st.text_input("API key", type="password"),
                   "model": st.text_input("Model", "gpt-4o-mini")}
    if llm_cfg["backend"] != "none" and st.button("Test connection"):
        ok, msg = make_llm(llm_cfg).available()
        (st.success if ok else st.warning)(msg + ("" if ok else " — the rule-based fallback will be used."))

    with st.expander("3 · Investigation settings"):
        window = st.select_slider("Correlation time window", ["30min", "1h", "2h", "4h", "8h"], value="2h")
        hops = st.slider("Provenance hop limit", 1, 5, 3)
        max_degree = st.slider("High-degree pruning threshold", 10, 80, 25,
                               help="Nodes with more neighbours (init, shared libraries…) are not traversed.")
        feed = st.text_input("Optional threat-intel feed (JSON path)", "",
                             help='{"indicators":[{"type":"ip|path|name","value":"…","description":"…"}]}')

# ------------------------------------------------------------------ header
st.title("🕵️ CyberDetective")
st.caption("Agentic forensic investigation of Linux/FreeBSD kernel provenance — DARPA Transparent Computing "
           "CADETS (CDM18). The system finds suspicious activity on its own: no starting event, UUID or IoC is supplied.")
result = st.session_state.get("result")
store_path = st.session_state.get("store_path")
step_bar(7 if result else 1 if store_path else 0)

c1, _ = st.columns([1, 3])
run_clicked = c1.button("🔎 Start investigation", type="primary", disabled=not paths, width="stretch")
loaded = st.session_state.get("load_key")
if paths and loaded and json.loads(loaded)[0] != sorted(paths) and not run_clicked:
    st.info("New logs selected — the results below are for the previous logs. Press **Start investigation**.")

if run_clicked:
    try:
        win = parse_window(use_window, w_start, w_end)
    except Exception as e:  # noqa: BLE001
        st.error(f"Time window: {e}")
        st.stop()
    load_key = json.dumps([sorted(paths), win])
    if force or load_key != st.session_state.get("load_key") or not store_path:
        bar = st.progress(0.0, text="Reading the logs…")

        def prog(done, total, name):
            bar.progress(min(1.0, done / total),
                         text=f"Reading {Path(name).name}: {done / 2**20:,.0f} / {total / 2**20:,.0f} MB")
        try:
            stobj, cached = open_or_build(paths, CACHE, window=win, progress=prog, force=force)
        except Exception as e:  # noqa: BLE001
            bar.empty()
            st.error(f"Could not read the logs: {e}")
            st.stop()
        bar.empty()
        st.session_state.update(store_path=str(stobj.path), from_cache=cached, load_key=load_key)
        stobj.close()
        store_path = str(stobj.path)
    st.session_state.pop("result", None)
    st.session_state.pop("evaluation", None)

store = get_store(store_path) if store_path else None

if run_clicked and store:
    cfg = {"window": window, "hops": hops, "max_degree": max_degree, "intel_feed": feed or None}
    orch = Orchestrator(make_llm(llm_cfg), cfg)
    with st.status("Investigation running…", expanded=True) as status:
        def show(frm, to, msg):
            st.markdown((f"**{frm}** → **{to}**: " if to != "—" else f"**{frm}**: ") + msg)
        result = orch.run(store, cb=show)
        status.update(label=f"Investigation complete — {len(result['correlation']['primary'])} findings in the "
                            f"reconstructed incident", state="complete", expanded=False)
    st.session_state["result"] = result
    st.session_state.pop("evaluation", None)
    st.rerun()

if not store:
    st.info("Upload the host's logs in the sidebar and press **Start investigation**. "
            "Logs are indexed once and cached under `cache/`, so re-running on the same logs is instant.")
    st.stop()

meta = store.meta()
tabs = st.tabs(["📊 Log overview", "🧭 Investigation", "⏱️ Timeline", "🕸️ Provenance graph",
                "🔍 Findings & evidence", "⚖️ Hypotheses & critique", "📏 Evaluation", "📄 Report"])

# ------------------------------------------------------------------ EDA
with tabs[0]:
    cnt = meta["counts"]
    st.caption(("Loaded from cache" if st.session_state.get("from_cache") else "Parsed") +
               f" · {', '.join(meta.get('sources', []))} · parse time {meta.get('parse_seconds')} s")
    m = st.columns(6)
    m[0].metric("CDM records", f"{meta['lines']:,}")
    m[1].metric("Processes", f"{cnt['subjects']:,}")
    m[2].metric("Files", f"{cnt['files']:,}")
    m[3].metric("Network flows", f"{cnt['netflows']:,}")
    m[4].metric("Key events kept", f"{cnt['key_events']:,}")
    m[5].metric("Reduced edges", f"{cnt['aggregated_edges']:,}")
    st.markdown(f"**Trace span:** {fmt_ns(meta['first_ts'])} → {fmt_ns(meta['last_ts'])} UTC · "
                f"**Host address(es):** {', '.join(store.host_ips()) or 'unknown'} ({meta.get('host_ips_source')}) · "
                f"**Principal records:** {meta.get('n_principals', 0)} · **Host records:** {meta.get('n_hosts', 0)}"
                + (f" · **Time window filter:** {fmt_ns(meta['window'][0])} → {fmt_ns(meta['window'][1])}"
                   if meta.get("window") else ""))

    hist = pd.DataFrame([{"time": pd.Timestamp(int(k) * 60, unit="s"), "events": v}
                         for k, v in meta["minute_hist"].items()])
    if not hist.empty:
        st.altair_chart(alt.Chart(hist).mark_area(color=BURGUNDY, opacity=0.75, line={"color": BURGUNDY}).encode(
            x=alt.X("time:T", title="UTC"), y=alt.Y("events:Q", title="events / minute"),
            tooltip=[alt.Tooltip("time:T", format="%Y-%m-%d %H:%M"), "events"]).properties(
            height=220, title="Event volume over time (scroll to zoom, drag to pan)").interactive(), width="stretch")
    cA, cB = st.columns(2)
    et = pd.DataFrame(sorted(meta["event_types"].items(), key=lambda x: -x[1]), columns=["type", "count"])
    et["type"] = et["type"].str.replace("EVENT_", "")
    cA.altair_chart(alt.Chart(et.head(20)).mark_bar(color=BURGUNDY).encode(
        x=alt.X("count:Q", scale=alt.Scale(type="log"), title="count (log)"), y=alt.Y("type:N", sort="-x", title=None),
        tooltip=["type", alt.Tooltip("count:Q", format=",")]).properties(height=420, title="Event types"),
        width="stretch")
    top_proc = pd.DataFrame([dict(r) for r in store.q(
        "SELECT name, count(DISTINCT subject) processes, sum(count) events FROM names WHERE name!='?' "
        "GROUP BY name ORDER BY events DESC LIMIT 20")])
    if not top_proc.empty:
        cB.altair_chart(alt.Chart(top_proc).mark_bar(color="#D98BA0").encode(
            x=alt.X("events:Q", title="events"), y=alt.Y("name:N", sort="-x", title=None),
            tooltip=["name", "processes", alt.Tooltip("events:Q", format=",")]).properties(
            height=420, title="Most active process images"), width="stretch")
    cC, cD = st.columns(2)
    rk = pd.DataFrame(sorted(meta["record_kinds"].items(), key=lambda x: -x[1]), columns=["record type", "count"])
    cC.markdown("**CDM record types**")
    cC.dataframe(rk, hide_index=True, width="stretch")
    peers = pd.DataFrame([dict(r) for r in store.q(
        "SELECT raddr AS remote, count(*) AS flows, count(DISTINCT rport) AS ports FROM netflows "
        "WHERE raddr NOT IN ('localhost','None','::1','127.0.0.1') GROUP BY raddr ORDER BY flows DESC LIMIT 15")])
    cD.markdown("**Most frequent remote addresses (NetFlowObjects)**")
    cD.dataframe(peers, hide_index=True, width="stretch")

if not result:
    for t in tabs[1:]:
        with t:
            st.info("Press **Start investigation** to run the agents.")
    st.stop()

corr = result["correlation"]
primary = corr["primary"]
by_id = {f.id: f for f in result["findings"]}
top = result["hypotheses"][0] if result["hypotheses"] else None

# ------------------------------------------------------------------ investigation overview
with tabs[1]:
    if not primary:
        st.success("No correlated suspicious activity was found in this evidence.")
    else:
        m = st.columns(5)
        m[0].metric("Findings", len(result["findings"]), f"{len(primary)} in reconstructed incident", delta_color="off")
        m[1].metric("Attack stages", len(corr["sequence"]))
        m[2].metric("Candidate incidents", len(corr["incident_scores"]))
        m[3].metric("Incident window", f"{primary[0].ts_start:%H:%M:%S}–{max(f.ts_end for f in primary):%H:%M:%S}",
                    f"{primary[0].ts_start:%Y-%m-%d} UTC", delta_color="off")
        if top:
            m[4].metric("Top hypothesis", f"{top['final_confidence']:.0%}", top["verdict"], delta_color="off")
            st.markdown(f"#### {VERDICT_ICON.get(top['verdict'], '')} {top['title']}")
        st.markdown(" → ".join(f"`{s}`" for s in corr["sequence"]))
        if corr.get("root_cause"):
            r0 = corr["root_cause"][0]
            st.markdown(f"**Entry point (backward provenance tracking):** `{r0['label']}` → {r0['into']} "
                        f"at {r0['ts'][:19]} UTC ({r0['type']})")
        a = corr["assets"]
        cols = st.columns(3)
        cols[0].markdown("**Processes**\n\n" + "\n".join(f"- {v}" for v in a["processes"].values()))
        cols[1].markdown("**Files**\n\n" + ("\n".join(f"- `{x}`" for x in a["files"]) or "—"))
        cols[2].markdown("**External peers**\n\n" + ("\n".join(f"- {x}" for x in a["external_ips"]) or "—"))
        for g in result.get("gaps", []):
            st.warning("Visibility gap — " + g["text"])

    st.markdown("##### Incident ranking (chain-composition score)")
    st.caption("Every connected group of findings is a candidate incident. The score rewards stage coverage, "
               "independent agents and the network-entry → drop → execute → outbound chain shape.")
    inc = pd.DataFrame(corr["incident_scores"])
    if not inc.empty:
        inc.insert(0, "rank", range(1, len(inc) + 1))
        for col in ("start", "end"):
            inc[col] = inc[col].astype(str).str[:19]
        inc["finding_ids"] = inc["finding_ids"].map(lambda x: ", ".join(x[:8]) + (" …" if len(x) > 8 else ""))
        st.dataframe(inc[["rank", "score", "findings", "tactics", "agents", "chain_links", "network_entry",
                          "dropped_and_run", "outbound_c2", "start", "end", "finding_ids"]],
                     hide_index=True, width="stretch")
    st.markdown("##### Agent trace")
    st.dataframe(pd.DataFrame(result["trace"]), hide_index=True, width="stretch", height=320)
    st.caption("Timings (s): " + ", ".join(f"{k} {v}" for k, v in result["timings"].items())
               + f" · reasoning engine: {result['engine']}")
    for c in result.get("llm_calls", []):
        with st.expander(f"LLM call — {c['agent']} ({c['model']})"):
            st.code(c["prompt"], language="json")
            st.code(c["response"], language="json")

# ------------------------------------------------------------------ timeline
with tabs[2]:
    scope = st.radio("Show", ["Reconstructed incident", "All findings (incl. separate activity)"], horizontal=True)
    fs = primary if scope.startswith("Reconstructed") else result["findings"]
    if fs:
        prim_ids = {f.id for f in primary}
        stage_order = corr["sequence"] + sorted({f.tactic for f in fs} - set(corr["sequence"]))
        tl = pd.DataFrame([{"time": f.ts_start.tz_convert(None), "end": f.ts_end.tz_convert(None), "stage": f.tactic,
                            "finding": f"{f.id} {f.title}", "technique": f"{f.technique_id} {f.technique}",
                            "severity": f.severity, "confidence": f.confidence,
                            "incident": "reconstructed" if f.id in prim_ids else "separate",
                            "entities": ", ".join(dict.fromkeys(list(f.labels.values())[:4])),
                            "evidence": len(f.evidence_ids)} for f in fs])
        sel = alt.selection_point(fields=["severity"], bind="legend")
        base = alt.Chart(tl).encode(
            y=alt.Y("stage:N", sort=stage_order, title=None, axis=alt.Axis(grid=True, gridColor="#F3D4DA")))
        spans = base.mark_rule(strokeWidth=3, color="#D98BA0").encode(x="time:T", x2="end:T")
        dots = base.mark_point(filled=True, stroke="white", strokeWidth=1.5).encode(
            x=alt.X("time:T", title="UTC", axis=alt.Axis(format="%m-%d %H:%M")),
            size=alt.Size("confidence:Q", scale=alt.Scale(range=[80, 420]), legend=None),
            color=alt.Color("severity:N", scale=alt.Scale(domain=SEV_ORDER, range=[SEVERITY_COLORS[s] for s in SEV_ORDER]),
                            legend=alt.Legend(orient="top", title="severity (click to filter)")),
            shape=alt.Shape("incident:N", legend=alt.Legend(orient="top", title=None)),
            opacity=alt.condition(sel, alt.value(1), alt.value(0.15)),
            tooltip=["finding", "technique", "stage", "severity", "confidence", "entities", "evidence",
                     alt.Tooltip("time:T", format="%Y-%m-%d %H:%M:%S"), alt.Tooltip("end:T", format="%H:%M:%S")])
        st.altair_chart((spans + dots.add_params(sel)).properties(
            height=alt.Step(48), title="Attack timeline — scroll to zoom, drag to pan, hover for detail"
        ).interactive(), width="stretch")
        st.dataframe(tl.sort_values("time")[["time", "stage", "technique", "finding", "severity", "confidence",
                                             "entities", "incident"]], hide_index=True, width="stretch")

# ------------------------------------------------------------------ provenance graph
with tabs[3]:
    from pyvis.network import Network
    view = st.radio("Graph", ["Provenance (processes · files · flows)", "Finding-level attack path"], horizontal=True)
    net = Network(height="680px", width="100%", directed=True, cdn_resources="in_line", bgcolor=BLUSH, font_color=INK)
    if view.startswith("Provenance"):
        g = corr["prov_graph"]
        for n, d in g.nodes(data=True):
            kind = d.get("kind", n.split(":")[0])
            color, shape = KIND_STYLE.get(kind, ("#999999", "dot"))
            fids = d.get("findings", [])
            title = f"{kind}: {n.split(':', 1)[1]}\n{d.get('label', '')}" + (
                f"\nlocality: {d['locality']}" if d.get("locality") else "") + (
                "\nfindings: " + ", ".join(fids) if fids else "")
            net.add_node(n, label=str(d.get("label", n))[:38], title=title, color=color, shape=shape,
                         size=22 if fids else 13, borderWidth=3 if fids else 1,
                         font={"size": 22 if fids else 16, "color": INK})
        for a_, b_, d in g.edges(data=True):
            ts = f"{ts_of(d['ts']):%H:%M:%S}" if d.get("ts") else ""
            net.add_edge(a_, b_, label=d.get("type", ""), title=f"{d.get('type')} {ts} ×{d.get('count', 1)}\n"
                         f"event {d.get('uuid') or '—'}", color="#A8324F", arrows="to", font={"size": 9})
        net.barnes_hut(gravity=-2500, central_gravity=0.4, spring_length=90)
        st.caption("Burgundy dots = processes · pink squares = files · diamonds = network flows · dark triangles = "
                   "remote IPs. Large/bold nodes are named in findings. Drag, zoom and hover for details.")
    else:
        for f in primary:
            net.add_node(f.id, label=f"{f.ts_start:%H:%M:%S}\n{f.id} {f.technique_id}",
                         title=f"{f.title}\n{f.tactic} · {f.severity} · conf {f.confidence}",
                         color=SEVERITY_COLORS[f.severity], shape="box", font={"color": "white"})
        for a_, b_, d in corr["graph"].edges(data=True):
            net.add_edge(a_, b_, title=f"linked via {d.get('via', '')}", color=BURGUNDY, arrows="to")
        net.set_options(json.dumps({"layout": {"hierarchical": {"enabled": True, "direction": "LR",
                                                                "sortMethod": "directed", "levelSeparation": 190}},
                                    "physics": {"enabled": False}}))
    # The graph is laid out while its tab may be hidden (zero-size iframe): re-fit whenever it gets a real size.
    fit_js = """<script>
    function cdFit(){ if (typeof network !== 'undefined' && document.body.clientWidth > 0) { network.redraw(); network.fit(); } }
    if (typeof network !== 'undefined') { network.once('stabilizationIterationsDone', cdFit); }
    new ResizeObserver(cdFit).observe(document.body);
    </script></body>"""
    components.html(net.generate_html().replace("</body>", fit_js, 1), height=700, scrolling=False)

# ------------------------------------------------------------------ findings & evidence
with tabs[4]:
    scope = st.radio("Scope", ["Reconstructed incident", "Separate activity", "All"], horizontal=True, key="fscope")
    others = [f for c in corr["others"] for f in c]
    fs = primary if scope.startswith("Recon") else others if scope.startswith("Sep") else result["findings"]
    if fs:
        st.dataframe(pd.DataFrame([{"id": f.id, "time": f.ts_start.strftime("%Y-%m-%d %H:%M:%S"), "agent": f.agent,
                                    "tactic": f.tactic, "technique": f.technique_id, "severity": f.severity,
                                    "confidence": f.confidence, "title": f.title, "evidence": len(f.evidence_ids)}
                                   for f in fs]), hide_index=True, width="stretch")
        pick = st.selectbox("Inspect finding", [f.id for f in fs],
                            format_func=lambda i: f"{i} — {by_id[i].title}")
        f = by_id[pick]
        st.markdown(f"### {f.id} · {f.title}")
        st.markdown(f"**{f.agent}** · {f.tactic} · `{f.technique_id}` {f.technique} · severity **{f.severity}** · "
                    f"confidence **{f.confidence:.0%}** · rule `{f.rule}`  \n{f.ts_start:%Y-%m-%d %H:%M:%S} → "
                    f"{f.ts_end:%H:%M:%S} UTC")
        st.write(f.description)
        cc = st.columns(2)
        cc[0].markdown("**Entities**\n\n" + "\n".join(f"- `{k.split(':')[0]}` {v}" for k, v in f.labels.items()))
        cc[1].markdown("**Rule metrics**")
        cc[1].json(f.metrics, expanded=False)
        for line in f.intel:
            st.caption("🛰️ " + line)
        st.markdown("**Original supporting evidence (CDM records)**")
        missing = [e for e in f.evidence_ids[:10] if e not in result["evidence"]]
        recs = {**result["evidence"], **(store.raw_records(missing) if missing else {})}
        for e in f.evidence_ids[:10]:
            rec = recs.get(e)
            if not rec:
                st.caption(f"`{e}` — record not retrievable (source file moved?)")
                continue
            agg = rec.get("aggregate")
            label = f"{rec['type'].replace('EVENT_', '')} · {fmt_ns(rec['ts'])} · event {e}" + (
                f" · representative of {agg['count']} events ({fmt_ns(agg['first_ts'])[11:]}–{fmt_ns(agg['last_ts'])[11:]})"
                if agg else "")
            with st.expander(label):
                try:
                    st.json(json.loads(rec["raw"]))
                except (TypeError, json.JSONDecodeError):
                    st.code(rec.get("raw") or "", language="json")
        if len(f.evidence_ids) > 10:
            st.caption(f"+{len(f.evidence_ids) - 10} more event UUIDs: " + ", ".join(f.evidence_ids[10:30]))

# ------------------------------------------------------------------ hypotheses
with tabs[5]:
    st.caption("The Hypothesis agent proposes competing explanations from findings only (never raw records). The "
               "Critic verifies every cited finding ID and every named IP/path against the evidence store, checks "
               "stage coverage and temporal order, and applies an ACH-style inconsistency penalty.")
    for h in result["hypotheses"]:
        with st.container(border=True):
            st.markdown(f"#### {VERDICT_ICON.get(h['verdict'], '')} {h['title']}")
            st.progress(float(h["final_confidence"]),
                        text=f"{h['verdict']} — final {h['final_confidence']:.0%} (stated {h['stated_confidence']:.0%}, "
                             f"evidence {h['evidence_score']:.0%}, source: {h.get('source')})")
            st.write(h.get("narrative", ""))
            mm = st.columns(6)
            mt = h["metrics"]
            mm[0].metric("Stage coverage", f"{mt['stage_coverage']:.0%}")
            mm[1].metric("Explains serious", f"{mt['explains_serious']:.0%}")
            mm[2].metric("Independent agents", mt["independent_agents"])
            mm[3].metric("Temporal order", f"{mt['temporal_consistency']:.0%}")
            mm[4].metric("Inconsistency", f"{mt['inconsistency']:.0%}")
            mm[5].metric("Invalid cites / entities", f"{mt['invalid_citations']} / {mt.get('unknown_entities', 0)}")
            for fl in h["flags"]:
                (st.error if fl.startswith(("CONTRADICTED", "HALLUCINATION")) else st.warning)(fl)
            st.markdown(f"**Critic:** {h.get('critique', '')}")
            if h.get("next_evidence"):
                st.markdown("**Collect next:** " + "; ".join(h["next_evidence"]))
            st.caption("Attack path: " + " → ".join(h["attack_path"]))

# ------------------------------------------------------------------ evaluation
with tabs[6]:
    st.caption("Evaluation only. The official ground truth is read here, after the investigation, by "
               "`cyberdetective/evaluate.py`. It is never an input to any agent, rule, prompt or intel feed.")
    gts = truth_files()
    if not gts:
        st.info("No ground-truth file found.")
    else:
        gt = st.selectbox("Ground truth", gts, format_func=lambda p: p.name)
        if st.button("Evaluate against ground truth"):
            st.session_state["evaluation"] = evaluate(result, load_truth(gt), store)
        ev = st.session_state.get("evaluation")
        if ev:
            st.markdown(f"**Scenario:** {ev['scenario']}")
            el = ev["entity_level"]
            rows = [{"set": k, "precision": v["precision"], "recall": v["recall"], "F1": v["f1"],
                     "true positives": ", ".join(v["tp"]), "false positives": ", ".join(v["fp"]),
                     "missed": ", ".join(v["fn"])} for k, v in el.items()]
            st.markdown("##### Entity level (reconstructed incident vs official IoCs)")
            st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
            nl = ev["node_level"]
            st.markdown("##### Node level (UUIDs) vs third-party labels")
            if isinstance(nl, dict):
                c = st.columns(4)
                c[0].metric("Precision", nl["precision"])
                c[1].metric("Recall", nl["recall"])
                c[2].metric("F1", nl["f1"])
                c[3].metric("Predicted / labelled nodes", f"{nl['predicted_nodes']} / {nl['truth_nodes']}")
                st.caption(f"Labels: {nl['label_source']}. Missed: {', '.join(nl['fn']) or 'none'}")
            else:
                st.write(nl)
            tq = ev["techniques"]
            st.markdown("##### ATT&CK techniques")
            if isinstance(tq, dict):
                c = st.columns(3)
                c[0].metric("Precision", tq["precision"])
                c[1].metric("Recall", tq["recall"])
                c[2].metric("F1", tq["f1"])
                st.caption(f"Matched {', '.join(tq['matched'])} · missed {', '.join(tq['missed']) or '—'} · extra "
                           f"{', '.join(tq['extra']) or '—'}. {tq['note']}")
            else:
                st.write(tq)
            c = st.columns(3)
            c[0].metric("Stage order Kendall τ", ev["stage_order_kendall_tau"])
            w = ev["window"]
            if isinstance(w, dict):
                c[1].metric("Findings inside official window", f"{w['fraction_of_findings_inside']:.0%}")
                c[2].metric("Incident start vs official start", f"{w['start_offset_min']:+.1f} min")
                st.caption(f"Official window {w['official']}; reconstructed {w['incident_start'][:19]} → "
                           f"{w['incident_end'][:19]}; separate-activity findings inside the window: "
                           f"{w['other_clusters_inside_window']}")
            st.caption("Predicted sequence: " + " → ".join(ev["predicted_sequence"]) + "  \nGround-truth sequence: "
                       + " → ".join(ev["truth_sequence"]))
            for n in ev["notes"]:
                st.info(n)
            with st.expander("Raw evaluation JSON"):
                st.json(ev)

# ------------------------------------------------------------------ report
with tabs[7]:
    c = st.columns(3)
    c[0].download_button("⬇️ Report (Markdown)", result["report"], file_name="cyberdetective_report.md",
                         mime="text/markdown", width="stretch")
    c[1].download_button("⬇️ Report (HTML)", result["report_html"], file_name="cyberdetective_report.html",
                         mime="text/html", width="stretch")
    c[2].download_button("⬇️ Findings (JSON)", json.dumps([f.to_dict() for f in result["findings"]], indent=1, default=str),
                         file_name="cyberdetective_findings.json", mime="application/json", width="stretch")
    st.markdown(result["report"])
