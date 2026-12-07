"""CyberDetective — Streamlit UI.

Workflow: Upload Logs → Start Investigation → Specialist Agents → Correlate →
Reconstruct Attack → Verify → Forensic Report.   Run:  streamlit run app.py
"""
from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

from cyberdetective import viz
from cyberdetective.cdm.parse import open_or_build
from cyberdetective.cdm.store import ProvenanceStore
from cyberdetective.evaluate import evaluate, load_truth, truth_files
from cyberdetective.llm import make_llm
from cyberdetective.models import dt12, t12, ts_of
from cyberdetective.orchestrator import Orchestrator
from cyberdetective.viz import BURGUNDY, INK, SEVERITY_COLORS

ROOT = Path(__file__).resolve().parent
CACHE = ROOT / "cache"
UPLOADS = CACHE / "uploads"
KIND_STYLE = {  # provenance graph node styling (colour, vis.js shape)
    "proc": ("#800020", "dot"), "file": ("#D68A9E", "square"), "fobj": ("#D68A9E", "square"),
    "net": ("#C9A0AB", "diamond"), "ip": ("#2F2A2C", "triangle"),
}
STEPS = ["Upload logs", "Start investigation", "Specialist agents", "Correlate", "Reconstruct attack",
         "Verify", "Forensic report"]

st.set_page_config(page_title="CyberDetective", page_icon=":material/policy:", layout="wide",
                   initial_sidebar_state=340)
st.html(viz.CSS)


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


def fmt_ns(ns) -> str:
    return dt12(ts_of(ns)) if ns else "—"


def chart(c):
    st.altair_chart(c, width="stretch")


# ------------------------------------------------------------------ sidebar
with st.sidebar:
    st.html(viz.brand("CyberDetective", "Provenance forensics workbench"))

    with st.container(border=True):
        st.html(viz.side_head("upload", "Evidence logs", "Kernel provenance logs from the host"))
        mode = st.segmented_control(
            "Log source", ["upload", "path"], default="upload", key="src_mode", width="stretch",
            format_func={"upload": ":material/upload_file: Upload", "path": ":material/folder_open: Local path"}.get,
            label_visibility="collapsed") or "upload"
        paths: list[str] = []
        if mode == "upload":
            ups = st.file_uploader("Log files", accept_multiple_files=True, label_visibility="collapsed",
                                   help="Streamlit keeps an upload in RAM while it transfers: for multi-GB logs "
                                        "upload the .gz or use a local path.")
            st.caption(".json · .json.N · .gz · .tar.gz. A gzip log is many times smaller to upload.")
            if ups:
                paths = save_uploads(ups)
        else:
            p = st.text_input("Path to a log file or a folder of logs", label_visibility="collapsed",
                              placeholder=r"C:\logs\cadets.json.2  or  ~/logs/cadets/")
            st.caption("A log file, a .gz / .tar.gz, or a folder of logs on this computer.")
            if p.strip():
                paths = [p.strip()]

    with st.container(border=True):
        st.html(viz.side_head("clock", "Scope", "Whole log by default · times in UTC"))
        use_window = st.toggle("Limit to a time window", value=False)
        w_start, w_end = "2018-04-06 12:00 AM", "2018-04-07 12:00 AM"
        if use_window:
            w_start = st.text_input("From (UTC)", w_start, help="e.g. 2018-04-06 3:00 PM")
            w_end = st.text_input("To (UTC)", w_end)
        force = st.toggle("Re-read logs even if indexed", value=False)

    with st.container(border=True):
        st.html(viz.side_head("zap", "Reasoning engine", "Writes hypotheses; the critic checks them"))
        backend = st.segmented_control(
            "Engine", ["ollama", "openai", "none"], default="ollama", key="engine", width="stretch",
            format_func={"ollama": "Ollama", "openai": "OpenAI", "none": "Rules"}.get,
            label_visibility="collapsed") or "ollama"
        llm_cfg: dict = {"backend": "none"}
        if backend == "ollama":
            llm_cfg = {"backend": "ollama", "host": st.text_input("Ollama host", "http://localhost:11434"),
                       "model": st.text_input("Model", "qwen2.5:3b", help="Any pulled model. qwen2.5:3b fits a 4 GB GPU (≈1 min per run); qwen2.5:7b is slower unless it fits in VRAM")}
        elif backend == "openai":
            llm_cfg = {"backend": "openai", "base_url": st.text_input("Base URL", "https://api.openai.com/v1"),
                       "api_key": st.text_input("API key", type="password"),
                       "model": st.text_input("Model", "gpt-4o-mini")}
        else:
            st.caption("Hypotheses come from the built-in rule templates; no model is called.")
        if llm_cfg["backend"] != "none" and st.button("Test connection", icon=":material/wifi_tethering:",
                                                      width="stretch"):
            ok, msg = make_llm(llm_cfg).available()
            (st.success if ok else st.warning)(msg + ("" if ok else " — the rule-based fallback will be used."))

    with st.expander("Advanced settings", icon=":material/tune:"):
        window = st.select_slider("Correlation time window", ["30min", "1h", "2h", "4h", "8h"], value="2h")
        hops = st.slider("Provenance hop limit", 1, 5, 3)
        max_degree = st.slider("High-degree pruning threshold", 10, 80, 25,
                               help="Nodes with more neighbours (init, shared libraries…) are not traversed.")
        feed = st.text_input("Optional threat-intel feed (JSON path)", "",
                             help='{"indicators":[{"type":"ip|path|name","value":"…","description":"…"}]}')

    st.html(viz.pills([
        ("file", f"{len(paths)} log{'s' if len(paths) != 1 else ''} selected" if paths else "No logs yet", bool(paths)),
        ("zap", {"ollama": "Ollama LLM", "openai": "OpenAI-compatible LLM", "none": "Rule engine"}[backend], False),
        ("clock", "UTC · 12-hour", False)]))

# ------------------------------------------------------------------ header
result = st.session_state.get("result")
store_path = st.session_state.get("store_path")
st.html(viz.hero(
    "CyberDetective",
    "Agentic forensic investigation of Linux/FreeBSD kernel provenance logs (DARPA Transparent Computing CADETS, "
    "CDM18). Upload the host's logs: the agents decide what is suspicious, reconstruct the attack in order and back "
    "every claim with the original records.",
    ["Multi-agent", "Provenance graph", "MITRE ATT&CK", "LLM + critic", "No IoCs or starting point supplied"],
    eyebrow="Forensic investigation workbench"))
st.html(viz.stepper(STEPS, 7 if result else 1 if store_path else 0))

c1, _ = st.columns([1, 3])
run_clicked = c1.button("Start investigation", icon=":material/search:", type="primary", disabled=not paths, width="stretch")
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
    st.html(viz.section("How the investigation works", "share") + viz.pipeline_svg())
    st.stop()

meta = store.meta()
T = st.tabs([":material/travel_explore: Investigation", ":material/monitoring: Log overview",
             ":material/timeline: Timeline", ":material/grid_view: ATT&CK", ":material/hub: Graph",
             ":material/fact_check: Evidence", ":material/balance: Hypotheses",
             ":material/rule: Evaluation", ":material/description: Report"])
corr = result["correlation"] if result else None
primary = corr["primary"] if corr else []
inc_span = ((min(f.ts_start for f in primary), max(f.ts_end for f in primary)) if primary else None)

# ------------------------------------------------------------------ log overview
with T[1]:
    cnt = meta["counts"]
    span_h = (meta["last_ts"] - meta["first_ts"]) / 3.6e12 if meta.get("first_ts") else 0
    st.html(viz.kpis([
        ("database", "CDM records", f"{meta['lines']:,}", f"{meta.get('bad_lines', 0)} unreadable"),
        ("process", "Processes", f"{cnt['subjects']:,}", "Subject records + FORK"),
        ("file", "Files", f"{cnt['files']:,}", f"{cnt['paths']:,} with a known path"),
        ("link", "Network flows", f"{cnt['netflows']:,}", "NetFlowObjects"),
        ("target", "Key events kept", f"{cnt['key_events']:,}", "full raw record"),
        ("share", "Reduced edges", f"{cnt['aggregated_edges']:,}", "process × object × type"),
        ("calendar", "Trace span", f"{span_h:.1f} h", f"{ts_of(meta['first_ts']):%b %d} {t12(ts_of(meta['first_ts']), False)} → {ts_of(meta['last_ts']):%b %d} {t12(ts_of(meta['last_ts']), False)}"),
    ]))
    st.caption(("Loaded from cache" if st.session_state.get("from_cache") else "Parsed")
               + f" · {', '.join(Path(s).name for s in meta.get('sources', []))} · indexing time "
               f"{meta.get('parse_seconds')} s · host address(es) {', '.join(store.host_ips()) or 'unknown'} "
               f"({meta.get('host_ips_source')}) · Principal records {meta.get('n_principals', 0)} · Host records "
               f"{meta.get('n_hosts', 0)}"
               + (f" · time filter {fmt_ns(meta['window'][0])} → {fmt_ns(meta['window'][1])}" if meta.get("window") else ""))
    if meta["minute_hist"]:
        chart(viz.volume_chart(meta["minute_hist"], inc_span).properties(
            title="Event volume per minute (UTC)" + (" — shaded: reconstructed incident" if inc_span else "")))
    cA, cB = st.columns(2)
    et = pd.DataFrame(sorted(meta["event_types"].items(), key=lambda x: -x[1]), columns=["type", "count"])
    et["type"] = et["type"].str.replace("EVENT_", "")
    with cA:
        chart(viz.bar_ranked(et.head(18), "type", "count", "Event types (log scale)", log=True))
    top_proc = pd.DataFrame([dict(r) for r in store.q(
        "SELECT name, count(DISTINCT subject) processes, sum(count) events FROM names WHERE name!='?' "
        "GROUP BY name ORDER BY events DESC LIMIT 18")])
    with cB:
        if not top_proc.empty:
            chart(viz.bar_ranked(top_proc, "name", "events", "Most active process images", color=viz.ROSE))
    cC, cD = st.columns(2)
    peers = pd.DataFrame([dict(r) for r in store.q(
        "SELECT raddr AS remote, count(*) AS flows, count(DISTINCT rport) AS ports FROM netflows "
        "WHERE raddr NOT IN ('localhost','None','::1','127.0.0.1') GROUP BY raddr ORDER BY flows DESC LIMIT 12")])
    with cC:
        if not peers.empty:
            chart(viz.bar_ranked(peers, "remote", "flows", "Most frequent remote addresses", color="#2F6FA8"))
    with cD:
        rk = pd.DataFrame(sorted(meta["record_kinds"].items(), key=lambda x: -x[1]), columns=["record type", "count"])
        chart(viz.bar_ranked(rk, "record type", "count", "CDM record types (log scale)", color=viz.MUTED, log=True))

if not result:
    with T[0]:
        st.info("Logs indexed. Press **Start investigation** to run the agents.")
        st.html(viz.pipeline_svg())
    for t in T[2:]:
        with t:
            st.info("Press **Start investigation** to run the agents.")
    st.stop()

by_id = {f.id: f for f in result["findings"]}
prim_ids = {f.id for f in primary}
top = result["hypotheses"][0] if result["hypotheses"] else None

# ------------------------------------------------------------------ investigation
with T[0]:
    if not primary:
        st.success("No correlated suspicious activity was found in these logs.")
    else:
        a = corr["assets"]
        dur = (inc_span[1] - inc_span[0]).total_seconds() / 60
        st.html(viz.verdict_card(top, f"{dt12(inc_span[0])} → {t12(inc_span[1])} UTC"))
        st.html(viz.kpis([
            ("search", "Findings", len(primary), f"of {len(result['findings'])} raised by the agents"),
            ("layers", "Attack stages", len(corr["sequence"]), "ATT&CK tactics"),
            ("clock", "Duration", f"{dur:.0f} min", f"{t12(inc_span[0], False)} → {t12(inc_span[1], False)} UTC"),
            ("process", "Processes", len(a["processes"]), "involved"),
            ("file", "Files", len(a["files"]), "written / executed / deleted"),
            ("globe", "External peers", len(a["external_ips"]), "remote addresses"),
            ("grid", "Candidate incidents", len(corr["incident_scores"]), "ranked, top one shown"),
        ]))
        st.html(viz.section("Kill chain — stages observed in the reconstructed incident", "layers") + viz.kill_chain(primary))
        if corr.get("root_cause"):
            r0 = corr["root_cause"][0]
            st.html(f'<div class="cd-card"><h4>{viz.icon("log-in")}Entry point (backward provenance tracking)</h4>'
                    f'{viz.tag("globe", str(r0["label"]))} → {viz.tag("process", str(r0["into"]))} at <b>{viz.e(dt12(r0["ts"]))} UTC</b> '
                    f'({viz.e(str(r0["type"]))})</div>')
        for g in result.get("gaps", []):
            st.warning("Visibility gap — " + g["text"], icon=":material/visibility_off:")
        left, right = st.columns([3, 2], gap="large")
        with left:
            st.html(viz.section("Attack story — every finding in time order", "list") + viz.attack_story(primary))
        with right:
            tags = lambda xs, ic: "".join(viz.tag(ic, str(x)) for x in xs) or "—"  # noqa: E731
            st.html(viz.section("Affected entities", "target")
                    + f'<div class="cd-card"><h4>Processes</h4>{tags(a["processes"].values(), "process")}'
                      f'<h4 style="margin-top:12px">Files</h4>{tags(a["files"], "file")}'
                      f'<h4 style="margin-top:12px">External peers</h4>{tags(a["external_ips"], "globe")}</div>')
            st.html(viz.section("Findings by agent and severity", "activity") + viz.severity_legend())
            chart(viz.agent_severity_chart(primary).properties(title=""))
            chart(viz.incident_scores_chart(corr["incident_scores"]))
    with st.expander("Incident ranking table"):
        inc = pd.DataFrame(corr["incident_scores"])
        if not inc.empty:
            inc.insert(0, "rank", range(1, len(inc) + 1))
            for col in ("start", "end"):
                inc[col] = inc[col].map(dt12)
            inc["finding_ids"] = inc["finding_ids"].map(lambda x: ", ".join(x[:8]) + (" …" if len(x) > 8 else ""))
            st.dataframe(inc[["rank", "score", "findings", "tactics", "agents", "chain_links", "network_entry",
                              "dropped_and_run", "outbound_c2", "start", "end", "finding_ids"]],
                         hide_index=True, width="stretch")
    with st.expander("Agent trace, timings and LLM calls"):
        tm = pd.DataFrame([{"step": k, "seconds": v} for k, v in result["timings"].items()])
        if not tm.empty:
            chart(viz.bar_ranked(tm, "step", "seconds", f"Step timings — reasoning engine: {result['engine']}",
                                 fmt=".2f"))
        st.dataframe(pd.DataFrame(result["trace"]), hide_index=True, width="stretch", height=320)
        for c in result.get("llm_calls", []):
            st.markdown(f"**LLM call — {c['agent']} ({c['model']})** · {c.get('seconds', '?')} s"
                        + (f" · {c.get('prompt_tokens')} prompt / {c.get('output_tokens')} output tokens"
                           if c.get("output_tokens") else "")
                        + (f" · failed: {c['error']}" if c.get("error") else ""))
            st.code(c["prompt"], language="json")
            st.code(c["response"], language="json")

# ------------------------------------------------------------------ timeline
with T[2]:
    scope = st.radio("Show", ["Reconstructed incident", "All findings (incl. separate activity)"], horizontal=True)
    fs = primary if scope.startswith("Reconstructed") else result["findings"]
    if fs:
        stage_order = corr["sequence"] + sorted({f.tactic for f in fs} - set(corr["sequence"]))
        nums = viz.chrono_numbers(fs)
        st.html(viz.legend([(SEVERITY_COLORS[s], "circle", s) for s in viz.SEV_ORDER]
                           + ([("#FFFFFF", "circle", "hollow = separate activity")] if fs is not primary else [])))
        tl_chart, tl = viz.timeline_chart(fs, prim_ids, stage_order, nums)
        chart(tl_chart)
        st.html(viz.timeline_list(fs, nums, prim_ids))
        lanes = viz.process_lanes(store, primary, nums, prim_ids)
        if lanes is not None:
            chart(lanes)
        with st.expander("Timeline table"):
            tbl = pd.DataFrame([{"#": nums[f.id], "time (UTC)": dt12(f.ts_start), "stage": f.tactic,
                                 "technique": f"{f.technique_id} {f.technique}", "finding": f"{f.id} {f.title}",
                                 "severity": f.severity, "confidence": f.confidence,
                                 "entities": ", ".join(dict.fromkeys(list(f.labels.values())[:4])),
                                 "incident": "reconstructed" if f.id in prim_ids else "separate"} for f in fs])
            st.dataframe(tbl.sort_values("#"), hide_index=True, width="stretch")

# ------------------------------------------------------------------ ATT&CK matrix
with T[3]:
    inc_only = st.toggle("Reconstructed incident only", value=True)
    fs = primary if inc_only else result["findings"]
    st.html(viz.legend([(SEVERITY_COLORS[s], "square", s) for s in viz.SEV_ORDER]
                       + ([("#FFFFFF", "square", "white, dashed = separate activity")] if not inc_only else []))
            + viz.attack_matrix(fs, prim_ids))
    st.caption("One column per ATT&CK tactic in kill-chain order; one tile per detected technique, coloured by the "
               "highest severity among its findings. Hover a tile to see the findings behind it.")
    c1, c2 = st.columns(2)
    with c1:
        chart(viz.tactic_chart(fs))
    with c2:
        st.html(viz.severity_legend())
        chart(viz.agent_severity_chart(fs))

# ------------------------------------------------------------------ provenance graph
with T[4]:
    from pyvis.network import Network
    view = st.radio("Graph", ["Provenance (processes · files · flows)", "Finding-level attack path"], horizontal=True)
    net = Network(height="680px", width="100%", directed=True, cdn_resources="in_line", bgcolor="#FFFFFF", font_color=INK)
    if view.startswith("Provenance"):
        st.html(viz.legend([(KIND_STYLE["proc"][0], "circle", "process"), (KIND_STYLE["file"][0], "square", "file"),
                            (KIND_STYLE["net"][0], "diamond", "network flow"), (KIND_STYLE["ip"][0], "triangle", "remote IP"),
                            (BURGUNDY, "circle", "large, bold = named in a finding")]))
        g = corr["prov_graph"]
        for n, d in g.nodes(data=True):
            kind = d.get("kind", n.split(":")[0])
            color, shape = KIND_STYLE.get(kind, ("#999999", "dot"))
            fids = d.get("findings", [])
            title = f"{kind}: {n.split(':', 1)[1]}\n{d.get('label', '')}" + (
                f"\nlocality: {d['locality']}" if d.get("locality") else "") + (
                "\nfindings: " + ", ".join(fids) if fids else "")
            net.add_node(n, label=str(d.get("label", n))[:38], title=title, color=color, shape=shape,
                         size=24 if fids else 13, borderWidth=3 if fids else 1,
                         font={"size": 22 if fids else 16, "color": INK})
        for a_, b_, d in g.edges(data=True):
            ts = t12(ts_of(d["ts"])) if d.get("ts") else ""
            net.add_edge(a_, b_, label=d.get("type", ""), title=f"{d.get('type')} {ts} ×{d.get('count', 1)}\n"
                         f"event {d.get('uuid') or '—'}", color="#B84A6C", arrows="to", font={"size": 9})
        net.barnes_hut(gravity=-2500, central_gravity=0.4, spring_length=90)
    else:
        st.html(viz.legend([(SEVERITY_COLORS[s], "square", s) for s in viz.SEV_ORDER]))
        for f in primary:
            net.add_node(f.id, label=f"{t12(f.ts_start)}\n{f.id} {f.technique_id}\n{f.tactic}",
                         title=f"{f.title}\n{f.tactic} · {f.severity} · conf {f.confidence}",
                         color=SEVERITY_COLORS[f.severity], shape="box",
                         font={"color": viz.SEV_TEXT[f.severity], "size": 16}, margin=10)
        for a_, b_, d in corr["graph"].edges(data=True):
            net.add_edge(a_, b_, title=f"linked via {d.get('via', '')}", color=BURGUNDY, arrows="to")
        net.set_options(json.dumps({"layout": {"hierarchical": {"enabled": True, "direction": "LR",
                                                                "sortMethod": "directed", "levelSeparation": 200}},
                                    "physics": {"enabled": False}}))
    # The graph is laid out while its tab may be hidden (zero-size iframe): re-fit whenever it gets a real size.
    fit_js = """<script>
    function cdFit(){ if (typeof network !== 'undefined' && document.body.clientWidth > 0) { network.redraw(); network.fit(); } }
    if (typeof network !== 'undefined') { network.once('stabilizationIterationsDone', cdFit); }
    new ResizeObserver(cdFit).observe(document.body);
    </script></body>"""
    html_graph = net.generate_html().replace("</body>", fit_js, 1).replace(
        "border: 1px solid lightgray", "border: 1px solid #F1D9DE; border-radius: 14px")
    components.html(html_graph, height=700, scrolling=False)

# ------------------------------------------------------------------ findings & evidence
with T[5]:
    scope = st.radio("Scope", ["Reconstructed incident", "Separate activity", "All"], horizontal=True, key="fscope")
    others = [f for c in corr["others"] for f in c]
    fs = primary if scope.startswith("Recon") else others if scope.startswith("Sep") else result["findings"]
    if fs:
        st.dataframe(pd.DataFrame([{"id": f.id, "time": dt12(f.ts_start), "agent": f.agent,
                                    "tactic": f.tactic, "technique": f.technique_id, "severity": f.severity,
                                    "confidence": f.confidence, "title": f.title, "evidence": len(f.evidence_ids)}
                                   for f in fs]), hide_index=True, width="stretch",
                     column_config={"confidence": st.column_config.ProgressColumn(
                         "confidence", min_value=0.0, max_value=1.0, format="percent")})
        pick = st.selectbox("Inspect finding", [f.id for f in fs],
                            format_func=lambda i: f"{i} — {by_id[i].title}")
        f = by_id[pick]
        ents = "".join(viz.tag(viz.KIND_ICON.get(k.split(":")[0], ""), str(v)) for k, v in f.labels.items())
        st.html(f'<div class="cd-card"><div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;'
                f'color:{viz.MUTED};font-size:.8rem">{viz.sev_badge(f.severity)}<span>{viz.icon(viz.TACTIC_ICON.get(f.tactic, ""))}'
                f'{viz.e(f.tactic)}</span>·<code>{viz.e(f.technique_id)}</code> {viz.e(f.technique)} · {viz.e(f.agent)} · '
                f'rule <code>{viz.e(f.rule)}</code> · confidence <b>{f.confidence:.0%}</b></div>'
                f'<h3 style="margin:6px 0">{viz.e(f.id)} · {viz.e(f.title)}</h3>'
                f'<div style="color:{viz.MUTED};font-size:.82rem;margin-bottom:6px">{dt12(f.ts_start)} → '
                f'{t12(f.ts_end)} UTC · {len(f.evidence_ids)} supporting event(s)</div>'
                f'<div style="margin-bottom:8px">{viz.e(f.description)}</div>{ents}</div>')
        with st.expander("Rule metrics"):
            st.json(f.metrics)
        for line in f.intel:
            st.caption(":material/satellite_alt: " + line)
        st.html(viz.section("Original supporting evidence — raw CDM records", "database"))
        missing = [x for x in f.evidence_ids[:10] if x not in result["evidence"]]
        recs = {**result["evidence"], **(store.raw_records(missing) if missing else {})}
        for x in f.evidence_ids[:10]:
            rec = recs.get(x)
            if not rec:
                st.caption(f"`{x}` — record not retrievable (source file moved?)")
                continue
            agg = rec.get("aggregate")
            label = f"{rec['type'].replace('EVENT_', '')} · {fmt_ns(rec['ts'])} · event {x}" + (
                f" · representative of {agg['count']} events ({t12(ts_of(agg['first_ts']))} – {t12(ts_of(agg['last_ts']))})"
                if agg else "")
            with st.expander(label):
                try:
                    st.json(json.loads(rec["raw"]))
                except (TypeError, json.JSONDecodeError):
                    st.code(rec.get("raw") or "", language="json")
        if len(f.evidence_ids) > 10:
            st.caption(f"+{len(f.evidence_ids) - 10} more event UUIDs: " + ", ".join(f.evidence_ids[10:30]))

# ------------------------------------------------------------------ hypotheses
with T[6]:
    st.caption("The Hypothesis agent proposes competing explanations from findings only (never raw records). The "
               "Critic verifies every cited finding ID and every named IP/path against the evidence store, checks "
               "stage coverage and temporal order, and applies an ACH-style inconsistency penalty. The final score "
               "comes from the evidence alone, discounted for blind spots in the trace; the confidence a generator "
               "states for itself is shown but not counted.")
    if result["hypotheses"]:
        chart(viz.hypotheses_chart(result["hypotheses"]))
    for i, h in enumerate(result["hypotheses"]):
        col, sym = viz.VERDICT_STYLE.get(h["verdict"], (viz.MUTED, "alert-circle"))
        with st.container(border=True):
            st.html(f'<div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">'
                    f'<span class="cd-badge" style="background:{col};color:#fff">{viz.icon(sym)}{viz.e(h["verdict"])}</span>'
                    f'<b style="font-size:1.05rem;color:{INK}">H{i + 1}. {viz.e(h["title"])}</b>'
                    f'<span style="color:{viz.MUTED};font-size:.8rem">final {h["final_confidence"]:.0%} · stated '
                    f'{h["stated_confidence"]:.0%} · evidence {h["evidence_score"]:.0%} · source '
                    f'{viz.e(str(h.get("source")))}</span></div>' + viz.check_meters(h["metrics"]))
            st.write(h.get("narrative", ""))
            for fl in h["flags"]:
                (st.error if fl.startswith(("CONTRADICTED", "HALLUCINATION")) else st.warning)(fl)
            st.markdown(f"**Critic:** {h.get('critique', '')}")
            if h.get("next_evidence"):
                st.markdown("**Collect next:** " + "; ".join(h["next_evidence"]))
            st.caption("Attack path: " + " → ".join(h["attack_path"]))

# ------------------------------------------------------------------ evaluation
with T[7]:
    st.caption("Evaluation only. The official ground truth is read here, after the investigation, by "
               "`cyberdetective/evaluate.py`. It is never an input to any agent, rule, prompt or intel feed.")
    gts = truth_files()
    if not gts:
        st.info("No ground-truth file found.")
    else:
        c1, c2 = st.columns([3, 1])
        gt = c1.selectbox("Ground truth", gts, format_func=lambda p: p.name)
        c2.write("")
        if c2.button("Evaluate", icon=":material/rule:", type="primary", width="stretch"):
            st.session_state["evaluation"] = evaluate(result, load_truth(gt), store)
        ev = st.session_state.get("evaluation")
        if ev:
            el, nl, tq, w = ev["entity_level"], ev["node_level"], ev["techniques"], ev["window"]
            num = lambda v, f="{:.2f}": f.format(v) if isinstance(v, (int, float)) else str(v)  # noqa: E731
            st.html(viz.section(ev["scenario"], "target") + viz.kpis([
                ("target", "Entity F1", num(el["all"]["f1"]), f"P {num(el['all']['precision'])} · R {num(el['all']['recall'])}"),
                ("eye", "Entity F1 (observable)", num(el["all_observable"]["f1"]), "IoCs present in the logs"),
                ("share", "Node-level F1", num(nl["f1"]) if isinstance(nl, dict) else "N/A",
                 f"P {num(nl['precision'])} · R {num(nl['recall'])}" if isinstance(nl, dict) else "no labels"),
                ("grid", "ATT&CK F1", num(tq["f1"]) if isinstance(tq, dict) else "N/A",
                 f"P {num(tq['precision'])} · R {num(tq['recall'])}" if isinstance(tq, dict) else ""),
                ("layers", "Stage order τ", num(ev["stage_order_kendall_tau"]), "Kendall tau"),
                ("clock", "In official window", f"{w['fraction_of_findings_inside']:.0%}" if isinstance(w, dict) else "N/A",
                 f"start offset {w['start_offset_min']:+.1f} min" if isinstance(w, dict) else ""),
            ]))
            chart(viz.eval_chart(el))
            rows = [{"set": k, "precision": v["precision"], "recall": v["recall"], "F1": v["f1"],
                     "true positives": ", ".join(v["tp"]), "false positives": ", ".join(v["fp"]),
                     "missed": ", ".join(v["fn"])} for k, v in el.items()]
            st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
            if isinstance(nl, dict):
                st.caption(f"Node level: {nl['predicted_nodes']} predicted / {nl['truth_nodes']} labelled nodes. "
                           f"Labels: {nl['label_source']}. Missed: {', '.join(nl['fn']) or 'none'}")
            if isinstance(tq, dict):
                st.caption(f"Techniques matched {', '.join(tq['matched'])} · missed {', '.join(tq['missed']) or '—'} · "
                           f"extra {', '.join(tq['extra']) or '—'}. {tq['note']}")
            if isinstance(w, dict):
                st.caption(f"Official window {w['official']}; reconstructed {dt12(w['incident_start'])} → "
                           f"{dt12(w['incident_end'])}; separate-activity findings inside the window: "
                           f"{w['other_clusters_inside_window']}")
            st.caption("Predicted sequence: " + " → ".join(ev["predicted_sequence"]) + "  \nGround-truth sequence: "
                       + " → ".join(ev["truth_sequence"]))
            for n in ev["notes"]:
                st.info(n)
            with st.expander("Raw evaluation JSON"):
                st.json(ev)

# ------------------------------------------------------------------ report
with T[8]:
    c = st.columns(3)
    c[0].download_button("Report (Markdown)", icon=":material/download:", data=result["report"], file_name="cyberdetective_report.md",
                         mime="text/markdown", width="stretch")
    c[1].download_button("Report (HTML)", icon=":material/download:", data=result["report_html"], file_name="cyberdetective_report.html",
                         mime="text/html", width="stretch", type="primary")
    c[2].download_button("Findings (JSON)", icon=":material/download:", data=json.dumps([f.to_dict() for f in result["findings"]], indent=1, default=str),
                         file_name="cyberdetective_findings.json", mime="application/json", width="stretch")
    with st.container(border=True):
        st.markdown(result["report"])
