"""Forensic report: evidence-grounded Markdown (+ standalone HTML rendering).

Every statement in the report points back to a finding ID, and every finding to the
original CDM event records (UUID + raw JSON) that support it.
"""
from __future__ import annotations

import html
import json
import re
from collections import defaultdict

import pandas as pd

from .models import SEVERITY_RANK, Finding, dt12, t12, ts_of

ACTIONS = {
    "T1190": "Patch or isolate the exploited network service; review its inbound request logs for the exploit and block the source.",
    "T1106": "Preserve and reverse-engineer the executed payload; hunt for the same hash/path on other hosts.",
    "T1059.004": "Review the spawned shell's activity; restrict the service account's shell access.",
    "T1105": "Block the download source; preserve the transferred file; enforce noexec on /tmp and log/data mounts.",
    "T1068": "Assume full host compromise (root): rebuild from trusted media rather than cleaning in place.",
    "T1548": "Audit setuid binaries and sudo rules; rotate credentials usable from this host.",
    "T1036.005": "Sweep log/data directories for executable files; alert on executable writes there.",
    "T1070.004": "Recover deleted payloads from disk/memory images; deletion hides, it does not undo.",
    "T1620": "Capture process memory before shutdown — in-memory modules leave nothing on disk.",
    "T1055": "Capture memory of the targeted process; check it for injected code.",
    "T1087": "Review what account data was enumerated; treat usernames as known to the attacker.",
    "T1057": "Treat the process inventory as known to the attacker; check for follow-on targeting.",
    "T1082": "Treat host configuration as known to the attacker.",
    "T1016": "Review internal network exposure reachable from the host.",
    "T1049": "Review internal network exposure reachable from the host.",
    "T1046": "Check the scanned targets for follow-on access attempts.",
    "T1071": "Block the command-and-control destinations at the perimeter; hunt for other hosts contacting them.",
    "T1571": "Block the destination and restrict egress to required ports.",
    "T1041": "Determine what data left the host and notify accordingly.",
    "T1003.008": "Rotate every account password stored on the host.",
    "T1552.004": "Revoke and replace the exposed SSH keys.",
    "T1037": "Remove the persistence entry and verify boot scripts against a known-good baseline.",
    "T1053": "Remove the malicious cron entry; audit all crontabs.",
    "T1098.004": "Remove unauthorised authorized_keys entries; rotate keys.",
}

STANDARD_LIMITATIONS = [
    "Detection rules are heuristics over provenance behaviour (who wrote/executed/connected to what). They are "
    "relative to this trace's own baseline and can miss attacks that look like routine activity, or flag unusual "
    "but benign activity.",
    "Results were produced and checked on a single documented scenario; they are not a measure of performance "
    "on other attack types.",
    "CDM Subject records carry no command line in CADETS; command lines come only from execve events, so "
    "processes that never execute in the trace have no command line.",
    "A failed network connection creates no NetFlowObject, so connection attempts that did not succeed are invisible.",
    "The CADETS sensor does not record ptrace or memory-protection flags (all MPROTECT events read PROT_NONE), so "
    "process-injection attempts and in-memory loading can only be inferred indirectly.",
    "High-volume events (READ/WRITE/OPEN/CLOSE/SENDTO/RECVFROM…) are reduced to one aggregated edge per "
    "(process, object, type) with first/last time, count and one sample record; individual repetitions are not kept.",
    "Remote IP addresses in the DARPA engagement are fictional; attribution beyond the trace is not possible.",
]


def action_for(tid: str) -> str | None:
    for k in sorted(ACTIONS, key=len, reverse=True):
        if tid.startswith(k):
            return ACTIONS[k]
    return None


SUMMARY_SYSTEM = """You write the executive summary of a digital-forensics incident report about a
Linux/FreeBSD host investigated from kernel provenance records. Use only the facts given. 4-6 sentences,
plain language, no speculation beyond the top hypothesis and its confidence. Name only processes, files and
IP addresses that appear in the facts. Mention where evidence is incomplete. Return JSON only: {"summary": str}"""


def executive_summary(result: dict, llm) -> str:
    corr = result["correlation"]
    top = result["hypotheses"][0] if result["hypotheses"] else None
    a, primary = corr["assets"], corr["primary"]
    if not primary:
        return "No correlated malicious activity was identified in the supplied evidence."
    if llm and top:
        try:
            facts = {"top_hypothesis": top["title"], "narrative": top.get("narrative"),
                     "confidence": top["final_confidence"], "verdict": top["verdict"], "flags": top["flags"],
                     "stage_sequence": corr["sequence"], "entry_points": [r["label"] for r in corr.get("root_cause", [])],
                     "processes": sorted(set(a.get("processes", {}).values())), "files": a.get("files"),
                     "external_ips": a.get("external_ips"), "visibility_gaps": [g["text"] for g in corr.get("gaps", [])],
                     "window": [str(primary[0].ts_start), str(max(f.ts_end for f in primary))]}
            return llm.chat_json(SUMMARY_SYSTEM, json.dumps(facts, default=str), agent="ReportAgent")["summary"]
        except Exception:  # noqa: BLE001
            pass
    procs = sorted({lbl.split(" ")[0] for lbl in a.get("processes", {}).values()})
    end = max(f.ts_end for f in primary)
    gap = next((g for g in corr.get("gaps", []) if g["kind"] == "abrupt_end"), None)
    entry = corr.get("root_cause", [])
    return (f"Between {dt12(primary[0].ts_start)} and {t12(end)} UTC, CyberDetective reconstructed "
            f"{len(corr['sequence'])} attack stage(s) ({' → '.join(corr['sequence'])}) on {a.get('host')} "
            f"({', '.join(a.get('host_ips', []))}), involving process(es) {', '.join(procs[:6])}, file(s) "
            f"{', '.join(a.get('files', [])[:5]) or 'none'} and external peer(s) "
            f"{', '.join(a.get('external_ips', [])[:7]) or 'none'}. "
            + (f"Backward tracking places the entry point at {entry[0]['label']} → {entry[0]['into']}. " if entry else "")
            + (f"The best-supported explanation is: **{top['title']}** (critic verdict: {top['verdict']}, "
               f"confidence {top['final_confidence']:.0%}). " if top else "")
            + ("The evidence stops abruptly at the end of the trace, so later attacker actions may be missing." if gap else ""))


def _ents(f: Finding) -> str:
    parts = [lbl.split(" [")[0] for lbl in f.process_labels()[:2]] + f.files[:2] + f.ips[:3]
    return ", ".join(dict.fromkeys(parts))


def build_report(result: dict, llm=None) -> str:
    corr, hyps, m = result["correlation"], result["hypotheses"], result["meta"]
    primary: list[Finding] = corr["primary"]
    ev = result.get("evidence", {})
    L = ["# CyberDetective — Forensic Investigation Report", ""]
    L += [f"*Evidence:* {', '.join(m.get('sources', []))}  ",
          f"*Trace span:* {dt12(ts_of(m.get('first_ts')))} → {dt12(ts_of(m.get('last_ts')))} UTC  ",
          f"*Generated:* {dt12(pd.Timestamp.now(tz='UTC'), seconds=False)} UTC  ",
          f"*Reasoning engine:* {result['engine']}", ""]
    L += ["## 1. Attack summary", "", executive_summary(result, llm), ""]

    L += ["## 2. Reconstructed attack stages (chronological)", ""]
    if corr.get("root_cause"):
        r = corr["root_cause"][0]
        L += [f"**Entry point (backward tracking):** {r['label']} → {r['into']} at {dt12(r['ts'])} UTC "
              f"({r['type']}, event `{r['uuid']}`)", ""]
    L += ["| Time (UTC) | Stage | ATT&CK | Finding | Entities | Evidence (CDM event UUIDs) |", "|---|---|---|---|---|---|"]
    for f in primary:
        ids = ", ".join(f"`{e}`" for e in f.evidence_ids[:2]) + (f" +{len(f.evidence_ids) - 2}" if len(f.evidence_ids) > 2 else "")
        L.append(f"| {t12(f.ts_start)} | {f.tactic} | {f.technique_id} | {f.id} {f.title} | {_ents(f)} | {ids} |")
    L += ["", f"**Stage sequence:** {' → '.join(corr['sequence']) or '—'}", ""]

    a = corr["assets"]
    L += ["## 3. Affected entities", ""]
    L += [f"- **Host:** {a.get('host')} ({', '.join(a.get('host_ips', []))})"]
    L += ["- **Processes:** " + "; ".join(f"{lbl} (`{u}`)" for u, lbl in a.get("processes", {}).items())]
    L += [f"- **Files:** {', '.join(f'`{x}`' for x in a.get('files', [])) or '—'}"]
    L += [f"- **External peers:** {', '.join(a.get('external_ips', [])) or '—'}", ""]

    L += ["## 4. MITRE ATT&CK mapping", "", "| Technique | Name | Tactic | Supported by |", "|---|---|---|---|"]
    tech = defaultdict(list)
    for f in primary:
        tech[(f.technique_id, f.technique, f.tactic)].append(f.id)
    for (tid, name, tac), ids in sorted(tech.items(), key=lambda x: (min(primary, key=lambda f: f.ts_start).ts_start, x[0][2])):
        L.append(f"| {tid} | {name} | {tac} | {', '.join(ids)} |")
    L.append("")

    L += ["## 5. Competing hypotheses (verified by the Critic agent)", ""]
    for i, h in enumerate(hyps, 1):
        L += [f"### H{i}. {h['title']}",
              f"**Verdict: {h['verdict']}** — final confidence {h['final_confidence']:.0%} (evidence score "
              f"{h['evidence_score']:.0%}, visibility {h['metrics'].get('visibility', 1):.0%}; stated by the generator "
              f"{h['stated_confidence']:.0%}, not counted; source: {h.get('source')})", "", h.get("narrative", ""), "",
              f"- Attack path: {' → '.join(h['attack_path']) or '—'}",
              f"- Checks: stage coverage {h['metrics']['stage_coverage']:.0%}, explains high/critical "
              f"{h['metrics']['explains_serious']:.0%}, independent agents {h['metrics']['independent_agents']}, temporal "
              f"consistency {h['metrics']['temporal_consistency']:.0%}, inconsistency {h['metrics']['inconsistency']:.0%}, "
              f"invalid citations {h['metrics']['invalid_citations']}, unknown entities {h['metrics'].get('unknown_entities', 0)}"]
        L += [f"- **Flag:** {fl}" for fl in h["flags"]]
        L += [f"- **Critic:** {h.get('critique', '')}"]
        if h.get("next_evidence"):
            L.append(f"- **Collect next:** {'; '.join(h['next_evidence'])}")
        if h.get("gaps"):
            L.append(f"- **Expected but missing:** {'; '.join(h['gaps'])}")
        L.append("")

    L += ["## 6. Recommended response actions", ""]
    seen = []
    for f in sorted(primary, key=lambda f: -SEVERITY_RANK[f.severity]):
        act = action_for(f.technique_id)
        if act and act not in seen:
            seen.append(act)
            L.append(f"- **{f.technique_id}** — {act}")
    L += ["- Preserve the provenance trace, a disk image and (if the host is up) a memory image before remediation.", ""]

    L += ["## 7. Investigation statistics", ""]
    c = m.get("counts", {})
    L += [f"- CDM records parsed: {m.get('lines', 0):,} ({m.get('bad_lines', 0)} unreadable) in {m.get('parse_seconds')} s",
          f"- Processes: {c.get('subjects', 0):,} · files: {c.get('files', 0):,} · network flows: {c.get('netflows', 0):,}",
          f"- Key events kept in full: {c.get('key_events', 0):,} · reduced (aggregated) edges: {c.get('aggregated_edges', 0):,}",
          f"- Findings: {len(result['findings'])} from {len([k for k, v in result['per_agent'].items() if v])} agents → "
          f"{len(corr.get('incident_scores', []))} candidate incident(s); primary incident score {corr.get('score')} "
          f"(runner-up {corr['incident_scores'][1]['score'] if len(corr.get('incident_scores', [])) > 1 else '—'})",
          f"- Agent timings (s): {', '.join(f'{k} {v}' for k, v in result.get('timings', {}).items())}", ""]

    L += ["## 8. Investigation limitations", ""]
    L += [f"- **Observed in this trace:** {g['text']}" for g in result.get("gaps", [])]
    L += [f"- {x}" for x in STANDARD_LIMITATIONS]
    if not result["engine"].startswith(("Ollama", "OpenAI")):
        L.append("- No LLM was reachable; hypotheses, critiques and the summary come from the rule-based fallback.")
    L.append("")

    if corr["others"]:
        L += ["## 9. Activity assessed as separate from this incident", ""]
        for cl in corr["others"][:12]:
            L.append(f"- {dt12(cl[0].ts_start, seconds=False)} — " + "; ".join(f"{f.id} {f.title}" for f in cl[:3])
                     + (f" (+{len(cl) - 3})" if len(cl) > 3 else ""))
        L.append("")

    L += ["## Appendix A — Findings and original supporting evidence", ""]
    for f in primary:
        L += [f"### {f.id} · {f.title}",
              f"*{f.agent} · {f.tactic} · {f.technique_id} {f.technique} · severity {f.severity} · confidence {f.confidence:.0%} · rule `{f.rule}`*",
              "", f.description, ""]
        if f.intel:
            L += [f"- Intel: {x}" for x in f.intel] + [""]
        for e in f.evidence_ids[:3]:
            rec = ev.get(e)
            if not rec:
                L.append(f"- `{e}` (record not retrieved)")
                continue
            agg = rec.get("aggregate")
            note = (f" — representative of {agg['count']} {rec['type']} event(s) between "
                    f"{t12(ts_of(agg['first_ts']))} and {t12(ts_of(agg['last_ts']))}") if agg else ""
            L += [f"**Event `{e}`**{note}", "", "```json", (rec.get("raw") or "")[:2500], "```", ""]
    calls = result.get("llm_calls") or []
    L += ["## Appendix B — LLM usage", ""]
    if calls:
        L += ["| Agent | Model | Seconds | Prompt tokens | Output tokens | Result |", "|---|---|---|---|---|---|"]
        L += [f"| {c['agent']} | {c['model']} | {c.get('seconds', '')} | {c.get('prompt_tokens', '')} | "
              f"{c.get('output_tokens', '')} | {('failed: ' + c['error']) if c.get('error') else 'ok'} |" for c in calls]
    else:
        L += ["- None (rule-based fallback)."]
    return "\n".join(L)


# ---------- tiny Markdown → HTML for the downloadable report (only the subset used above) ----------
CSS = """body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:1100px;margin:32px auto;padding:0 16px;
color:#3B0A1B;background:#FFF5F6;line-height:1.5}h1,h2,h3{color:#800020}h1{border-bottom:3px solid #F7CAC9;padding-bottom:8px}
h2{border-bottom:1px solid #F7CAC9;padding-bottom:4px;margin-top:32px}table{border-collapse:collapse;width:100%;font-size:13px;margin:8px 0}
th{background:#800020;color:#fff;text-align:left}th,td{border:1px solid #E9C6CE;padding:4px 6px;vertical-align:top}
tr:nth-child(even) td{background:#FDEBEE}code{background:#FADADD;padding:1px 4px;border-radius:3px;font-size:12px}
pre{background:#2B0A14;color:#FADADD;padding:10px;border-radius:6px;overflow-x:auto;font-size:11px;white-space:pre-wrap;word-break:break-all}
pre code{background:none;color:inherit}"""


def _inline(t: str) -> str:
    t = html.escape(t)
    t = re.sub(r"`([^`]+)`", r"<code>\1</code>", t)
    t = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", t)
    t = re.sub(r"(?<![\w*])\*([^*]+)\*(?![\w*])", r"<em>\1</em>", t)
    return t


def render_html(md: str) -> str:
    out, i, lines = [], 0, md.split("\n")
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("```"):
            j = i + 1
            buf = []
            while j < len(lines) and not lines[j].startswith("```"):
                buf.append(lines[j])
                j += 1
            out.append("<pre><code>" + html.escape("\n".join(buf)) + "</code></pre>")
            i = j + 1
            continue
        if ln.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                rows.append([c.strip() for c in lines[i].strip("|").split("|")])
                i += 1
            head, body = rows[0], [r for r in rows[1:] if not all(set(c) <= set("-: ") for c in r)]
            out.append("<table><tr>" + "".join(f"<th>{_inline(c)}</th>" for c in head) + "</tr>"
                       + "".join("<tr>" + "".join(f"<td>{_inline(c)}</td>" for c in r) + "</tr>" for r in body) + "</table>")
            continue
        if ln.startswith("- "):
            items = []
            while i < len(lines) and lines[i].startswith("- "):
                items.append(f"<li>{_inline(lines[i][2:])}</li>")
                i += 1
            out.append("<ul>" + "".join(items) + "</ul>")
            continue
        h = re.match(r"^(#{1,3}) (.*)", ln)
        if h:
            out.append(f"<h{len(h.group(1))}>{_inline(h.group(2))}</h{len(h.group(1))}>")
        elif ln.strip():
            out.append(f"<p>{_inline(ln.rstrip())}</p>")
        i += 1
    return ("<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>CyberDetective report</title><style>{CSS}</style></head><body>" + "\n".join(out) + "</body></html>")
