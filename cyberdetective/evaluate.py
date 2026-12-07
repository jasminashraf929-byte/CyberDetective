"""Evaluation against the official ground truth — the ONLY module that reads ground_truth/.

Nothing here feeds back into detection: it is run after an investigation, on its
result, to measure it. Metrics the ground truth cannot support are reported as
"N/A" with the reason instead of a misleading number.
"""
from __future__ import annotations

import csv
import json
from itertools import combinations
from pathlib import Path

import pandas as pd

from .models import dt12, t12

GT_DIR = Path(__file__).resolve().parent.parent / "ground_truth"


def truth_files() -> list[Path]:
    return sorted(GT_DIR.glob("*.json"))


def load_truth(path: str | Path | None = None) -> dict:
    path = path or (truth_files() or [None])[0]
    if path is None:
        raise FileNotFoundError(f"No ground-truth JSON in {GT_DIR}")
    return json.loads(Path(path).read_text(encoding="utf-8"))


def prf(pred: set, truth: set) -> dict:
    tp = pred & truth
    p = len(tp) / len(pred) if pred else 0.0
    r = len(tp) / len(truth) if truth else 0.0
    return {"precision": round(p, 3), "recall": round(r, 3), "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0,
            "tp": sorted(tp), "fp": sorted(pred - truth), "fn": sorted(truth - pred)}


def kendall_tau(pred: list[str], truth: list[str]):
    common = [s for s in truth if s in pred]
    if len(common) < 2:
        return "N/A"
    pos = {s: i for i, s in enumerate(pred)}
    conc = disc = 0
    for a, b in combinations(common, 2):  # a precedes b in truth
        conc, disc = (conc + 1, disc) if pos[a] < pos[b] else (conc, disc + 1)
    return round((conc - disc) / (conc + disc), 3)


def _tmatch(t: str, pool) -> bool:  # T1071 matches T1071.001 and vice versa
    return any(t == p or t.startswith(p + ".") or p.startswith(t + ".") for p in pool)


def evaluate(result: dict, truth: dict | None = None, store=None) -> dict:
    truth = truth or load_truth()
    corr = result["correlation"]
    primary = corr["primary"]
    a = corr.get("assets", {})
    out: dict = {"scenario": truth.get("scenario"), "notes": []}

    # ---------- entity-level vs official IoCs ----------
    iocs = truth.get("iocs", {})
    t_ips = {x["ip"] for x in iocs.get("ips", [])}
    t_files = set(iocs.get("files", []))
    t_procs = {x["name"] for x in iocs.get("processes", [])}
    p_ips = set(a.get("external_ips", []))
    p_files = set(a.get("files", []))
    p_procs = {lbl.split(" ")[0] for lbl in a.get("processes", {}).values()}
    ent = {"ips": prf(p_ips, t_ips), "files": prf(p_files, t_files), "processes": prf(p_procs, t_procs)}
    allp = {f"ip:{x}" for x in p_ips} | {f"file:{x}" for x in p_files} | {f"proc:{x}" for x in p_procs}
    allt = {f"ip:{x}" for x in t_ips} | {f"file:{x}" for x in t_files} | {f"proc:{x}" for x in t_procs}
    ent["all"] = prf(allp, allt)
    # observability: which IoCs exist in the trace at all?
    if store is not None:
        def seen(kind, v):
            if kind == "ip":
                return bool(store.one("SELECT 1 FROM netflows WHERE raddr=? LIMIT 1", (v,)))
            if kind == "file":
                return bool(store.one("SELECT 1 FROM paths WHERE path=? LIMIT 1", (v,)))
            return bool(store.one("SELECT 1 FROM names WHERE name=? LIMIT 1", (v,)))
        observable = {k for k in allt if seen(*k.split(":", 1))}
        out["unobservable_iocs"] = sorted(allt - observable)
        ent["all_observable"] = prf(allp, observable)
        ent["ips_observable"] = prf({f"ip:{x}" for x in p_ips}, {k for k in observable if k.startswith("ip:")})
        if out["unobservable_iocs"]:
            out["notes"].append("IoCs absent from the trace itself (no record mentions them) cannot be recovered by any "
                                "method: " + ", ".join(out["unobservable_iocs"]) + ". *_observable metrics exclude them.")
    else:
        out["unobservable_iocs"] = "N/A (store not provided)"
    out["entity_level"] = ent
    out["notes"].append("Process-level truth includes the injection target (sshd); the official report says the "
                        "injection failed and no ptrace-like event is recorded, so a correct system should not "
                        "implicate it — it will appear as a false negative.")

    # ---------- node-level vs third-party Orthrus/PIDSMaker labels (UUIDs) ----------
    csv_name = truth.get("node_labels_csv", {}).get("file")
    csv_path = GT_DIR / csv_name if csv_name else None
    if csv_path and csv_path.exists():
        t_nodes = set()
        with open(csv_path, newline="", encoding="utf-8") as fh:
            for row in csv.reader(fh):
                if row and len(row[0]) >= 32:
                    t_nodes.add(row[0].upper())
        p_nodes = set()
        for f in primary:
            for k in f.entity_keys:
                kind, v = k.split(":", 1)
                if kind in ("proc", "net"):
                    p_nodes.add(v.upper())
                elif kind == "file" and store is not None:
                    p_nodes |= {u.upper() for u in store.uuids_for_path(v)}
        g = corr.get("prov_graph")
        if g is not None:
            for n in g.nodes:
                kind, v = n.split(":", 1)
                if kind in ("proc", "net"):
                    p_nodes.add(v.upper())
        out["node_level"] = {**prf(p_nodes, t_nodes), "label_source": truth["node_labels_csv"].get("provenance"),
                             "predicted_nodes": len(p_nodes), "truth_nodes": len(t_nodes)}
    else:
        out["node_level"] = "N/A (no node-label file)"

    # ---------- ATT&CK techniques ----------
    t_tech = set(truth.get("techniques", {}).get("ids", []))
    p_tech = {f.technique_id for f in primary}
    if t_tech:
        tp = {t for t in t_tech if _tmatch(t, p_tech)}
        fp = {t for t in p_tech if not _tmatch(t, t_tech)}
        prec = (len(p_tech) - len(fp)) / len(p_tech) if p_tech else 0.0
        rec = len(tp) / len(t_tech)
        out["techniques"] = {"precision": round(prec, 3), "recall": round(rec, 3),
                             "f1": round(2 * prec * rec / (prec + rec), 3) if prec + rec else 0.0,
                             "matched": sorted(tp), "missed": sorted(t_tech - tp), "extra": sorted(fp),
                             "note": truth["techniques"].get("_note", "")}
    else:
        out["techniques"] = "N/A (no technique list in ground truth)"

    # ---------- stage order ----------
    out["stage_order_kendall_tau"] = kendall_tau(corr.get("sequence", []), truth.get("stage_order", [])) \
        if truth.get("stage_order") else "N/A (no stage order in ground truth)"
    out["predicted_sequence"] = corr.get("sequence", [])
    out["truth_sequence"] = truth.get("stage_order", [])

    # ---------- time window ----------
    w = truth.get("window_utc")
    if w and primary:
        lo, hi = pd.Timestamp(w["start"]), pd.Timestamp(w["end"])
        inside = [f for f in primary if lo <= f.ts_start <= hi]
        out["window"] = {"official": f"{dt12(lo, False)} – {t12(hi, False)} UTC",
                         "fraction_of_findings_inside": round(len(inside) / len(primary), 3),
                         "incident_start": str(min(f.ts_start for f in primary)),
                         "incident_end": str(max(f.ts_end for f in primary)),
                         "start_offset_min": round((min(f.ts_start for f in primary) - lo).total_seconds() / 60, 1)}
        others = [f for c in corr.get("others", []) for f in c]
        out["window"]["other_clusters_inside_window"] = sum(1 for f in others if lo <= f.ts_start <= hi)
    else:
        out["window"] = "N/A"

    top = result["hypotheses"][0] if result.get("hypotheses") else None
    out["top_hypothesis"] = top["title"] if top else None
    out["top_verdict"] = f"{top['verdict']} ({top['final_confidence']:.0%})" if top else None
    return out
