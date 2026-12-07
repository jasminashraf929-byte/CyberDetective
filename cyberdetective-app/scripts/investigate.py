"""Headless investigation (no UI): parse → agents → correlate → reason → report [→ evaluate].

    python scripts/investigate.py PATH [PATH ...] [--out reports] [--llm none|ollama] [--model qwen2.5:3b]
                                  [--window "2018-04-06 00:00" "2018-04-07 00:00"] [--evaluate]

PATH may be a CDM file (.json, .json.N, .gz, .tar.gz) or a folder of them.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import pandas as pd  # noqa: E402

from cyberdetective.cdm import open_or_build  # noqa: E402
from cyberdetective.llm import make_llm  # noqa: E402
from cyberdetective.orchestrator import Orchestrator  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--out", default=str(ROOT / "reports"))
    ap.add_argument("--llm", default="none", choices=["none", "ollama", "openai"])
    ap.add_argument("--model", default="qwen2.5:3b")
    ap.add_argument("--host", default="http://localhost:11434", help="Ollama host or OpenAI-compatible base URL (key from $OPENAI_API_KEY)")
    ap.add_argument("--window", nargs=2, metavar=("START", "END"), help="optional UTC time window")
    ap.add_argument("--evaluate", action="store_true", help="score the result against ground_truth/ afterwards")
    a = ap.parse_args()

    win = None
    if a.window:
        win = (int(pd.Timestamp(a.window[0], tz="UTC").value), int(pd.Timestamp(a.window[1], tz="UTC").value))
    t = time.time()
    store, cached = open_or_build(a.paths, ROOT / "cache", window=win,
                                  progress=lambda d, tot, n: print(f"\r{n}: {d / tot:6.1%}", end="", flush=True))
    print(f"\nstore ready ({'cache' if cached else 'parsed'}) in {time.time() - t:.0f}s: {store.path}")

    cfg = {"backend": a.llm, "model": a.model}
    cfg["host" if a.llm == "ollama" else "base_url"] = a.host
    cfg["api_key"] = os.environ.get("OPENAI_API_KEY", "")
    result = Orchestrator(make_llm(cfg)).run(store, cb=lambda f, to, m: print(f"  {f} → {to}: {m[:110]}"))

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "cyberdetective_report.md").write_text(result["report"], encoding="utf-8")
    (out / "cyberdetective_report.html").write_text(result["report_html"], encoding="utf-8")
    (out / "cyberdetective_findings.json").write_text(
        json.dumps([f.to_dict() for f in result["findings"]], indent=1, default=str), encoding="utf-8")
    c = result["correlation"]
    print(f"\n{len(c['primary'])} findings in the reconstructed incident: " + " → ".join(c["sequence"]))
    if result["hypotheses"]:
        h = result["hypotheses"][0]
        print(f"top hypothesis: {h['verdict']} {h['final_confidence']:.2f} — {h['title']}")
    print(f"reports written to {out}")
    print("step timings (s): " + ", ".join(f"{k} {v}" for k, v in result["timings"].items()))
    for c in result.get("llm_calls", []):
        print(f"  LLM {c['agent']:16} {c.get('seconds', '?'):>6} s  load {c.get('load_s', '-')} s  "
              f"prompt {c.get('prompt_tokens', '-')} tok / {c.get('prompt_s', '-')} s  "
              f"output {c.get('output_tokens', '-')} tok / {c.get('output_s', '-')} s"
              + (f"  FAILED {c['error']}" if c.get("error") else ""))

    if a.evaluate:
        from cyberdetective.evaluate import evaluate, load_truth
        ev = evaluate(result, load_truth(), store)
        (out / "evaluation.json").write_text(json.dumps(ev, indent=1, default=str), encoding="utf-8")
        for k, v in ev["entity_level"].items():
            print(f"  {k:16} P={v['precision']} R={v['recall']} F1={v['f1']}")
        print("  node level:", {k: ev["node_level"][k] for k in ("precision", "recall", "f1")}
              if isinstance(ev["node_level"], dict) else ev["node_level"])
        print("  stage-order Kendall tau:", ev["stage_order_kendall_tau"])


if __name__ == "__main__":
    main()
