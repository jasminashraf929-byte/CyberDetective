"""The ground truth is for evaluation only. This test fails if any indicator from it
(IPs, file paths, attack-specific process names) appears in detection code, prompts or the UI,
or if any module other than evaluate.py touches the ground_truth folder."""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CODE = [p for p in (ROOT / "cyberdetective").rglob("*.py")] + [ROOT / "app.py"]
# helper scripts and the dev notebook must not carry indicators either
SCAN = CODE + sorted((ROOT / "scripts").glob("*.py")) + sorted((ROOT / "notebooks").glob("*.ipynb"))
# generic OS daemons appear legitimately in allow-lists (e.g. auth daemons); they are not attack knowledge
GENERIC = {"sshd"}


def _indicators():
    out = set()
    for gt in (ROOT / "ground_truth").glob("*.json"):
        t = json.loads(gt.read_text(encoding="utf-8"))
        iocs = t.get("iocs", {})
        out |= {x["ip"] for x in iocs.get("ips", [])}
        out |= set(iocs.get("files", []))
        out |= {Path(f).name for f in iocs.get("files", [])}
        out |= {x["name"] for x in iocs.get("processes", [])} - GENERIC
        out |= {x.get("note", "") and re.findall(r"\d+\.\d+\.\d+\.\d+", x["note"])[0]
                for x in iocs.get("ips", []) if re.findall(r"\d+\.\d+\.\d+\.\d+", x.get("note", ""))}
    for csvf in (ROOT / "ground_truth").glob("*.csv"):
        for line in csvf.read_text(encoding="utf-8").splitlines():
            out.add(line.split(",")[0])
    return {x for x in out if x}


def test_ground_truth_has_indicators():
    assert len(_indicators()) >= 10


def test_no_indicator_in_code():
    hits = []
    for p in SCAN:
        text = p.read_text(encoding="utf-8")
        for ind in _indicators():
            if re.search(r"(?<![\w.])" + re.escape(ind) + r"(?![\w])", text, re.I):
                hits.append(f"{p.relative_to(ROOT)}: {ind}")
    assert not hits, "Ground-truth indicators leaked into detection code:\n" + "\n".join(hits)


def test_only_evaluate_reads_ground_truth():
    readers = [p.relative_to(ROOT).as_posix() for p in CODE if "ground_truth" in p.read_text(encoding="utf-8")
               and p.name not in ("evaluate.py", "app.py")]
    assert not readers, f"Only evaluate.py may read ground_truth/: {readers}"
    app = (ROOT / "app.py").read_text(encoding="utf-8") if (ROOT / "app.py").exists() else ""
    # the UI may only reach ground truth through evaluate.py
    assert "ground_truth/" not in app.replace("\\\\", "/")
