# CyberDetective — agentic provenance investigation for Linux/FreeBSD (DARPA TC CADETS E3)

CyberDetective reads a **kernel-level provenance trace** in DARPA Transparent Computing **CDM18** format and works
out on its own whether an attack happened, how it unfolded and what it touched. You give it a CADETS file; you do
**not** give it a starting event, UUID, IP, process or time. A team of specialist agents finds suspicious
behaviour, a correlation agent links it through the provenance graph into a chronological multi-stage incident, a
hypothesis agent (local LLM or rules) explains it, and a critic agent checks every claim against the raw records.

The reference scenario is CADETS E3, **2018-04-06, "Nginx Backdoor w/ Drakon In-Memory"** (3:20–4:09 PM UTC),
contained in `ta1-cadets-e3-official.json.2`.

> **In the team repository** this app lives in the `cyberdetective-app/` folder. Run every command in this README
> from inside that folder:
>
> ```
> git clone https://github.com/jasminashraf929-byte/CyberDetective.git
> cd CyberDetective/cyberdetective-app
> ```
>
> Then follow **Install** below and start the app with `streamlit run app.py`. To try it, upload
> `samples/cadets_e3_0406_1445-1609.json.gz`, choose **Rules** and press **Start investigation**;
> `samples/README.md` lists the output you should get.

```
CDM18 JSON lines (.json, .json.N, .gz, .tar.gz, or a folder)
     │  cdm/source.py  streaming reader (never loads the file into memory)
     │  cdm/parse.py   one pass → SQLite provenance store (cache/store_<fingerprint>.db)
     ▼               · key events (EXECUTE, FORK, CONNECT, ACCEPT, UNLINK, chmod, setuid, MPROTECT…) kept with raw JSON
 Orchestrator        · high-volume events (READ/WRITE/MMAP/SENDTO…) reduced to one edge per (process, object, type)
   ├─► ProcessAgent        dropped-binary execution, server→shell, discovery commands, account enumeration, injection
   ├─► FileActivityAgent   payload drop + chmod + exec, masquerading in data/log dirs, deletion, sensitive reads, persistence
   ├─► NetworkAgent        server pivot (inbound → outbound), rare external peers, fan-out, exfil volume
   ├─► SystemEventsAgent   in-memory code loading, visibility gaps (trace truncation, silence)
   ├─► ThreatIntelAgent    data-derived reputation (+ optional user feed) — ships with no indicators
   ├─► CorrelationAgent    provenance graph (hop limit, time bounds, hub pruning) → candidate incidents →
   │                       chain-composition scoring → entry point by backward tracking → stage order
   ├─► HypothesisAgent     Ollama / OpenAI-compatible LLM (JSON mode) sees findings only, never raw logs; rule fallback
   ├─► CriticAgent         verifies cited finding IDs and every IP/path named, stage coverage, time order, ACH penalty
   └─► Report              Markdown + HTML: stages, entities, ATT&CK, hypotheses, actions, stats, limitations, raw evidence
 evaluate.py           the ONLY reader of ground_truth/ — runs after the investigation, never feeds back
```

## Install

Python 3.11 or 3.12. A project-local virtual environment is recommended.

**Windows (PowerShell)**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**macOS / Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

(conda works too: `conda create -n cyberdetective python=3.11` then `pip install -r requirements.txt`.)

### Local LLM (optional)

The pipeline is complete without an LLM — hypotheses then come from the rule-based generator and the UI says so.
To use a local model install [Ollama](https://ollama.com), then:

```bash
ollama pull qwen2.5:3b      # default; any instruction model works
```

Measured on the sample log (RTX 3050 Ti 4 GB, i7-12650H, 16 GB RAM):

| Model | Hypothesis | Critic | Report | Whole run |
|---|---|---|---|---|
| `qwen2.5:3b` (2.6 GB, fits in VRAM) | 15–22 s | 9–10 s | 6–10 s | about 40 s |
| `qwen2.5:7b` (5.6 GB, 60 % on CPU) | 127 s | 29 s | 20 s | about 3 min |

A 7B model is worth it only if it fits entirely in GPU memory (8 GB or more). Each LLM call has a
180 s timeout, after which that step falls back to the rule-based engine.

Ollama listens on `http://localhost:11434`; the sidebar's **Test connection** button checks it. An
OpenAI-compatible endpoint (base URL + key + model) can be selected instead.

## Get the data

Get the CADETS E3 JSON files from the public DARPA Transparent Computing Engagement 3 data release and extract them
anywhere, e.g. `~/data/ta1-cadets-e3-official.json/`. The 2018-04-06 attack is in
`ta1-cadets-e3-official.json.2` (3.4 GB, 3.9 M records). `.gz` / `.tar.gz` archives can be read directly.

## Run

```bash
streamlit run app.py
```

Open http://localhost:8501, upload the host's logs in the sidebar (e.g. `ta1-cadets-e3-official.json.2`, or the
same file gzip-compressed), and press **Start investigation**. That is the whole workflow: nothing is trained, and
no starting point is given — the logs are indexed, the agents look for suspicious behaviour, and the report comes out.

* The CADETS file *is* the evidence log: kernel audit/provenance records captured on the attacked FreeBSD host.
* The first investigation of a log streams it once into a SQLite index under `cache/` (measured on this project's
  Windows laptop: **278 s** for the 3.4 GB `.json.2`, peak RAM ≈ 370 MB, index ≈ 770 MB). Re-investigating the
  same log skips this step; a cached investigation (all agents → report) takes about **6 s** with the rule engine.
* Streamlit keeps an upload in RAM while it transfers. For multi-GB logs upload the `.gz` (≈ 19× smaller on a sample slice), or
  choose **Path on this computer** and paste the file or folder path.
* The time-window filter is optional and off by default.

Tabs:

* **Investigation**: verdict card with confidence, KPI tiles, kill-chain strip of the 13 ATT&CK tactics, entry point,
  an attack story (every finding in time order with its entities), affected entities, findings by agent and severity,
  and the candidate-incident ranking chart.
* **Log overview**: log statistics, event volume per minute with the incident shaded, event types, busiest processes,
  remote addresses, record types.
* **Timeline**: a swimlane per ATT&CK stage with every finding as a numbered dot (time order, colour = severity,
  soft bar = duration) and a numbered key below it, plus a process-activity chart: each involved process's
  lifetime, its key system calls, parent → child links and the same numbered findings.
* **ATT&CK**: navigator-style matrix, one column per tactic and one tile per detected technique, coloured by
  severity.
* **Graph**: processes, files, flows and remote IPs, or the finding-level attack path.
* **Evidence**: each finding with its raw CDM records and event UUIDs.
* **Hypotheses**: confidence chart plus the critic's checks per hypothesis.
* **Evaluation**: metric tiles and a precision/recall/F1 chart.
* **Report**: Markdown, HTML and JSON downloads.

Chart colours (the burgundy severity ramp and the agent palette) were checked for colour-vision-deficiency separation
against the page background. All visual components live in `cyberdetective/viz.py`.

### Quick test

`samples/cadets_e3_0406_1445-1609.json.gz` (11 MB) is a real slice of `.json.2` covering the attack window. Upload it and press **Start investigation**; `samples/README.md` lists the output you should get (incident 3:20:12 PM → 4:08:46 PM UTC, 11 findings, Supported 90%), and `tests/test_sample_expected.py` checks it. `scripts/make_sample.py` cuts such a slice from any CADETS file by time.

### Headless

```bash
python scripts/investigate.py /path/to/ta1-cadets-e3-official.json.2 --evaluate        # rules only
python scripts/investigate.py /path/to/file.json.2 --llm ollama --model qwen2.5:3b      # with a local LLM
```

Writes `reports/cyberdetective_report.{md,html}`, `cyberdetective_findings.json` and, with `--evaluate`,
`evaluation.json`.

### Development notebook

`python scripts/build_notebook.py` regenerates `notebooks/cyberdetective_dev.ipynb` (EDA, each agent on its own,
correlation, full run, evaluation). Set `CDM_PATH` to a CADETS file; without it the bundled 3 MB slice is used.

## Evaluation

The **Evaluation** tab and `--evaluate` compare the reconstructed incident with
`ground_truth/cadets_e3_0406_nginx_backdoor.json`, transcribed from the official *TC Ground Truth Report E3*
(§3.1, pp. 2–3, IoCs §3.1.3–3.1.4) and with a node-label CSV from a third-party labelling (reported as such):

| Metric | How it is computed |
|---|---|
| Entity P/R/F1 | IPs, file paths and process names in the incident vs the official IoCs; also an "observable" variant excluding IoCs that do not exist anywhere in the trace |
| Node-level P/R/F1 | CDM UUIDs in the incident's provenance subgraph vs the labelled node CSV |
| ATT&CK overlap | technique IDs (sub-technique matches parent) vs the team's mapping of the official narrative |
| Stage order | Kendall τ between predicted and ground-truth stage sequences |
| Time window | fraction of incident findings inside 3:20–4:09 PM UTC, start offset |

Anything the ground truth cannot support is reported as **N/A** with the reason. Result on `.json.2`
(rule-based engine): incident of 11 findings from 3:20:12 PM to 4:08:46 PM; entity F1 0.78 (0.86 on observable IoCs,
external IPs 5/5 observable); node-level P 0.62 / R 1.00; ATT&CK P 0.56 / R 0.50; stage-order τ 0.87; 100 % of
incident findings inside the official window.

**No indicator is hardcoded.** `tests/test_no_ioc_leakage.py` loads every IP, path, process name and labelled UUID
from `ground_truth/` and fails if any appears in `cyberdetective/`, `app.py`, `scripts/` or the notebook, and fails if
any module other than `evaluate.py` touches the ground-truth folder.

## Tests

```bash
python -m pytest -q
```

Parser (avro unions, offsets, FORK tree, ACCEPT peers, missing Principal/Host records, identical results for plain /
gz / tar.gz), IoC leakage, critic hallucination checks, full pipeline on a 3 MB tail slice
(`tests/fixtures/cadets_tail_slice.json`).

To watch the critic catch a hallucinating model without a GPU:

```bash
python tests/mock_ollama.py 11435
```

then choose Ollama with host `http://localhost:11435` in the sidebar. The fake model cites a non-existent finding
(`F-999`) and invents an IP and a file path; the critic flags all three.

## Limitations

* **The trace ends at 4:08:59 PM UTC** — the host crashed during the attack, so later activity is not visible. The
  report raises this as a visibility gap.
* **Failed connections leave no NetFlowObject**, and some IoCs from the official report never appear in the trace;
  entity recall against the full IoC list therefore has a ceiling (reported as the "observable" metric).
* `.json.2` contains **no Principal and no Host records**: usernames and the host's own IPs are not available. The
  host IP is inferred from NetFlowObject local addresses; the privileged identity is inferred from successful
  `setuid` calls. Loading the earlier `.json` files alongside adds what they contain.
* CADETS records no ptrace / memory writes into other processes, so process injection is not directly observable.
  `MPROTECT` flags are always `PROT_NONE` in this release.
* Rules are heuristics with relative thresholds (baselines, percentiles), validated on one scenario. Benign
  activity in the same window (downloads, admin commands) produces lower-ranked candidate incidents, reported
  separately.
* Rule-based hypotheses are templated; an LLM gives richer narratives but every LLM statement is checked by the
  critic and an unverifiable claim lowers its confidence. A hypothesis is scored on the evidence alone,
  discounted 5 points per blind spot in the trace (abrupt end, silent periods, deleted artefacts; at most 15).
  The confidence a generator states for itself is shown but not counted, so the rules engine and an LLM get
  the same score for the same evidence.

## Layout

```
app.py                          Streamlit UI (burgundy / baby-pink theme in .streamlit/config.toml)
cyberdetective/cdm/             streaming source reader, CDM18 schema helpers, parser, SQLite provenance store
cyberdetective/agents/          specialist agents, context/baselines, correlation, scoring, hypothesis + critic
cyberdetective/orchestrator.py  planning, delegation, agent trace, timings
cyberdetective/report.py        Markdown/HTML report
cyberdetective/evaluate.py      evaluation (only reader of ground_truth/)
cyberdetective/mitre.py         ATT&CK technique table
ground_truth/                   official ground truth (evaluation only) + report PDF + third-party node labels
scripts/investigate.py          headless CLI
scripts/build_notebook.py       regenerates the dev notebook
scripts/make_sample.py          cuts a small test log out of a large CADETS file
samples/                        test log + its expected output
tests/                          pytest suite, 3 MB CADETS slice, mock Ollama server
cache/                          parsed stores (safe to delete; rebuilt on next load)
_backup/                        zip of the previous Windows-event-log version
```
