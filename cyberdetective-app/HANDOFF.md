# CyberDetective — Defense II handoff (for Claude Code)

Read this whole file before writing code. It contains the team's requirements and facts that were
already verified against the real data and official sources. Don't redo that research.

---

## 1. What exists now (this folder)

A working Streamlit demo for **Windows** event logs:

- `cyberdetective/ingest.py`: loaders, normalized schema, evidence IDs `EV-xxxxx`
- `cyberdetective/agents/`: `identity.py`, `log_analysis.py`, `network.py`, `threat_intel.py`,
  `correlation.py` (NetworkX attack graph), `reasoning.py` (Hypothesis agent via LLM + Critic agent with
  ACH-style verification: hallucinated-ID detection, stage coverage, temporal order, inconsistency)
- `cyberdetective/orchestrator.py`: plan → delegate → trace
- `cyberdetective/llm.py`: Ollama client (JSON mode) with rule-based fallback
- `cyberdetective/report.py`, `cyberdetective/evaluate.py`
- `app.py` (Streamlit), `notebooks/cyberdetective_dev.ipynb`
- `tests/mock_ollama.py`: fake LLM server that deliberately cites a non-existent finding (F-999) to demo the critic
- `data/`: synthetic Windows scenarios, **to be removed/replaced** (see requirements)

**Keep** the architecture: orchestrator → specialist agents → correlation → hypothesis → critic → report.
**Replace** the Windows-specific parsing and agents with CADETS/CDM provenance equivalents.

---

## 2. Team requirements (verbatim intent)

- Keep the existing multi-agent architecture and investigation workflow.
- Replace the Windows-based investigation with a Linux/FreeBSD forensic investigation compatible with the
  **DARPA Transparent Computing CADETS E3 dataset**.
- Focus on only **one documented multi-stage web intrusion attack** from CADETS (see §4: it must be 04/06).
- Replace the synthetic dataset with actual CADETS forensic evidence.
- Users upload their own dataset through the web app. Support large **JSON, JSON.GZ and TAR.GZ**.
- Parser understands the CADETS **CDM18** record structure.
- Specialist agents analyze **processes, file activity, network connections, system events**.
- Automatically identify suspicious activity: **no** user-selected event, UUID or starting point.
- Correlate using **timestamps, process relationships, entity UUIDs, provenance**.
- Automatically reconstruct attack stages in chronological order from the uploaded evidence.
- **Interactive** attack timeline and relationship graph.
- Map techniques to **MITRE ATT&CK** where supported by the evidence.
- Keep hypothesis + critic agents (verify findings, consider alternative explanations).
- Confidence level + **original supporting evidence** (raw CDM records / event UUIDs) for each finding.
- Real **LLM-powered reasoning** in the workflow, with a **rule-based fallback**.
- Downloadable forensic report: attack summary, reconstructed stages, affected entities, supporting evidence,
  **investigation limitations**.
- Official CADETS ground-truth report used **separately for evaluation only, never as input to agents**.
- Precision, recall, F1 where supported by the ground truth.
- Basic dataset EDA + investigation statistics.
- **Do not hardcode** attack stages, findings, suspicious entities, or evaluation results.
- Efficient on large datasets without overloading memory.
- Simple Streamlit UI, **burgundy + baby pink** theme.
- Works on **macOS and Windows**.
- Complete source, `requirements.txt`, clear install/run instructions.

Workflow: **Upload Dataset → Start Investigation → Specialist Agents → Correlate → Reconstruct Attack → Verify → Forensic Report.**
Goal: a working Defense II prototype on one real attack, not a system for every attack type.

---

## 3. Verified facts about the data (checked on the real files)

**Location on this PC:** `C:\Users\Hashem\Downloads\ta1-cadets-e3-official.json\` (a folder) containing:

| File | Size | First event (UTC) | Last event (UTC) |
|---|---|---|---|
| `ta1-cadets-e3-official.json` | 4.31 GB | 2018-04-02 22:07 | 2018-04-04 07:54 |
| `ta1-cadets-e3-official.json.1` | 4.30 GB | 2018-04-04 07:54 | 2018-04-05 17:35 |
| `ta1-cadets-e3-official.json.2` | 3.40 GB | 2018-04-05 17:35 | 2018-04-06 16:08 |

Format: **JSON lines**, one CDM18 record per line. Real examples (copied from the file):

```json
{"datum":{"com.bbn.tc.schema.avro.cdm18.Host":{"uuid":"83C8ED1F-...","hostName":"ta1-cadets","osDetails":"FreeBSD 12.0-CURRENT ...","interfaces":[{"name":"vtnet0","ipAddresses":["fe80::...","10.0.6.23"]},{"name":"vtnet1","ipAddresses":["fe80::...","128.55.12.73"]}]}},"CDMVersion":"18","source":"SOURCE_FREEBSD_DTRACE_CADETS"}
{"datum":{"com.bbn.tc.schema.avro.cdm18.Principal":{"uuid":"7DCA248E-...","type":"PRINCIPAL_LOCAL","userId":"0","username":{"string":"root"},"groupIds":[]}}, ...}
{"datum":{"com.bbn.tc.schema.avro.cdm18.Subject":{"uuid":"72FB0406-...","type":"SUBJECT_PROCESS","cid":787,"parentSubject":null,"localPrincipal":"7DCA248E-...","startTimestampNanos":0,"cmdLine":null,"properties":{"map":{"host":"83c8ed1f-..."}}}}, ...}
{"datum":{"com.bbn.tc.schema.avro.cdm18.FileObject":{"uuid":"42DD2C9E-...","baseObject":{"hostId":"...","permission":null,"properties":{"map":{}}},"type":"FILE_OBJECT_FILE", ...}}, ...}
{"datum":{"com.bbn.tc.schema.avro.cdm18.Event":{"uuid":"3EDAE524-...","sequence":{"long":0},"type":"EVENT_CLOSE","threadId":{"int":100117},"subject":{"com.bbn.tc.schema.avro.cdm18.UUID":"72FB0406-..."},"predicateObject":{"com.bbn.tc.schema.avro.cdm18.UUID":"42DD2C9E-..."},"predicateObjectPath":null,"predicateObject2":null,"predicateObject2Path":null,"timestampNanos":1522706861813350340,"name":{"string":"aue_close"},"properties":{"map":{"host":"...","return_value":"0","fd":"17","exec":"python2.7","ppid":"1"}}}}, ...}
```

Parsing rules that matter (confirmed against the data and against Kairos/PIDSMaker parsers):
- Avro unions appear as `{"string": ...}`, `{"int": ...}`, `{"long": ...}`, `{"com.bbn.tc.schema.avro.cdm18.UUID": ...}`, or `null`. Unwrap generically.
- **Process name** is NOT in the Subject record (cmdLine is usually null). It comes from the Event's
  `properties.map.exec`. `properties.map.ppid` gives the parent PID.
- **File paths** are NOT in FileObject. They come from the Event's `predicateObjectPath` / `predicateObject2Path`
  (`{"string": "/tmp/..."}`), often only on OPEN/EXECUTE/etc., null on READ/WRITE. Learn uuid→path from events.
- **NetFlowObject**: `localAddress`, `localPort`, `remoteAddress`, `remotePort` (plain or union-wrapped).
- Subject `parentSubject` is usually null in CADETS. Build process trees from EVENT_FORK/EVENT_CLONE edges
  (subject → predicateObject = child) and `ppid`.
- Event `name` is the FreeBSD audit call (`aue_execve`, `aue_connect`, `aue_setuid`, ...). Useful for rules.
- `timestampNanos` is UTC nanoseconds.
- The victim host is `ta1-cadets`, **128.55.12.73** (external interface).

**Scale:** each file is ~5M+ lines. Do not `json.loads` everything into pandas. Do this instead:
1. Stream line by line (also `.gz` via `gzip.open`, `.tar.gz` via `tarfile.open(mode="r|gz")` streaming members).
2. Cheap substring pre-filter before `json.loads` (use `orjson` if installed, fall back to `json`).
3. Keep entity tables (subjects, files, netflows, principals) in dicts.
4. Keep key events in full (EXECUTE, FORK/CLONE, CONNECT, ACCEPT, CHANGE_PRINCIPAL, MODIFY_PROCESS,
   UNLINK, RENAME, CREATE_OBJECT, MODIFY_FILE_ATTRIBUTES, LOGIN, MMAP with exec, etc.) with raw JSON so that
   evidence can be shown later.
5. **Aggregate** high-volume READ/WRITE/SENDTO/RECVFROM/OPEN/CLOSE into (subject, object, type) → first_ts,
   last_ts, count, bytes, one sample event UUID. This is provenance graph reduction.
6. Persist to an on-disk store (SQLite from stdlib, or DuckDB) under a cache folder, keyed by file name+size,
   so a re-run doesn't re-parse 12 GB.

**Upload caveat:** Streamlit keeps uploaded files **in RAM**. A 3–4 GB upload will hurt. Provide BOTH an
upload widget (moderate files; raise `server.maxUploadSize` in `.streamlit/config.toml`) AND a
"local file or folder path" input that streams directly from disk. Use the path option for the demo.
Also offer an optional time-window filter in the UI (default: whole file, never hardcoded to the attack).

---

## 4. The attack scenario: it must be 04/06

The team originally leaned toward 04/12, but **04/12 is not in the files on this PC** (they end 04/06 16:08 UTC).
Use **E3 CADETS 2018-04-06 "Nginx Backdoor w/ Drakon In-Memory"**, which is in `ta1-cadets-e3-official.json.2`.

Official window (report times are US/Eastern): **11:20–12:09 EDT = 15:20–16:09 UTC on 2018-04-06**.
The file ends at 16:08 UTC, right when the host crashed (kernel panic), which matches the report.

Official description (TC_Ground_Truth_Report_E3_Update.pdf, §3.1, pp. 2–3), summarized: nginx exploited with a
malformed HTTP POST → loaderDrakon connects to operator console → attacker uploads a file and runs it
**elevated as root** (`/tmp/vUgefal`) → netrecon module (`nrinfo`, `nrtcp` to two addresses; first fails) →
uploads libdrakon to **`/var/log/devc`** → `ps` → tries to **inject into sshd (PID 809)**, which fails → host crashes.

Likely ATT&CK mapping (for the team's reference; the system must *derive* techniques from evidence):
T1190 Exploit Public-Facing App · T1071.001 Web Protocols C2 · T1105 Ingress Tool Transfer ·
T1068/T1548 privilege escalation (elevate) · T1046 / T1016 / T1082 network/system discovery (netrecon) ·
T1057 Process Discovery (`ps`) · T1036.005 Masquerading (payload in /var/log) · T1055 Process Injection (attempted).

---

## 5. Ground truth, for EVALUATION ONLY

Copied into `ground_truth/` in this folder:
- `TC_Ground_Truth_Report_E3_Update.pdf`: **official** DARPA report (source: github.com/ubc-provenance/PIDSMaker `ground_truth/`).
- `node_Nginx_Backdoor_06.csv`: node-level labels from the Orthrus/PIDSMaker authors (third-party labels derived from
  the official report; 8 nodes: nginx subject, vUgefal subject, /tmp/vUgefal file, 5 netflows). Use it for node-level
  P/R/F1 and label it clearly as third-party.

Official IoCs from §3.1.3–3.1.4 (attacker side; IPs are fictional):
- 81.49.200.166:80 → http_post (exploit, inbound to nginx port 80)
- 78.205.235.65:80 → shellcode_server (nginx connects out)
- 200.36.109.214:80 → loaderDrakon (nginx connects out)
- 139.123.0.113:80 → drakon (vUgefal connects out)
- 152.111.159.139:80 → libdrakon.so source
- 154.145.113.18:80 (note: §3.1.3 typo says 154.143.113.18) → netrecon nrtcp, **failed**
- 61.167.39.128:80 → netrecon nrtcp, success
- Files: `/tmp/vUgefal`, `/var/log/devc`
- Processes: nginx (exploited), vUgefal (elevated as root), sshd PID 809 (injection target, failed)

Rules:
- Put these in `ground_truth/cadets_e3_0406_nginx_backdoor.json` (IoCs, window, expected tactics, source page refs).
- `evaluate.py` is the **only** module that reads `ground_truth/`. Agents, prompts, rules and intel feeds must
  never contain these IPs, paths or names. Add a test that greps `cyberdetective/` for them and fails if found.
- Metrics: entity-level P/R/F1 (IPs, file paths, process names in the reconstructed incident vs IoCs), node-level
  P/R/F1 vs the Orthrus CSV (match by UUID), ATT&CK technique overlap, stage-order Kendall τ, and fraction of
  findings inside the official window. Report "N/A" where the ground truth can't support a metric.

---

## 6. Suggested detection logic (generic, no IoCs)

Process agent:
- A process that ACCEPTs inbound connections (a server, learned from data) whose subject/descendants then fork
  shells, EXECUTE files, or CONNECT outbound to rare external IPs → T1190 + T1059.004.
- EXECUTE of files in world-writable or unusual paths (`/tmp`, `/var/tmp`, `/dev/shm`, `/var/log`, hidden files),
  especially when that file was WRITTEN in-trace by a process with external network activity → T1105 + T1204.
- Privilege change: CHANGE_PRINCIPAL / `aue_setuid`-type events to uid 0 by a process descending from a
  non-root/network-facing process → T1068/T1548.
- Discovery commands executed (`ps`, `uname`, `ifconfig`, `netstat`, `id`, `whoami`, `hostname`) → T1057/T1082/T1016.
- Cross-process writes/ptrace/MODIFY_PROCESS targeting another subject (e.g. sshd) → T1055 (attempt).

File agent: executables written to `/tmp` or `/var/log`; sensitive reads (`/etc/master.passwd`, `/etc/passwd`,
`/etc/spwd.db`, `~/.ssh`); persistence writes (`/etc/rc*`, cron, `authorized_keys`); chmod +x; deletion of
dropped files (T1070.004).

Network agent: external IPs ranked by rarity (contacted by few processes, few times); outbound connects from
processes that normally only accept; first-seen destinations; connection fan-out (scanning, T1046);
large outbound volume (T1041).

Correlation: build a provenance graph from the reduced events; seeds = entities of findings; backward tracking
(to root cause: the inbound connection to nginx) and forward tracking (impact), with time constraints, hop limits
and high-degree node pruning (shared libs, /dev/null, /etc/localtime) to avoid dependency explosion. Cluster
findings by provenance connectivity, order stages by time.

Interactive graph: `pyvis` (vis.js, embed with `st.components.v1.html`, use `cdn_resources="in_line"`).
Interactive timeline: Altair with tooltips + `.interactive()`.

LLM: keep Ollama, and add an optional OpenAI-compatible endpoint (base URL + key + model) via plain `requests`.
The LLM sees findings with IDs, never raw logs. The critic verifies every cited ID.

---

## 7. Test plan

1. Unit-test the parser on a small slice: `tail -c 50000000 ta1-cadets-e3-official.json.2` (drop the first partial line).
2. Full run on `ta1-cadets-e3-official.json.2` via the local-path option. Record time + peak RAM.
3. Check that the reconstructed incident covers the 15:20–16:09 UTC window and recovers the IoCs **without** them
   being in the code.
4. Evaluation tab: P/R/F1 vs the official IoCs and vs the Orthrus CSV.
5. Verify `.gz` and `.tar.gz` inputs (gzip a slice to test).
6. Run on macOS too (a teammate has a Mac with conda; Python 3.11, pandas 2.2.3 work).
7. Delete the old synthetic Windows data and generators, and update README + requirements.txt.

Be honest in the report's "Limitations": CADETS crashed mid-attack (evidence ends 16:08), injection failed,
no cmdLine in CADETS, rules are heuristic, and results come from one scenario.
