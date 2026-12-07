# Test log and expected output

`cadets_e3_0406_1445-1609.json.gz` (10.9 MB) is a real slice of the DARPA TC CADETS E3 log
`ta1-cadets-e3-official.json.2`: every record from **2018-04-06 2:45 PM UTC to the end of the trace (4:08:59 PM)**,
plus the 30 earlier entity records the window refers to. It holds 275,753 records. It was cut by time only, with
`scripts/make_sample.py`:

```
python scripts/make_sample.py ta1-cadets-e3-official.json.2 samples/cadets_e3_0406_1445-1609.json.gz --start "2018-04-06 2:45 PM"
```

The window starts 35 minutes before the documented attack, so it also contains ordinary activity (`wget`, `links`,
`ps`) that the tool has to tell apart from the intrusion. Nothing tells the tool where or when to look.

## How to test

**In the app:** `streamlit run app.py` → sidebar **Upload** → choose this `.gz` file → **Start investigation**.
Choosing **Rules** under *Reasoning engine* gives exactly the output below; with an LLM the hypothesis wording changes
(the findings, incident and evaluation do not).

**Headless:**

```
python scripts/investigate.py samples/cadets_e3_0406_1445-1609.json.gz --evaluate
```

**Automated:** `python -m pytest -q tests/test_sample_expected.py` checks the points below.

Reading the log takes about 3 s; the investigation itself under 1 s. Finding IDs (F-001 …) are numbered in the order
the agents run, so they can differ from the full-file run; the content does not.

## Expected output (rule-based engine)

### Investigation tab

| What | Expected |
|---|---|
| Top hypothesis | **Multi-stage intrusion: Initial Access → Command and Control → Execution → Privilege Escalation → Defense Evasion → Discovery** |
| Verdict | **Supported, 90%** |
| Findings | **19** raised by 4 agents, **11** in the reconstructed incident |
| Candidate incidents | **7** (incident score 77.25, runner-up 14.6) |
| Incident span | **2018-04-06 3:20:12 PM → 4:08:46 PM UTC** (49 min) |
| Entry point | `81.49.200.166:44623` → `nginx pid 59764` at **3:20:12 PM UTC** (ACCEPT) |
| Kill chain lit | Initial Access, Execution, Privilege Escalation, Defense Evasion, Discovery, Command and Control |
| Visibility gaps | trace stops abruptly at **4:08:59 PM UTC**; no Principal records (user names not resolvable) |

### The reconstructed attack (attack story / timeline)

| Time (UTC) | Stage | ATT&CK | Finding |
|---|---|---|---|
| 3:20:12 PM | Initial Access | T1190 | Network-facing service `nginx` initiated outbound connections |
| 3:20:12 PM | Command and Control | T1071.001 | `nginx` contacted 2 rare external peers |
| 3:31:49 PM | Execution | T1106 | Execution of a file dropped in-trace: `/tmp/vUgefal` |
| 3:31:49 PM | Command and Control | T1105 | File written → permissions changed → executed in world-writable directory: `/tmp/vUgefal` |
| 3:33:16 PM | Privilege Escalation | T1068 | Dropped payload started under privileged service `master` |
| 3:33:16 PM | Defense Evasion | T1620 | In-memory code loading by `vUgefal` |
| 3:33:16 PM | Command and Control | T1071.001 | `vUgefal` contacted 2 rare external peers |
| 3:33:43 PM | Defense Evasion | T1070.004 | Dropped file deleted: `/tmp/vUgefal` |
| 3:33:56 PM | Discovery | T1087.001 | Account database enumerated by `vUgefal` (123 reads) |
| 4:04:52 PM | Defense Evasion | T1036.005 | Payload placed in a log/data directory: `/var/log/devc` |
| 4:04:52 PM | Command and Control | T1105 | File written → permissions changed in log/data directory: `/var/log/devc` |

**Affected entities**

* Processes: `nginx pid 59764`, `vUgefal pid 76833`, `master`
* Files: `/etc/passwd`, `/tmp/vUgefal`, `/var/log/devc`
* External peers: `139.123.0.113`, `200.36.109.214`, `61.167.39.128`, `78.205.235.65`, `81.49.200.166`
* Host: `128.55.12.73` (inferred from network-flow local addresses)

**Reported as separate activity, not part of the attack** (6 lower-ranked clusters): `wget` and `ps` at
2:49 PM, and five `links` browsing clusters between 3:15 and 3:19 PM.

### Hypotheses tab

| Hypothesis | Verdict |
|---|---|
| H1 Multi-stage intrusion … | Supported, 90% |
| H2 Failed or contained exploitation attempt | Plausible, 52% (leaves 3 high/critical findings unexplained) |
| H3 Legitimate administration or software update | Weak, 25% (explains none of the high/critical findings) |

### Evaluation tab (press **Evaluate**)

| Metric | Expected |
|---|---|
| Entity F1 | **0.78** (P 0.82, R 0.75) |
| Entity F1, observable IoCs only | **0.86** (external IPs 5/5) |
| Node-level | P **0.62**, R **1.00**, F1 0.76 (8/8 labelled nodes found) |
| ATT&CK techniques | P **0.56**, R **0.50** |
| Stage order (Kendall τ) | **0.87** |
| In the official window (3:20–4:09 PM) | **100%** of incident findings; starts 0.2 min after the window opens |

Two official IoCs (`152.111.159.139`, `154.145.113.18`) never appear in the trace and are listed as unobservable.

These numbers are the same as for the full 3.4 GB `.json.2` file.
