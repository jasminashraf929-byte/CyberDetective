# CyberDetective

### An Agentic AI Cyber Incident Investigator

**CyberDetective** investigates **cyberattacks after they have happened**. It reads raw system logs, flags suspicious activity, rebuilds the attack timeline step by step, and checks every cited record against the original evidence.

> **Project status:** Senior Graduation Project, Defense II (29 December 2026). The evidence pipeline, rules, timeline reconstruction, verification and dashboard are working. **No AI is used in the investigation yet.** The AI agents are planned for Defense III.

## The Problem

Security tools flag suspicious activity, but analysts still have to piece together what happened. Linking records by hand is slow and difficult.

## Objectives

1. Analyse forensic evidence.
2. Reconstruct incident timelines.
3. Investigate attack behaviour.
4. Develop and evaluate multi-agent AI (Defense III).
5. Generate explainable reports.

## How It Works

| Step | What happens |
|---|---|
| 1. Evidence | Checks that the three original archives are present. |
| 2. Ingest | Reads every record into DuckDB. Each kept record stores its archive, member, line number and SHA-256 hash. |
| 3. Detect | Eight explainable rules flag suspicious events, then group and rank them as leads. |
| 4. Reconstruct | Starts from the top lead and follows process, file and network links to build the timeline. |
| 5. Verify | Reopens the original archives and checks the hash and fields of every cited record. |
| 6. Evaluate | Compares the result with the official DARPA report. The report is used for scoring only. |
| 7. Report | Shows everything in a Streamlit dashboard and exports the report. |

### Detection rules

| Rule | What it looks for | ATT&CK | Points |
|---|---|---|---:|
| R1 | Server process writes a file outside its own folders | T1105 | 3 |
| R2 | Program executed from a temporary or log folder | Execution (tactic) | 5 |
| R3 | Server process modifies the attributes of a file in a temporary folder | T1222.002 | 2 |
| R4 | Server process opens an outbound connection to an external host | T1071.001 | 4 |
| R5 | Suspicious process opens or reads an account file | T1087.001 | 3 |
| R6 | Suspicious process opens an outbound connection to an external host | T1071.001 | 4 |
| R7 | A dropped or executed file is deleted | T1070.004 | 3 |
| R8 | One process contacts 15 or more host:port targets in 10 minutes | T1046 | 4 |

**Lead score** = points of the rules the event matched + points of other rules the same process matched within 30 minutes. Each rule counts once.

## Dataset

- **Source:** DARPA Transparent Computing, Engagement 3, CADETS (FreeBSD host).
- **Size:** 44,404,339 records in three archives (about 1.9 GB compressed).
- **Investigated case:** Nginx backdoor incident, 6 April 2018 (UTC).

Defense I used the AIT Log Data Set v2.0. We moved to CADETS because it links processes, files and network connections, which timeline reconstruction needs.

## Results: Nginx Incident

| From records to timeline | Count |
|---|---:|
| Records read | 44,404,339 |
| Relevant events on 6 April 2018 | 451,820 |
| Events flagged by the rules | 255 |
| Ranked leads | 10 |
| Events linked to the top lead | 852 |
| Timeline steps | 384 |

| Method | Observable steps | Proxy precision | Proxy recall | Proxy F1 |
|---|---:|---:|---:|---:|
| Rules only | 6 / 8 | 100% | 31.5% | 47.9% |
| Rules + reconstruction | **8 / 8** | 95.1% | 100% | **97.5%** |

- The DARPA report lists 10 steps, and 8 of them can be observed in the logs. All 8 were recovered.
- All 852 cited records matched the original archives.
- A full run takes about 1.5 minutes on an Apple M1, excluding the separate EDA notebook.

*Proxy scores measure agreement with labels built from the report's indicators. They do not measure attack-stage accuracy.*

## Limitations

- The results cover one incident on one day, so they do not show general accuracy.
- A second attack that day, through email, was missed by both methods.
- 42 events added by reconstruction are not supported by the proxy labels.
- A matching hash proves that a record is unchanged. It does not prove intent.

## Repository Contents

| File | Description |
|---|---|
| `CyberDetective Defense II Demo Final.ipynb` | Main notebook: full investigation, evaluation and dashboard |
| `CADETS_EDA_FINAL.ipynb` | Exploratory data analysis of the CADETS archives |
| `Defense I report.docx` | Defense I report |
| `README.md` | This file |

## How to Run

The dataset and the DARPA report are not stored in this repository. Download them from the DARPA Transparent Computing E3 release, then arrange the files like this:

```text
CyberDetective/
├── CADETS_EDA_FINAL.ipynb
├── CyberDetective Defense II Demo Final.ipynb
├── ta1-cadets-e3-official.json.tar.gz
├── ta1-cadets-e3-official-1.json.tar.gz
├── ta1-cadets-e3-official-2.json.tar.gz
└── ground_truth/
    └── TC_Ground_Truth_Report_E3_Update.pdf
```

1. Do not extract the archives. The notebooks read them directly.
2. *(Optional)* Run `CADETS_EDA_FINAL.ipynb` first. It creates `eda_results/cadets_eda.duckdb`, which the main notebook uses for an extra consistency check.
3. Open `CyberDetective Defense II Demo Final.ipynb` and choose **Run All**. The first cell installs the required packages.
4. The dashboard opens in your browser, normally at `http://localhost:8501`.

Each run is saved in its own folder under `investigation_results/`.

## Technologies

- **Used now:** Python, DuckDB, pandas, NetworkX, Matplotlib, Altair, Streamlit, pypdf, psutil, SHA-256, MITRE ATT&CK
- **Planned for Defense III:** an orchestrator agent, three specialist agents (identity, host and network) and a critic agent

## Project Team

**NewGiza University, Cybersecurity Graduation Project**

| Member | Role |
|---|---|
| **Farida Salama** | Forensic analysis and rule design |
| **Jasmin Ashraf** | Data engineering and evaluation |
| **Hashem Tallima** | Timeline reconstruction and agent coordination |
| **Ali Deeb** | Integration, verification and reporting |

**Academic advisor:** Dr. Hossam Hawash

## Next Steps

| Milestone | Date | Work |
|---|---|---|
| Defense III | 16 March 2027 | Build the AI agents and compare them with the rules |
| Pre-final | 27 May 2027 | Stage labels, false-alarm tests and claim audit |
| Thesis submission | 20 June 2027 | Final thesis |
| Final defense | 27–30 June 2027 | Final presentation |

---

*CyberDetective: investigating what happened, using evidence.*
