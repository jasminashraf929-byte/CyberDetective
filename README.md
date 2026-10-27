# CyberDetective

### AI-Assisted Digital Forensic Investigation

**CyberDetective** is a proposed AI-assisted system for investigating **cyberattacks after they have occurred**. It aims to help cybersecurity analysts examine digital evidence, connect related events, reconstruct attack timelines, verify findings, and generate clear forensic reports supported by evidence.

> **Project status:** Senior Graduation Project — Defense I / research and planning stage. The full AI investigation system has **not yet been implemented or evaluated**.

## The Problem

After a cyberattack, investigators may need to examine large amounts of evidence from different sources, such as system logs, network records, and authentication logs. Manually connecting these records and understanding the sequence of an attack can be difficult and time-consuming.

## Project Objectives

- Organize and process digital forensic evidence from multiple sources.
- Identify and correlate potentially suspicious activities.
- Reconstruct the sequence and stages of an attack.
- Verify investigation findings against the available evidence.
- Generate explainable forensic reports with links to supporting evidence.
- Keep the human analyst involved in reviewing the investigation.

## Proposed Investigation Workflow

1. **Evidence processing:** Import, organize, and normalize forensic logs.
2. **AI-assisted investigation:** Examine relevant events using suitable AI techniques and read-only investigation tools.
3. **Evidence correlation and attack reconstruction:** Connect related events and build an attack timeline.
4. **Evidence verification:** Check whether conclusions are supported by the original evidence and identify uncertainty.
5. **Report generation:** Produce a structured report for analyst review.

The proposed system focuses on **post-incident investigation**. It is not designed to prevent attacks, automatically contain threats, or replace human investigators.

## Dataset and Initial Scope

- **Dataset:** AIT Log Data Set v2.0 — Russell Mitchell scenario.
- **Initial attack focus:** Multi-stage web-application intrusion, including web enumeration.
- **Evidence:** Multiple log sources and labeled attack events used for exploratory analysis and evaluation.

### Initial Data Exploration

| Item | Result |
|---|---:|
| Dataset files | 7,477 |
| Approximate dataset size | 13.75 GB |
| Attack-labeled ground-truth events | 61,862 |
| HTTP events parsed | 120,152 |
| Attack-labeled HTTP events | 7,695 |
| Events in processed unified subset | 675,458 |

These figures describe the initial dataset exploration, not results from a completed AI investigation system.

## Preliminary Rule-Based Baseline

A simple **rule-based baseline** was evaluated to provide a comparison point for future AI approaches. **This baseline is not the proposed multi-agent system.**

| Metric | Result |
|---|---:|
| Events used for baseline evaluation | 630,846 |
| Grouped findings | 65 |
| Precision | 55.48% |
| Recall | 98.52% |
| F1 score | 70.98% |

The baseline achieved high recall but lower precision, indicating that it detected many labeled attack events while also producing false positives. Future work will compare AI-assisted approaches against this reference.

## Proposed Technologies

The planned technology stack includes:

- **Python** for data processing and investigation logic.
- **pandas and DuckDB** for handling and querying log data.
- **SHA-256** for evidence integrity checks.
- **scikit-learn** for baseline and evaluation methods.
- **LLM APIs and LangGraph** for exploring AI-assisted and multi-agent workflows.
- **NetworkX** for representing relationships between events.
- **MITRE ATT&CK** for describing attack techniques.
- **FastAPI and React** for a possible analyst interface.

These are **proposed tools**, not a claim that every component has already been built.

## Evaluation Plan

The proposed system will be assessed using dataset ground truth, original forensic evidence, and analyst review. Planned evaluation areas include:

- Precision, recall, and F1 score.
- Correctness of attack timeline reconstruction.
- Evidence traceability and support for reported conclusions.
- Handling of incomplete or uncertain evidence.
- Quality and completeness of generated forensic reports.

## Project Team

**NewGiza University — Cybersecurity Graduation Project**

| Team member | Main responsibilities |
|---|---|
| **Farida Salama** | AI-assisted investigation, digital forensic analysis, attack-technique identification, evidence correlation |
| **Jasmin Ashraf** | AI/ML implementation, data preprocessing, cybersecurity log analysis, system architecture, performance evaluation |
| **Hashem Tallima** | Attack timeline reconstruction, investigation logic, agent coordination, evidence integrity verification |
| **Ali Deeb** | Threat analysis, evidence verification, explainable forensic reporting, system integration |

**Academic advisor:** Dr. Hossam Hawash

## Current Status and Next Steps

The project is currently in the **Defense I** stage. Initial research, dataset exploration, and a preliminary rule-based baseline have been carried out. Planned next steps include implementing the investigation pipeline, comparing AI approaches, evaluating the system, and developing the reporting interface.

## Repository Notes

This repository documents the development of CyberDetective. Code, experiments, evaluation materials, and documentation will be added as the project progresses. The absence of a component in the repository should not be interpreted as an implemented feature.

---

*CyberDetective — Investigating what happened, using evidence.*
