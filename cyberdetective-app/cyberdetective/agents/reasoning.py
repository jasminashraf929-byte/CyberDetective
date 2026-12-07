"""Reasoning layer: Hypothesis agent (LLM) + Critic/Verification agent.

Design rule: the LLM never sees raw logs. It reasons over findings that the
detection agents already tied to evidence IDs, and the critic verifies every
ID it cites. Anything it invents gets caught and penalized.
"""
from __future__ import annotations

import ipaddress
import json
import re

from ..models import SEVERITY_RANK, STAGE_RANK, Finding, dt12, t12

HYP_SYSTEM = """You are the Hypothesis agent in CyberDetective, a digital-forensics system that
reconstructs intrusions on a Linux/FreeBSD host from kernel provenance (DARPA CDM audit records:
processes, files, network flows). You receive findings produced by specialist agents. Each finding
has an ID like F-003 and is already backed by original CDM event records.

Produce 2-3 COMPETING hypotheses that explain the findings. The first must be the most complete
malicious explanation the evidence allows. At least one other must be a non-malicious or
reduced-scope alternative (e.g. software update / admin activity, a failed or contained
exploitation attempt) so the critic can test it. An alternative cites as supporting_findings only
the findings it can genuinely explain, and lists every finding it cannot explain (for a benign
alternative: the high/critical ones) in contradicting_findings.

Rules:
- Cite ONLY finding IDs that appear in the input. Never invent IDs, processes, files or IPs.
- Name only processes, file paths and IP addresses that appear in the input findings.
- attack_path lists finding IDs in the order you believe the attacker executed them.
- stages uses MITRE ATT&CK tactic names exactly as given in the findings.
- gaps lists evidence you would expect under this hypothesis but do not see.
- confidence is 0.0-1.0.

Return JSON only:
{"hypotheses":[{"title":str,"narrative":str,"attack_path":[ids],"stages":[str],
"supporting_findings":[ids],"contradicting_findings":[ids],"gaps":[str],"confidence":float}]}"""

CRITIC_SYSTEM = """You are the Critic agent in CyberDetective. You review competing incident
hypotheses together with automatic verification results. For each hypothesis write a short,
blunt critique (max 3 sentences): what the evidence really supports, what is weak or
contradicted, and what an investigator should collect next. Do not invent evidence.
Return JSON only: {"critiques":[{"title":str,"critique":str,"next_evidence":[str]}]}"""


class HypothesisAgent:
    name = "HypothesisAgent"
    role = "Generates competing attack hypotheses (LLM)"

    def __init__(self, llm=None):
        self.llm, self.notes, self.used_llm = llm, [], False

    def run(self, corr: dict) -> list[dict]:
        primary: list[Finding] = corr["primary"]
        if not primary:
            return []
        if self.llm:
            try:
                payload = {
                    "observed_stage_sequence": corr["sequence"],
                    "affected_entities": {k: v for k, v in corr["assets"].items() if k != "processes"}
                    | {"processes": sorted(set(corr["assets"].get("processes", {}).values()))},
                    "entry_points": [r["label"] for r in corr.get("root_cause", [])],
                    "visibility_gaps": [g["text"] for g in corr.get("gaps", [])],
                    "findings": [f.brief() for f in primary],
                    "attack_graph_edges": [[a, b] for a, b in corr["graph"].edges],
                }
                out = self.llm.chat_json(HYP_SYSTEM, json.dumps(payload, default=str), agent=self.name)
                hyps = out.get("hypotheses", [])
                if hyps:
                    self.used_llm = True
                    self.notes.append(f"LLM produced {len(hyps)} hypotheses")
                    for h in hyps:
                        h["source"] = "llm"
                    return hyps
            except Exception as e:  # noqa: BLE001
                self.notes.append(f"LLM failed ({e.__class__.__name__}: {str(e)[:80]}) — using rule-based hypotheses")
        hyps = self.fallback(corr)
        self.notes.append(f"Rule-based generator produced {len(hyps)} hypotheses")
        return hyps

    @staticmethod
    def fallback(corr: dict) -> list[dict]:
        """Deterministic competing hypotheses built only from the correlated findings."""
        primary: list[Finding] = corr["primary"]
        ids = [f.id for f in primary]
        seq = corr["sequence"]
        n = len(seq)
        entry = next((f for f in primary if f.tactic == "Initial Access"), primary[0])
        entry_procs = ", ".join(entry.process_labels()[:1]) or "an unidentified process"
        ext = corr["assets"].get("external_ips", [])
        files = corr["assets"].get("files", [])
        steps = "; ".join(f"{t12(f.ts_start)} {f.title}" for f in primary[:8])
        hyps = [{
            "title": ("Multi-stage intrusion: " if n >= 3 else "Isolated malicious activity: ") + " → ".join(seq[:6]),
            "narrative": (f"An external actor reached {entry_procs} over the network and turned it against the host. "
                          f"The chain, in time order: {steps}. External peers involved: {', '.join(ext[:6]) or 'none'}; "
                          f"files involved: {', '.join(files[:5]) or 'none'}. All primary findings are explained "
                          "as one campaign."),
            "attack_path": ids, "stages": seq, "supporting_findings": ids, "contradicting_findings": [],
            "gaps": [] if n >= 3 else ["Only one or two stages observed — the rest of the chain is not in this evidence"],
            "confidence": round(min(0.8, 0.3 + 0.06 * n), 2), "source": "rules",
        }]
        early = [f.id for f in primary if f.tactic in ("Initial Access", "Command and Control", "Reconnaissance")]
        late = [f.id for f in primary if f.id not in early]
        if early and late:
            hyps.append({
                "title": "Failed or contained exploitation attempt (no post-exploitation)",
                "narrative": "The network-facing service received hostile traffic and made unusual connections, "
                             "but nothing that followed was caused by the attacker; later file and process activity "
                             "is unrelated host behaviour.",
                "attack_path": early, "stages": sorted({f.tactic for f in primary if f.id in early}, key=STAGE_RANK.get),
                "supporting_findings": early, "contradicting_findings": late,
                "gaps": ["No benign explanation for the later file/process findings that share provenance with the "
                         "network-facing service"], "confidence": 0.3, "source": "rules",
            })
        benign = [f.id for f in primary if f.severity in ("low", "medium") and f.tactic in
                  ("Discovery", "Command and Control", "Defense Evasion")]
        if benign:
            hyps.append({
                "title": "Legitimate administration or software-update activity",
                "narrative": "An administrator or package/update tool downloaded and ran software, contacted "
                             "update servers and cleaned up temporary files.",
                "attack_path": benign, "stages": sorted({f.tactic for f in primary if f.id in benign}, key=STAGE_RANK.get),
                "supporting_findings": benign,
                "contradicting_findings": [f.id for f in primary if f.severity in ("high", "critical")],
                "gaps": ["A change record or package-manager log for this software", "An interactive admin session"],
                "confidence": 0.15, "source": "rules",
            })
        return hyps


class CriticAgent:
    name = "CriticAgent"
    role = "Verifies hypotheses against evidence, flags hallucinations, gaps and contradictions"

    def __init__(self, llm=None, store=None):
        self.llm, self.store, self.notes = llm, store, []

    # entities named in free text must exist in the evidence
    _IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    _PATH = re.compile(r"(?<![\w.])(/(?:[\w.\-]+/)*[\w.\-]+)")

    def _unknown_entities(self, text: str, corr: dict) -> list[str]:
        if not text:
            return []
        known_ips = set(corr["assets"].get("external_ips", [])) | set(corr["assets"].get("local_ips", [])) \
            | set(corr["assets"].get("host_ips", []))
        known_paths = set(corr["assets"].get("files", []))
        bad = []
        for ip in set(self._IP.findall(text)):
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue
            if ip in known_ips:
                continue
            if self.store is None or not self.store.one("SELECT 1 FROM netflows WHERE raddr=? OR laddr=? LIMIT 1", (ip, ip)):
                bad.append(ip)
        for p in {x.rstrip(".,;:)") for x in self._PATH.findall(text)}:
            if p in known_paths or len(p) < 4 or p.count("/") < 2:
                continue
            if self.store is None or not self.store.one("SELECT 1 FROM paths WHERE path=? LIMIT 1", (p,)):
                bad.append(p)
        return sorted(bad)

    # what a hypothesis claims about scope, read from its title (generic wording, no IoCs)
    _BENIGN = re.compile(r"\b(benign|legitimate|legit|admin\w*|software[- ]update|update|upgrade|maintenance|routine|"
                         r"false[- ]positive|authori[sz]ed|non-malicious|normal (?:use|activity|operation))\b", re.I)
    _MALICIOUS = re.compile(r"\b(intrusion|attack\w*|compromise\w*|backdoor\w*|malware|(?<!non-)malicious|exploit\w*|"
                            r"breach\w*|payload)\b", re.I)
    _CONTAINED = re.compile(r"\b(fail(?:ed|ure)?|contained|containment|unsuccessful|blocked|thwarted|abort(?:ed)?|"
                            r"attempt(?:ed)?|no post-exploitation)\b", re.I)
    # tactics that only happen once an intrusion has progressed past the initial contact
    _POST_EXPLOIT = {"Execution", "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
                     "Discovery", "Lateral Movement", "Collection", "Exfiltration", "Impact"}

    @classmethod
    def scope_of(cls, h: dict) -> str:
        """'benign', 'contained' or 'full' — what the hypothesis says happened."""
        title = str(h.get("title", ""))
        if cls._BENIGN.search(title) and not cls._MALICIOUS.search(title):
            return "benign"
        if cls._CONTAINED.search(title):
            return "contained"
        return "full"

    @staticmethod
    def _as_list(v) -> list:
        if v is None:
            return []
        if isinstance(v, str):
            return [x.strip() for x in v.replace(";", ",").split(",") if x.strip()]
        return [str(x).strip() for x in v]

    def verify(self, h: dict, corr: dict) -> dict:
        primary: list[Finding] = corr["primary"]
        for k in ("supporting_findings", "attack_path", "contradicting_findings", "stages", "gaps"):
            h[k] = self._as_list(h.get(k))
        h["title"] = str(h.get("title") or "Untitled hypothesis")
        try:
            h["confidence"] = min(1.0, max(0.0, float(h.get("confidence", 0.5))))
        except (TypeError, ValueError):
            h["confidence"] = 0.5
        by_id = {f.id: f for f in primary}
        flags = []
        cited = list(dict.fromkeys((h.get("supporting_findings") or []) + (h.get("attack_path") or [])))
        # a tactic name where a finding ID belongs is a format slip, not invented evidence
        stage_names = {s.lower(): s for s in STAGE_RANK}
        misplaced = [i for i in cited if i not in by_id and i.lower() in stage_names]
        if misplaced:
            flags.append("Format: lists tactic names where finding IDs belong (ignored): " + ", ".join(misplaced))
            h["stages"] = list(dict.fromkeys(h["stages"] + [stage_names[i.lower()] for i in misplaced]))
            cited = [i for i in cited if i not in misplaced]
        invalid = [i for i in cited if i not in by_id]
        valid = [i for i in cited if i in by_id]
        if invalid:
            flags.append(f"HALLUCINATION: cites finding IDs that do not exist: {', '.join(invalid)} (removed)")
        h["supporting_findings"] = [i for i in (h.get("supporting_findings") or []) if i in by_id]
        h["attack_path"] = [i for i in (h.get("attack_path") or []) if i in by_id]
        h["contradicting_findings"] = [i for i in (h.get("contradicting_findings") or []) if i in by_id]

        # stage coverage: every claimed stage must have a supporting finding
        claimed = [s for s in (h.get("stages") or []) if s]
        supported_stages = {by_id[i].tactic for i in valid}
        unsupported = [s for s in claimed if s not in supported_stages]
        coverage = 1 - len(unsupported) / len(claimed) if claimed else 0
        if unsupported:
            flags.append(f"Claimed stages with no supporting evidence: {', '.join(unsupported)}")

        # temporal consistency of the proposed attack path
        path = [by_id[i] for i in h["attack_path"]]
        inversions = sum(1 for a, b in zip(path, path[1:]) if b.ts_start < a.ts_start)
        temporal_ok = 1 - inversions / max(1, len(path) - 1)
        if inversions:
            flags.append(f"Attack path has {inversions} step(s) that occur before the step they supposedly follow")

        # a finding cannot both support and contradict the same hypothesis
        own_contra = set(h["contradicting_findings"])
        if own_contra & set(h["supporting_findings"]):
            flags.append("Lists the same findings as supporting and contradicting: "
                         + ", ".join(sorted(own_contra & set(h["supporting_findings"]))))
            h["supporting_findings"] = [i for i in h["supporting_findings"] if i not in own_contra]

        # scope consistency: citing a finding is not the same as explaining it. A benign explanation cannot
        # account for high-severity malicious behaviour, and a "failed / contained" one cannot account for
        # serious post-exploitation activity — such citations count against the hypothesis, not for it.
        scope = self.scope_of(h)
        serious = [f for f in primary if SEVERITY_RANK[f.severity] >= 3]
        if scope == "benign":
            conflicting = [f for f in serious if f.id in h["supporting_findings"] and f.confidence >= 0.7]
            why = "claims benign activity, but cites high/critical malicious findings it cannot account for"
        elif scope == "contained":
            conflicting = [f for f in serious if f.id in h["supporting_findings"] and f.tactic in self._POST_EXPLOIT
                           and f.confidence >= 0.7]
            why = "claims the intrusion failed or was contained, but cites serious post-exploitation activity"
        else:
            conflicting = []
        if conflicting:
            flags.insert(0, f"INCONSISTENT: {why}: " + ", ".join(f"{f.id} ({f.technique_id})" for f in conflicting[:6]))
        conflict_ids = {f.id for f in conflicting}

        # explanatory power: serious findings the hypothesis leaves unexplained
        explained = [f for f in serious if f.id in h["supporting_findings"] and f.id not in conflict_ids]
        unexplained = [f for f in serious if f.id not in h["supporting_findings"] or f.id in conflict_ids]
        explain_ratio = len(explained) / len(serious) if serious else 1
        if unexplained and len(conflicting) < len(unexplained):
            flags.append("Leaves high/critical findings unexplained: "
                         + ", ".join([f"{f.id} ({f.technique_id})" for f in unexplained if f.id not in conflict_ids][:6]))

        # evidence diversity: independent agents / log types agreeing
        agents = {by_id[i].agent for i in h["supporting_findings"]}
        diversity = min(1, len(agents) / 3)
        if len(agents) <= 1 and h["supporting_findings"]:
            flags.append("Rests on a single analysis source — no independent corroboration")

        # entities named in the narrative must exist in the evidence store
        unknown = self._unknown_entities(str(h.get("narrative", "")), corr)
        if unknown:
            flags.append("HALLUCINATION: narrative names entities absent from the evidence: " + ", ".join(unknown[:6]))

        # visibility gaps (trace truncation, missing principal records, …) and anti-forensics
        for g in corr.get("gaps", []):
            if g.get("kind") == "abrupt_end":
                flags.append("Evidence ends abruptly (" + dt12(g["ts"]) + " UTC): later stages may be missing — "
                             "treat absence of evidence carefully")
        if any(f.technique_id.startswith("T1070") for f in primary):
            flags.append("Indicator removal observed — deleted artefacts may hide further activity")
        if not h["supporting_findings"]:
            flags.append("No valid supporting evidence at all")

        # ACH-style inconsistency (Heuer): strong evidence a hypothesis cannot explain
        # counts against it more than consistent evidence counts for it
        weight = lambda f: SEVERITY_RANK[f.severity] * f.confidence  # noqa: E731
        strong = [f for f in unexplained if f.confidence >= 0.8]
        inconsistency = sum(map(weight, strong)) / max(1e-9, sum(map(weight, serious))) if serious else 0
        decisive = [f for f in strong if f.severity == "critical" and f.confidence >= 0.9]
        if decisive:
            flags.insert(0, "CONTRADICTED by high-confidence evidence it cannot explain: "
                         + ", ".join(f"{f.id} {f.title}" for f in decisive[:4]))

        evidence_score = max(0.0, 0.35 * coverage + 0.35 * explain_ratio + 0.2 * diversity + 0.1 * temporal_ok
                             - 0.2 * (len(invalid) / max(1, len(cited))))
        if not h["supporting_findings"]:
            evidence_score = 0.0
        # The score rests on the evidence alone. A generator's self-reported confidence is shown but never
        # counted: otherwise a model could raise its own score just by claiming to be sure.
        stated = float(h.get("confidence", 0.5) or 0.5)
        # Blind spots in the trace limit how certain any reading of it can be: what is not visible could
        # change the picture. Each distinct kind costs 5 points, at most 15.
        gap_kinds = {g.get("kind") for g in corr.get("gaps", [])}
        blind = [k for k, hit in (("trace ends abruptly", "abrupt_end" in gap_kinds),
                                  ("silent periods in the trace", "silence" in gap_kinds),
                                  ("artefacts were deleted", any(f.technique_id.startswith("T1070") for f in primary)))
                 if hit]
        visibility = 1 - min(0.15, 0.05 * len(blind))
        final = round(evidence_score * (1 - inconsistency) * visibility, 2)
        if invalid or unknown:  # fabricated evidence is a credibility hit, not a rounding error
            final = round(max(0.0, final - min(0.3, 0.1 * (len(invalid) + len(unknown)))), 2)
        if decisive or conflicting:  # its own cited evidence contradicts what it claims happened
            final = min(final, 0.3)
        if stated - final >= 0.25:
            flags.append(f"Overstates its confidence: claims {stated:.0%}, the evidence supports {final:.0%}")
        verdict = ("Contradicted" if decisive or conflicting else "Supported" if final >= 0.65
                   else "Plausible" if final >= 0.4 else "Weak")
        h.update({
            "stated_confidence": stated, "evidence_score": round(evidence_score, 2),
            "final_confidence": final, "verdict": verdict, "flags": flags,
            "metrics": {"stage_coverage": round(coverage, 2), "explains_serious": round(explain_ratio, 2),
                        "independent_agents": len(agents), "temporal_consistency": round(temporal_ok, 2),
                        "scope": scope, "scope_conflicts": len(conflicting),
                        "inconsistency": round(inconsistency, 2), "visibility": round(visibility, 2),
                        "blind_spots": blind,
                        "invalid_citations": len(invalid), "unknown_entities": len(unknown)},
        })
        return h

    def run(self, hyps: list[dict], corr: dict) -> list[dict]:
        hyps = [self.verify(h, corr) for h in hyps]
        hyps.sort(key=lambda h: h["final_confidence"], reverse=True)
        self.notes.append("Verified " + "; ".join(f"{h['title'][:40]} → {h['verdict']} ({h['final_confidence']})"
                                                  for h in hyps))
        if self.llm:
            try:
                payload = [{"title": h["title"], "narrative": h.get("narrative", ""), "verdict": h["verdict"],
                            "final_confidence": h["final_confidence"], "automatic_flags": h["flags"],
                            "metrics": h["metrics"]} for h in hyps]
                out = self.llm.chat_json(CRITIC_SYSTEM, json.dumps(payload), agent=self.name)
                crit = out.get("critiques", [])
                by_title = {str(c.get("title", "")).strip().lower(): c for c in crit if isinstance(c, dict)}
                for i, h in enumerate(hyps):
                    c = by_title.get(h["title"].strip().lower()) or (crit[i] if i < len(crit) and isinstance(crit[i], dict) else None)
                    if c:
                        h["critique"] = c.get("critique", "")
                        h["next_evidence"] = CriticAgent._as_list(c.get("next_evidence"))
                self.notes.append("LLM critique attached")
            except Exception as e:  # noqa: BLE001
                self.notes.append(f"LLM critique failed ({e.__class__.__name__}) — automatic flags only")
        for h in hyps:
            h.setdefault("critique", self.template_critique(h))
            h.setdefault("next_evidence", [])
        return hyps

    @staticmethod
    def template_critique(h: dict) -> str:
        m = h["metrics"]
        return (f"{h['verdict']}: covers {int(m['stage_coverage']*100)}% of the stages it claims, explains "
                f"{int(m['explains_serious']*100)}% of high/critical findings, corroborated by "
                f"{m['independent_agents']} independent agent(s)."
                + (" Contains invalid citations." if m["invalid_citations"] else "")
                + (" Names entities that are not in the evidence." if m.get("unknown_entities") else ""))
