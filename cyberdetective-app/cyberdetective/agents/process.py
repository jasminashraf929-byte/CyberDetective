"""Process agent: executions, process lineage, privilege context, discovery.

Every rule is relative to what is normal *in this trace*: a daemon's usual
children, how often a command line repeats, how often an image reads a file.
"""
from __future__ import annotations

from collections import Counter, defaultdict

from .base import Agent
from .context import Context, basename, unusual_exec_location

SHELLS = {"sh", "bash", "csh", "tcsh", "zsh", "ksh", "dash", "mksh"}
DISCOVERY = {  # generic Unix reconnaissance commands → ATT&CK
    "ps": "T1057", "top": "T1057", "procstat": "T1057",
    "uname": "T1082", "hostname": "T1082", "sysctl": "T1082", "dmesg": "T1082",
    "ifconfig": "T1016", "route": "T1016", "arp": "T1016", "ip": "T1016",
    "netstat": "T1049", "sockstat": "T1049", "lsof": "T1049", "ss": "T1049",
    "id": "T1033", "whoami": "T1033", "who": "T1033", "w": "T1033", "last": "T1033", "users": "T1033",
    "nmap": "T1046", "nc": "T1046",
}
ACCOUNT_DBS = ("/etc/passwd", "/etc/group", "/etc/pwd.db")


class ProcessAgent(Agent):
    name = "ProcessAgent"
    role = "Process activity: dropped-binary execution, unusual lineage, server-spawned shells, discovery"

    def __init__(self, config=None, ctx: Context | None = None):
        super().__init__(config)
        self.ctx = ctx

    def run(self, store):
        ctx = self.ctx or Context(store)
        out = []
        out += self._exec_dropped(ctx, store)
        out += self._server_shell(ctx)
        out += self._discovery_commands(ctx)
        out += self._account_enumeration(ctx, store)
        out += self._cross_process(ctx, store)
        self.note(f"{len(ctx.proc)} processes, {len(ctx.execs)} executions; privileged principal "
                  f"inferred as {self.privileged_principal(store) or 'unknown'} (issuer of successful setuid/setgid)")
        return out

    @staticmethod
    def privileged_principal(store) -> str | None:
        """Only uid 0 can switch to arbitrary uids: the principal issuing most successful set*id calls."""
        r = store.one("SELECT p.principal, count(*) c FROM events e JOIN proc p ON p.uuid=e.subject "
                      "WHERE e.call IN ('aue_setuid','aue_setgid','aue_setresuid') AND e.rv='0' "
                      "AND p.principal IS NOT NULL GROUP BY p.principal ORDER BY c DESC LIMIT 1")
        return r["principal"] if r else None

    def _exec_dropped(self, ctx: Context, store):
        """Execution of a file that another process wrote inside the trace."""
        priv = self.privileged_principal(store)
        # what images do each parent image's children normally run?
        child_images = defaultdict(Counter)
        for e in ctx.execs:
            par = ctx.proc.get(e["subject"], {}).get("parent")
            if par:
                child_images[store.name_at(par)][e["obj_path"]] += 1
        out = []
        for e in ctx.execs:
            wr = ctx.writes.get(e["obj"])
            path = e["obj_path"] or ctx.path(e["obj"])
            if not wr:
                continue
            prior = [w for w in wr if w["first_ts"] <= e["ts"] and w["subject"] != e["subject"]]
            if not prior:
                continue
            w = min(prior, key=lambda x: x["first_ts"])
            wname = store.name_at(w["subject"], w["first_ts"])
            if wname in {"cc", "ld", "c++", "clang", "gcc", "install", "cp", "pkg", "tar", "make", "ar"}:
                continue  # built or installed locally
            where = unusual_exec_location(path)
            writer_net = "external" in ctx.net_subjects.get(w["subject"], set())
            if not (where or writer_net):
                continue  # rebuilt/upgraded in place by a local process: not evidence of ingress
            subj = e["subject"]
            p = ctx.proc.get(subj, {})
            parent = p.get("parent")
            pname = store.name_at(parent) if parent else None
            ents = {f"proc:{subj}": ctx.label(subj), f"file:{path}": path, f"proc:{w['subject']}": ctx.label(w["subject"])}
            sev = "critical" if (writer_net and where) else "high" if (writer_net or where) else "medium"
            out.append(self.finding(
                title=f"Execution of a file dropped in-trace: {path}",
                technique_id="T1106", severity=sev, confidence=0.85 if writer_net else 0.65,
                ts=[w["first_ts"], e["ts"]], entities=ents, evidence=[e["uuid"], w["sample_uuid"]],
                rule="exec_dropped_file",
                description=(f"{ctx.label(subj)} executed {path}" + (f" (command line: {e['cmdline']})" if e["cmdline"] else "")
                             + f". The file was written {(e['ts'] - w['first_ts']) / 1e9:.0f}s earlier by '{wname}'"
                             + (" — a process with external network connections" if writer_net else "")
                             + (f", in a {where}" if where else "") + "."),
                metrics={"writer": wname, "location": where, "writer_external_net": writer_net,
                         "cmdline": e["cmdline"], "seconds_after_write": round((e["ts"] - w["first_ts"]) / 1e9)},
            ))
            # privilege context: payload runs under a privileged daemon instead of under its dropper
            if parent and parent != w["subject"] and p.get("principal") and p.get("principal") == priv:
                usual = child_images.get(pname, Counter())
                if usual and usual[path] <= 1 and sum(usual.values()) > 5:
                    top = ", ".join(basename(x) for x, _ in usual.most_common(4) if x and x != path)
                    out.append(self.finding(
                        title=f"Dropped payload started under privileged service '{pname}'",
                        technique_id="T1068", severity="high", confidence=0.6, ts=[e["ts"]],
                        entities={**ents, f"proc:{parent}": ctx.label(parent)}, evidence=[e["uuid"]],
                        rule="payload_under_privileged_parent",
                        description=(f"{path} was written by '{wname}' but ran as a child of '{pname}', which holds the "
                                     f"privileged principal (the one that issues successful setuid calls). '{pname}' "
                                     f"normally launches {top or 'other images'}; this image is new for it. The payload "
                                     "therefore runs with elevated rights it did not inherit from its dropper."),
                        metrics={"parent_usual_children": sum(usual.values()), "principal": priv}))
        return out

    def _server_shell(self, ctx: Context):
        """A shell launched in the lineage of a network-facing service that does not normally spawn shells."""
        shell_children = Counter()
        cands = []
        for e in ctx.execs:
            if basename(e["obj_path"]) not in SHELLS:
                continue
            for anc in ctx.ancestors(e["subject"], 4):
                an = ctx.s.name_at(anc)
                if ctx.is_server_name(an):
                    shell_children[an] += 1
                    cands.append((e, anc, an))
                    break
        out = []
        for e, anc, an in cands:
            if shell_children[an] > 3:   # sshd/inetd/screen: spawning shells is their job
                continue
            out.append(self.finding(
                title=f"Shell spawned under network service '{an}'", technique_id="T1059.004", severity="high",
                confidence=0.75, ts=[e["ts"]], entities={f"proc:{e['subject']}": ctx.label(e["subject"]),
                                                         f"proc:{anc}": ctx.label(anc)},
                evidence=[e["uuid"]], rule="server_spawned_shell",
                description=f"{e['obj_path']} ({e['cmdline'] or ''}) ran under '{an}', a process that accepts network "
                            f"connections and spawned a shell only {shell_children[an]} time(s) in the trace.",
                metrics={"shells_under_image": shell_children[an]}))
        return out

    def _discovery_commands(self, ctx: Context, max_repeat: int = 2):
        """Reconnaissance commands — only the rare ones; periodic monitoring loops are baseline."""
        out = []
        by_subj = defaultdict(list)
        for e in ctx.execs:
            tool = basename(e["obj_path"])
            if tool in DISCOVERY and ctx.exec_count_by_cmd[e["cmdline"] or e["obj_path"] or ""] <= max_repeat:
                by_subj[ctx.proc.get(e["subject"], {}).get("parent") or e["subject"]].append((e, tool))
        for parent, items in by_subj.items():
            tids = Counter(DISCOVERY[t] for _, t in items)
            cmds = sorted({(e["cmdline"] or e["obj_path"]) for e, _ in items})
            ents = {f"proc:{e['subject']}": ctx.label(e["subject"]) for e, _ in items}
            if parent in ctx.proc:
                ents[f"proc:{parent}"] = ctx.label(parent)
            out.append(self.finding(
                title=f"Discovery commands: {', '.join(c[:40] for c in cmds[:4])}",
                technique_id=tids.most_common(1)[0][0], severity="low" if len(items) < 3 else "medium",
                confidence=0.4 if len(items) < 3 else 0.55, ts=[e["ts"] for e, _ in items], entities=ents,
                evidence=[e["uuid"] for e, _ in items], rule="discovery_commands",
                description=f"{len(items)} reconnaissance command(s) that are not part of any recurring loop "
                            f"in this trace (each command line seen ≤{max_repeat}x): {'; '.join(cmds[:6])}.",
                metrics={"commands": cmds}))
        return out

    def _account_enumeration(self, ctx: Context, store):
        """A process reading the account database far more often than any normal process does."""
        rows = store.q("SELECT e.subject, e.count, e.first_ts, e.last_ts, e.sample_uuid, p.path FROM edges e "
                       "JOIN paths p ON p.uuid=e.obj WHERE e.type='EVENT_READ' AND p.path IN (%s)"
                       % ",".join("?" * len(ACCOUNT_DBS)), ACCOUNT_DBS)
        if len(rows) < 20:
            return []
        counts = sorted(r["count"] for r in rows)
        p99 = counts[int(0.99 * (len(counts) - 1))]
        out = []
        for r in rows:
            if r["count"] >= max(20, p99) and r["count"] > 5 * counts[len(counts) // 2]:
                name = store.name_at(r["subject"], r["first_ts"])
                out.append(self.finding(
                    title=f"Account database enumerated by '{name}' ({r['count']} reads)", technique_id="T1087.001",
                    severity="medium", confidence=0.6, ts=[r["first_ts"], r["last_ts"]],
                    entities={f"proc:{r['subject']}": ctx.label(r["subject"]), f"file:{r['path']}": r["path"]},
                    evidence=[r["sample_uuid"]], rule="account_enumeration",
                    description=f"{ctx.label(r['subject'])} read {r['path']} {r['count']} times; the median process "
                                f"reads it {counts[len(counts) // 2]}x (99th percentile {p99}). Bulk uid→name lookups "
                                "are what process and user listing tools do.",
                    metrics={"reads": r["count"], "median": counts[len(counts) // 2], "p99": p99}))
        return out

    def _cross_process(self, ctx: Context, store):
        """Debug/modify operations aimed at *another* process (ptrace-style injection attempts)."""
        rows = store.events("type IN ('EVENT_MODIFY_PROCESS') AND obj IS NOT NULL AND obj != subject")
        out = []
        for e in rows:
            if e["obj"] not in ctx.proc:
                continue
            out.append(self.finding(
                title=f"'{e['exec']}' modified another process", technique_id="T1055", severity="high",
                confidence=0.6, ts=[e["ts"]], entities={f"proc:{e['subject']}": ctx.label(e["subject"]),
                                                        f"proc:{e['obj']}": ctx.label(e["obj"])},
                evidence=[e["uuid"]], rule="cross_process_modify",
                description=f"{e['call']} from {ctx.label(e['subject'])} targeting {ctx.label(e['obj'])}."))
        return out
