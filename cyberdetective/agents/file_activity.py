"""File agent: what was written, made executable, read, hidden or deleted.

Rules look at *behaviour around files* — a file created inside the trace by a
network-active process, then marked executable, then run; payloads placed in
log/data directories; deletion of a file the trace saw dropped. No file names
from any particular attack appear here.
"""
from __future__ import annotations

from collections import defaultdict

from .base import Agent
from .context import DATA_DIRS, NOISY_PATHS, WRITABLE_DIRS, Context, basename, unusual_exec_location

# On FreeBSD every root getpw*() call reads /etc/spwd.db, so it is not a signal; the plaintext sources are.
SENSITIVE = ("/etc/master.passwd", "/etc/shadow", "/etc/gshadow", "/etc/sudoers")
PERM_CALLS = {"aue_chmod", "aue_fchmod", "aue_fchmodat", "aue_lchmod"}
SSH_KEYS = ("/.ssh/id_", "/etc/ssh/ssh_host_")
PERSIST = {"/etc/rc": "T1037.004", "/usr/local/etc/rc.d/": "T1037.004", "/etc/crontab": "T1053.003",
           "/var/cron/tabs/": "T1053.003", "/etc/cron.d/": "T1053.003", "/etc/periodic/": "T1053.003",
           "/authorized_keys": "T1098.004"}
# daemons whose job is to touch these files (generic OS knowledge)
AUTH_DAEMONS = {"sshd", "login", "su", "sudo", "passwd", "pwd_mkdb", "chpass", "cron", "adduser", "pw",
                "vipw", "getty", "nscd", "pam", "imapd", "ipop3d", "dovecot", "auth", "screen", "lsof",
                "sendmail", "smtpd", "local", "virtual"}


class FileActivityAgent(Agent):
    name = "FileActivityAgent"
    role = "File activity: dropped executables, payloads in log/data dirs, sensitive reads, persistence, deletion"

    def __init__(self, config=None, ctx: Context | None = None):
        super().__init__(config)
        self.ctx = ctx

    def run(self, store):
        ctx = self.ctx or Context(store)
        out = []
        out += self._dropped_executables(ctx, store)
        out += self._sensitive_reads(ctx, store)
        out += self._persistence(ctx)
        self.note(f"{len(ctx.writes)} written file objects; {len(ctx.execs)} executions inspected")
        return out

    def _dropped_executables(self, ctx: Context, store):
        """write (+chmod) of a file in an unusual directory; deletion of it later."""
        chmods = defaultdict(list)
        for e in store.events("type='EVENT_MODIFY_FILE_ATTRIBUTES'"):
            if e["call"] in PERM_CALLS:          # permission changes only, not chown/utimes
                chmods[e["obj"]].append(dict(e))
        unlinks = defaultdict(list)
        for e in store.events("type IN ('EVENT_UNLINK','EVENT_RENAME')"):
            unlinks[e["obj"]].append(dict(e))
        executed = defaultdict(list)
        for e in ctx.execs:
            executed[e["obj"]].append(e)

        # how many distinct files does each image routinely chmod in this trace? (newsyslog, installers…)
        chmod_per_name = defaultdict(set)
        for f, evs in chmods.items():
            for e in evs:
                chmod_per_name[e["exec"]].add(f)

        out = []
        for fobj, wr in ctx.writes.items():
            path = ctx.path(fobj) or (wr[0]["sample_path"] if wr else None)
            if not path or path.startswith(NOISY_PATHS) or path.startswith("/dev/"):
                continue
            where = ("world-writable directory" if path.startswith(WRITABLE_DIRS)
                     else "log/data directory" if path.startswith(DATA_DIRS) else None)
            cm = chmods.get(fobj, [])
            ex = executed.get(fobj, [])
            if not where or not (cm or ex):
                continue
            writer = min(wr, key=lambda w: w["first_ts"])
            wname = store.name_at(writer["subject"], writer["first_ts"])
            net = ctx.net_subjects.get(writer["subject"], set())
            ext = "external" in net
            # Who wrote it matters more than where: a payload comes from a network-facing server, from a process
            # that is itself running a dropped image, or it gets executed. Log rotation and package databases don't.
            writer_img = ctx.image_path(writer["subject"])
            writer_dropped = bool(unusual_exec_location(writer_img))
            writer_server = ctx.is_server_name(wname) and ext
            if not (ex or writer_server or writer_dropped):
                continue
            ents = {f"file:{path}": path, f"proc:{writer['subject']}": ctx.label(writer["subject"])}
            ev = [writer["sample_uuid"]] + [c["uuid"] for c in cm[:3]] + [x["uuid"] for x in ex[:3]]
            ts = [writer["first_ts"]] + [c["ts"] for c in cm] + [x["ts"] for x in ex]
            steps = ["written"] + (["permissions changed"] if cm else []) + (["executed"] if ex else [])
            if ext or writer_dropped:
                tid, sev, conf = "T1105", "high", 0.85 if ex else 0.75
                why = (f"The writer {ctx.label(writer['subject'])} "
                       + ("is a network-facing service with external connections" if writer_server else
                          f"is itself running an image from an unusual location ({writer_img})" if writer_dropped else
                          "has external network connections")
                       + ", so the content most likely arrived over the network")
            elif where == "log/data directory":
                tid, sev, conf = "T1036.005", "high", 0.7
                why = "Executable content does not belong in a log/data directory; this hides a payload among logs"
            else:
                tid, sev, conf = "T1222.002", "medium", 0.5
                why = "A file in a world-writable location was made executable"
            out.append(self.finding(
                title=f"File {' → '.join(steps)} in {where}: {path}",
                technique_id=tid, severity=sev, confidence=conf, ts=ts, entities=ents, evidence=ev,
                rule="dropped_executable",
                description=(f"{path} was written by '{wname}' ({writer['count']} write event(s), "
                             f"{writer['bytes'] or 0} bytes)" + (f", had its attributes changed {len(cm)}x" if cm else "")
                             + (f" and was executed {len(ex)}x" if ex else "") + f". {why}."),
                metrics={"writes": writer["count"], "bytes": writer["bytes"], "chmods": len(cm),
                         "executions": len(ex), "writer_external_net": ext, "writer_server": writer_server,
                         "writer_dropped_image": writer_dropped, "location": where},
            ))
            if where == "log/data directory" and tid != "T1036.005" and (cm or ex):
                out.append(self.finding(
                    title=f"Payload placed in a log/data directory: {path}", technique_id="T1036.005",
                    severity="high", confidence=0.7, ts=ts, entities=ents, evidence=ev, rule="payload_in_data_dir",
                    description=f"{path} was written and made executable inside a log/data directory, a location "
                                "chosen to blend in with legitimate files.",
                    metrics={"chmods": len(cm)}))
            # deletion of the dropped file
            for d in unlinks.get(fobj, []):
                if d["ts"] >= writer["first_ts"]:
                    out.append(self.finding(
                        title=f"Dropped file deleted: {path}", technique_id="T1070.004", severity="medium",
                        confidence=0.75 if (ex or ext) else 0.5, ts=[d["ts"]],
                        entities={f"file:{path}": path, f"proc:{d['subject']}": ctx.label(d["subject"])},
                        evidence=[d["uuid"], writer["sample_uuid"]], rule="dropped_file_deleted",
                        description=f"{ctx.label(d['subject'])} removed {path} "
                                    f"{(d['ts'] - writer['first_ts']) / 1e9:.0f}s after it was written"
                                    + (" and run" if ex else "") + " — removing the on-disk trace of a payload.",
                        metrics={"seconds_after_write": round((d["ts"] - writer["first_ts"]) / 1e9)}))
                    break
        return out

    def _sensitive_reads(self, ctx: Context, store, routine_procs: int = 3):
        """Credential stores read by an image that does not routinely read them in this trace."""
        rows = store.q("SELECT e.subject, e.obj, e.first_ts, e.count, e.sample_uuid, p.path FROM edges e "
                       "JOIN paths p ON p.uuid=e.obj WHERE e.type IN ('EVENT_READ','EVENT_OPEN') AND p.path IN (%s)"
                       % ",".join("?" * len(SENSITIVE)), SENSITIVE)
        rows += [r for r in store.q("SELECT e.subject, e.obj, e.first_ts, e.count, e.sample_uuid, p.path FROM edges e "
                                    "JOIN paths p ON p.uuid=e.obj WHERE e.type IN ('EVENT_READ','EVENT_OPEN') "
                                    "AND (p.path LIKE '%/.ssh/id_%' OR p.path LIKE '/etc/ssh/ssh_host_%key')")]
        by_image = defaultdict(list)
        for r in rows:
            by_image[(store.name_at(r["subject"], r["first_ts"]), r["path"])].append(r)
        out = []
        for (name, path), rs in by_image.items():
            procs = {r["subject"] for r in rs}
            if name in AUTH_DAEMONS or len(procs) >= routine_procs:
                continue  # reading it is this image's normal job here
            tid = "T1552.004" if any(k in path for k in SSH_KEYS) else "T1003.008"
            ents = {f"file:{path}": path, **{f"proc:{s}": ctx.label(s) for s in procs}}
            out.append(self.finding(
                title=f"Credential store {path} read by '{name}'", technique_id=tid, severity="high",
                confidence=0.6, ts=[r["first_ts"] for r in rs], entities=ents,
                evidence=[r["sample_uuid"] for r in rs][:10], rule="sensitive_read",
                description=f"'{name}' read {path} in {len(procs)} process(es). It is not an authentication daemon and "
                            f"does not read this file routinely elsewhere in the trace.",
                metrics={"processes": len(procs)}))
        return out

    def _persistence(self, ctx: Context):
        out = []
        for fobj, wr in ctx.writes.items():
            path = ctx.path(fobj) or (wr[0]["sample_path"] if wr else "") or ""
            tid = next((t for k, t in PERSIST.items() if (k in path if k.startswith("/authorized") else path.startswith(k))), None)
            if not tid:
                continue
            w = min(wr, key=lambda x: x["first_ts"])
            name = ctx.s.name_at(w["subject"], w["first_ts"])
            if name in {"cron", "crontab", "newsyslog", "pkg", "install", "vi", "vim", "ee", "nano", "pw", "freebsd-update"}:
                continue
            out.append(self.finding(
                title=f"Persistence location modified: {path}", technique_id=tid, severity="high", confidence=0.6,
                ts=[w["first_ts"]], entities={f"file:{path}": path, f"proc:{w['subject']}": ctx.label(w["subject"])},
                evidence=[w["sample_uuid"]], rule="persistence_write",
                description=f"'{name}' wrote to {path}, which is executed automatically at boot, on schedule or on login.",
                metrics={"writer": name, "basename": basename(path)}))
        return out
