"""System-events agent: memory protection changes, logins, and trace visibility.

Also responsible for spotting where the evidence itself ends abruptly
(host crash / sensor loss) so the critic and the report can treat the
absence of later evidence carefully.
"""
from __future__ import annotations

from collections import Counter

from ..models import ts_of
from .base import Agent
from .context import Context, unusual_exec_location


class SystemEventsAgent(Agent):
    name = "SystemEventsAgent"
    role = "System events: in-memory code loading, logins, and visibility gaps (trace truncation)"

    def __init__(self, config=None, ctx: Context | None = None):
        super().__init__(config)
        self.ctx = ctx
        self.gaps: list[dict] = []

    def run(self, store):
        ctx = self.ctx or Context(store)
        out = []
        out += self._memory(ctx, store)
        self.gaps = self._visibility(store)
        for g in self.gaps:
            self.note("Visibility gap: " + g["text"])
        return out

    def _memory(self, ctx: Context, store, min_changes: int = 5):
        """A process running an image from an unusual location that repeatedly changes memory protection
        after receiving data from an external peer — consistent with loading code into memory."""
        image_of = {}
        for e in ctx.execs:
            image_of[e["subject"]] = e["obj_path"]
        per = Counter(r["subject"] for r in store.events("type='EVENT_MPROTECT'", cols="subject"))
        out = []
        for subj, n in per.items():
            img = image_of.get(subj)
            where = unusual_exec_location(img)
            if n < min_changes or not where:
                continue
            recv = store.q("SELECT e.obj, e.first_ts, e.count, e.sample_uuid FROM edges e WHERE e.subject=? AND "
                           "e.type IN ('EVENT_RECVFROM','EVENT_RECVMSG','EVENT_READ')", (subj,))
            ext = [r for r in recv if ctx.flows.get(r["obj"], {}).get("locality") == "external"]
            if not ext:
                continue
            mp = store.events("type='EVENT_MPROTECT' AND subject=?", (subj,), cols="uuid, ts")
            peers = sorted({ctx.flows[r["obj"]]["raddr"] for r in ext})
            ents = {f"proc:{subj}": ctx.label(subj), f"file:{img}": img}
            ents.update({f"ip:{p}": p for p in peers})
            out.append(self.finding(
                title=f"In-memory code loading by {ctx.label(subj).split(' ')[0]}", technique_id="T1620",
                severity="medium", confidence=0.55, ts=[m["ts"] for m in mp] + [r["first_ts"] for r in ext],
                entities=ents, evidence=[m["uuid"] for m in mp[:5]] + [r["sample_uuid"] for r in ext[:3]],
                rule="memory_after_remote_data",
                description=f"{ctx.label(subj)} runs an image from a {where} ({img}), received "
                            f"{sum(r['count'] for r in ext)} message(s) from {', '.join(peers)} and changed memory "
                            f"protection {n} times — the pattern of modules being loaded into memory rather than from disk.",
                metrics={"mprotect": n, "recv_messages": sum(r["count"] for r in ext)}))
        return out

    def _visibility(self, store) -> list[dict]:
        """Does the trace end abruptly (crash/sensor loss) rather than at a quiet point?"""
        m = store.meta()
        hist = {int(k): v for k, v in (m.get("minute_hist") or {}).items()}
        if len(hist) < 30:
            return []
        mins = sorted(hist)
        rates = [hist[k] for k in mins]
        typical = sorted(rates)[len(rates) // 2]
        tail = rates[-5:-1] or rates[-1:]
        gaps = []
        last = ts_of(m.get("last_ts"))
        shutdown = store.one("SELECT 1 FROM events WHERE type='EVENT_EXECUTE' AND ts > ? AND "
                             "(obj_path LIKE '%shutdown' OR obj_path LIKE '%reboot' OR obj_path LIKE '%halt')",
                             (m.get("last_ts", 0) - 600 * 10**9,))
        if sum(tail) / len(tail) >= 0.5 * typical and not shutdown:
            gaps.append({"kind": "abrupt_end", "ts": str(last),
                         "text": f"The trace stops abruptly at {last:%Y-%m-%d %H:%M:%S} UTC while activity was at "
                                 f"{sum(tail) / len(tail):.0f} events/min (median {typical}/min) and no shutdown "
                                 "command was seen — consistent with a crash or sensor loss. Anything after this "
                                 "point is invisible."})
        # silent periods inside the trace
        for a, b in zip(mins, mins[1:]):
            if b - a > 10:
                gaps.append({"kind": "silence", "ts": str(ts_of(a * 60 * 10**9)),
                             "text": f"No events for {b - a} minutes after {ts_of(a * 60 * 10**9):%Y-%m-%d %H:%M} UTC."})
        if m.get("n_principals", 0) == 0:
            gaps.append({"kind": "no_principals", "ts": None,
                         "text": "No Principal records in the input: user names are not resolvable; identities are "
                                 "shown as principal UUIDs and privilege is inferred from set*id behaviour."})
        return gaps
