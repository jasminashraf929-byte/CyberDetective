"""Shared, lazily computed views over the provenance store used by several agents.

Everything here is *learned from the trace*: which processes act as servers,
which peers are rare, which files were written in-trace, the host's own
addresses. Nothing names a specific attack.
"""
from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict
from functools import cached_property

from ..cdm.store import ProvenanceStore

# Directory *shapes* where executables do not normally live (generic Unix hygiene)
WRITABLE_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/var/run/", "/run/")
DATA_DIRS = ("/var/log/", "/var/mail/", "/var/spool/", "/var/db/", "/var/cache/")
NOISY_PATHS = ("/dev/null", "/dev/tty", "/dev/pts", "/dev/random", "/dev/urandom", "/etc/localtime",
               "/var/run/ld-elf.so.hints", "/etc/libmap.conf", "/libexec/ld-elf.so")
LIB_HINTS = ("/lib/", "/usr/lib/", "/usr/local/lib/", ".so", "/libexec/ld-elf")


def is_ip(a: str | None) -> bool:
    try:
        ipaddress.ip_address(a)
        return True
    except (ValueError, TypeError):
        return False


def basename(path: str | None) -> str:
    return (path or "").rstrip("/").rsplit("/", 1)[-1]


def unusual_exec_location(path: str | None) -> str | None:
    """Return a reason if an executable path sits somewhere binaries shouldn't."""
    if not path:
        return None
    if path.startswith(WRITABLE_DIRS):
        return "world-writable directory"
    if path.startswith(DATA_DIRS):
        return "log/data directory"
    if any(part.startswith(".") and part not in (".", "..") for part in path.split("/")[1:]):
        return "hidden path component"
    return None


class Context:
    def __init__(self, store: ProvenanceStore):
        self.s = store

    # ---------- host & network ----------
    @cached_property
    def host_ips(self) -> set[str]:
        return set(self.s.host_ips())

    @cached_property
    def host_nets(self) -> list:
        nets = []
        for ip in self.host_ips:
            try:
                nets.append(ipaddress.ip_network(f"{ip}/24", strict=False))
            except ValueError:
                pass
        return nets

    def locality(self, ip: str | None) -> str:
        """self | local-net (same /24 as a host address, or private) | external | non-ip."""
        if not is_ip(ip):
            return "non-ip"
        if ip in self.host_ips:
            return "self"
        a = ipaddress.ip_address(ip)
        if a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified:
            return "self"
        if a.is_private or any(a in n for n in self.host_nets):
            return "local-net"
        return "external"

    @cached_property
    def flows(self) -> dict[str, dict]:
        """netflow uuid -> {raddr, rport, laddr, lport, locality}"""
        out = {}
        for r in self.s.q("SELECT * FROM netflows"):
            out[r["uuid"]] = {"raddr": r["raddr"], "rport": r["rport"], "laddr": r["laddr"],
                              "lport": r["lport"], "locality": self.locality(r["raddr"])}
        return out

    @cached_property
    def net_events(self) -> list[dict]:
        """Every CONNECT / ACCEPT with its resolved peer. ACCEPT's peer is predicateObject2."""
        out = []
        for e in self.s.events("type IN ('EVENT_CONNECT','EVENT_ACCEPT')"):
            fid = e["obj2"] if e["type"] == "EVENT_ACCEPT" and e["obj2"] in self.flows else e["obj"]
            f = self.flows.get(fid)
            if not f:
                continue  # unix-domain socket or unresolved
            out.append({"uuid": e["uuid"], "ts": e["ts"], "type": e["type"], "subject": e["subject"],
                        "exec": e["exec"], "flow": fid, **f})
        return out

    @cached_property
    def peer_stats(self) -> dict[str, dict]:
        """remote IP -> how many distinct processes/names used it, connections, first/last seen."""
        st: dict[str, dict] = {}
        for e in self.net_events:
            p = st.setdefault(e["raddr"], {"procs": set(), "names": set(), "n": 0, "first": e["ts"],
                                           "last": e["ts"], "ports": set(), "dirs": set()})
            p["procs"].add(e["subject"])
            p["names"].add(e["exec"])
            p["n"] += 1
            p["first"] = min(p["first"], e["ts"])
            p["last"] = max(p["last"], e["ts"])
            p["ports"].add(e["rport"])
            p["dirs"].add("in" if e["type"] == "EVENT_ACCEPT" else "out")
        return st

    @cached_property
    def role_by_name(self) -> dict[str, Counter]:
        """process image name -> Counter(accept_ext, accept_local, connect_ext, connect_local)."""
        roles: dict[str, Counter] = defaultdict(Counter)
        for e in self.net_events:
            d = "accept" if e["type"] == "EVENT_ACCEPT" else "connect"
            roles[e["exec"]][f"{d}_{'ext' if e['locality'] == 'external' else 'local'}"] += 1
        return roles

    def is_server_name(self, name: str) -> bool:
        r = self.role_by_name.get(name, Counter())
        return r["accept_ext"] + r["accept_local"] > 0

    # ---------- processes ----------
    @cached_property
    def proc(self) -> dict[str, dict]:
        return {r["uuid"]: dict(r) for r in self.s.q("SELECT * FROM proc")}

    @cached_property
    def children(self) -> dict[str, list[str]]:
        ch = defaultdict(list)
        for u, p in self.proc.items():
            if p["parent"]:
                ch[p["parent"]].append(u)
        return ch

    def ancestors(self, uuid: str, limit: int = 12) -> list[str]:
        out, cur = [], self.proc.get(uuid, {}).get("parent")
        while cur and cur not in out and len(out) < limit:
            out.append(cur)
            cur = self.proc.get(cur, {}).get("parent")
        return out

    def descendants(self, uuid: str, limit: int = 500) -> list[str]:
        out, stack = [], list(self.children.get(uuid, []))
        while stack and len(out) < limit:
            c = stack.pop()
            if c in out:
                continue
            out.append(c)
            stack += self.children.get(c, [])
        return out

    def label(self, uuid: str) -> str:
        return self.s.proc_label(uuid)

    @cached_property
    def net_subjects(self) -> dict[str, set]:
        """process uuid -> set of localities it talked to (connect/accept)."""
        d = defaultdict(set)
        for e in self.net_events:
            d[e["subject"]].add(e["locality"])
        return d

    # ---------- files ----------
    @cached_property
    def writes(self) -> dict[str, list[dict]]:
        """file uuid -> write edges (writer, first_ts, count, path, sample)."""
        d = defaultdict(list)
        for r in self.s.q("SELECT subject, obj, first_ts, last_ts, count, bytes, sample_uuid, sample_path "
                          "FROM edges WHERE type='EVENT_WRITE'"):
            d[r["obj"]].append(dict(r))
        return d

    @cached_property
    def execs(self) -> list[dict]:
        return [dict(r) for r in self.s.events("type='EVENT_EXECUTE'")]

    @cached_property
    def exec_count_by_cmd(self) -> Counter:
        return Counter((e["cmdline"] or e["obj_path"] or "") for e in self.execs)

    @cached_property
    def exec_count_by_path(self) -> Counter:
        return Counter(e["obj_path"] for e in self.execs)

    @cached_property
    def image_of(self) -> dict[str, str]:
        """process uuid -> path of the last image it executed (in-trace)."""
        d = {}
        for e in self.execs:
            d[e["subject"]] = e["obj_path"]
        return d

    def image_path(self, uuid: str) -> str | None:
        return self.image_of.get(uuid)

    def path(self, uuid: str | None) -> str | None:
        return self.s.path_of(uuid)
