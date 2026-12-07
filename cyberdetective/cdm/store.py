"""On-disk provenance store (SQLite, stdlib only).

The parser writes one reduced copy of the trace here; every agent reads from it.
A store is keyed by the input files' fingerprint + time window, so re-running an
investigation on the same 3–4 GB file opens instantly instead of re-parsing.
"""
from __future__ import annotations

import json
import sqlite3
from collections import defaultdict
from pathlib import Path

from .source import fetch_lines

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS sources(idx INTEGER PRIMARY KEY, path TEXT, fmt TEXT, size INTEGER);
CREATE TABLE IF NOT EXISTS subjects(uuid TEXT PRIMARY KEY, cid INTEGER, parent TEXT, principal TEXT,
    start_ts INTEGER, stype TEXT, cmdline TEXT);
CREATE TABLE IF NOT EXISTS proc(uuid TEXT PRIMARY KEY, pid INTEGER, ppid INTEGER, parent TEXT,
    principal TEXT, first_ts INTEGER, last_ts INTEGER, n_events INTEGER, name TEXT, names TEXT);
CREATE TABLE IF NOT EXISTS names(subject TEXT, name TEXT, first_ts INTEGER, last_ts INTEGER, count INTEGER,
    PRIMARY KEY(subject, name));
CREATE TABLE IF NOT EXISTS files(uuid TEXT PRIMARY KEY, ftype TEXT);
CREATE TABLE IF NOT EXISTS netflows(uuid TEXT PRIMARY KEY, laddr TEXT, lport INTEGER, raddr TEXT, rport INTEGER);
CREATE TABLE IF NOT EXISTS objects(uuid TEXT PRIMARY KEY, kind TEXT);
CREATE TABLE IF NOT EXISTS principals(uuid TEXT PRIMARY KEY, uid TEXT, username TEXT, ptype TEXT);
CREATE TABLE IF NOT EXISTS hosts(uuid TEXT PRIMARY KEY, name TEXT, os TEXT, ips TEXT);
CREATE TABLE IF NOT EXISTS paths(uuid TEXT, path TEXT, first_ts INTEGER, PRIMARY KEY(uuid, path));
CREATE TABLE IF NOT EXISTS events(uuid TEXT PRIMARY KEY, ts INTEGER, type TEXT, call TEXT, subject TEXT,
    obj TEXT, obj_path TEXT, obj2 TEXT, obj2_path TEXT, exec TEXT, ppid INTEGER, cmdline TEXT,
    rv TEXT, size INTEGER, props TEXT, src INTEGER, member TEXT, off INTEGER, raw TEXT);
CREATE TABLE IF NOT EXISTS edges(subject TEXT, obj TEXT, type TEXT, first_ts INTEGER, last_ts INTEGER,
    count INTEGER, bytes INTEGER, sample_uuid TEXT, sample_path TEXT, src INTEGER, member TEXT, off INTEGER,
    PRIMARY KEY(subject, obj, type));
"""

INDEXES = """
CREATE INDEX IF NOT EXISTS ev_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ev_subj ON events(subject);
CREATE INDEX IF NOT EXISTS ev_obj ON events(obj, type);
CREATE INDEX IF NOT EXISTS ev_obj2 ON events(obj2);
CREATE INDEX IF NOT EXISTS ev_type ON events(type);
CREATE INDEX IF NOT EXISTS ed_obj ON edges(obj, type);
CREATE INDEX IF NOT EXISTS ed_type ON edges(type);
CREATE INDEX IF NOT EXISTS ed_sample ON edges(sample_uuid);
CREATE INDEX IF NOT EXISTS pa_path ON paths(path);
CREATE INDEX IF NOT EXISTS nf_raddr ON netflows(raddr);
"""


class ProvenanceStore:
    def __init__(self, db_path: str | Path):
        self.path = Path(db_path)
        self.db = sqlite3.connect(str(self.path), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self._path_cache: dict[str, str | None] = {}
        self._name_cache: dict[str, list] = {}
        self._meta: dict | None = None

    # ---------- lifecycle ----------
    @classmethod
    def create(cls, db_path: str | Path) -> "ProvenanceStore":
        p = Path(db_path)
        if p.exists():
            p.unlink()
        s = cls(p)
        s.db.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA temp_store=MEMORY;")
        s.db.executescript(SCHEMA)
        return s

    def finalize_indexes(self):
        self.db.executescript(INDEXES)
        self.db.execute("ANALYZE")   # without statistics SQLite picks the low-selectivity `type` index
        self.db.commit()

    def ensure_indexes(self):
        """Bring an older cached store up to the current index set (cheap no-op when current)."""
        have = {r[0] for r in self.db.execute("SELECT name FROM sqlite_master WHERE type='index'")}
        cols = {r[2] for r in self.db.execute("PRAGMA index_info(ed_obj)")} if "ed_obj" in have else set()
        if "type" not in cols:
            self.db.executescript("DROP INDEX IF EXISTS ed_obj; DROP INDEX IF EXISTS ev_obj;")
            self.finalize_indexes()
        elif not self.db.execute("SELECT name FROM sqlite_master WHERE name='sqlite_stat1'").fetchone():
            self.db.execute("ANALYZE")
            self.db.commit()

    def is_complete(self) -> bool:
        try:
            return self.meta().get("complete") is True
        except sqlite3.Error:
            return False

    def close(self):
        self.db.close()

    # ---------- generic ----------
    def q(self, sql: str, params=()) -> list[sqlite3.Row]:
        return self.db.execute(sql, params).fetchall()

    def one(self, sql: str, params=()):
        r = self.db.execute(sql, params).fetchone()
        return r

    def meta(self) -> dict:
        if self._meta is None:
            rows = self.q("SELECT key, value FROM meta")
            self._meta = {r["key"]: json.loads(r["value"]) for r in rows}
        return self._meta

    def set_meta(self, **kv):
        self.db.executemany("INSERT OR REPLACE INTO meta VALUES(?, ?)",
                            [(k, json.dumps(v, default=str)) for k, v in kv.items()])
        self.db.commit()
        self._meta = None

    # ---------- entity accessors ----------
    def path_of(self, uuid: str | None) -> str | None:
        if not uuid:
            return None
        if uuid not in self._path_cache:
            r = self.one("SELECT path FROM paths WHERE uuid=? ORDER BY first_ts LIMIT 1", (uuid,))
            self._path_cache[uuid] = r["path"] if r else None
        return self._path_cache[uuid]

    def uuids_for_path(self, path: str) -> list[str]:
        return [r["uuid"] for r in self.q("SELECT DISTINCT uuid FROM paths WHERE path=?", (path,))]

    def proc(self, uuid: str) -> sqlite3.Row | None:
        return self.one("SELECT * FROM proc WHERE uuid=?", (uuid,))

    def names(self, uuid: str) -> list[tuple[str, int]]:
        if uuid not in self._name_cache:
            self._name_cache[uuid] = [(r["name"], r["first_ts"]) for r in self.q(
                "SELECT name, first_ts FROM names WHERE subject=? ORDER BY first_ts", (uuid,))]
        return self._name_cache[uuid]

    def name_at(self, uuid: str, ts: int | None = None) -> str:
        """Process image name at time ts (CADETS `exec` is the name at syscall entry)."""
        ns = self.names(uuid)
        if not ns:
            return "?"
        if ts is None:
            return ns[-1][0]
        cur = ns[0][0]
        for n, t in ns:
            if t <= ts:
                cur = n
        return cur

    def proc_label(self, uuid: str) -> str:
        p = self.proc(uuid)
        name = p["name"] if p and p["name"] else self.name_at(uuid)
        pid = f" pid {p['pid']}" if p and p["pid"] is not None else ""
        return f"{name}{pid} [{uuid[:8]}]"

    def netflow(self, uuid: str | None) -> sqlite3.Row | None:
        if not uuid:
            return None
        return self.one("SELECT * FROM netflows WHERE uuid=?", (uuid,))

    def kind_of(self, uuid: str | None) -> str:
        if not uuid:
            return "none"
        if self.one("SELECT 1 FROM proc WHERE uuid=?", (uuid,)):
            return "process"
        if self.one("SELECT 1 FROM netflows WHERE uuid=?", (uuid,)):
            return "netflow"
        if self.one("SELECT 1 FROM files WHERE uuid=?", (uuid,)) or self.path_of(uuid):
            return "file"
        r = self.one("SELECT kind FROM objects WHERE uuid=?", (uuid,))
        return r["kind"] if r else "unknown"

    def host_ips(self) -> list[str]:
        return self.meta().get("host_ips", [])

    def host_name(self) -> str:
        return self.meta().get("host_name") or "monitored host"

    # ---------- evidence ----------
    def events(self, where: str = "1=1", params=(), cols: str = "*") -> list[sqlite3.Row]:
        return self.q(f"SELECT {cols} FROM events WHERE {where} ORDER BY ts", params)

    def known_event(self, uuid: str) -> bool:
        return bool(self.one("SELECT 1 FROM events WHERE uuid=?", (uuid,)) or
                    self.one("SELECT 1 FROM edges WHERE sample_uuid=?", (uuid,)))

    def raw_records(self, uuids: list[str]) -> dict[str, dict]:
        """Original CDM records for event UUIDs: key events straight from the store,
        aggregated-edge samples re-read from the source file by byte offset."""
        out: dict[str, dict] = {}
        todo = []
        for u in dict.fromkeys(uuids):
            r = self.one("SELECT uuid, ts, type, raw FROM events WHERE uuid=?", (u,))
            if r:
                out[u] = {"uuid": u, "ts": r["ts"], "type": r["type"], "raw": r["raw"], "aggregate": None}
                continue
            e = self.one("SELECT * FROM edges WHERE sample_uuid=?", (u,))
            if e:
                todo.append(e)
        by_src: dict[int, list] = defaultdict(list)
        for e in todo:
            by_src[e["src"]].append(e)
        srcs = {r["idx"]: r["path"] for r in self.q("SELECT idx, path FROM sources")}
        for idx, edges in by_src.items():
            try:
                got = fetch_lines(Path(srcs[idx]), [(e["member"], e["off"]) for e in edges])
            except (OSError, KeyError):
                got = {}
            for e in edges:
                raw = got.get((e["member"], e["off"]))
                out[e["sample_uuid"]] = {
                    "uuid": e["sample_uuid"], "ts": e["first_ts"], "type": e["type"],
                    "raw": raw.decode("utf-8", "replace").strip() if raw else None,
                    "aggregate": {"count": e["count"], "first_ts": e["first_ts"], "last_ts": e["last_ts"],
                                  "bytes": e["bytes"]},
                }
        return out
