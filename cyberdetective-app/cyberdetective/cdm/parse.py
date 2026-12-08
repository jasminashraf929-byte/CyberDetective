"""Single streaming pass over a CDM trace → ProvenanceStore.

Memory stays bounded: entity tables are small dicts, key events are written in
batches, and high-volume events are aggregated per (subject, object, type) and
flushed with SQL upserts once the in-memory buffer grows past a limit.
"""
from __future__ import annotations

import json
import time
from collections import Counter
from pathlib import Path

from .schema import KEY_EVENTS, NET_KINDS, OTHER_OBJECT_KINDS, kind_of, loads, unwrap
from .source import expand, fingerprint, fmt, iter_lines
from .store import ProvenanceStore

EDGE_FLUSH = 250_000
EVENT_FLUSH = 20_000


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def build_store(files: list[Path], db_path: Path, window: tuple[int, int] | None = None,
                progress=None) -> ProvenanceStore:
    t0 = time.time()
    st = ProvenanceStore.create(db_path)
    db = st.db
    db.executemany("INSERT INTO sources VALUES(?,?,?,?)",
                   [(i, str(f.resolve()), fmt(f), f.stat().st_size) for i, f in enumerate(files)])

    subjects, files_t, netflows, objects, principals, hosts = {}, {}, {}, {}, {}, {}
    paths: dict[tuple, int] = {}
    names: dict[tuple, list] = {}
    edges: dict[tuple, list] = {}
    ev_batch: list[tuple] = []
    fork_child: dict[str, tuple] = {}        # child uuid -> (parent uuid, child pid)
    last_ppid: dict[str, int] = {}
    kinds, etypes, minute = Counter(), Counter(), Counter()
    n = bad = skipped = 0
    first_ts = last_ts = None

    def flush_edges():
        if not edges:
            return
        db.executemany(
            """INSERT INTO edges VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(subject,obj,type) DO UPDATE SET
                 first_ts=min(first_ts, excluded.first_ts), last_ts=max(last_ts, excluded.last_ts),
                 count=count+excluded.count, bytes=bytes+excluded.bytes,
                 sample_path=coalesce(sample_path, excluded.sample_path)""",
            [(k[0], k[1], k[2], *v) for k, v in edges.items()])
        edges.clear()

    def flush_events():
        if ev_batch:
            db.executemany("INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", ev_batch)
            ev_batch.clear()

    for line in iter_lines(files, progress):
        n += 1
        try:
            rec = loads(line.data)
            datum = rec["datum"]
        except Exception:  # noqa: BLE001  (blank/partial/corrupt lines)
            bad += 1
            continue
        key = next(iter(datum))
        kind = kind_of(key)
        o = datum[key]
        kinds[kind] += 1

        if kind == "Event":
            ts = unwrap(o.get("timestampNanos")) or 0
            if window and not (window[0] <= ts <= window[1]):
                skipped += 1
                continue
            if ts:
                first_ts = ts if first_ts is None or ts < first_ts else first_ts
                last_ts = ts if last_ts is None or ts > last_ts else last_ts
                minute[ts // 60_000_000_000] += 1
            et = o.get("type")
            etypes[et] += 1
            subj = unwrap(o.get("subject"))
            obj = unwrap(o.get("predicateObject"))
            obj2 = unwrap(o.get("predicateObject2"))
            p1 = unwrap(o.get("predicateObjectPath"))
            p2 = unwrap(o.get("predicateObject2Path"))
            props = unwrap(o.get("properties")) or {}
            exe = props.get("exec")
            if obj and p1 and (obj, p1) not in paths:
                paths[(obj, p1)] = ts
            if obj2 and p2 and (obj2, p2) not in paths:
                paths[(obj2, p2)] = ts
            if subj:
                nm = names.get((subj, exe or "?"))
                if nm is None:
                    names[(subj, exe or "?")] = [ts, ts, 1]
                else:
                    nm[1] = ts if ts > nm[1] else nm[1]
                    nm[2] += 1
                pp = _int(props.get("ppid"))
                if pp is not None:
                    last_ppid[subj] = pp
            if et in KEY_EVENTS:
                if et in ("EVENT_FORK", "EVENT_CLONE") and obj:
                    fork_child[obj] = (subj, _int(props.get("return_value")))
                ev_batch.append((
                    unwrap(o.get("uuid")), ts, et, unwrap(o.get("name")), subj, obj, p1, obj2, p2, exe,
                    _int(props.get("ppid")), props.get("cmdLine"), props.get("return_value"),
                    _int(unwrap(o.get("size"))), json.dumps(props), line.src, line.member, line.offset,
                    line.data.decode("utf-8", "replace").strip()))
                if len(ev_batch) >= EVENT_FLUSH:
                    flush_events()
            else:
                k = (subj or "", obj or "", et)
                size = _int(unwrap(o.get("size"))) or 0
                e = edges.get(k)
                if e is None:
                    edges[k] = [ts, ts, 1, size, unwrap(o.get("uuid")), p1, line.src, line.member, line.offset]
                else:
                    if ts < e[0]:
                        e[0] = ts
                    if ts > e[1]:
                        e[1] = ts
                    e[2] += 1
                    e[3] += size
                    if e[5] is None and p1:
                        e[5] = p1
                if len(edges) >= EDGE_FLUSH:
                    flush_edges()
        elif kind == "Subject":
            subjects[o["uuid"]] = (_int(unwrap(o.get("cid"))), unwrap(o.get("parentSubject")),
                                   unwrap(o.get("localPrincipal")), unwrap(o.get("startTimestampNanos")),
                                   o.get("type"), unwrap(o.get("cmdLine")))
        elif kind == "FileObject":
            files_t[o["uuid"]] = o.get("type")
        elif kind in NET_KINDS:
            netflows[o["uuid"]] = (str(unwrap(o.get("localAddress"))), _int(unwrap(o.get("localPort"))),
                                   str(unwrap(o.get("remoteAddress"))), _int(unwrap(o.get("remotePort"))))
        elif kind == "Principal":
            principals[o["uuid"]] = (str(unwrap(o.get("userId"))), unwrap(o.get("username")), o.get("type"))
        elif kind == "Host":
            ips = [ip for itf in (o.get("interfaces") or []) for ip in (unwrap(itf.get("ipAddresses")) or [])]
            hosts[o["uuid"]] = (o.get("hostName"), unwrap(o.get("osDetails")), json.dumps(ips))
        elif kind in OTHER_OBJECT_KINDS:
            objects[o["uuid"]] = kind

    flush_events()
    flush_edges()
    db.executemany("INSERT OR REPLACE INTO subjects VALUES(?,?,?,?,?,?,?)", [(k, *v) for k, v in subjects.items()])
    db.executemany("INSERT OR REPLACE INTO files VALUES(?,?)", files_t.items())
    db.executemany("INSERT OR REPLACE INTO netflows VALUES(?,?,?,?,?)", [(k, *v) for k, v in netflows.items()])
    db.executemany("INSERT OR REPLACE INTO objects VALUES(?,?)", objects.items())
    db.executemany("INSERT OR REPLACE INTO principals VALUES(?,?,?,?)", [(k, *v) for k, v in principals.items()])
    db.executemany("INSERT OR REPLACE INTO hosts VALUES(?,?,?,?)", [(k, *v) for k, v in hosts.items()])
    db.executemany("INSERT OR REPLACE INTO paths VALUES(?,?,?)", [(u, p, t) for (u, p), t in paths.items()])
    db.executemany("INSERT OR REPLACE INTO names VALUES(?,?,?,?,?)", [(s, nm, *v) for (s, nm), v in names.items()])

    # Merged process view: Subject record > FORK edge > ppid property
    seen = {s for s, _ in names} | set(subjects)
    span = {}
    for (s, _), (a, b, c) in names.items():
        lo, hi, cnt = span.get(s, (a, b, 0))
        span[s] = (min(lo, a), max(hi, b), cnt + c)
    rows = []
    for s in seen:
        rec = subjects.get(s)
        fk = fork_child.get(s)
        pid = (rec[0] if rec and rec[0] is not None else None) or (fk[1] if fk else None)
        parent = (rec[1] if rec else None) or (fk[0] if fk else None)
        lo, hi, cnt = span.get(s, (rec[3] if rec else None, rec[3] if rec else None, 0))
        rows.append((s, pid, last_ppid.get(s), parent, rec[2] if rec else None, lo, hi, cnt, None, None))
    db.executemany("INSERT OR REPLACE INTO proc VALUES(?,?,?,?,?,?,?,?,?,?)", rows)
    # dominant/most recent name per process
    db.execute("""UPDATE proc SET
        name=(SELECT name FROM names n WHERE n.subject=proc.uuid AND name!='?' ORDER BY last_ts DESC LIMIT 1),
        names=(SELECT group_concat(name, ' → ') FROM (SELECT name FROM names n WHERE n.subject=proc.uuid
               AND name!='?' ORDER BY first_ts))""")

    # Host identity: from Host records when present, otherwise inferred from netflow local addresses
    local = Counter(v[0] for v in netflows.values() if v[0] and v[0] not in ("localhost", "None", "::1", "127.0.0.1"))
    total_local = sum(local.values()) or 1
    inferred = [ip for ip, c in local.most_common(10) if c / total_local >= 0.01 and ":" not in ip]
    host_ips = sorted({ip for h in hosts.values() for ip in json.loads(h[2]) if ":" not in ip} | set(inferred))
    host_name = next((h[0] for h in hosts.values() if h[0]), None)

    st.finalize_indexes()
    st.set_meta(
        complete=True, lines=n, bad_lines=bad, skipped_outside_window=skipped,
        record_kinds=dict(kinds), event_types=dict(etypes),
        minute_hist={str(k): v for k, v in sorted(minute.items())},
        first_ts=first_ts, last_ts=last_ts, window=list(window) if window else None,
        host_ips=host_ips, host_ips_source="Host records" if hosts else "inferred from NetFlowObject.localAddress",
        host_name=host_name, n_principals=len(principals), n_hosts=len(hosts),
        counts={"subjects": len(seen), "files": len(files_t), "netflows": len(netflows),
                "other_objects": len(objects), "key_events": db.execute("SELECT count(*) FROM events").fetchone()[0],
                "aggregated_edges": db.execute("SELECT count(*) FROM edges").fetchone()[0],
                "paths": len(paths)},
        parse_seconds=round(time.time() - t0, 1),
        sources=[str(f) for f in files],
    )
    return st


def open_or_build(paths: list[str | Path], cache_dir: str | Path = "cache",
                  window: tuple[int, int] | None = None, progress=None, force: bool = False):
    """Returns (store, from_cache)."""
    files = expand(paths)
    if not files:
        raise ValueError("No CDM files found at the given location")
    cache = Path(cache_dir)
    cache.mkdir(parents=True, exist_ok=True)
    key = fingerprint(files) + (f"_{window[0]}_{window[1]}" if window else "")
    db_path = cache / f"store_{key}.db"
    if db_path.exists() and not force:
        st = ProvenanceStore(db_path)
        if st.is_complete():
            st.ensure_indexes()
            return st, True
        st.close()
    st = build_store(files, db_path, window, progress)
    return st, False
