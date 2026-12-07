"""Parser tests on a real 3 MB slice cut from the tail of CADETS E3 ta1-cadets-e3-official.json.2."""
import gzip
import io
import json
import tarfile

from cyberdetective.agents.context import Context
from cyberdetective.cdm.parse import build_store
from cyberdetective.cdm.schema import unwrap
from cyberdetective.cdm.source import expand


def test_unwrap_avro_unions():
    assert unwrap({"string": "/tmp/x"}) == "/tmp/x"
    assert unwrap({"long": 5}) == 5
    assert unwrap({"com.bbn.tc.schema.avro.cdm18.UUID": "AB-CD"}) == "AB-CD"
    assert unwrap({"map": {"exec": "sh"}}) == {"exec": "sh"}
    assert unwrap(None) is None
    assert unwrap({"a": 1, "b": 2}) == {"a": 1, "b": 2}   # ordinary dicts untouched


def test_every_line_parsed(store, fixture_path):
    m = store.meta()
    n_lines = sum(1 for _ in open(fixture_path, "rb"))
    assert m["complete"] is True
    assert m["lines"] == n_lines
    assert m["bad_lines"] == 0
    assert m["record_kinds"]["Event"] > 3000


def test_reduction_keeps_key_events_and_aggregates_the_rest(store):
    c = store.meta()["counts"]
    assert c["key_events"] > 0 and c["aggregated_edges"] > 0
    assert not store.q("SELECT 1 FROM events WHERE type IN ('EVENT_READ','EVENT_WRITE','EVENT_CLOSE') LIMIT 1")
    total_agg = store.one("SELECT sum(count) s FROM edges")["s"]
    ev_types = store.meta()["event_types"]
    assert total_agg == sum(v for k, v in ev_types.items()) - c["key_events"]


def test_raw_record_kept_for_key_events(store):
    r = store.one("SELECT uuid, raw FROM events LIMIT 1")
    rec = json.loads(r["raw"])
    assert next(iter(rec["datum"].values()))["uuid"] == r["uuid"]


def test_aggregated_samples_refetched_by_offset(store):
    e = store.one("SELECT sample_uuid FROM edges WHERE count > 1 LIMIT 1")
    rec = store.raw_records([e["sample_uuid"]])[e["sample_uuid"]]
    assert rec["aggregate"]["count"] > 1
    assert e["sample_uuid"] in rec["raw"]


def test_paths_learned_from_events(store):
    assert store.meta()["counts"]["paths"] > 0
    u = store.one("SELECT uuid, path FROM paths LIMIT 1")
    assert store.path_of(u["uuid"]) == u["path"]


def test_process_names_and_tree(store):
    p = store.one("SELECT uuid FROM proc WHERE name IS NOT NULL LIMIT 1")
    assert store.name_at(p["uuid"]) != "?"
    # FORK events give parent links even without Subject records
    forks = store.q("SELECT subject, obj FROM events WHERE type='EVENT_FORK' LIMIT 5")
    for f in forks:
        assert store.proc(f["obj"])["parent"] == f["subject"]


def test_network_peers_resolved_and_unix_sockets_ignored(store):
    ctx = Context(store)
    assert store.host_ips(), "host address should be inferred from NetFlowObject.localAddress"
    for e in ctx.net_events:
        assert e["raddr"] and e["raddr"] != "None"
    # CONNECTs whose object is not a NetFlowObject (unix-domain sockets) must not produce peers
    n_connect = store.one("SELECT count(*) c FROM events WHERE type IN ('EVENT_CONNECT','EVENT_ACCEPT')")["c"]
    assert len(ctx.net_events) <= n_connect


def test_missing_principal_and_host_records_degrade_cleanly(store):
    m = store.meta()
    assert m["n_principals"] == 0 and m["n_hosts"] == 0
    assert m["host_ips_source"].startswith("inferred")


def _identical(a, b):
    for t, key in (("events", "uuid"), ("edges", "subject, obj, type"), ("netflows", "uuid"), ("paths", "uuid, path")):
        qa = [tuple(r) for r in a.q(f"SELECT * FROM {t} ORDER BY {key}") if True]
        qb = [tuple(r) for r in b.q(f"SELECT * FROM {t} ORDER BY {key}")]
        if t == "events":   # src index / member differ by container; compare the record content
            qa = [r[:15] + r[18:] for r in qa]
            qb = [r[:15] + r[18:] for r in qb]
        elif t == "edges":
            qa = [r[:9] for r in qa]
            qb = [r[:9] for r in qb]
        assert qa == qb, t


def test_gz_and_tar_gz_give_identical_stores(store, fixture_path, tmp_path):
    data = fixture_path.read_bytes()
    gz = tmp_path / "slice.json.gz"
    gz.write_bytes(gzip.compress(data))
    tgz = tmp_path / "slice.tar.gz"
    with tarfile.open(tgz, "w:gz") as tf:
        info = tarfile.TarInfo("cadets/slice.json")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    for f in (gz, tgz):
        s2 = build_store(expand([f]), tmp_path / f"{f.name}.db")
        assert s2.meta()["lines"] == store.meta()["lines"]
        _identical(store, s2)
        e = s2.one("SELECT sample_uuid FROM edges WHERE count > 1 LIMIT 1")
        assert e["sample_uuid"] in s2.raw_records([e["sample_uuid"]])[e["sample_uuid"]]["raw"]


def test_time_window_filter(fixture_path, tmp_path, store):
    lo, hi = store.meta()["first_ts"], store.meta()["last_ts"]
    mid = (lo + hi) // 2
    s2 = build_store(expand([fixture_path]), tmp_path / "w.db", window=(lo, mid))
    assert s2.meta()["last_ts"] <= mid
    assert s2.meta()["skipped_outside_window"] > 0
