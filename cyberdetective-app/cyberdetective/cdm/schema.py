"""CDM (Common Data Model) record helpers for DARPA Transparent Computing traces.

Written against CADETS E3 (CDM18) and kept version-agnostic: record kinds are
read from the last segment of the datum key, so cdm18/cdm19/cdm20 all work.
"""
from __future__ import annotations

try:  # orjson is ~3x faster; stdlib json is the fallback
    import orjson as _orjson

    def loads(b: bytes):
        return _orjson.loads(b)
except ImportError:  # pragma: no cover
    import json as _json

    def loads(b: bytes):
        return _json.loads(b)

_PRIMS = {"string", "int", "long", "boolean", "double", "float", "bytes", "array", "map"}


def unwrap(v):
    """Avro unions arrive as {"string": x}, {"long": x}, {"...cdmNN.UUID": x} or null."""
    if isinstance(v, dict) and len(v) == 1:
        k = next(iter(v))
        if k in _PRIMS or k.startswith("com.bbn.tc.schema.avro"):
            return v[k]
    return v


def kind_of(datum_key: str) -> str:
    return datum_key.rsplit(".", 1)[-1]


# Events kept in full (with their raw CDM record) — rare, semantically rich
KEY_EVENTS = {
    "EVENT_EXECUTE", "EVENT_FORK", "EVENT_CLONE", "EVENT_CONNECT", "EVENT_ACCEPT",
    "EVENT_BIND", "EVENT_CHANGE_PRINCIPAL", "EVENT_MODIFY_PROCESS", "EVENT_UNLINK",
    "EVENT_RENAME", "EVENT_LINK", "EVENT_MODIFY_FILE_ATTRIBUTES", "EVENT_LOGIN",
    "EVENT_LOGOUT", "EVENT_EXIT", "EVENT_MPROTECT", "EVENT_SIGNAL", "EVENT_TRUNCATE",
    "EVENT_LOADLIBRARY", "EVENT_UPDATE",
}
# Everything else (READ/WRITE/OPEN/CLOSE/MMAP/SENDTO/...) is reduced to
# (subject, object, type) -> first_ts, last_ts, count, bytes, one sample event.

FILE_KINDS = {"FileObject"}
NET_KINDS = {"NetFlowObject"}
OTHER_OBJECT_KINDS = {"SrcSinkObject", "UnnamedPipeObject", "MemoryObject", "RegistryKeyObject",
                      "IpcObject", "PacketSocketObject"}


def short_type(t: str | None) -> str:
    return (t or "").replace("EVENT_", "")
