"""Cut a small, self-contained test log out of a large CADETS CDM18 file.

    python scripts/make_sample.py SOURCE OUT.json.gz --start "2018-04-06 2:45 PM" [--end "..."]

Keeps every record from --start to --end (default: end of file), plus the entity records (Subject, FileObject,
NetFlowObject, …) that appear *before* --start but are referenced by an event inside the window, so the slice still
knows process names, parents, paths and network endpoints. Output is gzip-compressed and can be uploaded to the app
or passed to scripts/investigate.py as-is.

The slice is chosen by time only; nothing here knows what (if anything) happened in that window.
"""
from __future__ import annotations

import argparse
import gzip
import os
import re
import sys
import time

import pandas as pd

TS = re.compile(rb'"timestampNanos":(\d+)')
UUID_REF = re.compile(rb'"com\.bbn\.tc\.schema\.avro\.cdm18\.UUID":"([0-9A-Fa-f-]{36})"')
OWN_UUID = re.compile(rb'^\{"datum":\{"com\.bbn\.tc\.schema\.avro\.cdm18\.(\w+)":\{"uuid":"([0-9A-Fa-f-]{36})"')
ENTITY_TYPES = {b"Subject", b"FileObject", b"NetFlowObject", b"SrcSinkObject", b"UnnamedPipeObject",
                b"MemoryObject", b"Principal", b"Host", b"RegistryKeyObject", b"IpcObject", b"PacketSocketObject"}


def ts_after(f, off: int) -> int | None:
    """Timestamp of the first event at or after byte offset `off`."""
    f.seek(off)
    if off:
        f.readline()  # skip the partial line
    for _ in range(500):
        line = f.readline()
        if not line:
            return None
        m = TS.search(line)
        if m:
            return int(m.group(1))
    return None


def find_offset(f, size: int, target: int) -> int:
    """Byte offset of a line boundary at or just before the first event with timestamp >= target."""
    lo, hi = 0, size
    while hi - lo > 1 << 16:
        mid = (lo + hi) // 2
        t = ts_after(f, mid)
        if t is None or t >= target:
            hi = mid
        else:
            lo = mid
    f.seek(lo)
    if lo:
        f.readline()
    return f.tell()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("source")
    ap.add_argument("out")
    ap.add_argument("--start", required=True, help='UTC, e.g. "2018-04-06 2:45 PM"')
    ap.add_argument("--end", help="UTC; default: end of file")
    a = ap.parse_args()
    start = int(pd.Timestamp(a.start, tz="UTC").value)
    end = int(pd.Timestamp(a.end, tz="UTC").value) if a.end else None
    size = os.path.getsize(a.source)
    t0 = time.time()

    with open(a.source, "rb") as f:
        off = find_offset(f, size, start)
        print(f"window starts at byte {off:,} of {size:,}")
        # pass 1: the window itself, and every UUID it refers to
        f.seek(off)
        window, refs = [], set()
        for line in f:
            m = TS.search(line)
            if end and m and int(m.group(1)) > end:
                break
            window.append(line)
            refs.update(UUID_REF.findall(line))
        print(f"{len(window):,} records in the window, {len(refs):,} referenced UUIDs")
        # pass 2: entity records defined before the window that the window refers to
        f.seek(0)
        context, seen, read = [], 0, 0
        while read < off:
            line = f.readline()
            if not line:
                break
            read += len(line)
            m = OWN_UUID.match(line)
            if m and m.group(1) in ENTITY_TYPES and m.group(2) in refs:
                context.append(line)
            seen += 1
            if seen % 500_000 == 0:
                print(f"\r  scanning earlier records: {read / off:6.1%}", end="", flush=True)
        print(f"\n{len(context):,} earlier entity records kept for context")

    with gzip.open(a.out, "wb", compresslevel=9) as g:
        g.writelines(context)
        g.writelines(window)
    print(f"wrote {a.out} ({os.path.getsize(a.out) / 2**20:.1f} MB) in {time.time() - t0:.0f}s")


if __name__ == "__main__":
    sys.exit(main())
