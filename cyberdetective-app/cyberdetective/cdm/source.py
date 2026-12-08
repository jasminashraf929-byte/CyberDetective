"""Input sources: stream CDM JSON lines from plain, .gz and .tar.gz files or folders.

Nothing here loads a whole file into memory. Every yielded line carries a
locator (source index, member, byte offset) so the original record can be
fetched again later as evidence without keeping it in RAM.
"""
from __future__ import annotations

import gzip
import io
import os
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

JSON_SUFFIXES = (".json", ".jsonl", ".ndjson", ".gz", ".tgz")


def _looks_like_cdm(p: Path) -> bool:
    n = p.name.lower()
    # CADETS ships ta1-cadets-e3-official.json, .json.1, .json.2 …
    return (".json" in n or n.endswith((".gz", ".tgz"))) and not n.startswith(".")


def expand(paths: list[str | Path]) -> list[Path]:
    """Files and folders → ordered list of candidate CDM files (natural order: .json, .json.1, .json.2)."""
    out: list[Path] = []
    for p in paths:
        p = Path(str(p).strip().strip('"')).expanduser()
        if p.is_dir():
            files = [f for f in p.iterdir() if f.is_file() and _looks_like_cdm(f)]
            out += sorted(files, key=_natural_key)
        elif p.is_file():
            out.append(p)
        else:
            raise FileNotFoundError(f"Not found: {p}")
    return out


def _natural_key(p: Path):
    n = p.name
    tail = n.rsplit(".", 1)[-1]
    return (n.rsplit(".", 1)[0] if tail.isdigit() else n, int(tail) if tail.isdigit() else -1)


def fmt(p: Path) -> str:
    n = p.name.lower()
    if n.endswith((".tar.gz", ".tgz")):
        return "tar.gz"
    if n.endswith(".gz"):
        return "gz"
    return "plain"


@dataclass
class Line:
    data: bytes
    src: int          # index into the source list
    member: str       # tar member name ("" otherwise)
    offset: int       # byte offset of the line within the (decompressed) stream / member


class _Counting(io.RawIOBase):
    """Wraps a raw file to report compressed bytes consumed (for progress bars)."""

    def __init__(self, f):
        self.f, self.n = f, 0

    def readable(self):
        return True

    def readinto(self, b):
        k = self.f.readinto(b)
        self.n += k or 0
        return k


def iter_lines(files: list[Path], progress=None) -> Iterator[Line]:
    """Yield every line of every file. progress(done_bytes, total_bytes, file_name)."""
    total = sum(f.stat().st_size for f in files) or 1
    base = 0
    for i, f in enumerate(files):
        size = f.stat().st_size
        kind = fmt(f)
        with open(f, "rb") as raw_f:
            raw = _Counting(raw_f)
            buffered = io.BufferedReader(raw, 1 << 20)
            tick = 0

            def report():
                if progress:
                    progress(base + raw.n, total, f.name)

            if kind == "tar.gz":
                with tarfile.open(fileobj=buffered, mode="r|gz") as tf:
                    for m in tf:
                        if not m.isfile():
                            continue
                        fh = tf.extractfile(m)
                        if fh is None:
                            continue
                        off = 0
                        for ln in fh:
                            yield Line(ln, i, m.name, off)
                            off += len(ln)
                            tick += 1
                            if tick % 50000 == 0:
                                report()
            else:
                stream = gzip.GzipFile(fileobj=buffered) if kind == "gz" else buffered
                off = 0
                for ln in stream:
                    yield Line(ln, i, "", off)
                    off += len(ln)
                    tick += 1
                    if tick % 50000 == 0:
                        report()
        base += size
        if progress:
            progress(base, total, f.name)


def fetch_lines(path: Path, wanted: list[tuple[str, int]]) -> dict[tuple[str, int], bytes]:
    """Re-read original records by (member, offset). Seeks on plain files; one
    sequential pass on compressed ones (only as far as the last wanted offset)."""
    out: dict[tuple[str, int], bytes] = {}
    if not wanted:
        return out
    kind = fmt(path)
    if kind == "plain":
        with open(path, "rb") as f:
            for member, off in wanted:
                f.seek(off)
                out[(member, off)] = f.readline()
        return out
    need = set(wanted)
    if kind == "gz":
        last = max(o for _, o in wanted)
        with gzip.open(path, "rb") as f:
            off = 0
            for ln in f:
                if ("", off) in need:
                    out[("", off)] = ln
                if off > last:
                    break
                off += len(ln)
        return out
    members = {m for m, _ in wanted}
    with tarfile.open(path, mode="r|gz") as tf:
        for m in tf:
            if m.name not in members:
                continue
            fh = tf.extractfile(m)
            last = max(o for mm, o in wanted if mm == m.name)
            off = 0
            for ln in fh:
                if (m.name, off) in need:
                    out[(m.name, off)] = ln
                if off > last:
                    break
                off += len(ln)
    return out


def fingerprint(files: list[Path]) -> str:
    import hashlib
    h = hashlib.sha1()
    for f in files:
        st = f.stat()
        h.update(f"{f.resolve()}|{st.st_size}|{int(st.st_mtime)}".encode())
    return h.hexdigest()[:16]
