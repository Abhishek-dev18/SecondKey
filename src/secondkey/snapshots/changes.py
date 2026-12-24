"""What an undo would change: the snapshot compared with what's on disk now."""

from __future__ import annotations

import difflib
import os
import re
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

from ..classify import is_secret_path

MAX_TEXT = 256 * 1024     # bigger files are listed, not diffed
MAX_DIFFED = 50           # files whose contents are kept for a diff


@dataclass
class Change:
    kind: str                     # "add": missing now, comes back | "change": exists now with other contents
    path: str
    now: bytes | None = None      # contents, kept only for small text files
    saved: bytes | None = None
    note: str = ""


def _read(path: str) -> bytes | None:
    try:
        with open(path, "rb") as f:
            return f.read(MAX_TEXT + 1)
    except OSError:
        return None


def _same_as_disk(fh, size: int, path: str) -> bool:
    try:
        if os.path.getsize(path) != size:
            return False
        with open(path, "rb") as disk:
            while True:
                a, b = fh.read(65536), disk.read(65536)
                if a != b:
                    return False
                if not a:
                    return True
    except OSError:
        return False


def compare(archive: Path, locate: Callable[[str], str]) -> list[Change]:
    """Compare every file in a snapshot archive with the path it would be restored to."""
    out: list[Change] = []
    diffed = 0
    with tarfile.open(archive, "r:gz") as tar:
        for m in tar:
            path = locate(m.name)
            exists = os.path.lexists(path)
            if m.isdir():
                if exists and not os.path.isdir(path):
                    out.append(Change("change", path, note="a file is there now; it becomes a folder again"))
                continue
            if not exists:
                out.append(Change("add", path))
                continue
            if m.issym():
                if not (os.path.islink(path) and os.readlink(path) == m.linkname):
                    out.append(Change("change", path, note=f"becomes a link to {m.linkname} again"))
                continue
            if os.path.isdir(path) and not os.path.islink(path):
                out.append(Change("change", path, note="a folder is there now"))
                continue
            fh = tar.extractfile(m)
            if fh is None or (not os.path.islink(path) and _same_as_disk(fh, m.size, path)):
                continue
            ch = Change("change", path)
            if is_secret_path(path):
                ch.note = "contents hidden: this looks like a secrets file"
            elif m.size <= MAX_TEXT and diffed < MAX_DIFFED:
                fh.seek(0)
                saved, now = fh.read(), _read(path)
                if now is not None and len(now) <= MAX_TEXT and b"\0" not in saved and b"\0" not in now:
                    ch.saved, ch.now = saved, now
                    diffed += 1
            out.append(ch)
    return out


_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def printable(text: str) -> str:
    """File contents must not be able to drive the terminal (colours, cursor moves, titles)."""
    return _CONTROL.sub("\N{REPLACEMENT CHARACTER}", text.replace("\r\n", "\n"))


def unified(change: Change, name: str) -> list[str]:
    """Diff lines from what's there now to what the undo would leave."""
    if change.now is None or change.saved is None:
        return []
    a = printable(change.now.decode("utf-8", "replace")).split("\n")
    b = printable(change.saved.decode("utf-8", "replace")).split("\n")
    return list(difflib.unified_diff(a, b, f"{name} (now)", f"{name} (after undo)", lineterm=""))


def overwrites(changes: Iterable[Change]) -> list[Change]:
    return [c for c in changes if c.kind == "change"]
