"""File and directory snapshots (tar.gz) for rm, git clean and friends."""

from __future__ import annotations

import os
import shutil
import tarfile
import tempfile
from pathlib import Path
from typing import Any

from ..classify import Action
from ..policy import Policy
from ..store import Snapshot
from ..util import human_size, rel, run, to_native, unix_find
from .changes import Change, compare, overwrites
from .base import NothingToProtect, Provider, RestoreError, SnapshotUnavailable


def _size(path: str) -> tuple[int, int]:
    """(bytes, file count) for a file or directory tree, not following symlinks."""
    if os.path.islink(path) or os.path.isfile(path):
        return os.lstat(path).st_size, 1
    total, count = 0, 0
    for root, dirs, files in os.walk(path):
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_size
                count += 1
            except OSError:
                pass
    return total, count


def measure(paths: list[str]) -> tuple[int, int, list[str]]:
    total, count, existing = 0, 0, []
    for p in paths:
        if os.path.lexists(p):
            b, c = _size(p)
            total, count = total + b, count + c
            existing.append(p)
    return total, count, existing


def archive(paths: list[str], dest: Path) -> list[dict[str, Any]]:
    entries = []
    with tarfile.open(dest / "files.tar.gz", "w:gz") as tar:
        for i, p in enumerate(paths):
            tar.add(p, arcname=str(i), recursive=True)
            entries.append({"i": i, "path": os.path.abspath(p), "dir": os.path.isdir(p) and not os.path.islink(p)})
    return entries


def _locator(entries: list[dict[str, Any]]):
    tops = {str(e["i"]): e["path"] for e in entries}

    def locate(name: str) -> str:
        top, _, rest = name.partition("/")
        return os.path.join(tops[top], *rest.split("/")) if rest else tops[top]
    return locate


def pending_changes(snap_path: str, entries: list[dict[str, Any]]) -> list[Change]:
    return compare(Path(snap_path) / "files.tar.gz", _locator(entries))


def _remove(path: str) -> None:
    if not os.path.islink(path):
        os.chmod(path, 0o600)  # Windows won't delete read-only files
    os.remove(path)


def _merge(src: str, dst: str) -> None:
    """Move src over dst. Anything in dst that src doesn't have is left alone."""
    if os.path.isdir(src) and not os.path.islink(src):
        if os.path.lexists(dst) and (os.path.islink(dst) or not os.path.isdir(dst)):
            _remove(dst)
        if not os.path.lexists(dst):
            os.makedirs(os.path.dirname(dst) or "/", exist_ok=True)
            shutil.move(src, dst)
            return
        for name in os.listdir(src):
            _merge(os.path.join(src, name), os.path.join(dst, name))
        return
    if os.path.lexists(dst):
        _remove(dst)
    os.makedirs(os.path.dirname(dst) or "/", exist_ok=True)
    shutil.move(src, dst)


def unarchive(snap_path: str, entries: list[dict[str, Any]], force: bool) -> list[str]:
    """Put saved paths back. Files created since are kept; files changed since need force."""
    changed = overwrites(pending_changes(snap_path, entries))
    blocked = [c.path for c in changed if os.path.isdir(c.path) and not os.path.islink(c.path)]
    if blocked:
        raise RestoreError(f"a folder is now where a file was: {blocked[0]}. Move it away and try again.")
    if changed and not force:
        names = [c.path for c in changed]
        raise RestoreError("these paths changed since the snapshot, so restoring would overwrite them: "
                           + ", ".join(names[:5]) + (" ..." if len(names) > 5 else "")
                           + ". Move them away or re-run with --force.")
    done = []
    with tempfile.TemporaryDirectory(prefix="secondkey-restore-") as tmp, \
            tarfile.open(Path(snap_path) / "files.tar.gz", "r:gz") as tar:
        try:
            tar.extractall(tmp, filter="data")  # Python 3.12+ safe extraction
        except TypeError:  # pragma: no cover - older Python
            tar.extractall(tmp)
        for e in entries:
            _merge(os.path.join(tmp, str(e["i"])), e["path"])
            done.append(e["path"])
    return done


def _matches(target: dict[str, Any]) -> list[str]:
    """Paths to save: listed ones, plus what a `find ... -delete` or `del /s <pattern>` would hit."""
    paths = list(target.get("paths") or [])
    if target.get("find"):
        argv = list(target["find"])
        try:
            exe = unix_find()
            if not exe:
                raise SnapshotUnavailable("no Unix `find` here (install Git for Windows)")
            out = run([exe, *argv, "-print0"], check=False, timeout=60, cwd=target.get("cwd"))
            if out.returncode and not out.stdout:
                raise SnapshotUnavailable(f"find failed: {out.stderr.strip()[:200]}")
            names = [to_native(p) for p in out.stdout.split("\0") if p]
            paths.extend(os.path.join(target.get("cwd") or "", p) if not os.path.isabs(p) else p
                         for p in names)
        except SnapshotUnavailable:
            raise
        except Exception as e:
            raise SnapshotUnavailable(f"couldn't list what find would delete: {e}") from e
    if target.get("glob"):
        import glob as _glob
        root = target.get("root") or target.get("cwd") or os.getcwd()
        pattern = os.path.join(root, "**", target["glob"]) if target.get("recursive") else os.path.join(root, target["glob"])
        paths.extend(_glob.glob(pattern, recursive=bool(target.get("recursive"))))
    # drop entries already covered by a parent in the list
    norm = sorted({os.path.normpath(p) for p in paths})
    out_paths: list[str] = []
    for p in norm:
        if not any(p.startswith(q.rstrip(os.sep) + os.sep) for q in out_paths):
            out_paths.append(p)
    return out_paths


class FilesProvider(Provider):
    name = "files"
    confirm_overwrites = True

    def changes(self, snap: Snapshot) -> list[Change] | None:
        return pending_changes(snap.path, snap.meta["entries"])

    def plan(self, action: Action, policy: Policy) -> list[str]:
        paths = _matches(action.target)
        total, count, existing = measure(paths)
        if not existing:
            raise NothingToProtect("none of the paths exist")
        if total > policy.max_file_snapshot_bytes:
            raise SnapshotUnavailable(f"{human_size(total)} is over the {human_size(policy.max_file_snapshot_bytes)} file snapshot limit")
        return [f"{count} file{'s' if count != 1 else ''}, {human_size(total)} in {len(existing)} path{'s' if len(existing) != 1 else ''}"]

    def take(self, action: Action, dest: Path, policy: Policy) -> tuple[str, dict[str, Any]]:
        paths = _matches(action.target)
        total, count, existing = measure(paths)
        if not existing:
            raise NothingToProtect("none of the paths exist")
        if total > policy.max_file_snapshot_bytes:
            raise SnapshotUnavailable(f"{human_size(total)} is over the file snapshot limit")
        entries = archive(existing, dest)
        names = ", ".join(rel(p, action.target.get("cwd") or os.getcwd()) for p in existing[:3])
        label = f"{names}{' ...' if len(existing) > 3 else ''} ({count} files, {human_size(total)})"
        return label, {"entries": entries, "bytes": total, "files": count}

    def describe_restore(self, snap: Snapshot, mode: str | None = None) -> list[str]:
        return [f"put back {e['path']}" for e in snap.meta["entries"]]

    def restore(self, snap: Snapshot, mode: str | None = None, force: bool = False) -> list[str]:
        done = unarchive(snap.path, snap.meta["entries"], force)
        return [f"restored {p}" for p in done]
